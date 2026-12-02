"""
security.py — cryptography for WordHoard.

Design (envelope encryption)
----------------------------
* Master password  --Argon2id(auth_salt)-->  master_password_hash  (stored, PHC string)
* Master password  --Argon2id(kdf_salt)--->  KEK (key-encryption key, never stored)
* Random 256-bit vault key (DEK) is encrypted with the KEK using AES-256-GCM
  and stored as users.wrapped_vault_key.
* Every username / password / note is encrypted with the DEK using
  AES-256-GCM (random 96-bit nonce, 128-bit tag). The associated data binds
  each ciphertext to its owner and field, so ciphertexts cannot be swapped
  between users or between fields without detection.
* Changing the master password only re-wraps the DEK — the credential rows
  do not need to be re-encrypted.
* Reuse detection uses an HMAC-SHA256 fingerprint keyed with a sub-key of
  the DEK, so the database never holds an unkeyed (crackable) hash.

The DEK only exists in server memory while the vault is unlocked.
Nothing in this module logs secrets.
"""
import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass, field

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    from cryptography.exceptions import InvalidTag
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "\nWordHoard needs the 'cryptography' package (version 44 or newer).\n"
        "Activate the virtual environment and run:\n\n"
        "    pip install -r requirements.txt\n"
    ) from exc

# Argon2id parameters (OWASP recommended minimums are m=19 MiB, t=2, p=1;
# these are stronger). memory_cost is in KiB.
ARGON2_MEMORY_KIB = int(os.getenv("ARGON2_MEMORY_KIB", "65536"))  # 64 MiB
ARGON2_ITERATIONS = int(os.getenv("ARGON2_ITERATIONS", "3"))
ARGON2_LANES = 4
ARGON2_HASH_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
CIPHER_VERSION = b"\x01"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _argon2(secret: bytes, salt: bytes, memory: int, iterations: int, lanes: int,
            length: int = ARGON2_HASH_LEN) -> bytes:
    return Argon2id(
        salt=salt, length=length, iterations=iterations,
        lanes=lanes, memory_cost=memory,
    ).derive(secret)


# ---------------------------------------------------------------------
# Master password hashing (Argon2id, PHC string format)
# ---------------------------------------------------------------------
def hash_master_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_LEN)
    digest = _argon2(password.encode(), salt, ARGON2_MEMORY_KIB,
                     ARGON2_ITERATIONS, ARGON2_LANES)
    return (f"$argon2id$v=19$m={ARGON2_MEMORY_KIB},t={ARGON2_ITERATIONS},"
            f"p={ARGON2_LANES}${_b64e(salt)}${_b64e(digest)}")


def verify_master_password(password: str, encoded: str) -> bool:
    try:
        _, algo, version, params, salt_b64, hash_b64 = encoded.split("$")
        if algo != "argon2id" or version != "v=19":
            return False
        p = dict(item.split("=") for item in params.split(","))
        expected = _b64d(hash_b64)
        actual = _argon2(password.encode(), _b64d(salt_b64), int(p["m"]),
                         int(p["t"]), int(p["p"]), len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, KeyError):
        return False


# ---------------------------------------------------------------------
# Key derivation and vault key wrapping
# ---------------------------------------------------------------------
def new_kdf_salt() -> bytes:
    return secrets.token_bytes(SALT_LEN)


def derive_kek(password: str, kdf_salt: bytes) -> bytes:
    return _argon2(password.encode(), kdf_salt, ARGON2_MEMORY_KIB,
                   ARGON2_ITERATIONS, ARGON2_LANES)


def new_vault_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def _vault_key_aad(username: str) -> bytes:
    return f"wordhoard:v1:vault-key:{username}".encode()


def wrap_vault_key(kek: bytes, vault_key: bytes, username: str) -> bytes:
    nonce = secrets.token_bytes(NONCE_LEN)
    return CIPHER_VERSION + nonce + AESGCM(kek).encrypt(nonce, vault_key, _vault_key_aad(username))


def unwrap_vault_key(kek: bytes, wrapped: bytes, username: str) -> bytes:
    wrapped = bytes(wrapped)
    nonce, ct = wrapped[1:1 + NONCE_LEN], wrapped[1 + NONCE_LEN:]
    return AESGCM(kek).decrypt(nonce, ct, _vault_key_aad(username))


# ---------------------------------------------------------------------
# Field encryption
# ---------------------------------------------------------------------
def _field_aad(user_id: int, field_name: str) -> bytes:
    return f"wordhoard:v1:user:{user_id}:{field_name}".encode()


def encrypt_field(vault_key: bytes, user_id: int, field_name: str, plaintext: str) -> bytes:
    nonce = secrets.token_bytes(NONCE_LEN)
    ct = AESGCM(bytes(vault_key)).encrypt(nonce, plaintext.encode("utf-8"),
                                          _field_aad(user_id, field_name))
    return CIPHER_VERSION + nonce + ct


def decrypt_field(vault_key: bytes, user_id: int, field_name: str, blob) -> str:
    if blob is None:
        return ""
    blob = bytes(blob)
    if blob[:1] != CIPHER_VERSION:
        raise ValueError("Unknown ciphertext version")
    nonce, ct = blob[1:1 + NONCE_LEN], blob[1 + NONCE_LEN:]
    return AESGCM(bytes(vault_key)).decrypt(nonce, ct, _field_aad(user_id, field_name)).decode("utf-8")


def password_fingerprint(vault_key: bytes, password: str) -> str:
    """Keyed HMAC-SHA256 (hex) — equal passwords give equal fingerprints."""
    sub_key = hmac.new(bytes(vault_key), b"wordhoard:v1:fingerprint-key", hashlib.sha256).digest()
    return hmac.new(sub_key, password.encode("utf-8"), hashlib.sha256).hexdigest()


def username_fingerprint(vault_key: bytes, website_name: str, username: str) -> str | None:
    """Keyed fingerprint of a normalised username (used for duplicate detection
    with SQL without storing the username in plaintext). Website name is
    compared separately in SQL, so it is not part of the fingerprint."""
    u = " ".join((username or "").strip().lower().split())
    if not u:
        return None
    sub_key = hmac.new(bytes(vault_key), b"wordhoard:v1:username-fingerprint-key", hashlib.sha256).digest()
    return hmac.new(sub_key, u.encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------
# Encrypted backup files (export / import)
#   passphrase --Argon2id(random salt)--> 256-bit key --AES-256-GCM--> JSON
# ---------------------------------------------------------------------
BACKUP_FORMAT = "wordhoard-backup"


def encrypt_backup(passphrase: str, payload: bytes) -> dict:
    salt = secrets.token_bytes(SALT_LEN)
    key = _argon2(passphrase.encode(), salt, ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES)
    nonce = secrets.token_bytes(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, payload, BACKUP_FORMAT.encode())
    return {"format": BACKUP_FORMAT, "version": 1, "kdf": "argon2id",
            "m": ARGON2_MEMORY_KIB, "t": ARGON2_ITERATIONS, "p": ARGON2_LANES,
            "salt": _b64e(salt), "nonce": _b64e(nonce), "ciphertext": base64.b64encode(ct).decode()}


def decrypt_backup(passphrase: str, envelope: dict) -> bytes:
    if envelope.get("format") != BACKUP_FORMAT or envelope.get("version") != 1:
        raise ValueError("This is not a WordHoard backup file.")
    try:
        key = _argon2(passphrase.encode(), _b64d(envelope["salt"]), int(envelope["m"]),
                      int(envelope["t"]), int(envelope["p"]))
        return AESGCM(key).decrypt(_b64d(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]),
                                   BACKUP_FORMAT.encode())
    except InvalidTag:
        raise ValueError("Wrong passphrase, or the backup file was modified.")
    except (KeyError, ValueError, TypeError):
        raise ValueError("The backup file is damaged.")


# ---------------------------------------------------------------------
# In-memory sessions (vault unlock state)
# ---------------------------------------------------------------------
@dataclass
class Session:
    token: str
    user_id: int
    username: str
    vault_key: bytearray
    idle_timeout: int  # seconds; 0 = never lock automatically
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def wipe(self):
        # Best effort: overwrite the mutable copy of the key. Python may hold
        # other transient copies; they disappear when garbage-collected.
        for i in range(len(self.vault_key)):
            self.vault_key[i] = 0


class SessionStore:
    def __init__(self):
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, user_id: int, username: str, vault_key: bytes, idle_minutes: int) -> Session:
        token = secrets.token_urlsafe(32)
        s = Session(token, user_id, username, bytearray(vault_key), idle_minutes * 60)
        with self._lock:
            self._sessions[token] = s
        return s

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self._lock:
            s = self._sessions.get(token)
            if s is None:
                return None
            if s.idle_timeout and time.time() - s.last_seen > s.idle_timeout:
                s.wipe()
                del self._sessions[token]
                return None
            s.last_seen = time.time()
            return s

    def destroy(self, token: str | None) -> bool:
        with self._lock:
            s = self._sessions.pop(token or "", None)
        if s:
            s.wipe()
            return True
        return False

    def destroy_user(self, user_id: int, keep: str | None = None) -> int:
        with self._lock:
            tokens = [t for t, s in self._sessions.items() if s.user_id == user_id and t != keep]
            for t in tokens:
                self._sessions.pop(t).wipe()
        return len(tokens)


class LoginThrottle:
    """After 5 consecutive failures, block further attempts with backoff."""

    def __init__(self, free_attempts: int = 5, base_delay: int = 30, max_delay: int = 300):
        self.free, self.base, self.max = free_attempts, base_delay, max_delay
        self._fails: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> int:
        with self._lock:
            count, until = self._fails.get(key, (0, 0.0))
        return max(0, int(until - time.time()) + (1 if until > time.time() else 0))

    def failure(self, key: str):
        with self._lock:
            count, _ = self._fails.get(key, (0, 0.0))
            count += 1
            until = 0.0
            if count >= self.free:
                until = time.time() + min(self.max, self.base * 2 ** (count - self.free))
            self._fails[key] = (count, until)

    def success(self, key: str):
        with self._lock:
            self._fails.pop(key, None)
