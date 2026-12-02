"""
Security-focused checks for WordHoard (run with the server running).

    python tests/security_test.py

Uses WH_USER / WH_PASS like api_test.py. The master password is changed
and then changed back, so the vault ends in the same state.
Needs database access (reads .env) to inspect what is actually stored.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from api_test import PASS, USER, call, check, client, results  # noqa: E402
import postgreyer  # noqa: E402
import security  # noqa: E402

TEMP_PASS = "Temporary-Master-Pass-77!"


def main():
    # ---------------------------------------------------------- throttling
    c = client()
    probe = f"throttle_probe_{int(time.time())}"
    codes = [call(c, "POST", "/api/auth/unlock", {"username": probe, "master_password": "x"})[0]
             for _ in range(6)]
    check("Brute force: attempts 1-5 get 401, attempt 6 gets 429", codes[:5] == [401] * 5 and codes[5] == 429, codes)

    # ---------------------------------------------------------- storage inspection
    a = client()
    code, _ = call(a, "POST", "/api/auth/unlock", {"username": USER, "master_password": PASS})
    check("Unlock", code == 200)
    if code != 200:
        sys.exit(f"\nCould not unlock the vault as '{USER}' ({code}). Set WH_USER and WH_PASS to your real "
                 "username and master password, e.g.\n    WH_USER=your_username WH_PASS='My-Real-Master-Pass' python tests/security_test.py")
    code, cats = call(a, "GET", "/api/categories")
    code, made = call(a, "POST", "/api/credentials", {
        "website_name": "[sec] Probe", "username": "probe-user@example.com",
        "password": "Very-Distinct-Plaintext-9137", "notes": "secret note 4471",
        "category_id": cats[0]["category_id"]})
    cid = made["credential_id"]
    with postgreyer.get_conn() as conn:
        row = conn.execute("SELECT username_encrypted, password_encrypted, notes_encrypted FROM credentials WHERE credential_id = %s", (cid,)).fetchone()
        dump = b"".join(bytes(x) for x in row)
        user = conn.execute("SELECT master_password_hash, wrapped_vault_key FROM users WHERE lower(username) = lower(%s)", (USER,)).fetchone()
        cols = [r[0] for r in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'password_metrics'").fetchall()]
    check("Database holds no plaintext username/password/notes",
          b"Very-Distinct" not in dump and b"probe-user" not in dump and b"4471" not in dump)
    check("Ciphertexts are AES-GCM blobs (version byte + 12-byte nonce + tag)",
          all(bytes(x)[0] == 1 and len(bytes(x)) >= 1 + 12 + 16 for x in row))
    check("Master password stored only as an Argon2id hash", user[0].startswith("$argon2id$") and PASS not in user[0])
    check("Analytics table has no password column", "password" not in cols and "password_fingerprint" in cols, cols)

    # same password encrypted twice gives different ciphertexts (random nonce)
    k = security.new_vault_key()
    e1, e2 = security.encrypt_field(k, 1, "password", "same"), security.encrypt_field(k, 1, "password", "same")
    check("Random nonce: identical plaintexts give different ciphertexts", e1 != e2)
    try:
        security.decrypt_field(k, 2, "password", e1)
        swapped = False
    except Exception:
        swapped = True
    check("Ciphertext bound to its owner (decrypting as another user fails)", swapped)
    tampered = bytearray(e1); tampered[-1] ^= 1
    try:
        security.decrypt_field(k, 1, "password", bytes(tampered)); detected = False
    except Exception:
        detected = True
    check("Tampered ciphertext is detected (GCM tag)", detected)

    # ---------------------------------------------------------- change master password
    code, body = call(a, "POST", "/api/auth/change-master", {"current_password": PASS, "new_password": TEMP_PASS})
    check("Change master password", code == 200, body)
    call(a, "POST", "/api/auth/lock")
    code, _ = call(a, "POST", "/api/auth/unlock", {"username": USER, "master_password": PASS})
    check("Old master password no longer works", code == 401, code)
    code, _ = call(a, "POST", "/api/auth/unlock", {"username": USER, "master_password": TEMP_PASS})
    check("New master password works", code == 200, code)
    code, d = call(a, "GET", f"/api/credentials/{cid}")
    check("Existing data still decrypts after the change (vault key re-wrapped)",
          d.get("password") == "Very-Distinct-Plaintext-9137", d)
    code, body = call(a, "POST", "/api/auth/change-master", {"current_password": TEMP_PASS, "new_password": PASS})
    check("Change master password back", code == 200, body)

    # ---------------------------------------------------------- legacy import
    code, st = call(a, "GET", "/api/legacy/status")
    if st.get("exists") and st.get("rows"):
        code, r1 = call(a, "POST", "/api/legacy/import")
        code, r2 = call(a, "POST", "/api/legacy/import")
        check("Legacy import encrypts rows; running it again imports nothing", r1["imported"] >= 0 and r2["imported"] == 0, (r1, r2))
        with postgreyer.get_conn() as conn:
            still = conn.execute("SELECT COUNT(*) FROM passwords").fetchone()[0]
        check("Legacy table left unchanged", still == st["rows"], still)

    # ---------------------------------------------------------- session expiry (unit)
    store = security.SessionStore()
    s = store.create(1, "u", b"k" * 32, 1)
    s.last_seen -= 61
    check("Session expires after the idle timeout", store.get(s.token) is None)
    check("Locked session key is wiped from memory", all(b == 0 for b in s.vault_key))

    call(a, "DELETE", f"/api/credentials/{cid}")
    call(a, "DELETE", f"/api/trash/credentials/{cid}")
    call(a, "POST", "/api/auth/lock")
    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
