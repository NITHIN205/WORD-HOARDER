"""
WordHoard — Local Password Manager (FastAPI backend)

Run:   uvicorn main:app --host 127.0.0.1 --port 8000
Open:  http://127.0.0.1:8000        (app)
       http://127.0.0.1:8000/docs   (Swagger API documentation)

The original two endpoints of this project (POST / storing plaintext
passwords, GET /search returning them) have been replaced by the
authenticated, encrypted /api/... endpoints below. The old PASSWORDS table
is never modified; its rows can be imported into the encrypted vault from
Settings → "Import legacy passwords".
"""
import csv
import datetime as dt
import io
import json
import logging
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
import psycopg
from fastapi.staticfiles import StaticFiles

import postgreyer
import queries
import security
import strength
from model import (BackupImportRequest, ChangeMasterRequest, CopyEvent, CredentialIn, CredentialOut,
                   CredentialUpdate, ExportRequest, FavoriteUpdate, GenerateRequest, ImportRequest,
                   NoteIn, NoteUpdate, SettingsUpdate, SetupRequest, SqlQuery, StrengthRequest,
                   UnlockRequest, clean_url)
from postgreyer import DatabaseUnavailable, get_conn

APP_VERSION = "3.0.0"
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
COOKIE_NAME = "wh_session"

log = logging.getLogger("wordhoard")
logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(message)s")

sessions = security.SessionStore()
throttle = security.LoginThrottle()

_db_ready = False
_db_lock = threading.Lock()


def ensure_db():
    """Create the schema once; retry on later requests if PostgreSQL was down."""
    global _db_ready
    if _db_ready:
        return
    with _db_lock:
        if not _db_ready:
            postgreyer.init_db()
            _db_ready = True
            log.info("Database schema verified")


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        ensure_db()
    except DatabaseUnavailable as err:
        log.warning("%s — the app will start and retry on the next request.", err)
    yield


app = FastAPI(
    title="WordHoard API",
    version=APP_VERSION,
    description=(
        "Local password manager backed by PostgreSQL.\n\n"
        "**How to try it here:** call `POST /api/auth/setup` (first run) or "
        "`POST /api/auth/unlock`. The session cookie is then sent automatically "
        "with every other request made from this page."
    ),
    lifespan=lifespan,
)


# ------------------------------------------------------------------ errors
@app.exception_handler(DatabaseUnavailable)
async def _db_down(request: Request, exc: DatabaseUnavailable):
    return JSONResponse(status_code=503, content={"detail": str(exc), "code": "database_unavailable"})


@app.exception_handler(InvalidTag)
async def _bad_tag(request: Request, exc: InvalidTag):
    return JSONResponse(status_code=500, content={
        "detail": "A stored value could not be decrypted (integrity check failed)."})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    path = request.url.path
    if path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    if not path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' "
            "https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'")
    return response


# ---------------------------------------------------------------- auth deps
def _token_from(request: Request) -> Optional[str]:
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return token
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def require_session(request: Request) -> security.Session:
    s = sessions.get(_token_from(request))
    if s is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vault is locked. Unlock with your master password.",
                            headers={"WWW-Authenticate": "Bearer"})
    ensure_db()
    return s


def _set_cookie(response: Response, token: str):
    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="strict", path="/")


# ------------------------------------------------------------- crypto helpers
def _enc(s: security.Session, field: str, text: str) -> bytes:
    return security.encrypt_field(s.vault_key, s.user_id, field, text)


def _dec(s: security.Session, field: str, blob) -> str:
    return security.decrypt_field(s.vault_key, s.user_id, field, blob)


def _upsert_metrics(conn, s: security.Session, credential_id: int, password: str):
    a = strength.analyze(password)
    conn.execute(
        """INSERT INTO password_metrics (credential_id, password_length, strength_score, password_fingerprint)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (credential_id) DO UPDATE
              SET password_length = EXCLUDED.password_length,
                  strength_score = EXCLUDED.strength_score,
                  password_fingerprint = EXCLUDED.password_fingerprint,
                  analyzed_at = now()""",
        (credential_id, min(a["length"], 512), a["score"],
         security.password_fingerprint(s.vault_key, password)))


def _set_tags(conn, s: security.Session, credential_id: int, names: list[str]):
    """Replace the tag set of one credential (M:N via credential_tags)."""
    tag_ids = []
    for name in names:
        conn.execute("INSERT INTO tags (user_id, tag_name) VALUES (%s, %s) ON CONFLICT (user_id, tag_name) DO NOTHING",
                     (s.user_id, name))
        tag_ids.append(conn.execute("SELECT tag_id FROM tags WHERE user_id = %s AND tag_name = %s",
                                    (s.user_id, name)).fetchone()[0])
    conn.execute("DELETE FROM credential_tags WHERE credential_id = %s AND NOT (tag_id = ANY(%s))",
                 (credential_id, tag_ids))
    for tid in tag_ids:
        conn.execute("INSERT INTO credential_tags (credential_id, tag_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                     (credential_id, tid))
    # tags no longer used by any credential are removed
    conn.execute("""DELETE FROM tags t WHERE t.user_id = %s
                    AND NOT EXISTS (SELECT 1 FROM credential_tags ct WHERE ct.tag_id = t.tag_id)""", (s.user_id,))


def _audit(conn, user_id: int, action: str, details: str, credential_id: int | None = None,
           website_name: str | None = None):
    conn.execute("""INSERT INTO audit_log (user_id, action, details, credential_id, website_name)
                    VALUES (%s, %s, %s, %s, %s)""", (user_id, action, details, credential_id, website_name))


SETTING_DEFAULTS = {"stale_days": 180, "default_length": 20, "theme": "emerald"}


def _user_settings(conn, user_id: int) -> dict:
    out = dict(SETTING_DEFAULTS)
    for name, value in conn.execute("SELECT setting_name, setting_value FROM settings WHERE user_id = %s",
                                    (user_id,)).fetchall():
        out[name] = int(value) if name in ("stale_days", "default_length") else value
    return out


def _record_score(conn, user_id: int):
    """Append to security_score_history when the score changed."""
    conn.execute(
        """INSERT INTO security_score_history (user_id, security_score)
           SELECT %(u)s, sc FROM (SELECT vault_security_score(%(u)s, %(d)s) AS sc) x
           WHERE sc IS NOT NULL
             AND sc IS DISTINCT FROM (SELECT security_score FROM security_score_history
                                      WHERE user_id = %(u)s ORDER BY recorded_at DESC, score_id DESC LIMIT 1)""",
        {"u": user_id, "d": _user_settings(conn, user_id)["stale_days"]})


def _cleanup_tags(conn, user_id: int):
    conn.execute("""DELETE FROM tags t WHERE t.user_id = %s
                    AND NOT EXISTS (SELECT 1 FROM credential_tags ct WHERE ct.tag_id = t.tag_id)""", (user_id,))


def _check_category(conn, category_id: int):
    if conn.execute("SELECT 1 FROM categories WHERE category_id = %s", (category_id,)).fetchone() is None:
        raise HTTPException(422, "Unknown category")


# =================================================================== PAGES
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/app", include_in_schema=False)
@app.get("/app/{rest:path}", include_in_schema=False)
def old_app_url(rest: str = ""):
    # The first version served the UI under /app — keep old bookmarks working.
    return RedirectResponse("/")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ================================================================== SYSTEM
@app.get("/api/health", tags=["System"], summary="Application and database status")
def health():
    ok, info = postgreyer.check_connection()
    if ok:
        try:
            ensure_db()
        except DatabaseUnavailable as err:
            ok, info = False, {"error": str(err)}
    return {"status": "ok", "version": APP_VERSION, "database_connected": ok, "database": info}


# ==================================================================== AUTH
@app.get("/api/auth/status", tags=["Auth"], summary="Is setup needed / is the vault unlocked?")
def auth_status(request: Request):
    ensure_db()
    with get_conn() as conn:
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    s = sessions.get(_token_from(request))
    return {"setup_required": users == 0, "unlocked": s is not None,
            "username": s.username if s else None,
            "auto_lock_minutes": s.idle_timeout // 60 if s else None}


@app.post("/api/auth/setup", tags=["Auth"], status_code=201,
          summary="First-time setup: create the vault owner and master password")
def setup(body: SetupRequest, response: Response):
    ensure_db()
    if strength.analyze(body.master_password)["score"] < 40:
        raise HTTPException(422, "Master password is too weak. Use a longer passphrase with mixed characters.")
    pw_hash = security.hash_master_password(body.master_password)
    kdf_salt = security.new_kdf_salt()
    vault_key = security.new_vault_key()
    wrapped = security.wrap_vault_key(security.derive_kek(body.master_password, kdf_salt), vault_key, body.username)
    with get_conn() as conn:
        # Single-owner local vault: setup is only allowed while no user exists.
        conn.execute("LOCK TABLE users IN EXCLUSIVE MODE")
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
            raise HTTPException(409, "WordHoard is already set up. Unlock with your master password.")
        row = conn.execute(
            """INSERT INTO users (username, master_password_hash, kdf_salt, wrapped_vault_key)
               VALUES (%s, %s, %s, %s) RETURNING user_id, auto_lock_minutes""",
            (body.username, pw_hash, kdf_salt, wrapped)).fetchone()
    s = sessions.create(row[0], body.username, vault_key, row[1])
    _set_cookie(response, s.token)
    return {"message": "Vault created and unlocked", "username": body.username}


@app.post("/api/auth/unlock", tags=["Auth"], summary="Unlock the vault with the master password")
def unlock(body: UnlockRequest, response: Response):
    ensure_db()
    key = body.username.strip().lower()
    wait = throttle.retry_after(key)
    if wait:
        raise HTTPException(429, f"Too many failed attempts. Try again in {wait} seconds.",
                            headers={"Retry-After": str(wait)})
    with get_conn() as conn:
        row = conn.execute(
            """SELECT user_id, username, master_password_hash, kdf_salt, wrapped_vault_key, auto_lock_minutes
               FROM users WHERE lower(username) = %s""", (key,)).fetchone()
    if row is None or not security.verify_master_password(body.master_password, row[2]):
        throttle.failure(key)
        if row is not None:
            with get_conn() as conn:
                _audit(conn, row[0], "UNLOCK_FAILED", "Wrong master password entered")
        raise HTTPException(401, "Incorrect username or master password.")
    vault_key = security.unwrap_vault_key(
        security.derive_kek(body.master_password, bytes(row[3])), bytes(row[4]), row[1])
    throttle.success(key)
    with get_conn() as conn:
        _audit(conn, row[0], "UNLOCK", "Vault unlocked")
        # one-time backfill for rows saved before duplicate detection existed
        for cid, name, blob in conn.execute(
                """SELECT credential_id, website_name, username_encrypted FROM credentials
                   WHERE user_id = %s AND username_encrypted IS NOT NULL AND username_fingerprint IS NULL""",
                (row[0],)).fetchall():
            fp = security.username_fingerprint(vault_key, name, security.decrypt_field(vault_key, row[0], "username", blob))
            conn.execute("UPDATE credentials SET username_fingerprint = %s WHERE credential_id = %s", (fp, cid))
    s = sessions.create(row[0], row[1], vault_key, row[5])
    _set_cookie(response, s.token)
    return {"message": "Vault unlocked", "username": row[1], "auto_lock_minutes": row[5]}


@app.post("/api/auth/lock", tags=["Auth"], status_code=204, summary="Lock the vault (forget the key)")
def lock(request: Request, response: Response):
    s = sessions.get(_token_from(request))
    if s is not None:
        try:
            with get_conn() as conn:
                _audit(conn, s.user_id, "LOCK", "Vault locked")
        except DatabaseUnavailable:
            pass
    sessions.destroy(_token_from(request))
    response.delete_cookie(COOKIE_NAME, path="/")
    response.status_code = 204
    return response


@app.post("/api/auth/change-master", tags=["Auth"], summary="Change the master password")
def change_master(body: ChangeMasterRequest, s: security.Session = Depends(require_session)):
    if body.current_password == body.new_password:
        raise HTTPException(422, "The new master password must be different.")
    if strength.analyze(body.new_password)["score"] < 40:
        raise HTTPException(422, "New master password is too weak.")
    with get_conn() as conn:
        row = conn.execute("SELECT master_password_hash FROM users WHERE user_id = %s FOR UPDATE",
                           (s.user_id,)).fetchone()
        if not security.verify_master_password(body.current_password, row[0]):
            raise HTTPException(401, "Current master password is incorrect.")
        new_salt = security.new_kdf_salt()
        wrapped = security.wrap_vault_key(security.derive_kek(body.new_password, new_salt),
                                          bytes(s.vault_key), s.username)
        conn.execute(
            """UPDATE users SET master_password_hash = %s, kdf_salt = %s, wrapped_vault_key = %s,
                      password_changed_at = now()
               WHERE user_id = %s""",
            (security.hash_master_password(body.new_password), new_salt, wrapped, s.user_id))
    other = sessions.destroy_user(s.user_id, keep=s.token)
    return {"message": "Master password changed", "other_sessions_locked": other}


# ================================================================ SETTINGS
@app.get("/api/settings", tags=["Settings"], summary="Current user settings")
def get_settings(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT username, auto_lock_minutes, created_at, password_changed_at FROM users WHERE user_id = %s",
            (s.user_id,)).fetchone()
        prefs = _user_settings(conn, s.user_id)
    return {"username": row[0], "auto_lock_minutes": row[1],
            "created_at": row[2], "password_changed_at": row[3], **prefs}


@app.put("/api/settings", tags=["Settings"], summary="Update settings (auto-lock, reminder age, default length, theme)")
def put_settings(body: SettingsUpdate, s: security.Session = Depends(require_session)):
    data = body.model_dump(exclude_none=True)
    if not data:
        raise HTTPException(422, "Nothing to update")
    with get_conn() as conn:
        if "auto_lock_minutes" in data:
            conn.execute("UPDATE users SET auto_lock_minutes = %s WHERE user_id = %s",
                         (data["auto_lock_minutes"], s.user_id))
            s.idle_timeout = data["auto_lock_minutes"] * 60
        for name in ("stale_days", "default_length", "theme"):
            if name in data:
                conn.execute(
                    """INSERT INTO settings (user_id, setting_name, setting_value) VALUES (%s, %s, %s)
                       ON CONFLICT (user_id, setting_name) DO UPDATE SET setting_value = EXCLUDED.setting_value""",
                    (s.user_id, name, str(data[name])))
        _audit(conn, s.user_id, "SETTINGS_CHANGE", "Changed: " + ", ".join(k.replace("_", " ") for k in data))
        if "stale_days" in data:
            _record_score(conn, s.user_id)
        prefs = _user_settings(conn, s.user_id)
        auto = conn.execute("SELECT auto_lock_minutes FROM users WHERE user_id = %s", (s.user_id,)).fetchone()[0]
    return {"auto_lock_minutes": auto, **prefs}


# ============================================================== CATEGORIES
@app.get("/api/categories", tags=["Credentials"], summary="List categories with your credential counts")
def list_categories(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT cat.category_id, cat.category_name, cat.description, COUNT(c.credential_id)
               FROM categories cat
               LEFT JOIN active_credentials c ON c.category_id = cat.category_id AND c.user_id = %s
               GROUP BY cat.category_id ORDER BY cat.category_name""", (s.user_id,)).fetchall()
    return [{"category_id": r[0], "category_name": r[1], "description": r[2], "credentials": r[3]} for r in rows]


# ============================================================= CREDENTIALS
_LIST_SQL = """
SELECT c.credential_id, c.website_name, c.website_url, c.username_encrypted,
       c.category_id, cat.category_name, c.is_favorite, c.created_at, c.updated_at,
       m.password_length, m.strength_score,
       CASE WHEN m.strength_score >= 70 THEN 'Strong'
            WHEN m.strength_score >= 40 THEN 'Moderate' ELSE 'Weak' END AS strength_label,
       m.password_fingerprint IN (
           SELECT m2.password_fingerprint FROM password_metrics m2
           JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
           WHERE c2.user_id = %(user_id)s
           GROUP BY m2.password_fingerprint HAVING COUNT(*) > 1)        AS is_reused,
       (%(term)s::text IS NULL
         OR c.website_name     ILIKE '%%' || %(term)s || '%%'
         OR c.website_url      ILIKE '%%' || %(term)s || '%%'
         OR cat.category_name  ILIKE '%%' || %(term)s || '%%'
         OR EXISTS (SELECT 1 FROM credential_tags ct2 JOIN tags t2 ON t2.tag_id = ct2.tag_id
                    WHERE ct2.credential_id = c.credential_id
                      AND t2.tag_name ILIKE '%%' || %(term)s || '%%'))  AS sql_match,
       COALESCE((SELECT array_agg(t.tag_name ORDER BY t.tag_name)
                 FROM credential_tags ct JOIN tags t ON t.tag_id = ct.tag_id
                 WHERE ct.credential_id = c.credential_id), '{}')       AS tags,
       c.last_password_change,
       EXTRACT(DAY FROM now() - c.last_password_change)::INTEGER        AS days_since_change
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
"""

_SORTS = {
    "website": "lower(c.website_name)",
    "created": "c.created_at",
    "updated": "c.updated_at",
    "strength": "m.strength_score",
    "category": "lower(cat.category_name)",
}


def _row_to_out(s, r, password=None, notes=None) -> dict:
    return dict(credential_id=r[0], website_name=r[1], website_url=r[2],
                username=_dec(s, "username", r[3]), category_id=r[4], category_name=r[5],
                is_favorite=r[6], created_at=r[7], updated_at=r[8], password_length=r[9],
                strength_score=r[10], strength_label=r[11], is_reused=r[12],
                tags=list(r[14] or []), last_password_change=r[15], days_since_change=r[16],
                password=password, notes=notes)


@app.get("/api/credentials", tags=["Credentials"], response_model=list[CredentialOut],
         summary="List / search / filter / sort credentials (passwords are not included)")
def list_credentials(
    s: security.Session = Depends(require_session),
    search: Optional[str] = Query(None, max_length=100, description="Website, URL, category or username"),
    category_id: Optional[int] = Query(None, gt=0),
    favorites_only: bool = False,
    strength_label: Optional[Literal["Weak", "Moderate", "Strong"]] = None,
    tag: Optional[str] = Query(None, max_length=30, description="Only credentials with this tag"),
    status: Optional[Literal["weak", "reused", "stale"]] = Query(None, description="weak / reused / needs update"),
    sort: Literal["website", "created", "updated", "strength", "category"] = "created",
    order: Literal["asc", "desc"] = "desc",
):
    term = search.strip() if search and search.strip() else None
    params = {"user_id": s.user_id, "term": term}
    sql = _LIST_SQL
    if status == "weak":
        sql += " AND m.strength_score < 40"
    elif status == "reused":
        sql += """ AND m.password_fingerprint IN (
            SELECT m3.password_fingerprint FROM password_metrics m3
            JOIN active_credentials c3 ON c3.credential_id = m3.credential_id
            WHERE c3.user_id = %(user_id)s GROUP BY m3.password_fingerprint HAVING COUNT(*) > 1)"""
    elif status == "stale":
        with get_conn() as conn:
            params["stale_days"] = _user_settings(conn, s.user_id)["stale_days"]
        sql += " AND c.last_password_change < now() - %(stale_days)s * INTERVAL '1 day'"
    if category_id:
        sql += " AND c.category_id = %(category_id)s"
        params["category_id"] = category_id
    if favorites_only:
        sql += " AND c.is_favorite = TRUE"
    if tag:
        sql += (" AND EXISTS (SELECT 1 FROM credential_tags ft JOIN tags tg ON tg.tag_id = ft.tag_id"
                " WHERE ft.credential_id = c.credential_id AND tg.tag_name = %(tag)s)")
        params["tag"] = tag.strip().lower()
    # whitelisted identifiers only — never interpolate user text into SQL
    sql = f"SELECT * FROM ({sql}) t" if strength_label else sql
    if strength_label:
        sql += " WHERE t.strength_label = %(label)s"
        params["label"] = strength_label
        order_expr = {"website": "lower(t.website_name)", "created": "t.created_at",
                      "updated": "t.updated_at", "strength": "t.strength_score",
                      "category": "lower(t.category_name)"}[sort]
    else:
        order_expr = _SORTS[sort]
    sql += f" ORDER BY {order_expr} {order.upper()}"

    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    out = []
    needle = term.lower() if term else None
    for r in rows:
        item = _row_to_out(s, r)
        # Usernames are encrypted, so they are matched after decryption.
        if needle and not r[13] and needle not in item["username"].lower():
            continue
        out.append(item)
    return out


def _fetch_one(conn, s, credential_id: int):
    r = conn.execute(_LIST_SQL + " AND c.credential_id = %(cid)s",
                     {"user_id": s.user_id, "term": None, "cid": credential_id}).fetchone()
    if r is None:
        raise HTTPException(404, "Credential not found")
    return r


@app.get("/api/credentials/{credential_id}", tags=["Credentials"], response_model=CredentialOut,
         summary="Credential details including the decrypted password and notes")
def get_credential(credential_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        r = _fetch_one(conn, s, credential_id)
        secret = conn.execute(
            "SELECT password_encrypted, notes_encrypted FROM active_credentials WHERE credential_id = %s AND user_id = %s",
            (credential_id, s.user_id)).fetchone()
    return _row_to_out(s, r, _dec(s, "password", secret[0]), _dec(s, "notes", secret[1]))


def _find_duplicate(conn, s, website_name: str, ufp: str | None, exclude_id: int | None = None):
    if not ufp:
        return None
    return conn.execute(
        """SELECT credential_id FROM active_credentials
           WHERE user_id = %s AND lower(website_name) = lower(%s) AND username_fingerprint = %s
             AND credential_id IS DISTINCT FROM %s LIMIT 1""",
        (s.user_id, website_name, ufp, exclude_id)).fetchone()


def _insert_credential(conn, s, *, website_name, website_url, username, password, category_id,
                       notes="", is_favorite=False, tags=()):
    username = (username or "").strip() or None
    ufp = security.username_fingerprint(s.vault_key, website_name, username) if username else None
    cid = conn.execute(
        """INSERT INTO credentials (user_id, category_id, website_name, website_url, username_encrypted,
                   username_fingerprint, password_encrypted, notes_encrypted, is_favorite)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING credential_id""",
        (s.user_id, category_id, website_name, website_url or None,
         _enc(s, "username", username) if username else None, ufp, _enc(s, "password", password),
         _enc(s, "notes", notes) if notes else None, is_favorite)).fetchone()[0]
    _upsert_metrics(conn, s, cid, password)
    if tags:
        _set_tags(conn, s, cid, list(tags))
    return cid


@app.post("/api/credentials", tags=["Credentials"], status_code=201, response_model=CredentialOut,
          summary="Add a credential (409 with code 'duplicate' if the same website + username exists)")
def add_credential(body: CredentialIn, s: security.Session = Depends(require_session)):
    username = (body.username or "").strip() or None
    with get_conn() as conn:   # one transaction: credential + metrics + tags
        _check_category(conn, body.category_id)
        if username and not body.allow_duplicate:
            dup = _find_duplicate(conn, s, body.website_name,
                                  security.username_fingerprint(s.vault_key, body.website_name, username))
            if dup:
                raise HTTPException(409, {"code": "duplicate", "credential_id": dup[0],
                                          "message": f"You already saved {body.website_name} with this username."})
        cid = _insert_credential(conn, s, website_name=body.website_name, website_url=body.website_url,
                                 username=username, password=body.password, category_id=body.category_id,
                                 notes=body.notes, is_favorite=body.is_favorite, tags=body.tags)
        _record_score(conn, s.user_id)
        r = _fetch_one(conn, s, cid)
    return _row_to_out(s, r, body.password, body.notes or "")


@app.put("/api/credentials/{credential_id}", tags=["Credentials"], response_model=CredentialOut,
         summary="Update a credential (only the fields you send are changed)")
def update_credential(credential_id: int, body: CredentialUpdate, s: security.Session = Depends(require_session)):
    data = body.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(422, "Nothing to update")
    with get_conn() as conn:
        cur = conn.execute(
            """SELECT password_encrypted FROM credentials
               WHERE credential_id = %s AND user_id = %s AND deleted_at IS NULL FOR UPDATE""",
            (credential_id, s.user_id)).fetchone()
        if cur is None:
            raise HTTPException(404, "Credential not found")
        sets, vals = [], []
        if "category_id" in data and data["category_id"] is not None:
            _check_category(conn, data["category_id"])
            sets.append("category_id = %s"); vals.append(data["category_id"])
        if data.get("website_name") is not None:
            sets.append("website_name = %s"); vals.append(data["website_name"])
        if "website_url" in data:
            sets.append("website_url = %s"); vals.append(data["website_url"] or None)
        if "username" in data:
            u = (data["username"] or "").strip()
            sets.append("username_encrypted = %s"); vals.append(_enc(s, "username", u) if u else None)
            sets.append("username_fingerprint = %s")
            vals.append(security.username_fingerprint(s.vault_key, "", u) if u else None)
        if "notes" in data:
            sets.append("notes_encrypted = %s"); vals.append(_enc(s, "notes", data["notes"]) if data["notes"] else None)
        if data.get("is_favorite") is not None:
            sets.append("is_favorite = %s"); vals.append(data["is_favorite"])
        new_pw = data.get("password")
        if new_pw is not None and new_pw != _dec(s, "password", cur[0]):
            # keep the old (still encrypted) password in the history table
            conn.execute("INSERT INTO password_history (credential_id, previous_password_encrypted) VALUES (%s, %s)",
                         (credential_id, cur[0]))
            sets.append("password_encrypted = %s"); vals.append(_enc(s, "password", new_pw))
            sets.append("last_password_change = now()")
            _upsert_metrics(conn, s, credential_id, new_pw)
        if data.get("tags") is not None:
            _set_tags(conn, s, credential_id, data["tags"])
        if sets:
            sets.append("updated_at = now()")
            conn.execute(f"UPDATE credentials SET {', '.join(sets)} WHERE credential_id = %s AND user_id = %s",
                         (*vals, credential_id, s.user_id))
        _record_score(conn, s.user_id)
        r = _fetch_one(conn, s, credential_id)
        secret = conn.execute("SELECT password_encrypted, notes_encrypted FROM credentials WHERE credential_id = %s",
                              (credential_id,)).fetchone()
    return _row_to_out(s, r, _dec(s, "password", secret[0]), _dec(s, "notes", secret[1]))


@app.patch("/api/credentials/{credential_id}/favorite", tags=["Credentials"], summary="Mark / unmark favorite")
def set_favorite(credential_id: int, body: FavoriteUpdate, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        row = conn.execute(
            """UPDATE credentials SET is_favorite = %s
               WHERE credential_id = %s AND user_id = %s AND deleted_at IS NULL RETURNING is_favorite""",
            (body.is_favorite, credential_id, s.user_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Credential not found")
    return {"credential_id": credential_id, "is_favorite": row[0]}


@app.delete("/api/credentials/{credential_id}", tags=["Credentials"], status_code=204,
            summary="Move a credential to the Trash (soft delete: sets deleted_at)")
def delete_credential(credential_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("""UPDATE credentials SET deleted_at = now()
                            WHERE credential_id = %s AND user_id = %s AND deleted_at IS NULL""",
                         (credential_id, s.user_id)).rowcount
        if n:
            _record_score(conn, s.user_id)
    if n == 0:
        raise HTTPException(404, "Credential not found")
    return Response(status_code=204)


@app.post("/api/credentials/{credential_id}/copied", tags=["Credentials"], status_code=204,
          summary="Record that a username or password was copied (activity log only, no value)")
def credential_copied(credential_id: int, body: CopyEvent, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        row = conn.execute("SELECT website_name FROM active_credentials WHERE credential_id = %s AND user_id = %s",
                           (credential_id, s.user_id)).fetchone()
        if row is None:
            raise HTTPException(404, "Credential not found")
        _audit(conn, s.user_id, "COPY_PASSWORD" if body.field == "password" else "COPY_USERNAME",
               f"{body.field.capitalize()} copied to the clipboard", credential_id, row[0])
    return Response(status_code=204)


@app.post("/api/credentials/{credential_id}/history/{history_id}/restore", tags=["Credentials"],
          summary="Make an older password current again (the current one goes into history)")
def restore_history(credential_id: int, history_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        cur = conn.execute("""SELECT password_encrypted, website_name FROM credentials
                              WHERE credential_id = %s AND user_id = %s AND deleted_at IS NULL FOR UPDATE""",
                           (credential_id, s.user_id)).fetchone()
        if cur is None:
            raise HTTPException(404, "Credential not found")
        old = conn.execute("""SELECT previous_password_encrypted, changed_at FROM password_history
                              WHERE history_id = %s AND credential_id = %s""", (history_id, credential_id)).fetchone()
        if old is None:
            raise HTTPException(404, "History entry not found")
        old_pw = _dec(s, "password", old[0])        # also verifies integrity
        conn.execute("INSERT INTO password_history (credential_id, previous_password_encrypted) VALUES (%s, %s)",
                     (credential_id, cur[0]))
        conn.execute("DELETE FROM password_history WHERE history_id = %s", (history_id,))
        conn.execute("""UPDATE credentials SET password_encrypted = %s, last_password_change = now(), updated_at = now()
                        WHERE credential_id = %s""", (_enc(s, "password", old_pw), credential_id))
        _upsert_metrics(conn, s, credential_id, old_pw)
        _audit(conn, s.user_id, "HISTORY_RESTORE",
               f"Restored the password used before {old[1]:%d %b %Y}", credential_id, cur[1])
        _record_score(conn, s.user_id)
        r = _fetch_one(conn, s, credential_id)
    return _row_to_out(s, r, old_pw)


@app.get("/api/credentials/{credential_id}/history", tags=["Credentials"], summary="Password history")
def credential_history(credential_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        _fetch_one(conn, s, credential_id)
        rows = conn.execute(
            """SELECT h.history_id, h.previous_password_encrypted, h.changed_at
               FROM password_history h
               INNER JOIN active_credentials c ON c.credential_id = h.credential_id
               WHERE h.credential_id = %s AND c.user_id = %s
               ORDER BY h.changed_at DESC""", (credential_id, s.user_id)).fetchall()
    return [{"history_id": r[0], "previous_password": _dec(s, "password", r[1]), "changed_at": r[2]} for r in rows]


# =============================================================== GENERATOR
@app.post("/api/generator", tags=["Tools"], summary="Generate a password with Python's secrets module")
def generate(body: GenerateRequest, s: security.Session = Depends(require_session)):
    try:
        pws = [strength.generate_password(body.length, body.uppercase, body.lowercase,
                                          body.digits, body.symbols, body.exclude_ambiguous)
               for _ in range(body.count)]
    except ValueError as err:
        raise HTTPException(422, str(err))

    def composition(p):
        return {"lowercase": sum(c.islower() for c in p), "uppercase": sum(c.isupper() for c in p),
                "digits": sum(c.isdigit() for c in p), "symbols": sum(not c.isalnum() for c in p)}
    items = [{"password": p, "analysis": strength.analyze(p), "composition": composition(p)} for p in pws]
    return {"password": pws[0], "analysis": items[0]["analysis"], "composition": items[0]["composition"],
            "passwords": items}


@app.post("/api/strength", tags=["Tools"], summary="Analyse a password locally (nothing is stored)")
def check_strength(body: StrengthRequest, s: security.Session = Depends(require_session)):
    return strength.analyze(body.password)


# =============================================================== ANALYTICS
@app.get("/api/dashboard", tags=["Analytics"], summary="Dashboard statistics (SQL aggregates)")
def dashboard(s: security.Session = Depends(require_session)):
    uid = s.user_id
    with get_conn() as conn:
        stale = _user_settings(conn, uid)["stale_days"]
        open_findings = conn.execute("SELECT refresh_security_audit(%s, %s)", (uid, stale)).fetchone()[0]
        issues = queries.scalar_row(conn, "sum_security_issues", uid, stale_days=stale)
        score = queries.scalar_row(conn, "vault_security_score", uid, stale_days=stale)
        by_type = conn.execute(
            """SELECT t.label, t.severity, COUNT(*) AS findings
               FROM security_audit sa
               JOIN audit_issue_types t ON t.issue_type = sa.issue_type
               JOIN active_credentials c ON c.credential_id = sa.credential_id
               WHERE c.user_id = %s AND sa.resolved_at IS NULL
               GROUP BY t.label, t.severity
               ORDER BY findings DESC, t.label""", (uid,)).fetchall()
        _record_score(conn, uid)
        reused_accounts = conn.execute(
            """SELECT COALESCE(SUM(cnt), 0) FROM (
                   SELECT COUNT(*) AS cnt FROM password_metrics m
                   JOIN active_credentials c ON c.credential_id = m.credential_id
                   WHERE c.user_id = %s GROUP BY m.password_fingerprint HAVING COUNT(*) > 1) t""",
            (uid,)).fetchone()[0]
        recent = conn.execute(
            """SELECT credential_id, website_name, category_name, strength_label, created_at
               FROM v_credential_overview WHERE user_id = %s
               ORDER BY created_at DESC LIMIT 6""", (uid,)).fetchall()
        activity = conn.execute(
            """SELECT to_char(m.month, 'Mon YY') AS label, to_char(m.month, 'YYYY-MM') AS month,
                      COUNT(c.credential_id) AS added
               FROM generate_series(date_trunc('month', now()) - INTERVAL '11 months',
                                    date_trunc('month', now()), INTERVAL '1 month') AS m(month)
               LEFT JOIN active_credentials c
                      ON date_trunc('month', c.created_at) = m.month AND c.user_id = %s
               GROUP BY m.month ORDER BY m.month""", (uid,)).fetchall()
        result = {
            "total_credentials": queries.scalar_row(conn, "count_total", uid)["total_credentials"],
            "unique_websites": queries.scalar_row(conn, "distinct_websites", uid)["unique_websites"],
            "favorites": queries.scalar_row(conn, "count_favorites", uid)["favorite_credentials"],
            "weak_passwords": queries.scalar_row(conn, "count_weak", uid)["weak_passwords"],
            "reused_passwords": int(reused_accounts),
            # computed by the stored SQL function vault_security_score() in schema.sql
            "security_score": conn.execute("SELECT vault_security_score(%s, %s)", (uid, stale)).fetchone()[0],
            "average_strength": score.get("avg_score"),
            "issues": issues,
            "needs_update": issues.get("needs_update", 0),
            "stale_days": stale,
            "open_findings": open_findings,
            "issues_by_type": [{"label": r[0], "severity": r[1], "findings": r[2]} for r in by_type],
            "category_distribution": queries.as_dicts(conn, "count_per_category", uid),
            "strength_distribution": queries.as_dicts(conn, "strength_distribution", uid),
            "activity": [{"label": r[0], "month": r[1], "added": r[2]} for r in activity],
            "recent": [{"credential_id": r[0], "website_name": r[1], "category_name": r[2],
                        "strength_label": r[3], "created_at": r[4]} for r in recent],
        }
    return result


@app.get("/api/analytics/categories", tags=["Analytics"], summary="Category analytics")
def analytics_categories(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        return {
            "by_category": queries.as_dicts(conn, "group_by_category", s.user_id),
            "per_category_counts": queries.as_dicts(conn, "count_per_category", s.user_id),
            "sum_across_categories": queries.scalar_row(conn, "sum_across_categories", s.user_id),
            "avg_per_category": queries.scalar_row(conn, "avg_per_category", s.user_id),
            "weak_categories": queries.as_dicts(conn, "having_weak_categories", s.user_id),
        }


@app.get("/api/analytics/strength", tags=["Analytics"], summary="Password strength analytics")
def analytics_strength(s: security.Session = Depends(require_session)):
    uid = s.user_id
    with get_conn() as conn:
        stale = _user_settings(conn, uid)["stale_days"]
        dist = queries.as_dicts(conn, "strength_distribution", uid)
        counts = {d["strength_label"]: d["credentials"] for d in dist}
        return {
            "weak": counts.get("Weak", 0), "moderate": counts.get("Moderate", 0),
            "strong": counts.get("Strong", 0), "distribution": dist,
            "issues": queries.scalar_row(conn, "sum_security_issues", uid, stale_days=stale),
            "length": {**queries.scalar_row(conn, "avg_length", uid),
                       "min": queries.scalar_row(conn, "min_stats", uid),
                       "max": queries.scalar_row(conn, "max_stats", uid)},
            "score": queries.scalar_row(conn, "vault_security_score", uid, stale_days=stale),
            "reused_groups": queries.as_dicts(conn, "reused_groups", uid),
            "shorter_than_average": queries.as_dicts(conn, "sub_shorter_than_avg", uid),
            "age_buckets": queries.as_dicts(conn, "case_password_age", uid, stale_days=stale),
            "requirements": queries.scalar_row(conn, "pct_meeting_requirements", uid, stale_days=stale),
            "favorites": queries.scalar_row(conn, "q06_favorites", uid)["favorite_passwords"],
            "needs_update": len(queries.as_dicts(conn, "q10_need_update", uid, stale_days=stale)),
            "stale_days": stale,
        }


@app.get("/api/analytics/overview", tags=["Analytics"], summary="Data for the analytics page charts")
def analytics_overview(s: security.Session = Depends(require_session)):
    uid = s.user_id
    with get_conn() as conn:
        return {
            "by_month": queries.as_dicts(conn, "group_by_month", uid),
            "top_websites": queries.as_dicts(conn, "group_by_website", uid),
            "multi_account_websites": queries.as_dicts(conn, "having_multi_websites", uid),
            "websites_above_average": queries.as_dicts(conn, "sub_websites_above_avg", uid),
            "sum_last_12_months": queries.scalar_row(conn, "sum_in_period", uid),
            "score_history": [{"recorded_at": r[0], "security_score": r[1]} for r in conn.execute(
                """SELECT recorded_at, security_score FROM security_score_history
                   WHERE user_id = %s ORDER BY recorded_at DESC, score_id DESC LIMIT 60""", (uid,)).fetchall()][::-1],
        }


@app.post("/api/analytics/reanalyze", tags=["Analytics"],
          summary="Recompute strength metrics for every credential (after changing the algorithm)")
def reanalyze(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        rows = conn.execute("SELECT credential_id, password_encrypted FROM credentials WHERE user_id = %s",
                            (s.user_id,)).fetchall()
        _record_score(conn, s.user_id)
        for cid, blob in rows:
            _upsert_metrics(conn, s, cid, _dec(s, "password", blob))
    return {"reanalyzed": len(rows)}


# ==================================================================== TAGS
@app.get("/api/tags", tags=["Credentials"], summary="Your tags with usage counts (M:N via credential_tags)")
def list_tags(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT t.tag_id, t.tag_name, COUNT(c.credential_id) AS credentials
               FROM tags t
               LEFT JOIN credential_tags ct     ON ct.tag_id = t.tag_id
               LEFT JOIN active_credentials c   ON c.credential_id = ct.credential_id
               WHERE t.user_id = %s
               GROUP BY t.tag_id, t.tag_name
               ORDER BY credentials DESC, t.tag_name""", (s.user_id,)).fetchall()
    return [{"tag_id": r[0], "tag_name": r[1], "credentials": r[2]} for r in rows]


@app.delete("/api/tags/{tag_id}", tags=["Credentials"], status_code=204,
            summary="Delete a tag (removed from every credential by ON DELETE CASCADE)")
def delete_tag(tag_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("DELETE FROM tags WHERE tag_id = %s AND user_id = %s", (tag_id, s.user_id)).rowcount
    if n == 0:
        raise HTTPException(404, "Tag not found")
    return Response(status_code=204)


# ================================================================ ACTIVITY
AUDIT_ACTIONS = ("CREATE", "UPDATE", "DELETE", "PASSWORD_CHANGE", "MASTER_PASSWORD_CHANGE",
                 "UNLOCK", "UNLOCK_FAILED", "LOCK", "COPY_USERNAME", "COPY_PASSWORD",
                 "FAVORITE_ADD", "FAVORITE_REMOVE", "TRASH", "RESTORE", "HISTORY_RESTORE",
                 "NOTE_CREATE", "NOTE_UPDATE", "NOTE_TRASH", "NOTE_RESTORE", "NOTE_DELETE",
                 "IMPORT", "EXPORT", "SETTINGS_CHANGE", "AUDIT_RESOLVE")


@app.get("/api/activity", tags=["Activity"], summary="Activity log (triggers + API events) with search and pages")
def activity(s: security.Session = Depends(require_session),
             action: Optional[Literal[AUDIT_ACTIONS]] = None,
             q: Optional[str] = Query(None, max_length=100, description="Search website or description"),
             order: Literal["desc", "asc"] = "desc",
             page: int = Query(1, ge=1),
             page_size: int = Query(25, ge=1, le=500),
             limit: Optional[int] = Query(None, ge=1, le=500, description="Deprecated alias for page_size")):
    size = limit or page_size
    where = "user_id = %(uid)s"
    params = {"uid": s.user_id, "size": size, "offset": (page - 1) * size}
    if action:
        where += " AND action = %(action)s"
        params["action"] = action
    if q and q.strip():
        where += " AND (website_name ILIKE '%%' || %(q)s || '%%' OR details ILIKE '%%' || %(q)s || '%%')"
        params["q"] = q.strip()
    direction = "ASC" if order == "asc" else "DESC"   # whitelisted
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_log WHERE {where}", params).fetchone()[0]
        rows = conn.execute(
            f"""SELECT audit_id, action, credential_id, website_name, details, occurred_at
                FROM audit_log WHERE {where}
                ORDER BY occurred_at {direction}, audit_id {direction}
                LIMIT %(size)s OFFSET %(offset)s""", params).fetchall()
        summary = conn.execute(
            """SELECT action, COUNT(*) FROM audit_log WHERE user_id = %s
               GROUP BY action ORDER BY COUNT(*) DESC""", (s.user_id,)).fetchall()
    return {
        "events": [{"audit_id": r[0], "action": r[1], "credential_id": r[2], "website_name": r[3],
                    "details": r[4], "occurred_at": r[5]} for r in rows],
        "summary": [{"action": r[0], "events": r[1]} for r in summary],
        "total": total, "page": page, "page_size": size, "pages": max(1, -(-total // size)),
    }


# ================================================================= SQL LAB
@app.get("/api/sql/queries", tags=["SQL Lab"], summary="Catalogue of predefined SQL queries")
def sql_catalogue(s: security.Session = Depends(require_session)):
    return [{"key": q["key"], "group": q["group"], "title": q["title"], "sql": q["sql"],
             "explain": q.get("explain") or queries.GROUP_EXPLAIN.get(q["group"], ""),
             "params": {k: f() for k, f in q.get("params", {}).items()}} for q in queries.QUERIES]


@app.get("/api/sql/run/{key}", tags=["SQL Lab"], summary="Run one predefined query (parameterized, read-only)")
def sql_run(key: str, request: Request, s: security.Session = Depends(require_session)):
    if key not in queries.QUERY_INDEX:
        raise HTTPException(404, "Unknown query")
    try:
        with get_conn() as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            stale = _user_settings(conn, s.user_id)["stale_days"]
            t0 = time.perf_counter()
            res = queries.run(conn, key, s.user_id, dict(request.query_params), stale)
            res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            res["row_count"] = len(res["rows"])
            return res
    except ValueError as err:
        raise HTTPException(422, str(err))


SQLLAB_RELATIONS = {"credentials", "categories", "password_metrics", "password_history", "tags",
                    "credential_tags", "activity", "audit_issue_types", "security_audit",
                    "security_score_history", "note_categories", "secure_notes"}
SQLLAB_TABLE_FUNCTIONS = {"generate_series", "unnest"}
_FORBIDDEN = re.compile(r"\b(set_config|pg_sleep\w*|pg_read\w*|pg_ls\w*|lo_\w+|dblink\w*|copy|into|"
                        r"pg_terminate\w*|pg_cancel\w*|txid_\w+|nextval|setval)\b")


def _validate_custom_sql(sql: str) -> str:
    """First layer (cheap, clear error messages). The real enforcement is the
    PostgreSQL role wordhoard_sqllab inside a READ ONLY transaction."""
    q = sql.strip()
    while q.endswith(";"):
        q = q[:-1].rstrip()
    scan = re.sub(r"'(?:[^']|'')*'", "''", q.lower())          # ignore string literals
    if "--" in scan or "/*" in scan:
        raise ValueError("Comments are not allowed in SQL Lab queries.")
    if ";" in scan:
        raise ValueError("Only one statement is allowed.")
    if not re.match(r"^\s*(select|with)\b", scan):
        raise ValueError("Only SELECT queries (optionally starting with WITH) are allowed.")
    bad = _FORBIDDEN.search(scan)
    if bad:
        raise ValueError(f"'{bad.group(0)}' is not allowed in SQL Lab.")
    ctes = set(re.findall(r"(?:\bwith|,)\s*(?:recursive\s+)?([a-z_][a-z0-9_]*)\s+as\s*\(", scan))
    for _, rel in re.findall(r"\b(from|join)\s+([a-z_][a-z0-9_]*(?:\s*\.\s*[a-z_][a-z0-9_]*)?)", scan):
        rel = re.sub(r"\s+", "", rel)
        schema, _, name = rel.rpartition(".")
        if schema and schema != "sqllab":
            raise ValueError(f"Only the SQL Lab views can be queried (found {rel}).")
        if name in ctes or name in SQLLAB_TABLE_FUNCTIONS:
            continue
        if name not in SQLLAB_RELATIONS:
            raise ValueError(f"Unknown or restricted table '{name}'. Allowed: {', '.join(sorted(SQLLAB_RELATIONS))}.")
    return q


@app.get("/api/sql/schema", tags=["SQL Lab"], summary="Tables and columns available to the custom query editor")
def sql_schema(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT table_name, string_agg(column_name, ', ' ORDER BY ordinal_position)
               FROM information_schema.columns WHERE table_schema = 'sqllab'
               GROUP BY table_name ORDER BY table_name""").fetchall()
    return [{"table": r[0], "columns": r[1]} for r in rows]


@app.post("/api/sql/custom", tags=["SQL Lab"],
          summary="Run your own read-only SELECT against the restricted SQL Lab views")
def sql_custom(body: SqlQuery, s: security.Session = Depends(require_session)):
    try:
        q = _validate_custom_sql(body.sql)
    except ValueError as err:
        raise HTTPException(422, str(err))
    try:
        with get_conn() as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute("SET LOCAL statement_timeout = 3000")
            conn.execute("SELECT set_config('wordhoard.user_id', %s, true)", (str(s.user_id),))
            conn.execute("SET LOCAL search_path = sqllab, pg_catalog")
            role_ok = conn.execute(
                """SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wordhoard_sqllab')
                               THEN pg_has_role(current_user, 'wordhoard_sqllab', 'MEMBER') ELSE FALSE END""").fetchone()[0]
            if role_ok:
                conn.execute("SET LOCAL ROLE wordhoard_sqllab")
            t0 = time.perf_counter()
            cur = conn.execute(q)
            if cur.description is None:
                raise HTTPException(422, "The statement returned no rows.")
            rows = cur.fetchmany(501)
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            cols = [d.name for d in cur.description]
    except psycopg.Error as err:
        msg = (getattr(err.diag, "message_primary", None) or str(err)).strip().splitlines()[0]
        raise HTTPException(422, f"PostgreSQL: {msg}")
    return {"columns": cols, "rows": [[queries._jsonable(v) for v in r] for r in rows[:500]],
            "row_count": min(len(rows), 500), "truncated": len(rows) > 500, "elapsed_ms": elapsed,
            "sandbox": "restricted role wordhoard_sqllab" if role_ok else "validator only (role unavailable)",
            "explain": "Your query ran in a READ ONLY transaction, as a role that can only read the views listed on the left."}


# =================================================================== TRASH
@app.get("/api/trash", tags=["Trash"], summary="Items in the Trash (soft-deleted)")
def trash(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        creds = conn.execute(
            """SELECT c.credential_id, c.website_name, cat.category_name, c.deleted_at
               FROM credentials c JOIN categories cat ON cat.category_id = c.category_id
               WHERE c.user_id = %s AND c.deleted_at IS NOT NULL ORDER BY c.deleted_at DESC""",
            (s.user_id,)).fetchall()
        notes = conn.execute(
            """SELECT n.note_id, n.title, nc.category_name, n.deleted_at
               FROM secure_notes n JOIN note_categories nc ON nc.note_category_id = n.category_id
               WHERE n.user_id = %s AND n.deleted_at IS NOT NULL ORDER BY n.deleted_at DESC""",
            (s.user_id,)).fetchall()
    return {"credentials": [{"credential_id": r[0], "website_name": r[1], "category_name": r[2], "deleted_at": r[3]}
                            for r in creds],
            "notes": [{"note_id": r[0], "title": r[1], "category_name": r[2], "deleted_at": r[3]} for r in notes]}


@app.post("/api/trash/credentials/{credential_id}/restore", tags=["Trash"], summary="Restore a credential")
def trash_restore_credential(credential_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("""UPDATE credentials SET deleted_at = NULL
                            WHERE credential_id = %s AND user_id = %s AND deleted_at IS NOT NULL""",
                         (credential_id, s.user_id)).rowcount
        if n:
            _record_score(conn, s.user_id)
    if not n:
        raise HTTPException(404, "Not in the Trash")
    return {"restored": credential_id}


@app.delete("/api/trash/credentials/{credential_id}", tags=["Trash"], status_code=204,
            summary="Permanently delete a credential (history, metrics, tags and findings cascade)")
def trash_purge_credential(credential_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("DELETE FROM credentials WHERE credential_id = %s AND user_id = %s AND deleted_at IS NOT NULL",
                         (credential_id, s.user_id)).rowcount
        _cleanup_tags(conn, s.user_id)
    if not n:
        raise HTTPException(404, "Not in the Trash")
    return Response(status_code=204)


@app.post("/api/trash/notes/{note_id}/restore", tags=["Trash"], summary="Restore a secure note")
def trash_restore_note(note_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("""UPDATE secure_notes SET deleted_at = NULL
                            WHERE note_id = %s AND user_id = %s AND deleted_at IS NOT NULL""",
                         (note_id, s.user_id)).rowcount
    if not n:
        raise HTTPException(404, "Not in the Trash")
    return {"restored": note_id}


@app.delete("/api/trash/notes/{note_id}", tags=["Trash"], status_code=204, summary="Permanently delete a note")
def trash_purge_note(note_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("DELETE FROM secure_notes WHERE note_id = %s AND user_id = %s AND deleted_at IS NOT NULL",
                         (note_id, s.user_id)).rowcount
    if not n:
        raise HTTPException(404, "Not in the Trash")
    return Response(status_code=204)


@app.delete("/api/trash", tags=["Trash"], summary="Empty the Trash (requires confirm=true)")
def trash_empty(confirm: bool = Query(False), s: security.Session = Depends(require_session)):
    if not confirm:
        raise HTTPException(422, "Add confirm=true to permanently delete everything in the Trash.")
    with get_conn() as conn:
        a = conn.execute("DELETE FROM credentials WHERE user_id = %s AND deleted_at IS NOT NULL", (s.user_id,)).rowcount
        b = conn.execute("DELETE FROM secure_notes WHERE user_id = %s AND deleted_at IS NOT NULL", (s.user_id,)).rowcount
        _cleanup_tags(conn, s.user_id)
    return {"deleted_credentials": a, "deleted_notes": b}


# ============================================================ SECURE NOTES
@app.get("/api/note-categories", tags=["Secure notes"], summary="Note categories with counts")
def note_categories(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT nc.note_category_id, nc.category_name, COUNT(n.note_id)
               FROM note_categories nc
               LEFT JOIN secure_notes n ON n.category_id = nc.note_category_id
                                       AND n.user_id = %s AND n.deleted_at IS NULL
               GROUP BY nc.note_category_id ORDER BY nc.category_name""", (s.user_id,)).fetchall()
    return [{"category_id": r[0], "category_name": r[1], "notes": r[2]} for r in rows]


_NOTE_SQL = """SELECT n.note_id, n.title, n.category_id, nc.category_name, n.created_at, n.updated_at
               FROM secure_notes n JOIN note_categories nc ON nc.note_category_id = n.category_id
               WHERE n.user_id = %(uid)s AND n.deleted_at IS NULL"""


def _note_out(r, content=None):
    return {"note_id": r[0], "title": r[1], "category_id": r[2], "category_name": r[3],
            "created_at": r[4], "updated_at": r[5], "content": content}


@app.get("/api/notes", tags=["Secure notes"], summary="List / search notes (content is not included)")
def list_notes(s: security.Session = Depends(require_session),
               search: Optional[str] = Query(None, max_length=100),
               category_id: Optional[int] = Query(None, gt=0),
               sort: Literal["updated", "title", "created"] = "updated"):
    sql, params = _NOTE_SQL, {"uid": s.user_id}
    if search and search.strip():
        sql += " AND (n.title ILIKE '%%' || %(q)s || '%%' OR nc.category_name ILIKE '%%' || %(q)s || '%%')"
        params["q"] = search.strip()
    if category_id:
        sql += " AND n.category_id = %(cat)s"
        params["cat"] = category_id
    sql += {"updated": " ORDER BY n.updated_at DESC", "created": " ORDER BY n.created_at DESC",
            "title": " ORDER BY lower(n.title)"}[sort]
    with get_conn() as conn:
        return [_note_out(r) for r in conn.execute(sql, params).fetchall()]


def _get_note(conn, s, note_id):
    r = conn.execute(_NOTE_SQL + " AND n.note_id = %(id)s", {"uid": s.user_id, "id": note_id}).fetchone()
    if r is None:
        raise HTTPException(404, "Note not found")
    return r


def _check_note_category(conn, cid):
    if conn.execute("SELECT 1 FROM note_categories WHERE note_category_id = %s", (cid,)).fetchone() is None:
        raise HTTPException(422, "Unknown note category")


@app.get("/api/notes/{note_id}", tags=["Secure notes"], summary="Open a note (decrypts the content)")
def get_note(note_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        r = _get_note(conn, s, note_id)
        blob = conn.execute("SELECT content_encrypted FROM secure_notes WHERE note_id = %s", (note_id,)).fetchone()[0]
    return _note_out(r, _dec(s, "note", blob))


@app.post("/api/notes", tags=["Secure notes"], status_code=201, summary="Create an encrypted note")
def add_note(body: NoteIn, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        _check_note_category(conn, body.category_id)
        nid = conn.execute(
            """INSERT INTO secure_notes (user_id, category_id, title, content_encrypted)
               VALUES (%s, %s, %s, %s) RETURNING note_id""",
            (s.user_id, body.category_id, body.title, _enc(s, "note", body.content))).fetchone()[0]
        r = _get_note(conn, s, nid)
    return _note_out(r, body.content)


@app.put("/api/notes/{note_id}", tags=["Secure notes"], summary="Edit a note")
def update_note(note_id: int, body: NoteUpdate, s: security.Session = Depends(require_session)):
    data = body.model_dump(exclude_none=True)
    if not data:
        raise HTTPException(422, "Nothing to update")
    with get_conn() as conn:
        _get_note(conn, s, note_id)
        sets, vals = [], []
        if "title" in data:
            sets.append("title = %s"); vals.append(data["title"])
        if "category_id" in data:
            _check_note_category(conn, data["category_id"])
            sets.append("category_id = %s"); vals.append(data["category_id"])
        if "content" in data:
            sets.append("content_encrypted = %s"); vals.append(_enc(s, "note", data["content"]))
        sets.append("updated_at = now()")
        conn.execute(f"UPDATE secure_notes SET {', '.join(sets)} WHERE note_id = %s", (*vals, note_id))
        r = _get_note(conn, s, note_id)
        blob = conn.execute("SELECT content_encrypted FROM secure_notes WHERE note_id = %s", (note_id,)).fetchone()[0]
    return _note_out(r, _dec(s, "note", blob))


@app.delete("/api/notes/{note_id}", tags=["Secure notes"], status_code=204, summary="Move a note to the Trash")
def delete_note(note_id: int, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        n = conn.execute("""UPDATE secure_notes SET deleted_at = now()
                            WHERE note_id = %s AND user_id = %s AND deleted_at IS NULL""",
                         (note_id, s.user_id)).rowcount
    if not n:
        raise HTTPException(404, "Note not found")
    return Response(status_code=204)


# ========================================================== SECURITY AUDIT
_SEV_RANK = "CASE t.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END"


@app.get("/api/audit", tags=["Security audit"],
         summary="Run the audit in PostgreSQL and list findings (filter + sort)")
def security_audit(s: security.Session = Depends(require_session),
                   status: Literal["open", "resolved", "all"] = "open",
                   issue_type: Optional[str] = Query(None, max_length=30),
                   severity: Optional[Literal["Critical", "High", "Medium", "Low"]] = None,
                   sort: Literal["severity", "detected", "website", "issue"] = "severity",
                   order: Literal["asc", "desc"] = "asc"):
    where, params = "c.user_id = %(uid)s", {"uid": s.user_id}
    if status == "open":
        where += " AND sa.resolved_at IS NULL"
    elif status == "resolved":
        where += " AND sa.resolved_at IS NOT NULL"
    if issue_type:
        where += " AND sa.issue_type = %(type)s"
        params["type"] = issue_type
    if severity:
        where += " AND t.severity = %(sev)s"
        params["sev"] = severity
    sort_sql = {"severity": f"{_SEV_RANK} {order}, lower(c.website_name)",
                "detected": f"sa.detected_at {order}", "website": f"lower(c.website_name) {order}",
                "issue": f"t.label {order}"}[sort]
    with get_conn() as conn:
        stale = _user_settings(conn, s.user_id)["stale_days"]
        open_count = conn.execute("SELECT refresh_security_audit(%s, %s)", (s.user_id, stale)).fetchone()[0]
        rows = conn.execute(
            f"""SELECT sa.audit_id, sa.credential_id, c.website_name, t.issue_type, t.label, t.severity,
                       t.recommended_action, sa.detected_at, sa.resolved_at, sa.resolution
                FROM security_audit sa
                JOIN audit_issue_types t ON t.issue_type = sa.issue_type
                JOIN active_credentials c ON c.credential_id = sa.credential_id
                WHERE {where}
                ORDER BY {sort_sql}, sa.audit_id""", params).fetchall()
        summary = conn.execute(
            f"""SELECT t.severity, COUNT(*) FROM security_audit sa
                JOIN audit_issue_types t ON t.issue_type = sa.issue_type
                JOIN active_credentials c ON c.credential_id = sa.credential_id
                WHERE c.user_id = %s AND sa.resolved_at IS NULL
                GROUP BY t.severity ORDER BY MIN({_SEV_RANK})""", (s.user_id,)).fetchall()
        types = conn.execute("SELECT issue_type, label, severity FROM audit_issue_types ORDER BY label").fetchall()
        _record_score(conn, s.user_id)
    return {
        "open": open_count, "stale_days": stale,
        "by_severity": [{"severity": r[0], "findings": r[1]} for r in summary],
        "issue_types": [{"issue_type": r[0], "label": r[1], "severity": r[2]} for r in types],
        "findings": [{"audit_id": r[0], "credential_id": r[1], "website_name": r[2], "issue_type": r[3],
                      "label": r[4], "severity": r[5], "recommended_action": r[6], "detected_at": r[7],
                      "resolved_at": r[8], "resolution": r[9]} for r in rows],
    }


def _set_finding(s, audit_id: int, resolve: bool):
    with get_conn() as conn:
        row = conn.execute(
            f"""UPDATE security_audit sa
                SET resolved_at = {"now()" if resolve else "NULL"}, resolution = {"'dismissed'" if resolve else "NULL"}
                FROM credentials c
                WHERE sa.audit_id = %s AND c.credential_id = sa.credential_id AND c.user_id = %s
                  AND (sa.resolved_at IS {"NULL" if resolve else "NOT NULL"})
                RETURNING c.website_name, sa.issue_type, c.credential_id""", (audit_id, s.user_id)).fetchone()
        if row is None:
            raise HTTPException(404, "Finding not found or already in that state")
        if resolve:
            _audit(conn, s.user_id, "AUDIT_RESOLVE", f"Marked '{row[1]}' as resolved", row[2], row[0])
    return {"audit_id": audit_id, "resolved": resolve}


@app.post("/api/audit/{audit_id}/resolve", tags=["Security audit"], summary="Mark a finding as resolved")
def audit_resolve(audit_id: int, s: security.Session = Depends(require_session)):
    return _set_finding(s, audit_id, True)


@app.post("/api/audit/{audit_id}/reopen", tags=["Security audit"], summary="Re-open a resolved finding")
def audit_reopen(audit_id: int, s: security.Session = Depends(require_session)):
    return _set_finding(s, audit_id, False)


@app.get("/api/audit/reminders", tags=["Security audit"],
         summary="Password-age reminders: passwords not changed within the configured number of days")
def audit_reminders(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        stale = _user_settings(conn, s.user_id)["stale_days"]
        rows = conn.execute(
            """SELECT credential_id, website_name, category_name, last_password_change,
                      EXTRACT(DAY FROM now() - last_password_change)::INTEGER AS days
               FROM v_credential_overview
               WHERE user_id = %s AND last_password_change < now() - %s * INTERVAL '1 day'
               ORDER BY last_password_change""", (s.user_id, stale)).fetchall()
    return {"stale_days": stale,
            "items": [{"credential_id": r[0], "website_name": r[1], "category_name": r[2],
                       "last_password_change": r[3], "days_since_change": r[4]} for r in rows]}


# ========================================================= IMPORT / EXPORT
CSV_COLUMNS = {
    "website_name": ("website_name", "website", "name", "title", "site", "account"),
    "website_url": ("website_url", "url", "login_uri", "login_url", "uri"),
    "username": ("username", "login_username", "user", "email", "login", "user name"),
    "password": ("password", "login_password", "pass"),
    "category": ("category", "folder", "group"),
    "notes": ("notes", "note", "extra", "comments", "comment"),
}
MAX_IMPORT_ROWS = 2000


def _parse_import(conn, s, text: str):
    try:
        reader = csv.reader(io.StringIO(text.lstrip("﻿")))
        header = next(reader)
    except (csv.Error, StopIteration):
        raise HTTPException(422, "The file is not a valid CSV file.")
    norm = [h.strip().lower().replace("-", "_") for h in header]
    idx = {}
    for field, names in CSV_COLUMNS.items():
        for i, h in enumerate(norm):
            if h in names or h.replace("_", " ") in names:
                idx.setdefault(field, i)
    if "password" not in idx or ("website_name" not in idx and "website_url" not in idx):
        raise HTTPException(422, "Missing required columns: the CSV needs a password column and a name or url column "
                                 "(for example: name,url,username,password,category,notes).")
    cats = {r[1].lower(): r[0] for r in conn.execute("SELECT category_id, category_name FROM categories").fetchall()}
    other = cats.get("other")
    seen, out = set(), []
    try:
        records = list(reader)
    except csv.Error as err:
        raise HTTPException(422, f"CSV error: {err}")
    if len(records) > MAX_IMPORT_ROWS:
        raise HTTPException(422, f"At most {MAX_IMPORT_ROWS} rows can be imported at once.")
    for line_no, rec in enumerate(records, start=2):
        if not any(cell.strip() for cell in rec):
            continue
        get = lambda f: (rec[idx[f]].strip() if f in idx and idx[f] < len(rec) else "")
        name, url, user, pw = get("website_name"), get("website_url"), get("username"), (
            rec[idx["password"]] if idx["password"] < len(rec) else "")
        cat_name, notes = get("category"), get("notes")
        reasons = []
        if url:
            try:
                url = clean_url(url) or ""
            except ValueError:
                reasons.append("invalid website URL")
        if not name and url:
            from urllib.parse import urlparse as _up
            name = (_up(url).hostname or "").removeprefix("www.")
        if not name:
            reasons.append("missing website name")
        if not pw:
            reasons.append("missing password")
        if len(name) > 100 or len(pw) > 512 or len(user) > 320 or len(notes) > 5000:
            reasons.append("a value is too long")
        key = (name.lower(), " ".join(user.lower().split()))
        if user and key in seen:
            reasons.append("duplicate row in this file")
        elif user and name and _find_duplicate(conn, s, name, security.username_fingerprint(s.vault_key, name, user)):
            reasons.append("already in your vault")
        seen.add(key)
        out.append({"line": line_no, "website_name": name, "website_url": url or None, "username": user,
                    "password": pw, "password_length": len(pw),
                    "category": cat_name if cat_name.lower() in cats else "Other",
                    "category_id": cats.get(cat_name.lower(), other), "notes": notes,
                    "status": "rejected" if reasons else "ok", "reasons": reasons})
    if not out:
        raise HTTPException(422, "The file has no data rows.")
    return out


def _import_summary(rows):
    ok = sum(r["status"] == "ok" for r in rows)
    return {"total": len(rows), "valid": ok, "rejected": len(rows) - ok}


@app.post("/api/import/preview", tags=["Import / Export"], summary="Validate a CSV file and preview the import")
def import_preview(body: ImportRequest, s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        rows = _parse_import(conn, s, body.csv)
    preview = [{k: v for k, v in r.items() if k not in ("password", "notes", "category_id")} for r in rows]
    return {"summary": _import_summary(rows), "rows": preview}


@app.post("/api/import/commit", tags=["Import / Export"], summary="Import the valid CSV rows (needs confirm=true)")
def import_commit(body: ImportRequest, s: security.Session = Depends(require_session)):
    if not body.confirm:
        raise HTTPException(422, "Confirm the import first.")
    with get_conn() as conn:          # one transaction: all valid rows or nothing
        rows = _parse_import(conn, s, body.csv)
        for r in rows:
            if r["status"] == "ok":
                _insert_credential(conn, s, website_name=r["website_name"], website_url=r["website_url"],
                                   username=r["username"], password=r["password"], category_id=r["category_id"],
                                   notes=r["notes"])
        summary = _import_summary(rows)
        _audit(conn, s.user_id, "IMPORT", f"CSV import: {summary['valid']} imported, {summary['rejected']} rejected")
        _record_score(conn, s.user_id)
    rejected = [{"line": r["line"], "website_name": r["website_name"], "reasons": r["reasons"]}
                for r in rows if r["status"] != "ok"]
    return {"summary": summary, "rejected": rejected}


@app.post("/api/export", tags=["Import / Export"],
          summary="Download an encrypted backup (.whbackup, Argon2id + AES-256-GCM, needs confirm=true)")
def export_backup(body: ExportRequest, s: security.Session = Depends(require_session)):
    if not body.confirm:
        raise HTTPException(422, "Confirm the export first.")
    with get_conn() as conn:
        creds = conn.execute(
            """SELECT c.credential_id, c.website_name, c.website_url, c.username_encrypted, c.password_encrypted,
                      c.notes_encrypted, cat.category_name, c.is_favorite, c.created_at,
                      COALESCE((SELECT array_agg(t.tag_name) FROM credential_tags ct JOIN tags t ON t.tag_id = ct.tag_id
                                WHERE ct.credential_id = c.credential_id), '{}')
               FROM active_credentials c JOIN categories cat ON cat.category_id = c.category_id
               WHERE c.user_id = %s ORDER BY c.credential_id""", (s.user_id,)).fetchall()
        notes = conn.execute(
            """SELECT n.title, nc.category_name, n.content_encrypted, n.created_at
               FROM secure_notes n JOIN note_categories nc ON nc.note_category_id = n.category_id
               WHERE n.user_id = %s AND n.deleted_at IS NULL ORDER BY n.note_id""", (s.user_id,)).fetchall()
        payload = {
            "exported_at": dt.datetime.now(dt.timezone.utc).isoformat(), "app_version": APP_VERSION,
            "credentials": [{"website_name": r[1], "website_url": r[2], "username": _dec(s, "username", r[3]),
                             "password": _dec(s, "password", r[4]), "notes": _dec(s, "notes", r[5]),
                             "category": r[6], "is_favorite": r[7], "created_at": r[8].isoformat(),
                             "tags": list(r[9])} for r in creds],
            "notes": [{"title": r[0], "category": r[1], "content": _dec(s, "note", r[2]),
                       "created_at": r[3].isoformat()} for r in notes],
        }
        envelope = security.encrypt_backup(body.passphrase, json.dumps(payload).encode())
        _audit(conn, s.user_id, "EXPORT", f"Encrypted backup: {len(creds)} passwords, {len(notes)} notes")
    name = f"wordhoard-backup-{dt.date.today():%Y%m%d}.whbackup"
    return Response(json.dumps(envelope), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/api/import/backup", tags=["Import / Export"],
          summary="Restore an encrypted .whbackup file (skips entries you already have; needs confirm=true)")
def import_backup(body: BackupImportRequest, s: security.Session = Depends(require_session)):
    if not body.confirm:
        raise HTTPException(422, "Confirm the import first.")
    try:
        data = json.loads(security.decrypt_backup(body.passphrase, json.loads(body.backup)))
    except json.JSONDecodeError:
        raise HTTPException(422, "This is not a WordHoard backup file.")
    except ValueError as err:
        raise HTTPException(422, str(err))
    added = skipped = notes_added = 0
    with get_conn() as conn:
        cats = {r[1].lower(): r[0] for r in conn.execute("SELECT category_id, category_name FROM categories").fetchall()}
        ncats = {r[1].lower(): r[0] for r in conn.execute("SELECT note_category_id, category_name FROM note_categories").fetchall()}
        for c in data.get("credentials", []):
            name, user, pw = (c.get("website_name") or "")[:100], c.get("username") or "", c.get("password") or ""
            fp = security.password_fingerprint(s.vault_key, pw)
            same = conn.execute(
                """SELECT 1 FROM active_credentials ac JOIN password_metrics m ON m.credential_id = ac.credential_id
                   WHERE ac.user_id = %s AND lower(ac.website_name) = lower(%s) AND m.password_fingerprint = %s""",
                (s.user_id, name, fp)).fetchone()
            if not name or not pw or same or (user and _find_duplicate(
                    conn, s, name, security.username_fingerprint(s.vault_key, name, user))):
                skipped += 1
                continue
            try:
                url = clean_url(c.get("website_url")) or None
            except ValueError:
                url = None
            _insert_credential(conn, s, website_name=name, website_url=url, username=user, password=pw[:512],
                               category_id=cats.get((c.get("category") or "").lower(), cats["other"]),
                               notes=c.get("notes") or "", is_favorite=bool(c.get("is_favorite")),
                               tags=[t for t in (c.get("tags") or []) if isinstance(t, str)][:10])
            added += 1
        for n in data.get("notes", []):
            title = (n.get("title") or "").strip()[:120]
            if not title or not n.get("content"):
                continue
            ncat = ncats.get((n.get("category") or "").lower(), ncats["other"])
            if conn.execute("""SELECT 1 FROM secure_notes WHERE user_id = %s AND deleted_at IS NULL
                               AND lower(title) = lower(%s) AND category_id = %s""",
                            (s.user_id, title, ncat)).fetchone():
                skipped += 1
                continue
            conn.execute("""INSERT INTO secure_notes (user_id, category_id, title, content_encrypted)
                            VALUES (%s, %s, %s, %s)""",
                         (s.user_id, ncat, title, _enc(s, "note", n["content"])))
            notes_added += 1
        _audit(conn, s.user_id, "IMPORT", f"Backup restore: {added} passwords, {notes_added} notes, {skipped} skipped")
        _record_score(conn, s.user_id)
    return {"added": added, "skipped": skipped, "notes_added": notes_added}


# ================================================================== LEGACY
def _legacy_table_exists(conn) -> bool:
    return conn.execute("SELECT to_regclass('public.passwords') IS NOT NULL").fetchone()[0]


@app.get("/api/legacy/status", tags=["Legacy"], summary="Rows in the old plaintext PASSWORDS table")
def legacy_status(s: security.Session = Depends(require_session)):
    with get_conn() as conn:
        if not _legacy_table_exists(conn):
            return {"exists": False, "rows": 0}
        n = conn.execute("SELECT COUNT(*) FROM passwords").fetchone()[0]
    return {"exists": True, "rows": n}


@app.post("/api/legacy/import", tags=["Legacy"],
          summary="Encrypt rows of the old PASSWORDS table into the vault (old table is not modified)")
def legacy_import(s: security.Session = Depends(require_session)):
    imported = skipped = 0
    with get_conn() as conn:
        if not _legacy_table_exists(conn):
            raise HTTPException(404, "No legacy PASSWORDS table found")
        other = conn.execute("SELECT category_id FROM categories WHERE category_name = 'Other'").fetchone()[0]
        rows = conn.execute("SELECT username, passw, url FROM passwords").fetchall()
        for usn, psw, url in rows:
            usn, psw, url = (usn or "").strip(), (psw or ""), (url or "").strip()
            if not usn or not psw or not url:
                skipped += 1
                continue
            full_url = url if "://" in url else "https://" + url
            host = urlparse(full_url).hostname or url
            name = host.removeprefix("www.")[:100]
            fp = security.password_fingerprint(s.vault_key, psw)
            dup = conn.execute(
                """SELECT 1 FROM active_credentials c JOIN password_metrics m ON m.credential_id = c.credential_id
                   WHERE c.user_id = %s AND lower(c.website_name) = lower(%s) AND m.password_fingerprint = %s""",
                (s.user_id, name, fp)).fetchone()
            if dup:
                skipped += 1
                continue
            try:
                valid_url = CredentialIn(website_name=name, website_url=full_url, username=usn,
                                         password=psw[:512], category_id=other).website_url
            except ValueError:
                valid_url = None
            cid = conn.execute(
                """INSERT INTO credentials (user_id, category_id, website_name, website_url,
                          username_encrypted, password_encrypted, notes_encrypted)
                   VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING credential_id""",
                (s.user_id, other, name, valid_url, _enc(s, "username", usn[:320]),
                 _enc(s, "password", psw[:512]), _enc(s, "notes", "Imported from the legacy PASSWORDS table"))
            ).fetchone()[0]
            _upsert_metrics(conn, s, cid, psw[:512])
            imported += 1
    return {"imported": imported, "skipped": skipped}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=os.getenv("APP_HOST", "127.0.0.1"), port=int(os.getenv("APP_PORT", "8000")))
