"""
postgreyer.py — PostgreSQL connection layer for WordHoard.

Configuration is read (in this order):
  1. Environment variables / a `.env` file next to this file
     (DATABASE_URL, or DB_HOST / DB_PORT / DB_NAME / DB_USER / DB_PASSWORD)
  2. The original `database.ini` file, section [postgresql]  (kept for
     backward compatibility with the first version of this project)

Fix history: the original version raised an exception when database.ini
was missing, swallowed it inside connect(), and left `con = None`, so every
request crashed with AttributeError. Connection failures are now reported
as a clear DatabaseUnavailable error that the API turns into HTTP 503.
"""
import os
from configparser import ConfigParser
from contextlib import contextmanager
from pathlib import Path

import psycopg

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_FILE = BASE_DIR / "database" / "schema.sql"

try:  # python-dotenv is already installed in the project's .venv
    from dotenv import load_dotenv

    load_dotenv(BASE_DIR / ".env")
except ImportError:  # pragma: no cover - optional
    pass


class DatabaseUnavailable(Exception):
    """Raised when PostgreSQL cannot be reached or is misconfigured."""


def config(filename=None, section="postgresql"):
    """Read connection parameters from database.ini (original behaviour)."""
    filename = filename or str(BASE_DIR / "database.ini")
    parser = ConfigParser()
    parser.read(filename)

    db = {}
    if parser.has_section(section):
        for key, value in parser.items(section):
            db[key] = value
    else:
        raise DatabaseUnavailable(
            f"Section [{section}] not found in {filename}"
        )
    return db


def get_db_params():
    """Return keyword arguments for psycopg.connect()."""
    url = os.getenv("DATABASE_URL")
    if url:
        return {"conninfo": url, "connect_timeout": 5}

    if os.getenv("DB_NAME") or os.getenv("DB_USER"):
        params = {
            "host": os.getenv("DB_HOST", "localhost"),
            "port": int(os.getenv("DB_PORT", "5432")),
            "dbname": os.getenv("DB_NAME", "wordhoard"),
            "user": os.getenv("DB_USER", "postgres"),
        }
        if os.getenv("DB_PASSWORD"):
            params["password"] = os.getenv("DB_PASSWORD")
        params["connect_timeout"] = 5
        return params

    ini = BASE_DIR / "database.ini"
    if ini.exists():
        params = config(str(ini))
        params.setdefault("connect_timeout", 5)
        return params

    raise DatabaseUnavailable(
        "No database configuration found. Copy .env.example to .env and "
        "set DB_HOST, DB_PORT, DB_NAME, DB_USER and DB_PASSWORD."
    )


def _open():
    params = get_db_params()
    try:
        if "conninfo" in params:
            return psycopg.connect(params["conninfo"], connect_timeout=5)
        return psycopg.connect(**params)
    except psycopg.OperationalError as err:
        # Never include the password in the message.
        first_line = str(err).strip().splitlines()[0] if str(err).strip() else "connection failed"
        raise DatabaseUnavailable(f"Cannot connect to PostgreSQL: {first_line}") from err


@contextmanager
def get_conn():
    """
    Yield a connection inside a transaction.
    COMMIT on success, ROLLBACK on any exception, always close.
    """
    conn = _open()
    try:
        with conn.transaction():
            yield conn
    finally:
        conn.close()


def init_db():
    """Create tables/indexes/view and default categories if missing."""
    sql = SCHEMA_FILE.read_text(encoding="utf-8")
    with get_conn() as conn:
        conn.execute(sql)


def check_connection():
    """Return (ok: bool, info: dict) for the settings page."""
    try:
        with get_conn() as conn:
            row = conn.execute(
                "SELECT current_database(), current_user, "
                "split_part(version(), ' ', 2), "
                "(SELECT COUNT(*) FROM information_schema.tables "
                " WHERE table_schema = 'public')"
            ).fetchone()
        return True, {
            "database": row[0],
            "server_version": row[2],
            "public_tables": row[3],
        }
    except DatabaseUnavailable as err:
        return False, {"error": str(err)}


# ---------------------------------------------------------------------
# Original module-level API (kept so older scripts keep working)
# ---------------------------------------------------------------------
con = None


def connect():
    global con
    try:
        print("Connecting to password database")
        con = _open()
    except DatabaseUnavailable as err:
        print(err)
        con = None
    return con


if __name__ == "__main__":
    print("Executed as main")
    ok, info = check_connection()
    print("Connected" if ok else "NOT connected", info)
