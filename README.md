# WordHoard — Local Password Manager

A DBMS mini-project: a password manager that runs entirely on your Mac.
FastAPI backend, PostgreSQL database, vanilla HTML/CSS/JS frontend.
Passwords are encrypted with AES-256-GCM, and the master password is hashed with Argon2id.

| What | Where |
|---|---|
| App | http://127.0.0.1:8000 |
| Swagger API docs | http://127.0.0.1:8000/docs |
| DBMS report (ER diagram, schema, 3NF, queries, tests) | [`docs/DBMS_REPORT.md`](docs/DBMS_REPORT.md) |
| Table definitions | [`database/schema.sql`](database/schema.sql) |
| All demonstration queries (psql-ready) | [`database/queries.sql`](database/queries.sql) |

---

## 1. Run it on macOS

### 1.1 PostgreSQL

Skip this if PostgreSQL is already running. Pick one option:

**Homebrew**
```bash
brew install postgresql@16
brew services start postgresql@16
createdb wordhoard
```
With Homebrew the database user is your macOS username and has no password.

**Postgres.app:** install it from postgresql.org/download/macosx, click *Initialize*, then:
```bash
/Applications/Postgres.app/Contents/Versions/latest/bin/createdb wordhoard
```

Check that it works with `psql -d wordhoard -c "select version();"`.

### 1.2 Configure

```bash
cd ~/Downloads/WordHoarder
cp .env.example .env
open -e .env        # set DB_USER / DB_PASSWORD (Homebrew: DB_USER=<your mac username>, leave DB_PASSWORD empty)
```
The old `database.ini` format still works if you prefer it. `.env` takes priority.

### 1.3 Activate the existing virtual environment and install the missing package

```bash
source .venv/bin/activate
pip install -r requirements.txt     # adds `cryptography` (Argon2id + AES-GCM); everything else is already installed
```

### 1.4 Start

```bash
uvicorn main:app --host 127.0.0.1 --port 8000
# or:  python main.py
```
Open **http://127.0.0.1:8000**. Don't open `index.html` with `file://`, because the page needs the backend.
On first start the tables, indexes, view and default categories are created automatically.
This step is idempotent: restarting never drops or duplicates anything.

The first screen asks you to create the vault owner and master password.
After that it asks only for the master password.

### 1.5 Optional: demo data and tests

Run these in a second terminal while the server is running, with the venv activated:

```bash
python tests/seed_demo.py           # asks for your username + master password; adds 23 demo passwords + 3 notes
export WH_USER=<your username> WH_PASS='<your master password>'
python tests/api_test.py            # 72 API checks (76 on an empty database: includes first-time setup)
python tests/security_test.py       # 18 encryption / auth checks
python tests/v3_test.py             # 68 checks: audit, trash, notes, import/export, SQL Lab sandbox, settings…
python tests/seed_demo.py --remove  # delete the demo rows again
```
The test scripts tag and delete everything they create. On an **empty** database, `api_test.py`
creates the vault itself, using `demo_user` / `Correct-Horse-Battery-42!` unless you set `WH_USER`/`WH_PASS`.
Use that on a throw-away database, for example `DB_NAME=wordhoard_test`.

Run the demo SQL directly in psql:
```bash
psql -d wordhoard -v user_id=1 -f database/queries.sql
```

---

## 2. Project layout

```
WordHoarder/
├── main.py            FastAPI app: pages, /api/... endpoints, error handling, security headers
├── postgreyer.py      PostgreSQL connection (.env or database.ini), transactions, schema init
├── model.py           Pydantic request/response models (validation)
├── security.py        Argon2id, key derivation, AES-256-GCM, sessions, login throttling
├── strength.py        Password strength score + secure generator (secrets module)
├── queries.py         Catalogue of all analytics SQL (COUNT/SUM/AVG/MIN/MAX/GROUP BY/HAVING/JOIN/subqueries)
├── database/
│   ├── schema.sql     CREATE TABLE / INDEX / VIEW + default categories
│   └── queries.sql    The same queries, runnable in psql
├── static/            Frontend served by FastAPI (index.html, css/app.css, js/api.js, js/charts.js, js/app.js)
├── tests/             api_test.py, security_test.py, v3_test.py, seed_demo.py
├── docs/              DBMS_REPORT.md, er_diagram.svg/.png, screenshots/
├── requirements.txt   .env.example   .gitignore
└── index.html, search.html, reciever.js, searcher.js, style.css, stylenter.css
                       ← first version of the UI, kept unchanged but no longer served
```

## 3. Database features at a glance

| Concept | Where |
|---|---|
| 14 tables, 3NF/BCNF | users, categories, credentials, password_history, password_metrics, tags, credential_tags, audit_log, note_categories, secure_notes, audit_issue_types, security_audit, security_score_history, settings |
| 1:1, 1:N and **M:N** relationships | credentials ↔ tags through the junction table `credential_tags` (composite primary key) |
| Constraints | PK, FK (CASCADE / RESTRICT), UNIQUE, composite UNIQUE, CHECK, NOT NULL, partial indexes |
| Views | `active_credentials` (hides Trash), `v_credential_overview` (3-table join + CASE label), 12 read-only `sqllab.*` views |
| **Triggers** (PL/pgSQL) | `audit_credentials`, `audit_notes`, `audit_master_password` fill the activity log automatically |
| **Stored functions** | `vault_security_score()`, `detect_security_issues()`, `refresh_security_audit()` |
| **Soft delete** | `deleted_at` on credentials and secure notes → Trash with restore / permanent delete |
| 61 queries in SQL Lab | the 10 required queries first, then COUNT/SUM/AVG/MIN/MAX, GROUP BY, HAVING, JOINs, subqueries, DISTINCT, ILIKE, CASE, date functions, window functions, relational division, audit queries |
| SQL Lab sandbox | custom SELECTs run READ ONLY as the role `wordhoard_sqllab`, which can only read the `sqllab` views (no encrypted columns) |
| Transactions | every write is one transaction; `SELECT … FOR UPDATE` when editing; CSV import is all-or-nothing |

Existing databases are upgraded automatically on startup: the new tables, columns, triggers and functions are added, and existing data is kept.

### Names used vs. the project brief
| Brief | This project | Why |
|---|---|---|
| `passwords` table | `credentials` | kept from version 2, so existing data and code keep working |
| `activity_logs` table | `audit_log` (`action` = activity type, `details` = description, `occurred_at` = created_at) | same reason |
| `security_audit.severity` | `audit_issue_types.severity` (joined) | 3NF: severity depends on the issue type, not on the finding |
| Chart.js | hand-written SVG charts (`static/js/charts.js`) | works offline, no CDN, strict Content-Security-Policy |
| SQLAlchemy | psycopg 3 with parameterized SQL | the SQL is written out where examiners can read it; nothing is concatenated |

## 4. How to test every feature by hand

Use the demo data (`python tests/seed_demo.py`) so every page has content.

| Feature | Steps | What you should see |
|---|---|---|
| Unlock / lock | Wrong password, then the right one; click **Lock vault** | Error, then the dial opens; locking clears the page |
| Add / duplicate | Vault → **Add password**, GitHub + username `aarav-dev` | "Possible duplicate account" warning; **Save anyway** saves it |
| Search / filter / sort | Type `mail`; pick Category, Tag, Strength, Status = Reused; sort Category A–Z | Only matching rows, in that order |
| Copy / show / open | **Copy pass**, **Show**, click the URL | Toast; password shown for 20 s; site opens; Activity shows "Password copied" |
| Edit + history | Edit a password and save, open the row, click **Restore** next to the old one | Old password back; the replaced one appears in history |
| Delete / Trash | **Delete** a row → Trash → **Restore**; then **Delete forever** | Row disappears from vault, comes back, then is gone permanently |
| Favorites | Click ★ in the vault → Favorites page; search / sort | Card with copy buttons |
| Secure notes | New note (Wi-Fi), search "wi", open, edit, Move to Trash | Content shown only when opened; note in Trash |
| Security audit | Security audit page; filter Severity = Critical; **Mark resolved**; fix a weak password | Findings with severity/date/advice; resolved stays resolved; fixed one closes automatically |
| Reminders | Settings → reminder 30 days → Security audit | More passwords listed under "Password-age reminders" |
| Generator | Length 32, How many = 5, avoid look-alikes; **Save** one | 5 passwords with composition counts; form opens pre-filled |
| Analytics | Analytics page, then add/delete a password and reload | Numbers and charts change; score history gets a new point |
| Activity | Search "GitHub", filter "Password copied", Oldest first, Next page | Filtered, sorted, paged list |
| SQL Lab | Run Query 1–10; **Write your own SELECT** → Execute; try `SELECT * FROM users` | Rows + row count + ms; custom query works; the users table is rejected |
| Import | Import & export → choose a CSV → Preview → tick → Import | Valid / rejected rows with reasons; only valid rows imported |
| Export / restore | Download backup with a passphrase; restore it with the wrong then right passphrase | Wrong passphrase rejected; existing entries skipped |
| Settings | Auto-lock 1 minute, wait; theme OLED black; default length 24 | Vault locks; darker theme; generator starts at 24 |

## 5. What changed from the first version

| Before | Now |
|---|---|
| `database.ini` missing, so every request crashed (`con` was `None`) | `.env` or `database.ini`; a clear HTTP 503 when PostgreSQL is down; the app retries automatically |
| Passwords stored and returned in plaintext | AES-256-GCM per field; vault key derived from the master password with Argon2id |
| No login | Master password, HttpOnly session cookie, auto-lock, throttling after 5 failed attempts |
| `StaticFiles(directory=".")` served `main.py`, `.env` and everything else | Only `static/` is served |
| `POST /` and `GET /search?s=` | Authenticated REST API under `/api/...` (see `/docs`) |
| `PASSWORDS(Username, Passw, URL)` table | 14 normalized tables + views. The old table is **left untouched**; *Settings → Import and encrypt* copies its rows into the vault |

## 6. Security summary

* **Master password:** never stored. An Argon2id hash (64 MiB, t=3, p=4) is used to verify it.
* **Key hierarchy:** master password → Argon2id (separate salt) → key-encryption key.
  That key unwraps a random 256-bit vault key, which is the only key used to encrypt data.
  Changing the master password re-wraps the vault key; rows are not re-encrypted.
* **Data:** usernames, passwords and notes are AES-256-GCM encrypted. Each value gets a fresh 96-bit nonce
  and associated data binding it to its owner and field.
* **Analytics:** only length, a 0–100 score and *keyed* HMAC fingerprints (password reuse, duplicate username) are stored.
  No analytics query touches the encrypted columns.
* **Sessions:** a random token in an HttpOnly, SameSite=Strict cookie. The vault key lives only in server memory
  and is wiped on lock, on idle timeout (unless auto-lock is set to Never) and on server restart.
* **Secure notes and backups:** note content is AES-256-GCM like passwords; backups are encrypted with their own
  passphrase (Argon2id + AES-256-GCM) and are never written in plaintext.
* **Other:** parameterized SQL everywhere. Strict Content-Security-Policy, so the page runs no inline scripts.
  Every endpoint except health, setup and unlock requires an unlocked vault. Secrets are never logged.
* **Honest limits:** this protects the data at rest in PostgreSQL and against other users of the database.
  It does not protect against malware running as your user while the vault is unlocked.
  Website names, URLs and secure-note titles are stored unencrypted so that SQL search and GROUP BY work on them.
  The SQL Lab role needs PostgreSQL's CREATEROLE right (Homebrew and Postgres.app users have it); without it,
  custom queries fall back to the validator only, and the SQL Lab says so next to each result.
  The server runs over plain HTTP, so keep it on 127.0.0.1.
