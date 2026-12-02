# WordHoard — Local Password Manager
### DBMS Mini-Project Report

---

## 1. Problem definition

People keep dozens of online accounts. They reuse passwords, pick weak ones, and keep them in notes
or spreadsheets in plain text. Cloud password managers solve this, but they need an account,
an internet connection and trust in a third party.

**WordHoard** is a password manager that runs entirely on the user's own computer. It stores every
credential in a **PostgreSQL** database, encrypted with a key that only the user's **master password**
can unlock. It also uses SQL aggregate queries to report how healthy the vault is: weak, reused,
short and stale passwords, and trends per category and month.

## 2. Objectives

1. Design a normalized (3NF/BCNF) relational schema for users, categories, credentials, password history, analytics metrics, tags (a many-to-many relationship) and an audit log.
2. Implement it in PostgreSQL with primary keys (including a composite key), foreign keys, NOT NULL, UNIQUE and CHECK constraints, indexes, a view, ON DELETE rules, **triggers** and a **stored function**.
3. Implement every database operation as parameterized SQL: CRUD, search, filtering, sorting and transactions.
4. Demonstrate COUNT, SUM, AVG, MIN, MAX, GROUP BY, HAVING, JOINs, subqueries, DISTINCT, LIKE/ILIKE, CASE, **window functions** (RANK, ROW_NUMBER, LAG, NTILE, running totals) and **relational division** on real data.
5. Store secrets securely: Argon2id for the master password, AES-256-GCM for credential fields.
6. Provide a usable, responsive web interface connected to a FastAPI backend.
7. Use the database for security analysis: an automatic **security audit** with severities,
   password-age reminders, duplicate detection and a security-score history.
8. Keep deletions reversible (**soft delete / Trash**), store **secure notes** encrypted, and support
   **CSV import** and **encrypted backups**.
9. Offer a **SQL Lab** where predefined queries and the user's own SELECT statements run against
   a restricted, read-only PostgreSQL role.

## 3. Requirements

### 3.1 Functional requirements

| ID | Requirement |
|---|---|
| F1 | First-time setup creates the vault owner and master password |
| F2 | Unlock with the master password, lock manually, auto-lock after N idle minutes |
| F3 | Add, view, edit and delete credentials (website, URL, username, password, category, notes, favorite) |
| F4 | Search by website, URL, username or category; filter by category, strength and favorites; sort by website, created, updated or strength |
| F5 | Copy username/password; show or hide passwords; keep the history of previous passwords |
| F6 | Generate passwords (length, upper/lower/digits/symbols, avoid look-alikes) using a CSPRNG |
| F7 | Classify every password as Weak, Moderate or Strong; detect reused, short and stale passwords |
| F8 | Dashboard and analytics computed with SQL aggregates; an SQL Lab page that shows each query with its live result |
| F9 | Change the master password; show database connection status |
| F10 | Import rows from the first version's plaintext `PASSWORDS` table into the encrypted vault |
| F11 | Tag credentials with any number of labels (e.g. `2fa`, `shared`); filter and search by tag |
| F12 | Activity page: an audit trail of every add, edit, password change, delete, unlock and lock, written by database triggers |
| F13 | Security audit: detect weak, very-low-score, reused, short, stale, duplicate, missing-username and missing-URL entries; show severity, detection date and advice; filter, sort, resolve and reopen |
| F14 | Password-age reminders with a configurable age (default 180 days) |
| F15 | Secure notes (recovery codes, Wi-Fi keys, security questions…) encrypted like passwords, with categories and search |
| F16 | Trash: delete moves items to the Trash; restore or delete permanently, with confirmation |
| F17 | Password history restore (older version becomes current, current one is kept) |
| F18 | Warn before saving a duplicate website + username |
| F19 | CSV import with validation and preview; encrypted backup export and restore |
| F20 | SQL Lab: the 10 required queries with explanations, row count and execution time, plus a sandboxed custom SELECT editor |
| F21 | Settings: auto-lock (1/5/10/15/30/60 minutes or never), reminder age, default password length, theme |

### 3.2 Non-functional requirements

| Category | Requirement |
|---|---|
| Security | No plaintext secrets in the database or logs; authenticated encryption; parameterized SQL; authenticated endpoints; brute-force throttling |
| Privacy | Runs on 127.0.0.1; no external services; strength analysis is local |
| Reliability | Every multi-statement change runs in one transaction; schema creation is idempotent; clear 503 errors when PostgreSQL is down, with automatic recovery |
| Usability | Responsive dark UI; inline validation; toast notifications; confirmation before delete |
| Maintainability | All analytics SQL in one catalogue (`queries.py`); Swagger documentation at `/docs` |
| Performance | Indexes on foreign keys, fingerprints and date columns; single-round-trip aggregate queries |

## 4. ER diagram

![ER diagram](er_diagram.png)

**Entities and relationships**

* **USER** (1) —*owns*— (0..N) **CREDENTIAL**
* **CATEGORY** (1) —*classifies*— (0..N) **CREDENTIAL**
* **CREDENTIAL** (1) —*has previous*— (0..N) **PASSWORD_HISTORY** (weak entity: it cannot exist without its credential)
* **CREDENTIAL** (1) —*analysed as*— (1) **PASSWORD_METRICS** (one-to-one; shares the credential's key)
* **USER** (1) —*defines*— (0..N) **TAG**
* **CREDENTIAL** (M) —*is tagged with*— (N) **TAG**, resolved by the junction table **CREDENTIAL_TAGS** with the composite key (credential_id, tag_id)
* **USER** (1) —*logs*— (0..N) **AUDIT_LOG** (rows written by triggers; `credential_id` deliberately has no foreign key so the history of a deleted credential survives)
* **CREDENTIAL** (1) —*audited*— (0..N) **SECURITY_AUDIT** (N) —*type of*— (1) **AUDIT_ISSUE_TYPES**
* **USER** (1) —*writes*— (0..N) **SECURE_NOTE** (N) —*classified by*— (1) **NOTE_CATEGORIES**
* **USER** (1) —*has*— (0..N) **SETTINGS** and (0..N) **SECURITY_SCORE_HISTORY**

## 5. Relational schema

Primary keys are **bold**. Foreign keys are marked †.

```
users            (**user_id**, username, master_password_hash, kdf_salt, wrapped_vault_key,
                  auto_lock_minutes, created_at, password_changed_at)
categories       (**category_id**, category_name, description)
credentials      (**credential_id**, user_id†, category_id†, website_name, website_url,
                  username_encrypted, username_fingerprint, password_encrypted, notes_encrypted,
                  is_favorite, created_at, updated_at, last_password_change, deleted_at)
password_history (**history_id**, credential_id†, previous_password_encrypted, changed_at)
password_metrics (**credential_id**†, password_length, strength_score, password_fingerprint, analyzed_at)
tags             (**tag_id**, user_id†, tag_name, created_at)             UNIQUE (user_id, tag_name)
credential_tags  (**credential_id**†, **tag_id**†, tagged_at)             composite primary key
audit_log        (**audit_id**, user_id†, credential_id, action, website_name, details, occurred_at)
audit_issue_types(**issue_type**, label, severity, recommended_action)
security_audit   (**audit_id**, credential_id†, issue_type†, detected_at, resolved_at, resolution)
                                                                   UNIQUE (credential_id, issue_type)
note_categories  (**note_category_id**, category_name)
secure_notes     (**note_id**, user_id†, category_id†, title, content_encrypted, created_at, updated_at, deleted_at)
security_score_history (**score_id**, user_id†, security_score, recorded_at)
settings         (**setting_id**, user_id†, setting_name, setting_value)  UNIQUE (user_id, setting_name)
```

**Mapping to the table names in the brief.** The brief names tables `passwords` and `activity_logs`.
This project keeps its existing names, `credentials` and `audit_log`, so the working application and existing data
are preserved. The other brief tables exist under the same names.
The brief lists `severity` inside `security_audit`; here it lives in the lookup table `audit_issue_types` to keep 3NF (section 6).

| Constraint | Where | Purpose |
|---|---|---|
| UNIQUE | users.username, categories.category_name | No duplicate users or categories |
| CHECK | username regex; hash starts with `$argon2id$`; salt length 16; auto_lock 1–240 | Domain integrity |
| CHECK | website_name not blank; URL starts with http(s); `updated_at >= created_at` | Domain and temporal integrity |
| CHECK | password_length 1–512; strength_score 0–100; fingerprint is 64 hex chars | Valid analytics values |
| FK ON DELETE CASCADE | credentials.user_id, password_history.credential_id, password_metrics.credential_id | Removing a parent removes its dependent rows |
| FK ON DELETE RESTRICT | credentials.category_id | A category that still holds credentials can't be deleted |
| Indexes | user_id, category_id, (user_id, created_at), (user_id, lower(website_name)), history (credential_id, changed_at), fingerprint, score | Fast filters, joins and GROUP BY |
| View | `v_credential_overview` | credentials ⋈ categories ⋈ metrics, with a CASE-derived `strength_label` |
| Composite PK | credential_tags (credential_id, tag_id) | A credential can't get the same tag twice |
| Composite UNIQUE | tags (user_id, tag_name) | Each user has a tag name only once |
| CHECK | tag_name format; audit_log.action IN (8 allowed values) | Domain integrity |
| Triggers | `audit_credentials` (AFTER INSERT/UPDATE/DELETE on credentials), `audit_master_password` (AFTER UPDATE OF master_password_hash on users) | Automatic audit trail |
| Stored functions | `vault_security_score(user_id, stale_days)`, `detect_security_issues(…)`, `refresh_security_audit(…)` | Score and audit computed inside the database |
| Soft delete | `credentials.deleted_at`, `secure_notes.deleted_at`; view `active_credentials` | Trash: rows are hidden, not removed, until purged |
| CHECK | severity IN (Critical, High, Medium, Low); resolution IN (fixed, dismissed); `(resolved_at IS NULL) = (resolution IS NULL)`; setting_name IN (…); score 0–100 | Domain integrity |
| UNIQUE | security_audit (credential_id, issue_type); settings (user_id, setting_name); note_categories.category_name | One finding per issue per password; one value per setting |
| Partial indexes | `credentials (user_id) WHERE deleted_at IS NULL`; open findings `WHERE resolved_at IS NULL` | Fast access to live rows |
| Role + schema | role `wordhoard_sqllab` may only SELECT from views in schema `sqllab` | Sandbox for the SQL Lab editor |

## 6. Normalization (up to 3NF)

**Starting point (unnormalized).** The first version of this project used a single table
`PASSWORDS(Username, Passw, URL)`. A realistic unnormalized vault record looks like this:

```
VAULT(owner, owner_master_password, website, url, account_username, password,
      category_name, category_description, notes, favorite,
      previous_passwords{...}, password_length, strength_score, strength_label)
```

**1NF: atomic values, no repeating groups.**
`previous_passwords` is a repeating group, so it moves to its own relation
`PASSWORD_HISTORY(history_id, credential_id, previous_password, changed_at)`.
Each remaining attribute holds one atomic value, and a surrogate key `credential_id` identifies each row.

**2NF: no partial dependencies.**
Every table now has a single-column primary key (`user_id`, `category_id`, `credential_id`, `history_id`),
so a partial dependency on part of a composite key is impossible. All relations are in 2NF.

**3NF: no transitive dependencies.** Each relation was checked for non-key → non-key dependencies:

| Transitive dependency found | Fix |
|---|---|
| credential_id → owner → owner_master_password, created_at | Owner attributes moved to **users**; credentials keep only `user_id` (FK) |
| credential_id → category_name → category_description | Category attributes moved to **categories**; credentials keep only `category_id` (FK) |
| credential_id → strength_score → strength_label | `strength_label` is **not stored**. It is computed with a CASE expression in the view and in queries |
| password_length, strength_score, fingerprint describe the password, not the account | Moved to **password_metrics** (1:1 with credentials). Credentials hold only account data, and analytics never reads the encrypted columns |

**Resulting functional dependencies** (each determinant is a candidate key, so the schema is also in BCNF):

```
users:            user_id → username, master_password_hash, kdf_salt, wrapped_vault_key, auto_lock_minutes, created_at, password_changed_at
                  username → user_id                                   (candidate key)
categories:       category_id → category_name, description;  category_name → category_id   (candidate key)
credentials:      credential_id → user_id, category_id, website_name, website_url, username_encrypted,
                                   password_encrypted, notes_encrypted, is_favorite, created_at, updated_at
password_history: history_id → credential_id, previous_password_encrypted, changed_at
password_metrics: credential_id → password_length, strength_score, password_fingerprint, analyzed_at
tags:             tag_id → user_id, tag_name, created_at;  (user_id, tag_name) → tag_id   (candidate key)
credential_tags:  (credential_id, tag_id) → tagged_at       (all-key relation apart from the timestamp)
audit_log:        audit_id → user_id, credential_id, action, website_name, details, occurred_at
```

*Design note:* `website_name` and `website_url` stay in `credentials` because they don't determine each other.
One site can have several login URLs, and one URL can be saved under different names.
They are attributes of the account, not of a separate website entity.

**Tags: removing a multi-valued attribute.** Storing tags as a list such as `"2fa, shared"` inside `credentials`
would break 1NF, because the value isn't atomic. Tags are a multi-valued attribute and the relationship is
many-to-many, so they get their own relation `tags`. The junction relation `credential_tags(credential_id, tag_id)` links the two,
and its only key is the full composite key, so it is in BCNF. Renaming a tag changes one row,
not every credential that uses it, which avoids update anomalies.

**Audit log: a deliberate snapshot.** `audit_log.website_name` repeats the credential's name at the moment of the event.
This is intentional historical data, not redundancy. The log must still show *what* was deleted after
the credential row is gone, which is also why `credential_id` has no foreign key.
Within the relation itself, every attribute depends only on `audit_id`.

**Security audit: removing a transitive dependency.** A finding has a severity and a recommended action, but both depend only on the
*type* of issue (a weak password is always "High"). Storing them in every finding would create
`audit_id → issue_type → severity`. So they live in the lookup relation `audit_issue_types`,
and `security_audit` keeps only the foreign key `issue_type`. Changing the advice for an issue type is a one-row update.

**Settings as name/value rows.** `settings(user_id, setting_name, setting_value)` has the candidate key (user_id, setting_name),
and the value depends on that whole key (BCNF). A CHECK constraint limits the allowed names.
New preferences can be added without altering the table.

**Derived and historical data.** `security_score_history` stores a *snapshot* of a value that is otherwise derived.
This is intentional, because a history can't be recomputed later, so it doesn't break normalization.
`last_password_change` is a real fact about the account, not derived data: it isn't the same as `updated_at`,
because renaming an entry doesn't change its password.

## 7. SQL table creation

The complete script, including indexes, the view and default categories, is in [`database/schema.sql`](../database/schema.sql).
The backend runs it on startup. It uses `IF NOT EXISTS` and `ON CONFLICT DO NOTHING`, so restarting never drops data or duplicates categories.

```sql
CREATE TABLE IF NOT EXISTS users (
    user_id               SERIAL       PRIMARY KEY,
    username              VARCHAR(50)  NOT NULL UNIQUE
                          CHECK (username ~ '^[A-Za-z0-9_.-]{3,50}$'),
    master_password_hash  TEXT         NOT NULL
                          CHECK (master_password_hash LIKE '$argon2id$%'),
    kdf_salt              BYTEA        NOT NULL CHECK (octet_length(kdf_salt) = 16),
    wrapped_vault_key     BYTEA        NOT NULL CHECK (octet_length(wrapped_vault_key) > 28),
    auto_lock_minutes     SMALLINT     NOT NULL DEFAULT 10
                          CHECK (auto_lock_minutes BETWEEN 1 AND 240),
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    password_changed_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS categories (
    category_id    SERIAL       PRIMARY KEY,
    category_name  VARCHAR(40)  NOT NULL UNIQUE
                   CHECK (length(btrim(category_name)) > 0),
    description    VARCHAR(200)
);
CREATE TABLE IF NOT EXISTS credentials (
    credential_id       SERIAL         PRIMARY KEY,
    user_id             INTEGER        NOT NULL
                        REFERENCES users(user_id) ON DELETE CASCADE,
    category_id         INTEGER        NOT NULL
                        REFERENCES categories(category_id) ON DELETE RESTRICT,
    website_name        VARCHAR(100)   NOT NULL
                        CHECK (length(btrim(website_name)) > 0),
    website_url         VARCHAR(2048)
                        CHECK (website_url IS NULL OR website_url ~* '^https?://[^\s]+$'),
    username_encrypted  BYTEA          NOT NULL,
    password_encrypted  BYTEA          NOT NULL,
    notes_encrypted     BYTEA,
    is_favorite         BOOLEAN        NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ    NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ    NOT NULL DEFAULT now(),
    CONSTRAINT chk_credentials_dates CHECK (updated_at >= created_at)
);
CREATE TABLE IF NOT EXISTS password_history (
    history_id                   SERIAL       PRIMARY KEY,
    credential_id                INTEGER      NOT NULL
                                 REFERENCES credentials(credential_id) ON DELETE CASCADE,
    previous_password_encrypted  BYTEA        NOT NULL,
    changed_at                   TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS password_metrics (
    credential_id         INTEGER      PRIMARY KEY
                          REFERENCES credentials(credential_id) ON DELETE CASCADE,
    password_length       SMALLINT     NOT NULL CHECK (password_length BETWEEN 1 AND 512),
    strength_score        SMALLINT     NOT NULL CHECK (strength_score BETWEEN 0 AND 100),
    password_fingerprint  CHAR(64)     NOT NULL CHECK (password_fingerprint ~ '^[0-9a-f]{64}$'),
    analyzed_at           TIMESTAMPTZ  NOT NULL DEFAULT now()
);
```

```sql
CREATE OR REPLACE VIEW v_credential_overview AS
SELECT c.credential_id, c.user_id, c.website_name, c.website_url, c.is_favorite,
       c.created_at, c.updated_at, cat.category_id, cat.category_name,
       m.password_length, m.strength_score, m.password_fingerprint,
       CASE WHEN m.strength_score >= 70 THEN 'Strong'
            WHEN m.strength_score >= 40 THEN 'Moderate'
            ELSE 'Weak' END AS strength_label
FROM credentials c
INNER JOIN categories       cat ON cat.category_id = c.category_id
INNER JOIN password_metrics m   ON m.credential_id = c.credential_id;
```

Tags (many-to-many) and the audit log:

```sql
CREATE TABLE IF NOT EXISTS tags (
    tag_id      SERIAL       PRIMARY KEY,
    user_id     INTEGER      NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    tag_name    VARCHAR(30)  NOT NULL CHECK (tag_name ~ '^[a-z0-9][a-z0-9 _-]{0,29}$'),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_tags_user_name UNIQUE (user_id, tag_name)
);

CREATE TABLE IF NOT EXISTS credential_tags (
    credential_id  INTEGER      NOT NULL REFERENCES credentials(credential_id) ON DELETE CASCADE,
    tag_id         INTEGER      NOT NULL REFERENCES tags(tag_id) ON DELETE CASCADE,
    tagged_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (credential_id, tag_id)
);

-- 8. AUDIT_LOG — filled automatically by triggers (credential changes,
--    master-password change) and by the API (unlock / lock events).
--    credential_id has NO foreign key on purpose: the log must keep the
--    record of a credential after that credential is deleted.
--    Never contains secrets — only names of the fields that changed.
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id       BIGSERIAL    PRIMARY KEY,
    user_id        INTEGER      NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    credential_id  INTEGER,
    action         VARCHAR(30)  NOT NULL CHECK (action IN (
                       'CREATE', 'UPDATE', 'DELETE', 'PASSWORD_CHANGE',
                       'MASTER_PASSWORD_CHANGE', 'UNLOCK', 'UNLOCK_FAILED', 'LOCK')),
    website_name   VARCHAR(100),
    details        VARCHAR(300),
    occurred_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);
```

Version 3 additions (secure notes, security audit, score history, settings):

```sql
CREATE TABLE IF NOT EXISTS note_categories (
    note_category_id  SERIAL       PRIMARY KEY,
    category_name     VARCHAR(40)  NOT NULL UNIQUE CHECK (length(btrim(category_name)) > 0)
);
INSERT INTO note_categories (category_name) VALUES
    ('Recovery codes'), ('Wi-Fi'), ('Security questions'), ('Identity documents'), ('Private'), ('Other')
ON CONFLICT (category_name) DO NOTHING;

CREATE TABLE IF NOT EXISTS secure_notes (
    note_id            SERIAL        PRIMARY KEY,
    user_id            INTEGER       NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    category_id        INTEGER       NOT NULL REFERENCES note_categories(note_category_id) ON DELETE RESTRICT,
    title              VARCHAR(120)  NOT NULL CHECK (length(btrim(title)) > 0),
    content_encrypted  BYTEA         NOT NULL,
    created_at         TIMESTAMPTZ   NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ   NOT NULL DEFAULT now(),
    deleted_at         TIMESTAMPTZ,
    CONSTRAINT chk_notes_dates CHECK (updated_at >= created_at)
);
CREATE INDEX IF NOT EXISTS idx_notes_user ON secure_notes (user_id) WHERE deleted_at IS NULL;

-- 11. AUDIT_ISSUE_TYPES (lookup) + 12. SECURITY_AUDIT
--    Severity and advice depend only on the issue type, so they live in the
--    lookup table (storing them per finding would be a transitive
--    dependency: audit_id -> issue_type -> severity).
CREATE TABLE IF NOT EXISTS audit_issue_types (
    issue_type          VARCHAR(30)   PRIMARY KEY,
    label               VARCHAR(60)   NOT NULL,
    severity            VARCHAR(10)   NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
    recommended_action  VARCHAR(200)  NOT NULL
);
INSERT INTO audit_issue_types (issue_type, label, severity, recommended_action) VALUES
    ('low_score',        'Very low strength score',        'Critical', 'Replace it now with a generated password of 16+ characters.'),
    ('weak',             'Weak password',                  'High',     'Generate a longer password with mixed character types.'),
    ('reused',           'Reused password',                'High',     'Give every account its own unique password.'),
    ('short',            'Shorter than 8 characters',      'Medium',   'Use at least 12 characters; 16+ is better.'),
    ('stale',            'Not changed for a long time',    'Medium',   'Change this password; the reminder age is set in Settings.'),
    ('duplicate',        'Duplicate website + username',   'Medium',   'Keep one entry and move the other to Trash.'),
    ('missing_username', 'Missing username',               'Low',      'Add the username or email used to sign in.'),
    ('missing_url',      'Missing website URL',            'Low',      'Add the sign-in URL so the entry can be opened and matched.')
ON CONFLICT (issue_type) DO UPDATE
    SET label = EXCLUDED.label, severity = EXCLUDED.severity, recommended_action = EXCLUDED.recommended_action;

CREATE TABLE IF NOT EXISTS security_audit (
    audit_id       BIGSERIAL    PRIMARY KEY,
    credential_id  INTEGER      NOT NULL REFERENCES credentials(credential_id) ON DELETE CASCADE,
    issue_type     VARCHAR(30)  NOT NULL REFERENCES audit_issue_types(issue_type),
    detected_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    resolved_at    TIMESTAMPTZ,
    resolution     VARCHAR(10)  CHECK (resolution IN ('fixed', 'dismissed')),
    CONSTRAINT uq_audit_finding UNIQUE (credential_id, issue_type),
    CONSTRAINT chk_audit_resolution CHECK ((resolved_at IS NULL) = (resolution IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_security_audit_open ON security_audit (credential_id) WHERE resolved_at IS NULL;

-- 13. SECURITY_SCORE_HISTORY — one row each time the vault score changes
-- 14. SETTINGS — per-user preferences as name/value rows
CREATE TABLE IF NOT EXISTS security_score_history (
    score_id        BIGSERIAL    PRIMARY KEY,
    user_id         INTEGER      NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    security_score  SMALLINT     NOT NULL CHECK (security_score BETWEEN 0 AND 100),
    recorded_at     TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_score_history_user ON security_score_history (user_id, recorded_at);

CREATE TABLE IF NOT EXISTS settings (
    setting_id     SERIAL        PRIMARY KEY,
    user_id        INTEGER       NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    setting_name   VARCHAR(40)   NOT NULL CHECK (setting_name IN ('stale_days', 'default_length', 'theme')),
    setting_value  VARCHAR(100)  NOT NULL,
    CONSTRAINT uq_settings_user_name UNIQUE (user_id, setting_name)
);
```

## 8. SQL queries: aggregates, window functions, M:N, triggers

All 61 queries are listed in [`database/queries.sql`](../database/queries.sql) and in `queries.py`.
The app runs the same text with psycopg named parameters such as `%(user_id)s`.
The results below come from the demo vault (24 credentials: 23 demo rows plus 1 imported from the legacy table). The first group, **CORE 10**, is the ten queries required by the brief.

### CORE 10

**Query 1 — Total number of saved passwords**

*COUNT(*) counts every row that passes the WHERE filter. Rows in the Trash are excluded by the active_credentials view.*

```sql
SELECT COUNT(*) AS total_passwords
FROM active_credentials
WHERE user_id = %(user_id)s;
```

| total_passwords |
|---|
| 24 |


**Query 2 — Password count by category**

*GROUP BY puts the rows of each category together and COUNT() counts each group. INNER JOIN brings in the category name.*

```sql
SELECT cat.category_name, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY passwords DESC, cat.category_name;
```

| category_name | passwords |
|---|---|
| Development | 4 |
| Social | 4 |
| Entertainment | 3 |
| Finance | 3 |
| Shopping | 3 |
| Education | 2 |
| Email | 2 |
| Work | 2 |
| … 1 more rows | |


**Query 3 — Average password strength by category**

*AVG() averages strength_score inside each GROUP BY group; ROUND keeps one decimal.*

```sql
SELECT cat.category_name, ROUND(AVG(m.strength_score), 1) AS avg_strength, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY avg_strength DESC;
```

| category_name | avg_strength | passwords |
|---|---|---|
| Email | 100.0 | 2 |
| Finance | 87.3 | 3 |
| Development | 80.8 | 4 |
| Education | 75.5 | 2 |
| Entertainment | 70.0 | 3 |
| Work | 69.5 | 2 |
| Social | 59.3 | 4 |
| Shopping | 56.3 | 3 |
| … 1 more rows | | |


**Query 4 — Strongest and weakest password strength**

*MAX() and MIN() return the highest and lowest strength_score in one pass over the user's passwords.*

```sql
SELECT MAX(m.strength_score) AS strongest, MIN(m.strength_score) AS weakest,
       MAX(m.password_length) AS longest, MIN(m.password_length) AS shortest
FROM active_credentials c
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s;
```

| strongest | weakest | longest | shortest |
|---|---|---|---|
| 100 | 10 | 25 | 7 |


**Query 5 — Number of weak passwords**

*WHERE keeps only scores below 40 (the Weak band); COUNT(*) counts them.*

```sql
SELECT COUNT(*) AS weak_passwords
FROM active_credentials c
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
  AND m.strength_score < 40;
```

| weak_passwords |
|---|
| 7 |


**Query 6 — Number of favorite passwords**

*A boolean condition in WHERE filters the favorites before COUNT(*).*

```sql
SELECT COUNT(*) AS favorite_passwords
FROM active_credentials
WHERE user_id = %(user_id)s
  AND is_favorite = TRUE;
```

| favorite_passwords |
|---|
| 5 |


**Query 7 — Number of reused passwords**

*Equal passwords share the same keyed fingerprint. GROUP BY fingerprint + HAVING COUNT(*) > 1 keeps only shared ones; the outer SUM adds up the accounts involved.*

```sql
SELECT COUNT(*) AS reused_password_groups, COALESCE(SUM(accounts), 0) AS accounts_affected
FROM (
    SELECT m.password_fingerprint, COUNT(*) AS accounts
    FROM active_credentials c
    INNER JOIN password_metrics m ON m.credential_id = c.credential_id
    WHERE c.user_id = %(user_id)s
    GROUP BY m.password_fingerprint
    HAVING COUNT(*) > 1
) AS shared;
```

| reused_password_groups | accounts_affected |
|---|---|
| 2 | 4.0 |


**Query 8 — Monthly password additions**

*date_trunc('month', …) maps every timestamp to the first day of its month, so GROUP BY counts additions per month; to_char formats the label.*

```sql
SELECT to_char(date_trunc('month', created_at), 'YYYY-MM') AS month, COUNT(*) AS added
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY date_trunc('month', created_at)
ORDER BY date_trunc('month', created_at);
```

| month | added |
|---|---|
| 2026-01 | 2 |
| 2026-02 | 3 |
| 2026-03 | 1 |
| 2026-04 | 4 |
| 2026-05 | 2 |
| 2026-07 | 3 |
| 2026-08 | 1 |
| 2026-09 | 2 |
| … 2 more rows | |


**Query 9 — Categories containing more than N passwords**

*HAVING filters groups after aggregation (WHERE cannot use COUNT). Change N above and run again.*

```sql
SELECT cat.category_name, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
HAVING COUNT(*) > %(min_count)s
ORDER BY passwords DESC;
```

| category_name | passwords |
|---|---|
| (0 rows) | |


**Query 10 — Passwords requiring updates**

*Date arithmetic: now() minus the reminder age (Settings, default 180 days). EXTRACT(DAY FROM now() - …) gives the age in days.*

```sql
SELECT website_name,
       last_password_change::date                              AS last_changed,
       EXTRACT(DAY FROM now() - last_password_change)::INTEGER AS days_since_change
FROM active_credentials
WHERE user_id = %(user_id)s
  AND last_password_change < now() - %(stale_days)s * INTERVAL '1 day'
ORDER BY last_password_change;
```

| website_name | last_changed | days_since_change |
|---|---|---|
| Gmail | 2026-01-06 | 329 |
| Myntra | 2026-01-24 | 311 |
| X (Twitter) | 2026-02-01 | 303 |
| Instagram | 2026-03-16 | 260 |
| Slack | 2026-04-08 | 237 |
| AWS Console | 2026-04-27 | 218 |
| PayPal | 2026-04-30 | 215 |
| Spotify | 2026-05-28 | 187 |
| … 1 more rows | | |


### COUNT

**Total saved credentials**

```sql
SELECT COUNT(*) AS total_credentials
FROM active_credentials
WHERE user_id = %(user_id)s;
```

| total_credentials |
|---|
| 24 |


**Credentials in each category**

```sql
SELECT cat.category_name, COUNT(c.credential_id) AS credentials
FROM categories cat
LEFT JOIN active_credentials c
       ON c.category_id = cat.category_id AND c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY credentials DESC, cat.category_name;
```

| category_name | credentials |
|---|---|
| Development | 4 |
| Social | 4 |
| Entertainment | 3 |
| Finance | 3 |
| Shopping | 3 |
| Education | 2 |
| Email | 2 |
| Work | 2 |
| … 1 more rows | |


**Favorite credentials**

```sql
SELECT COUNT(*) AS favorite_credentials
FROM active_credentials
WHERE user_id = %(user_id)s AND is_favorite = TRUE;
```

| favorite_credentials |
|---|
| 5 |


**Credentials added in a given month**

```sql
SELECT %(month)s AS month, COUNT(*) AS credentials_added
FROM active_credentials
WHERE user_id = %(user_id)s
  AND date_trunc('month', created_at) = to_date(%(month)s, 'YYYY-MM');
```

| month | credentials_added |
|---|---|
| 2026-12 | 1 |


**Credentials with weak passwords**

```sql
SELECT COUNT(*) AS weak_passwords
FROM v_credential_overview
WHERE user_id = %(user_id)s AND strength_label = 'Weak';
```

| weak_passwords |
|---|
| 7 |


### SUM

**Total credentials across categories (SUM of per-category counts)**

```sql
SELECT SUM(per_category.cnt) AS total_across_categories,
       COUNT(*)              AS categories_used
FROM (
    SELECT category_id, COUNT(*) AS cnt
    FROM active_credentials
    WHERE user_id = %(user_id)s
    GROUP BY category_id
) AS per_category;
```

| total_across_categories | categories_used |
|---|---|
| 24.0 | 9 |


**Total credentials added in a period (SUM of monthly counts)**

```sql
SELECT COALESCE(SUM(monthly.cnt), 0) AS credentials_in_period,
       COUNT(*)                    AS active_months
FROM (
    SELECT date_trunc('month', created_at) AS month, COUNT(*) AS cnt
    FROM active_credentials
    WHERE user_id = %(user_id)s
      AND created_at >= to_date(%(start_month)s, 'YYYY-MM')
      AND created_at <  to_date(%(end_month)s, 'YYYY-MM') + INTERVAL '1 month'
    GROUP BY date_trunc('month', created_at)
) AS monthly;
```

| credentials_in_period | active_months |
|---|---|
| 24.0 | 10 |


**Security issues detected across the vault**

```sql
SELECT
  COALESCE(SUM(CASE WHEN v.strength_label = 'Weak' THEN 1 ELSE 0 END), 0)        AS weak,
  COALESCE(SUM(CASE WHEN v.password_length < 8 THEN 1 ELSE 0 END), 0)            AS too_short,
  COALESCE(SUM(CASE WHEN v.password_fingerprint IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = %(user_id)s
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END), 0) AS reused,
  COALESCE(SUM(CASE WHEN v.last_password_change < now() - %(stale_days)s * INTERVAL '1 day' THEN 1 ELSE 0 END), 0) AS needs_update,
  COALESCE(SUM(
      (CASE WHEN v.strength_label = 'Weak' THEN 1 ELSE 0 END)
    + (CASE WHEN v.password_length < 8 THEN 1 ELSE 0 END)
    + (CASE WHEN v.password_fingerprint IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = %(user_id)s
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END)
    + (CASE WHEN v.last_password_change < now() - %(stale_days)s * INTERVAL '1 day' THEN 1 ELSE 0 END)
  ), 0) AS total_issues
FROM v_credential_overview v
WHERE v.user_id = %(user_id)s;
```

| weak | too_short | reused | needs_update | total_issues |
|---|---|---|---|---|
| 7 | 1 | 4 | 9 | 21 |


### AVG

**Average password length**

```sql
SELECT ROUND(AVG(m.password_length), 2) AS avg_password_length
FROM password_metrics m
JOIN active_credentials c ON c.credential_id = m.credential_id
WHERE c.user_id = %(user_id)s;
```

| avg_password_length |
|---|
| 15.21 |


**Average number of credentials per category**

```sql
SELECT ROUND(AVG(per_category.cnt), 2) AS avg_credentials_per_category
FROM (
    SELECT cat.category_id, COUNT(c.credential_id) AS cnt
    FROM categories cat
    LEFT JOIN active_credentials c
           ON c.category_id = cat.category_id AND c.user_id = %(user_id)s
    GROUP BY cat.category_id
) AS per_category;
```

| avg_credentials_per_category |
|---|
| 2.67 |


**Average password security score**

```sql
SELECT ROUND(AVG(strength_score), 1) AS avg_security_score
FROM v_credential_overview
WHERE user_id = %(user_id)s;
```

| avg_security_score |
|---|
| 70.9 |


**Vault security score**

```sql
WITH stats AS (
    SELECT COUNT(*)                                       AS total,
           AVG(strength_score)                            AS avg_score,
           SUM(CASE WHEN password_fingerprint IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = %(user_id)s
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END) AS reused,
           SUM(CASE WHEN last_password_change < now() - %(stale_days)s * INTERVAL '1 day' THEN 1 ELSE 0 END) AS stale
    FROM v_credential_overview
    WHERE user_id = %(user_id)s
)
SELECT CASE WHEN total = 0 THEN NULL
            ELSE GREATEST(0, LEAST(100, ROUND(
                   avg_score - 20.0 * reused / total - 10.0 * stale / total)))
       END AS vault_security_score,
       total, ROUND(avg_score, 1) AS avg_score, reused, stale
FROM stats;
```

| vault_security_score | total | avg_score | reused | stale |
|---|---|---|---|---|
| 64.0 | 24 | 70.9 | 4 | 9 |


### MIN

**Shortest password, oldest credential, lowest score**

```sql
SELECT MIN(password_length) AS shortest_password_length,
       MIN(created_at)      AS oldest_credential_created,
       MIN(strength_score)  AS lowest_security_score
FROM v_credential_overview
WHERE user_id = %(user_id)s;
```

| shortest_password_length | oldest_credential_created | lowest_security_score |
|---|---|---|
| 7 | 2026-01-06 19:10 | 10 |


### MAX

**Longest password, newest credential, highest score**

```sql
SELECT MAX(password_length) AS longest_password_length,
       MAX(created_at)      AS most_recent_credential_created,
       MAX(strength_score)  AS highest_security_score
FROM v_credential_overview
WHERE user_id = %(user_id)s;
```

| longest_password_length | most_recent_credential_created | highest_security_score |
|---|---|---|
| 25 | 2026-12-01 21:32 | 100 |


**Most recently added credential (MAX in a subquery)**

```sql
SELECT credential_id, website_name, category_name, created_at
FROM v_credential_overview
WHERE user_id = %(user_id)s
  AND created_at = (SELECT MAX(created_at)
                    FROM active_credentials
                    WHERE user_id = %(user_id)s);
```

| credential_id | website_name | category_name | created_at |
|---|---|---|---|
| 30 | example.com | Other | 2026-12-01 21:32 |


### GROUP BY

**Credentials grouped by category**

```sql
SELECT cat.category_name,
       COUNT(*)                         AS credentials,
       ROUND(AVG(m.strength_score), 1)  AS avg_score,
       SUM(CASE WHEN c.is_favorite THEN 1 ELSE 0 END) AS favorites
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY credentials DESC;
```

| category_name | credentials | avg_score | favorites |
|---|---|---|---|
| Development | 4 | 80.8 | 1 |
| Social | 4 | 59.3 | 1 |
| Entertainment | 3 | 70.0 | 0 |
| Shopping | 3 | 56.3 | 0 |
| Finance | 3 | 87.3 | 1 |
| Education | 2 | 75.5 | 1 |
| Email | 2 | 100.0 | 1 |
| Work | 2 | 69.5 | 0 |
| … 1 more rows | | | |


**Credentials grouped by month**

```sql
SELECT to_char(date_trunc('month', created_at), 'YYYY-MM') AS month,
       COUNT(*) AS credentials_added
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY date_trunc('month', created_at)
ORDER BY date_trunc('month', created_at);
```

| month | credentials_added |
|---|---|
| 2026-01 | 2 |
| 2026-02 | 3 |
| 2026-03 | 1 |
| 2026-04 | 4 |
| 2026-05 | 2 |
| 2026-07 | 3 |
| 2026-08 | 1 |
| 2026-09 | 2 |
| … 2 more rows | |


**Credentials grouped by website**

```sql
SELECT MIN(website_name) AS website,
       COUNT(*)          AS credentials,
       MAX(updated_at)   AS last_updated
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY lower(website_name)
ORDER BY credentials DESC, website
LIMIT 15;
```

| website | credentials | last_updated |
|---|---|---|
| GitHub | 2 | 2026-08-07 18:10 |
| AWS Console | 1 | 2026-04-27 21:10 |
| Amazon | 1 | 2026-11-07 20:10 |
| College ERP | 1 | 2026-07-04 20:10 |
| Coursera | 1 | 2026-10-12 10:10 |
| Discord | 1 | 2026-05-29 15:10 |
| Flipkart | 1 | 2026-10-14 11:10 |
| Gmail | 1 | 2026-01-06 19:10 |
| … 7 more rows | | |


**Password strength distribution**

```sql
SELECT strength_label, COUNT(*) AS credentials,
       MIN(strength_score) AS min_score, MAX(strength_score) AS max_score
FROM v_credential_overview
WHERE user_id = %(user_id)s
GROUP BY strength_label
ORDER BY MIN(strength_score);
```

| strength_label | credentials | min_score | max_score |
|---|---|---|---|
| Weak | 7 | 10 | 39 |
| Moderate | 3 | 42 | 62 |
| Strong | 14 | 86 | 100 |


### HAVING

**Categories with more than N credentials**

```sql
SELECT cat.category_name, COUNT(*) AS credentials
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
HAVING COUNT(*) > %(min_count)s
ORDER BY credentials DESC;
```

| category_name | credentials |
|---|---|
| Social | 4 |
| Development | 4 |
| Entertainment | 3 |
| Finance | 3 |
| Shopping | 3 |


**Websites with multiple stored credentials**

```sql
SELECT MIN(website_name) AS website, COUNT(*) AS accounts
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY lower(website_name)
HAVING COUNT(*) > 1
ORDER BY accounts DESC;
```

| website | accounts |
|---|---|
| GitHub | 2 |


**Categories whose average strength is below a threshold**

```sql
SELECT cat.category_name,
       ROUND(AVG(m.strength_score), 1) AS avg_score,
       COUNT(*) AS credentials
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
HAVING AVG(m.strength_score) < %(threshold)s
ORDER BY avg_score;
```

| category_name | avg_score | credentials |
|---|---|---|
| Other | 10.0 | 1 |
| Shopping | 56.3 | 3 |
| Social | 59.3 | 4 |


**Reused passwords (same keyed fingerprint)**

```sql
SELECT string_agg(c.website_name, ', ' ORDER BY c.website_name) AS websites_sharing_a_password,
       COUNT(*) AS accounts
FROM active_credentials c
JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY m.password_fingerprint
HAVING COUNT(*) > 1
ORDER BY accounts DESC;
```

| websites_sharing_a_password | accounts |
|---|---|
| Instagram, Myntra | 2 |
| X (Twitter), example.com | 2 |


### JOIN

**INNER JOIN active_credentials ⋈ categories**

```sql
SELECT c.credential_id, c.website_name, cat.category_name, c.is_favorite, c.created_at
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
ORDER BY c.created_at DESC
LIMIT 20;
```

| credential_id | website_name | category_name | is_favorite | created_at |
|---|---|---|---|---|
| 30 | example.com | Other | False | 2026-12-01 21:32 |
| 129 | Steam | Entertainment | False | 2026-10-25 21:10 |
| 114 | Stack Overflow | Development | False | 2026-10-13 16:10 |
| 123 | Flipkart | Shopping | False | 2026-10-11 11:10 |
| 131 | Coursera | Education | False | 2026-10-09 10:10 |
| 122 | Amazon | Shopping | False | 2026-10-08 20:10 |
| 121 | Zerodha Kite | Finance | False | 2026-09-11 16:10 |
| 119 | HDFC NetBanking | Finance | True | 2026-09-09 00:10 |
| … 12 more rows | | | | |


**JOIN users ⋈ credentials**

```sql
SELECT u.username, u.created_at AS vault_created,
       COUNT(c.credential_id) AS credentials,
       MIN(c.created_at) AS first_credential,
       MAX(c.updated_at) AS last_activity
FROM users u
LEFT JOIN active_credentials c ON c.user_id = u.user_id
WHERE u.user_id = %(user_id)s
GROUP BY u.user_id, u.username, u.created_at;
```

| username | vault_created | credentials | first_credential | last_activity |
|---|---|---|---|---|
| demo_user | 2026-12-01 21:32 | 24 | 2026-01-06 19:10 | 2026-12-01 21:32 |


**credentials ⋈ categories ⋈ password_history**

```sql
SELECT c.website_name, cat.category_name,
       COUNT(h.history_id) AS password_changes,
       MAX(h.changed_at)   AS last_password_change
FROM active_credentials c
INNER JOIN categories cat      ON cat.category_id = c.category_id
LEFT  JOIN password_history h  ON h.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY c.credential_id, c.website_name, cat.category_name
ORDER BY password_changes DESC, c.website_name
LIMIT 20;
```

| website_name | category_name | password_changes | last_password_change |
|---|---|---|---|
| Outlook | Email | 2 | 2026-12-01 22:10 |
| HDFC NetBanking | Finance | 1 | 2026-12-01 22:10 |
| AWS Console | Development | 0 | NULL |
| Amazon | Shopping | 0 | NULL |
| College ERP | Education | 0 | NULL |
| Coursera | Education | 0 | NULL |
| Discord | Social | 0 | NULL |
| Flipkart | Shopping | 0 | NULL |
| … 12 more rows | | | |


### SUBQUERY

**Credentials in the category with the most credentials**

```sql
SELECT c.credential_id, c.website_name, cat.category_name
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
  AND c.category_id = (
        SELECT category_id
        FROM active_credentials
        WHERE user_id = %(user_id)s
        GROUP BY category_id
        ORDER BY COUNT(*) DESC, category_id
        LIMIT 1)
ORDER BY c.website_name;
```

| credential_id | website_name | category_name |
|---|---|---|
| 117 | Discord | Social |
| 115 | Instagram | Social |
| 116 | LinkedIn | Social |
| 118 | X (Twitter) | Social |


**Passwords shorter than the average length**

```sql
SELECT v.credential_id, v.website_name, v.password_length
FROM v_credential_overview v
WHERE v.user_id = %(user_id)s
  AND v.password_length < (
        SELECT AVG(m.password_length)
        FROM password_metrics m
        JOIN active_credentials c ON c.credential_id = m.credential_id
        WHERE c.user_id = %(user_id)s)
ORDER BY v.password_length;
```

| credential_id | website_name | password_length |
|---|---|---|
| 128 | Spotify | 7 |
| 115 | Instagram | 8 |
| 124 | Myntra | 8 |
| 130 | College ERP | 8 |
| 126 | Jira | 8 |
| 123 | Flipkart | 9 |
| 120 | PayPal | 10 |
| 114 | Stack Overflow | 10 |
| … 2 more rows | | |


**Websites with more credentials than the average website**

```sql
SELECT MIN(website_name) AS website, COUNT(*) AS credentials
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY lower(website_name)
HAVING COUNT(*) > (
    SELECT AVG(per_site.cnt)
    FROM (SELECT COUNT(*) AS cnt
          FROM active_credentials
          WHERE user_id = %(user_id)s
          GROUP BY lower(website_name)) AS per_site)
ORDER BY credentials DESC;
```

| website | credentials |
|---|---|
| GitHub | 2 |


### DISTINCT

**Number of unique websites**

```sql
SELECT COUNT(DISTINCT lower(website_name)) AS unique_websites
FROM active_credentials
WHERE user_id = %(user_id)s;
```

| unique_websites |
|---|
| 23 |


### LIKE / ILIKE

**Case-insensitive search on website or category**

```sql
SELECT c.credential_id, c.website_name, c.website_url, cat.category_name
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
  AND (c.website_name  ILIKE '%%' || %(pattern)s || '%%'
    OR c.website_url   ILIKE '%%' || %(pattern)s || '%%'
    OR cat.category_name ILIKE '%%' || %(pattern)s || '%%')
ORDER BY c.website_name;
```

| credential_id | website_name | website_url | category_name |
|---|---|---|---|
| 109 | Gmail | https://mail.google.com | Email |
| 110 | Outlook | https://outlook.live.com | Email |


### CASE

**Password age buckets (CASE expression)**

```sql
SELECT
  CASE
    WHEN last_password_change >= now() - INTERVAL '90 days'                    THEN '1. Fresh (< 90 days)'
    WHEN last_password_change >= now() - %(stale_days)s * INTERVAL '1 day'      THEN '2. Ageing'
    ELSE '3. Needs update (older than the reminder age)'
  END AS age_bucket,
  COUNT(*) AS credentials
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY age_bucket
ORDER BY age_bucket;
```

| age_bucket | credentials |
|---|---|
| 1. Fresh (< 90 days) | 11 |
| 2. Ageing | 4 |
| 3. Needs update (older than the reminder age) | 9 |


### WINDOW FUNCTIONS

**RANK / DENSE_RANK categories by strength and size**

```sql
SELECT cat.category_name,
       COUNT(*)                                            AS credentials,
       ROUND(AVG(m.strength_score), 1)                     AS avg_score,
       RANK()       OVER (ORDER BY AVG(m.strength_score) DESC) AS strength_rank,
       DENSE_RANK() OVER (ORDER BY COUNT(*) DESC)          AS size_rank
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY strength_rank, cat.category_name;
```

| category_name | credentials | avg_score | strength_rank | size_rank |
|---|---|---|---|---|
| Email | 2 | 100.0 | 1 | 3 |
| Finance | 3 | 87.3 | 2 | 2 |
| Development | 4 | 80.8 | 3 | 1 |
| Education | 2 | 75.5 | 4 | 3 |
| Entertainment | 3 | 70.0 | 5 | 2 |
| Work | 2 | 69.5 | 6 | 3 |
| Social | 4 | 59.3 | 7 | 1 |
| Shopping | 3 | 56.3 | 8 | 2 |
| … 1 more rows | | | | |


**Running total, month-on-month change (LAG) and 3-month moving average**

```sql
WITH monthly AS (
    SELECT date_trunc('month', created_at) AS m, COUNT(*) AS added
    FROM active_credentials
    WHERE user_id = %(user_id)s
    GROUP BY date_trunc('month', created_at)
)
SELECT to_char(m, 'YYYY-MM')                                    AS month,
       added,
       SUM(added) OVER (ORDER BY m)                              AS running_total,
       added - LAG(added, 1, 0::BIGINT) OVER (ORDER BY m)        AS change_vs_previous,
       ROUND(AVG(added) OVER (ORDER BY m ROWS BETWEEN 2 PRECEDING AND CURRENT ROW), 2) AS moving_avg_3m
FROM monthly
ORDER BY m;
```

| month | added | running_total | change_vs_previous | moving_avg_3m |
|---|---|---|---|---|
| 2026-01 | 2 | 2.0 | 2 | 2.0 |
| 2026-02 | 3 | 5.0 | 1 | 2.5 |
| 2026-03 | 1 | 6.0 | -2 | 2.0 |
| 2026-04 | 4 | 10.0 | 3 | 2.67 |
| 2026-05 | 2 | 12.0 | -2 | 2.33 |
| 2026-07 | 3 | 15.0 | 1 | 3.0 |
| 2026-08 | 1 | 16.0 | -2 | 2.0 |
| 2026-09 | 2 | 18.0 | 1 | 2.0 |
| … 2 more rows | | | | |


**Newest credential in each category (ROW_NUMBER … PARTITION BY)**

```sql
SELECT category_name, website_name, created_at
FROM (
    SELECT v.category_name, v.website_name, v.created_at,
           ROW_NUMBER() OVER (PARTITION BY v.category_name ORDER BY v.created_at DESC) AS rn
    FROM v_credential_overview v
    WHERE v.user_id = %(user_id)s
) ranked
WHERE rn = 1
ORDER BY created_at DESC;
```

| category_name | website_name | created_at |
|---|---|---|
| Other | example.com | 2026-12-01 21:32 |
| Entertainment | Steam | 2026-10-25 21:10 |
| Development | Stack Overflow | 2026-10-13 16:10 |
| Shopping | Flipkart | 2026-10-11 11:10 |
| Education | Coursera | 2026-10-09 10:10 |
| Finance | Zerodha Kite | 2026-09-11 16:10 |
| Email | Outlook | 2026-07-12 15:10 |
| Work | Jira | 2026-05-20 20:10 |
| … 1 more rows | | |


**Each password vs its category average (AVG OVER PARTITION)**

```sql
SELECT website_name, category_name, strength_score,
       ROUND(AVG(strength_score) OVER (PARTITION BY category_name), 1)                   AS category_avg,
       strength_score - ROUND(AVG(strength_score) OVER (PARTITION BY category_name), 1)  AS difference,
       ROUND(100.0 * COUNT(*) OVER (PARTITION BY category_name) / COUNT(*) OVER (), 1)   AS category_share_pct
FROM v_credential_overview
WHERE user_id = %(user_id)s
ORDER BY difference
LIMIT 15;
```

| website_name | category_name | strength_score | category_avg | difference | category_share_pct |
|---|---|---|---|---|---|
| Spotify | Entertainment | 10 | 70.0 | -60.0 | 12.5 |
| X (Twitter) | Social | 10 | 59.3 | -49.3 | 16.7 |
| Stack Overflow | Development | 37 | 80.8 | -43.8 | 16.7 |
| Instagram | Social | 27 | 59.3 | -32.3 | 16.7 |
| Jira | Work | 39 | 69.5 | -30.5 | 8.3 |
| Myntra | Shopping | 27 | 56.3 | -29.3 | 12.5 |
| PayPal | Finance | 62 | 87.3 | -25.3 | 12.5 |
| College ERP | Education | 51 | 75.5 | -24.5 | 8.3 |
| … 7 more rows | | | | | |


**Strength quartiles (NTILE) and percentile (PERCENT_RANK)**

```sql
SELECT website_name, strength_score,
       NTILE(4) OVER (ORDER BY strength_score)                       AS quartile,
       ROUND((PERCENT_RANK() OVER (ORDER BY strength_score) * 100)::NUMERIC, 1) AS percentile
FROM v_credential_overview
WHERE user_id = %(user_id)s
ORDER BY strength_score, website_name;
```

| website_name | strength_score | quartile | percentile |
|---|---|---|---|
| Spotify | 10 | 1 | 0.0 |
| X (Twitter) | 10 | 1 | 0.0 |
| example.com | 10 | 1 | 0.0 |
| Instagram | 27 | 1 | 13.0 |
| Myntra | 27 | 1 | 13.0 |
| Stack Overflow | 37 | 1 | 21.7 |
| Jira | 39 | 2 | 26.1 |
| Flipkart | 42 | 2 | 30.4 |
| … 16 more rows | | | |


### M:N (TAGS)

**Tag usage — tags ⟕ credential_tags**

```sql
SELECT t.tag_name, COUNT(ct.credential_id) AS credentials
FROM tags t
LEFT JOIN credential_tags ct ON ct.tag_id = t.tag_id
WHERE t.user_id = %(user_id)s
GROUP BY t.tag_name
ORDER BY credentials DESC, t.tag_name;
```

| tag_name | credentials |
|---|---|
| 2fa | 8 |
| personal | 7 |
| coding | 4 |
| shared | 4 |
| banking | 3 |
| work | 3 |
| career | 2 |
| college | 2 |
| … 1 more rows | |


**Credentials with their tags (3-table join through the junction table)**

```sql
SELECT c.website_name,
       string_agg(t.tag_name, ', ' ORDER BY t.tag_name) AS tags,
       COUNT(t.tag_id)                                  AS tag_count
FROM active_credentials c
INNER JOIN credential_tags ct ON ct.credential_id = c.credential_id
INNER JOIN tags t             ON t.tag_id = ct.tag_id
WHERE c.user_id = %(user_id)s
GROUP BY c.credential_id, c.website_name
ORDER BY tag_count DESC, c.website_name;
```

| website_name | tags | tag_count |
|---|---|---|
| AWS Console | 2fa, coding, work | 3 |
| Gmail | 2fa, personal, recovery-email | 3 |
| HDFC NetBanking | 2fa, banking, personal | 3 |
| LinkedIn | 2fa, career, personal | 3 |
| Amazon | personal, shared | 2 |
| Coursera | career, college | 2 |
| GitHub | 2fa, coding | 2 |
| GitHub | 2fa, coding | 2 |
| … 11 more rows | | |


**Relational division: credentials that have ALL the given tags**

```sql
SELECT c.website_name, c.website_url
FROM active_credentials c
INNER JOIN credential_tags ct ON ct.credential_id = c.credential_id
INNER JOIN tags t             ON t.tag_id = ct.tag_id
WHERE c.user_id = %(user_id)s
  AND t.tag_name = ANY (string_to_array(%(tag_list)s, ','))
GROUP BY c.credential_id, c.website_name, c.website_url
HAVING COUNT(DISTINCT t.tag_id) = cardinality(string_to_array(%(tag_list)s, ','))
ORDER BY c.website_name;
```

| website_name | website_url |
|---|---|
| Gmail | https://mail.google.com |
| HDFC NetBanking | https://netbanking.hdfcbank.com |
| LinkedIn | https://linkedin.com |


**Credentials with no tags (NOT EXISTS anti-join)**

```sql
SELECT c.credential_id, c.website_name
FROM active_credentials c
WHERE c.user_id = %(user_id)s
  AND NOT EXISTS (SELECT 1 FROM credential_tags ct WHERE ct.credential_id = c.credential_id)
ORDER BY c.website_name;
```

| credential_id | website_name |
|---|---|
| 117 | Discord |
| 123 | Flipkart |
| 124 | Myntra |
| 129 | Steam |
| 30 | example.com |


### TRIGGERS & FUNCTIONS

**Stored function vault_security_score()**

```sql
SELECT vault_security_score(%(user_id)s, %(stale_days)s) AS vault_security_score;
```

| vault_security_score |
|---|
| 64 |


**Triggers installed in the database (information_schema)**

```sql
SELECT trigger_name, action_timing, event_manipulation, event_object_table, action_statement
FROM information_schema.triggers
WHERE trigger_schema = 'public'
ORDER BY event_object_table, trigger_name, event_manipulation;
```

| trigger_name | action_timing | event_manipulation | event_object_table | action_statement |
|---|---|---|---|---|
| audit_credentials | AFTER | DELETE | credentials | EXECUTE FUNCTION trg_audit_credentials() |
| audit_credentials | AFTER | INSERT | credentials | EXECUTE FUNCTION trg_audit_credentials() |
| audit_credentials | AFTER | UPDATE | credentials | EXECUTE FUNCTION trg_audit_credentials() |
| audit_notes | AFTER | DELETE | secure_notes | EXECUTE FUNCTION trg_audit_notes() |
| audit_notes | AFTER | INSERT | secure_notes | EXECUTE FUNCTION trg_audit_notes() |
| audit_notes | AFTER | UPDATE | secure_notes | EXECUTE FUNCTION trg_audit_notes() |
| audit_master_password | AFTER | UPDATE | users | EXECUTE FUNCTION trg_audit_master_password() |


**Audit log written by the triggers — events per action**

```sql
SELECT action, COUNT(*) AS events, MIN(occurred_at) AS first_seen, MAX(occurred_at) AS last_seen
FROM audit_log
WHERE user_id = %(user_id)s
GROUP BY action
ORDER BY events DESC;
```

| action | events | first_seen | last_seen |
|---|---|---|---|
| CREATE | 111 | 2026-12-01 21:32 | 2026-12-01 22:10 |
| DELETE | 87 | 2026-12-01 21:32 | 2026-12-01 22:10 |
| TRASH | 75 | 2026-12-01 22:04 | 2026-12-01 22:10 |
| UNLOCK | 30 | 2026-12-01 21:32 | 2026-12-01 22:11 |
| PASSWORD_CHANGE | 24 | 2026-12-01 21:32 | 2026-12-01 22:10 |
| NOTE_TRASH | 20 | 2026-12-01 22:05 | 2026-12-01 22:10 |
| NOTE_CREATE | 20 | 2026-12-01 22:05 | 2026-12-01 22:10 |
| UPDATE | 19 | 2026-12-01 21:32 | 2026-12-01 22:10 |
| … 15 more rows | | | |


**Latest audit log entries**

```sql
SELECT occurred_at, action, website_name, details
FROM audit_log
WHERE user_id = %(user_id)s
ORDER BY occurred_at DESC, audit_id DESC
LIMIT 15;
```

| occurred_at | action | website_name | details |
|---|---|---|---|
| 2026-12-01 22:12 | LOCK | NULL | Vault locked |
| 2026-12-01 22:11 | UNLOCK | NULL | Vault unlocked |
| 2026-12-01 22:11 | UNLOCK | NULL | Vault unlocked |
| 2026-12-01 22:10 | UNLOCK | NULL | Vault unlocked |
| 2026-12-01 22:10 | LOCK | NULL | Vault locked |
| 2026-12-01 22:10 | NOTE_DELETE | [v3test] Home Wi-Fi | Secure note permanently deleted |
| 2026-12-01 22:10 | NOTE_TRASH | [v3test] Home Wi-Fi | Secure note moved to Trash |
| 2026-12-01 22:10 | DELETE | [v3test] CSV ok | Permanently deleted from Trash |
| … 7 more rows | | | |


### SECURITY AUDIT

**Open audit findings by severity (JOIN lookup + CASE ordering)**

```sql
SELECT t.severity, COUNT(*) AS open_findings,
       SUM(CASE WHEN sa.detected_at > now() - INTERVAL '7 days' THEN 1 ELSE 0 END) AS new_this_week
FROM security_audit sa
INNER JOIN audit_issue_types t   ON t.issue_type = sa.issue_type
INNER JOIN active_credentials c  ON c.credential_id = sa.credential_id
WHERE c.user_id = %(user_id)s AND sa.resolved_at IS NULL
GROUP BY t.severity
ORDER BY CASE t.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END;
```

| severity | open_findings | new_this_week |
|---|---|---|
| Critical | 3 | 3 |
| High | 8 | 8 |
| Medium | 10 | 10 |


**Findings per issue type, open vs resolved (SUM of CASE)**

```sql
SELECT t.label AS issue,
       SUM(CASE WHEN sa.resolved_at IS NULL THEN 1 ELSE 0 END)            AS open,
       SUM(CASE WHEN sa.resolution = 'fixed' THEN 1 ELSE 0 END)           AS fixed,
       SUM(CASE WHEN sa.resolution = 'dismissed' THEN 1 ELSE 0 END)       AS dismissed
FROM audit_issue_types t
LEFT JOIN security_audit sa      ON sa.issue_type = t.issue_type
LEFT JOIN active_credentials c   ON c.credential_id = sa.credential_id
WHERE c.user_id = %(user_id)s OR sa.audit_id IS NULL
GROUP BY t.label
ORDER BY open DESC, t.label;
```

| issue | open | fixed | dismissed |
|---|---|---|---|
| Not changed for a long time | 9 | 0 | 0 |
| Reused password | 4 | 0 | 0 |
| Weak password | 4 | 0 | 0 |
| Very low strength score | 3 | 0 | 0 |
| Duplicate website + username | 1 | 0 | 0 |
| Missing username | 1 | 0 | 0 |
| Missing website URL | 1 | 0 | 0 |
| Shorter than 8 characters | 1 | 0 | 0 |


**Passwords with 2 or more open issues (HAVING)**

```sql
SELECT c.website_name, COUNT(*) AS open_issues,
       string_agg(t.label, ', ' ORDER BY t.label) AS issues
FROM security_audit sa
INNER JOIN audit_issue_types t  ON t.issue_type = sa.issue_type
INNER JOIN active_credentials c ON c.credential_id = sa.credential_id
WHERE c.user_id = %(user_id)s AND sa.resolved_at IS NULL
GROUP BY c.credential_id, c.website_name
HAVING COUNT(*) >= 2
ORDER BY open_issues DESC, c.website_name;
```

| website_name | open_issues | issues |
|---|---|---|
| Instagram | 3 | Not changed for a long time, Reused password, Weak password |
| Myntra | 3 | Not changed for a long time, Reused password, Weak password |
| Spotify | 3 | Not changed for a long time, Shorter than 8 characters, Very low strength score |
| X (Twitter) | 3 | Not changed for a long time, Reused password, Very low strength score |
| example.com | 2 | Reused password, Very low strength score |


**Percentage of passwords meeting all requirements**

*A password meets the requirements when it is Strong, at least 12 characters, not reused and changed within the reminder age. AVG over a 0/1 CASE gives the share.*

```sql
SELECT COUNT(*) AS passwords,
       SUM(ok) AS meeting_requirements,
       ROUND(100.0 * AVG(ok), 1) AS pct_meeting_requirements
FROM (
    SELECT CASE WHEN v.strength_score >= 70
                 AND v.password_length >= 12
                 AND v.last_password_change >= now() - %(stale_days)s * INTERVAL '1 day'
                 AND v.password_fingerprint NOT IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = %(user_id)s
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
)
                THEN 1 ELSE 0 END AS ok
    FROM v_credential_overview v
    WHERE v.user_id = %(user_id)s
) AS checks;
```

| passwords | meeting_requirements | pct_meeting_requirements |
|---|---|---|
| 24 | 10 | 41.7 |


**Security score history (MIN / MAX / AVG per day)**

```sql
SELECT recorded_at::date AS day,
       MIN(security_score) AS lowest, MAX(security_score) AS highest,
       ROUND(AVG(security_score), 1) AS average, COUNT(*) AS changes
FROM security_score_history
WHERE user_id = %(user_id)s
GROUP BY recorded_at::date
ORDER BY day;
```

| day | lowest | highest | average | changes |
|---|---|---|---|---|
| 2026-12-01 | 10 | 72 | 58.7 | 153 |


**Secure notes per category (titles only — content stays encrypted)**

```sql
SELECT nc.category_name, COUNT(n.note_id) AS notes, MAX(n.updated_at) AS last_updated
FROM note_categories nc
LEFT JOIN secure_notes n ON n.category_id = nc.note_category_id
                        AND n.user_id = %(user_id)s AND n.deleted_at IS NULL
GROUP BY nc.category_name
ORDER BY notes DESC, nc.category_name;
```

| category_name | notes | last_updated |
|---|---|---|
| Recovery codes | 1 | 2026-12-01 22:10 |
| Security questions | 1 | 2026-12-01 22:10 |
| Wi-Fi | 1 | 2026-12-01 22:10 |
| Identity documents | 0 | NULL |
| Other | 0 | NULL |
| Private | 0 | NULL |


## 9. Joins, grouping, HAVING and subqueries

| Feature | Query (in `database/queries.sql`) |
|---|---|
| INNER JOIN credentials ⋈ categories | `join_credentials_categories`, `group_by_category`, the vault list endpoint |
| JOIN users ⋈ credentials | `join_users_credentials` (LEFT JOIN, so a user with no credentials still appears) |
| credentials ⋈ categories ⋈ password_history | `join_history` (number of password changes and the last change per credential) |
| GROUP BY | by category, by month (`date_trunc`), by website (`lower(website_name)`), by strength label |
| HAVING | categories with more than N credentials; websites with more than 1 account; categories with AVG score below a threshold; reused fingerprints |
| Subqueries | scalar subquery (`= (SELECT … LIMIT 1)`), comparison with AVG, HAVING compared with an AVG over a derived table, `IN (SELECT … HAVING COUNT(*) > 1)`, a CTE (`WITH stats AS …`) |
| DISTINCT | `COUNT(DISTINCT lower(website_name))` |
| LIKE / ILIKE | case-insensitive search on website, URL and category |
| CASE | strength label, password-age buckets, issue counting inside SUM |
| Other | `generate_series` + LEFT JOIN to show months with zero additions; conditional `SUM(CASE …)` counts; `string_agg` |

**DML and transactions used by the API**

```sql
-- Add (one transaction: the credential and its metrics)
INSERT INTO credentials (user_id, category_id, website_name, website_url,
       username_encrypted, password_encrypted, notes_encrypted, is_favorite)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING credential_id;
INSERT INTO password_metrics (credential_id, password_length, strength_score, password_fingerprint)
VALUES (%s, %s, %s, %s)
ON CONFLICT (credential_id) DO UPDATE SET password_length = EXCLUDED.password_length, …;

-- Edit (one transaction: lock the row, archive the old password, update)
SELECT password_encrypted FROM credentials WHERE credential_id = %s AND user_id = %s FOR UPDATE;
INSERT INTO password_history (credential_id, previous_password_encrypted) VALUES (%s, %s);
UPDATE credentials SET password_encrypted = %s, updated_at = now() WHERE credential_id = %s AND user_id = %s;

-- Delete (history and metrics removed by ON DELETE CASCADE)
DELETE FROM credentials WHERE credential_id = %s AND user_id = %s;

-- First-time setup (prevents two concurrent setups)
LOCK TABLE users IN EXCLUSIVE MODE;
INSERT INTO users (username, master_password_hash, kdf_salt, wrapped_vault_key) VALUES (%s, %s, %s, %s);
```

`postgreyer.get_conn()` wraps every request in `conn.transaction()`. It commits on success and
rolls back on any error, including validation errors raised in the middle of an operation.
SQL Lab queries run inside `SET TRANSACTION READ ONLY`.

## 9A. Triggers, stored function and window functions

**Why triggers?** The audit trail is enforced *by the database*, so a change is logged no matter which
program makes it: the API, `psql`, or a script. Developers can't forget to log a change.
The trigger records only the **names** of changed fields, never their values.
It writes separate events for password changes, favorites, moving to the Trash and restoring from it.
Updates that change nothing important, such as only `updated_at`, are not logged.

```sql
CREATE OR REPLACE FUNCTION trg_audit_credentials()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    changed TEXT[] := ARRAY[]::TEXT[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
        VALUES (NEW.user_id, NEW.credential_id, 'CREATE', NEW.website_name, 'Password added');
        RETURN NEW;

    ELSIF TG_OP = 'DELETE' THEN
        -- skip when the owner itself is being deleted (cascade)
        IF EXISTS (SELECT 1 FROM users WHERE user_id = OLD.user_id) THEN
            INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
            VALUES (OLD.user_id, OLD.credential_id, 'DELETE', OLD.website_name, 'Permanently deleted from Trash');
        END IF;
        RETURN OLD;
    END IF;

    -- UPDATE ------------------------------------------------------------
    IF OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL THEN
        INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
        VALUES (NEW.user_id, NEW.credential_id, 'TRASH', NEW.website_name, 'Moved to Trash');
        RETURN NEW;
    ELSIF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS NULL THEN
        INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
        VALUES (NEW.user_id, NEW.credential_id, 'RESTORE', NEW.website_name, 'Restored from Trash');
        RETURN NEW;
    END IF;

    IF NEW.is_favorite IS DISTINCT FROM OLD.is_favorite THEN
        INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
        VALUES (NEW.user_id, NEW.credential_id,
                CASE WHEN NEW.is_favorite THEN 'FAVORITE_ADD' ELSE 'FAVORITE_REMOVE' END,
                NEW.website_name,
                CASE WHEN NEW.is_favorite THEN 'Added to favorites' ELSE 'Removed from favorites' END);
    END IF;
    IF NEW.password_encrypted IS DISTINCT FROM OLD.password_encrypted THEN
        INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
        VALUES (NEW.user_id, NEW.credential_id, 'PASSWORD_CHANGE', NEW.website_name,
                'Password changed (old one kept in password_history)');
    END IF;

    IF NEW.website_name IS DISTINCT FROM OLD.website_name THEN changed := array_append(changed, 'website name'); END IF;
    IF NEW.website_url  IS DISTINCT FROM OLD.website_url  THEN changed := array_append(changed, 'URL');          END IF;
    IF NEW.username_encrypted IS DISTINCT FROM OLD.username_encrypted THEN changed := array_append(changed, 'username'); END IF;
    IF NEW.notes_encrypted    IS DISTINCT FROM OLD.notes_encrypted    THEN changed := array_append(changed, 'notes');    END IF;
    IF NEW.category_id  IS DISTINCT FROM OLD.category_id  THEN changed := array_append(changed, 'category');     END IF;
    IF array_length(changed, 1) > 0 THEN
        INSERT INTO audit_log (user_id, credential_id, action, website_name, details)
        VALUES (NEW.user_id, NEW.credential_id, 'UPDATE', NEW.website_name,
                'Changed: ' || array_to_string(changed, ', '));
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER audit_credentials
AFTER INSERT OR UPDATE OR DELETE ON credentials
FOR EACH ROW EXECUTE FUNCTION trg_audit_credentials();

-- Trigger: log master-password changes (only the fact, never the value)
CREATE OR REPLACE FUNCTION trg_audit_master_password()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.master_password_hash IS DISTINCT FROM OLD.master_password_hash THEN
        INSERT INTO audit_log (user_id, action, details)
        VALUES (NEW.user_id, 'MASTER_PASSWORD_CHANGE', 'Master password changed; vault key re-wrapped');
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER audit_master_password
AFTER UPDATE OF master_password_hash ON users
FOR EACH ROW EXECUTE FUNCTION trg_audit_master_password();
```

**Stored function.** The vault security score is computed by the database itself,
and the dashboard calls `SELECT vault_security_score(%s, %s)` with the reminder age from Settings.
Inside, it uses a window function (`COUNT(*) OVER (PARTITION BY password_fingerprint)`) to find reused passwords.

```sql
CREATE OR REPLACE FUNCTION vault_security_score(p_user_id INTEGER, p_stale_days INTEGER DEFAULT 180)
RETURNS INTEGER
LANGUAGE sql STABLE
AS $$
    WITH v AS (
        SELECT o.strength_score, o.last_password_change,
               COUNT(*) OVER (PARTITION BY o.password_fingerprint) AS same_pw
        FROM v_credential_overview o
        WHERE o.user_id = p_user_id
    )
    SELECT CASE WHEN COUNT(*) = 0 THEN NULL
                ELSE GREATEST(0, LEAST(100, ROUND(
                       AVG(strength_score)
                       - 20.0 * SUM(CASE WHEN same_pw > 1 THEN 1 ELSE 0 END) / COUNT(*)
                       - 10.0 * SUM(CASE WHEN last_password_change < now() - p_stale_days * INTERVAL '1 day'
                                         THEN 1 ELSE 0 END) / COUNT(*)
                     )))::INTEGER
           END
    FROM v;
$$;
```

**Window functions vs GROUP BY.** GROUP BY collapses rows into one row per group.
A window function (`… OVER (PARTITION BY … ORDER BY …)`) keeps every row and adds a value computed over related rows.
The SQL Lab uses this for rankings (`RANK`, `DENSE_RANK`), the newest credential per category (`ROW_NUMBER`),
month-on-month change (`LAG`), running totals (`SUM … OVER (ORDER BY …)`), a 3-month moving average
(`ROWS BETWEEN 2 PRECEDING AND CURRENT ROW`), quartiles (`NTILE`) and percentiles (`PERCENT_RANK`).

**Relational division** answers "which credentials have *all* of these tags?".
It works by keeping only the matching tags and checking that the number of distinct matches equals the number requested:
`HAVING COUNT(DISTINCT t.tag_id) = cardinality(string_to_array(:tag_list, ','))`.

## 9B. Security audit, soft delete and the SQL Lab sandbox (version 3)

**Security audit inside PostgreSQL.** `detect_security_issues(user, stale_days)` is a set-returning SQL function
that unions eight checks, using GROUP BY … HAVING for reused and duplicate entries and date arithmetic for stale passwords.
`refresh_security_audit` then:
- inserts new findings with `INSERT … ON CONFLICT … DO UPDATE`
- re-opens findings that were fixed but came back
- marks findings `fixed` once the problem is gone

Findings the user *dismissed* stay dismissed.

```sql
CREATE OR REPLACE FUNCTION detect_security_issues(p_user_id INTEGER, p_stale_days INTEGER DEFAULT 180)
RETURNS TABLE (credential_id INTEGER, issue_type VARCHAR)
LANGUAGE sql STABLE
AS $$
    WITH o AS (
        SELECT v.*, c.username_encrypted IS NULL AS no_username, c.username_fingerprint
        FROM v_credential_overview v
        JOIN credentials c ON c.credential_id = v.credential_id
        WHERE v.user_id = p_user_id
    )
    SELECT credential_id, 'low_score'::VARCHAR FROM o WHERE strength_score < 20
    UNION ALL
    SELECT credential_id, 'weak' FROM o WHERE strength_score BETWEEN 20 AND 39
    UNION ALL
    SELECT credential_id, 'reused' FROM o
     WHERE password_fingerprint IN (SELECT password_fingerprint FROM o GROUP BY password_fingerprint HAVING COUNT(*) > 1)
    UNION ALL
    SELECT credential_id, 'short' FROM o WHERE password_length < 8
    UNION ALL
    SELECT credential_id, 'stale' FROM o WHERE last_password_change < now() - p_stale_days * INTERVAL '1 day'
    UNION ALL
    SELECT credential_id, 'missing_username' FROM o WHERE no_username
    UNION ALL
    SELECT credential_id, 'missing_url' FROM o WHERE website_url IS NULL
    UNION ALL
    SELECT credential_id, 'duplicate' FROM o
     WHERE username_fingerprint IS NOT NULL
       AND (lower(website_name), username_fingerprint) IN (
            SELECT lower(website_name), username_fingerprint FROM o
            WHERE username_fingerprint IS NOT NULL
            GROUP BY lower(website_name), username_fingerprint HAVING COUNT(*) > 1);
$$;

CREATE OR REPLACE FUNCTION refresh_security_audit(p_user_id INTEGER, p_stale_days INTEGER DEFAULT 180)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    open_count INTEGER;
BEGIN
    INSERT INTO security_audit (credential_id, issue_type)
    SELECT d.credential_id, d.issue_type FROM detect_security_issues(p_user_id, p_stale_days) d
    ON CONFLICT (credential_id, issue_type) DO UPDATE
        SET detected_at = now(), resolved_at = NULL, resolution = NULL
        WHERE security_audit.resolution = 'fixed';

    UPDATE security_audit sa
       SET resolved_at = now(), resolution = 'fixed'
      FROM credentials c
     WHERE c.credential_id = sa.credential_id
       AND c.user_id = p_user_id
       AND sa.resolved_at IS NULL
       AND NOT EXISTS (SELECT 1 FROM detect_security_issues(p_user_id, p_stale_days) d
                        WHERE d.credential_id = sa.credential_id AND d.issue_type = sa.issue_type);

    SELECT COUNT(*) INTO open_count
      FROM security_audit sa JOIN active_credentials c ON c.credential_id = sa.credential_id
     WHERE c.user_id = p_user_id AND sa.resolved_at IS NULL;
    RETURN open_count;
END;
$$;
```

**Duplicate detection without revealing usernames.** Usernames are encrypted, so SQL can't compare them directly.
Each row also stores `username_fingerprint`, a keyed HMAC of the normalised (trimmed, lower-case) username.
`(user_id, lower(website_name), username_fingerprint)` is indexed. Before an insert, the API runs a SELECT on it
and returns HTTP 409 with a warning; the user can still save after confirming.

**Soft delete (Trash).** Deleting sets `deleted_at = now()`. Every read goes through the view
`active_credentials` (`… WHERE deleted_at IS NULL`). Restoring sets it back to NULL. Purging is a real DELETE, after which
history, metrics, tags and findings are removed by `ON DELETE CASCADE`. The triggers log TRASH, RESTORE and DELETE separately.

**SQL Lab sandbox.** Custom queries run like this:
1. A validator checks for one statement, SELECT/WITH only, approved table names, and no `INTO`, `set_config` or comments.
2. The query runs in a `READ ONLY` transaction with a 3-second `statement_timeout`.
3. It runs as the role `wordhoard_sqllab`, which may only SELECT from the views in schema `sqllab`.
4. Those views contain **no encrypted columns** and filter to the current vault owner.

So even a query that got past the validator couldn't read the real tables: PostgreSQL itself refuses with
"permission denied" (test case 49).

```sql
CREATE SCHEMA IF NOT EXISTS sqllab;

CREATE OR REPLACE VIEW sqllab.credentials AS
SELECT credential_id, category_id, website_name, website_url, is_favorite,
       created_at, updated_at, last_password_change, (username_encrypted IS NOT NULL) AS has_username
FROM credentials
WHERE deleted_at IS NULL AND user_id = NULLIF(current_setting('wordhoard.user_id', true), '')::INTEGER;
-- … one view per approved table …

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wordhoard_sqllab') THEN
        CREATE ROLE wordhoard_sqllab NOLOGIN;
    END IF;
    GRANT USAGE ON SCHEMA sqllab TO wordhoard_sqllab;
    GRANT SELECT ON ALL TABLES IN SCHEMA sqllab TO wordhoard_sqllab;
    EXECUTE format('GRANT wordhoard_sqllab TO %I', current_user);
EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'Could not create the SQL Lab role (needs CREATEROLE); custom queries will use the fallback checks.';
END
$$;
```

## 10. Database implementation and security

| Layer | Implementation |
|---|---|
| Driver | psycopg 3, server-side parameter binding (`%s` / `%(name)s`); user text is never concatenated into SQL. Sort columns come from a whitelist |
| Master password | Argon2id (64 MiB memory, 3 iterations, 4 lanes, 16-byte salt), stored in PHC format: `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>` |
| Key derivation | Argon2id(master password, separate `kdf_salt`) gives a 256-bit key-encryption key (KEK) |
| Vault key | A random 256-bit key, stored only as `wrapped_vault_key` = AES-256-GCM(KEK) |
| Field encryption | AES-256-GCM with a random 96-bit nonce per value. Associated data is `wordhoard:v1:user:<id>:<field>`, so a ciphertext can't be moved to another user or field |
| Reuse detection | HMAC-SHA256 with a sub-key of the vault key. Equal passwords give equal fingerprints, which `GROUP BY … HAVING COUNT(*) > 1` finds. Unlike a plain hash, it can't be brute-forced offline without the key |
| Sessions | 256-bit random token in an HttpOnly, SameSite=Strict cookie. The vault key is kept in server memory only, is wiped on lock or idle timeout, and is lost on restart |
| Throttling | 5 failed unlocks, then a 30 s lockout that doubles up to 5 min |

**Password security score (0–100)** (`strength.py`)

| Part | Rule |
|---|---|
| Length | `min(40, max(0, length − 4) × 3)` |
| Variety | +10 for each class present: lowercase, uppercase, digits, symbols |
| Entropy | `clamp((length × log2(pool) − 30) / 2.5, 0, 20)` |
| Penalties | −10 for 3+ repeated characters, a sequence (abc, 123, qwerty), a single character class, or a year (19xx/20xx) |
| Caps | at most 30 if shorter than 8; at most 10 if it is a known common password |
| Label | 0–39 Weak, 40–69 Moderate, 70–100 Strong |

**Vault security score** = `AVG(strength_score) − 20 × reused/total − 10 × stale/total`, clamped to 0–100.
A password is *stale* if it hasn't been updated for 180 days. The score is computed entirely in SQL (`vault_security_score`).

## 11. Application architecture

```
 Browser (static/index.html + css + js)          FastAPI (main.py)                          PostgreSQL
 ┌─────────────────────────────────┐  fetch   ┌──────────────────────────────┐  psycopg ┌───────────────────┐
 │ Lock / Setup  Dashboard  Vault  │ ───────▶ │ /api/auth/*   → security.py   │ ───────▶ │ users             │
 │ Generator  Analytics  SQL Lab   │ ◀─────── │ /api/credentials/* (CRUD)     │ ◀─────── │ categories        │
 │ Settings      (SVG charts)      │   JSON   │ /api/dashboard, /analytics/*  │   SQL    │ credentials       │
 └─────────────────────────────────┘  cookie  │   → queries.py (SQL catalogue)│          │ password_history  │
                                              │ /api/generator, /api/strength │          │ password_metrics  │
                                              │   → strength.py (secrets)     │          │ v_credential_overview
                                              │ model.py (Pydantic validation)│          └───────────────────┘
                                              │ postgreyer.py (conn + txn)    │
                                              └──────────────────────────────┘
```

**API endpoints** (54, Swagger UI at `/docs`): `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/unlock`, `POST /api/auth/lock`, `POST /api/auth/change-master`, `GET /api/settings`, `PUT /api/settings`, `GET /api/categories`, `GET /api/credentials`, `GET /api/credentials/{credential_id}`, `POST /api/credentials`, `PUT /api/credentials/{credential_id}`, `PATCH /api/credentials/{credential_id}/favorite`, `DELETE /api/credentials/{credential_id}`, `POST /api/credentials/{credential_id}/copied`, `POST /api/credentials/{credential_id}/history/{history_id}/restore`, `GET /api/credentials/{credential_id}/history`, `POST /api/generator`, `POST /api/strength`, `GET /api/dashboard`, `GET /api/analytics/categories`, `GET /api/analytics/strength`, `GET /api/analytics/overview`, `POST /api/analytics/reanalyze`, `GET /api/tags`, `DELETE /api/tags/{tag_id}`, `GET /api/activity`, `GET /api/sql/queries`, `GET /api/sql/run/{key}`, `GET /api/sql/schema`, `POST /api/sql/custom`, `GET /api/trash`, `POST /api/trash/credentials/{credential_id}/restore`, `DELETE /api/trash/credentials/{credential_id}`, `POST /api/trash/notes/{note_id}/restore`, `DELETE /api/trash/notes/{note_id}`, `DELETE /api/trash`, `GET /api/note-categories`, `GET /api/notes`, `GET /api/notes/{note_id}`, `POST /api/notes`, `PUT /api/notes/{note_id}`, `DELETE /api/notes/{note_id}`, `GET /api/audit`, `POST /api/audit/{audit_id}/resolve`, `POST /api/audit/{audit_id}/reopen`, `GET /api/audit/reminders`, `POST /api/import/preview`, `POST /api/import/commit`, `POST /api/export`, `POST /api/import/backup`, `GET /api/legacy/status`, `POST /api/legacy/import`.

## 12. Frontend screenshots

| | |
|---|---|
| ![](screenshots/00_setup.png) First-time setup | ![](screenshots/01_lock.png) Unlock screen |
| ![](screenshots/02_lock_error.png) Wrong master password | ![](screenshots/03_dashboard.png) Dashboard |
| ![](screenshots/04_vault.png) Vault | ![](screenshots/05_add_form.png) Add password with live strength |
| ![](screenshots/06_detail.png) Credential details and history | ![](screenshots/07_confirm_delete.png) Delete confirmation |
| ![](screenshots/04_generator.png) Password generator | ![](screenshots/04_analytics.png) Analytics |
| ![](screenshots/04_sql.png) SQL Lab | ![](screenshots/04_settings.png) Settings |
| ![](screenshots/04_activity.png) Activity (audit log from triggers) | ![](screenshots/10_sql_window.png) SQL Lab: window functions |
| ![](screenshots/04_audit.png) Security audit | ![](screenshots/04_notes.png) Secure notes |
| ![](screenshots/15_note_open.png) Secure note (decrypted on open) | ![](screenshots/04_favorites.png) Favorites |
| ![](screenshots/04_trash.png) Trash | ![](screenshots/04_transfer.png) Import & export |
| ![](screenshots/11_sql_core.png) SQL Lab: the 10 required queries | ![](screenshots/12_sql_editor.png) SQL Lab: sandboxed custom SELECT |
| ![](screenshots/16_duplicate_warning.png) Duplicate warning | ![](screenshots/17_generator_multi.png) Generator: multiple passwords + composition |
| ![](screenshots/08_db_offline.png) PostgreSQL offline | ![](screenshots/09_mobile_dashboard.png) Mobile layout |

## 13. Test cases and results

Automated: `tests/api_test.py` (72 checks, 76 on an empty database), `tests/security_test.py` (18 checks), `tests/v3_test.py` (68 checks),
a headless-browser UI flow (Playwright/Chrome), and `psql -f database/queries.sql` (61 queries).
Tested on PostgreSQL 16 and Python 3.13. **Result: all checks passed.**

| # | Test case | Input / action | Expected | Result |
|---|---|---|---|---|
| 1 | First-time setup | username + strong master password | 201, vault created, unlocked | Pass |
| 2 | Setup validation | username `x`, password `short` / `aaaaaaaaaaaa` | 422 (invalid / too weak) | Pass |
| 3 | Second setup blocked | setup again | 409 Conflict | Pass |
| 4 | Login, correct password | valid credentials | 200, session cookie | Pass |
| 5 | Login, wrong password | wrong master password | 401 with a clear message | Pass |
| 6 | Brute-force throttling | 6 wrong attempts | attempts 1–5 get 401, 6 gets 429 | Pass |
| 7 | Unauthenticated access | GET /api/credentials without a session | 401 | Pass |
| 8 | Add credential | 4 credentials | 201; URL without a scheme becomes https:// | Pass |
| 9 | Invalid input | empty website, bad URL, unknown category, missing password | 422 each | Pass |
| 10 | View credentials | list + detail | list has no passwords; detail decrypts password and notes | Pass |
| 11 | Search | `github`, `test-work` (username), `finance` (category) | only matching rows | Pass |
| 12 | Filter and sort | category, favorites, strength, website A→Z | correct subset and order; invalid sort gives 422 | Pass |
| 13 | Edit credential | new password + notes | 200; updated_at advances; old password in history | Pass |
| 14 | Edit without a password change | rename only | no new history row | Pass |
| 15 | Favorite toggle | PATCH favorite | 200 | Pass |
| 16 | Delete credential | DELETE | 204; then 404; history cascaded | Pass |
| 17 | Password generation | length 24, all sets; digits only; no sets; length 500 | correct output; 422 for invalid options | Pass |
| 18 | Strength analysis | `qwerty`, 16 random characters | Weak, Strong | Pass |
| 19 | Reuse detection | same password on 2 sites | `is_reused` = true; HAVING query lists both | Pass |
| 20 | Aggregate consistency | SUM across categories vs COUNT(*); Weak + Moderate + Strong vs total | equal | Pass |
| 21 | All SQL Lab queries | 61 queries through the API and psql | all execute | Pass |
| 22 | SQL injection | ILIKE pattern `'; DROP TABLE users; --` | treated as text, 0 rows, tables intact | Pass |
| 23 | No plaintext at rest | inspect credentials row bytes | no plaintext; AES-GCM format | Pass |
| 24 | Tamper / swap detection | flip one ciphertext bit; decrypt as another user | rejected | Pass |
| 25 | Change master password | wrong current / correct | 401 / 200; old password fails; data still decrypts | Pass |
| 26 | Auto-lock | session idle beyond the timeout | session removed, key zeroed; UI returns to the lock screen | Pass |
| 27 | Persistence after restart | restart uvicorn | old session invalid (401); same data after unlock; categories still 9 | Pass |
| 28 | Database down | stop PostgreSQL | /api/health reports offline; API returns 503 with the reason; UI shows a message | Pass |
| 29 | Recovery | start PostgreSQL again (app still running, even if it started while the DB was down) | works without restarting the app | Pass |
| 30 | Legacy import | import twice | rows encrypted on the first run; 0 on the second; old table unchanged | Pass |
| 31 | UI flow | setup → add (with generator) → edit → search → empty state → delete → lock | every step works, no JavaScript errors | Pass |
| 32 | File exposure | GET /.env, /static/../main.py | 404 | Pass |
| 33 | Logs | grep the server log for test passwords | none found | Pass |
| 34 | Tags (M:N) | tags `zz-test`, ` Zz-Test `, `zz-email` | stored once, lower-case; usage counts correct | Pass |
| 35 | Tag filter and search | `?tag=zz-development`, search `zz-fin` | only tagged rows | Pass |
| 36 | Edit tags | replace the tag set | links replaced; unused tag removed; invalid tag gives 422 | Pass |
| 37 | Relational division | tags `zz-test,zz-development` | exactly the 2 GitHub rows | Pass |
| 38 | Audit trigger | add, edit, change password, delete | CREATE / UPDATE / PASSWORD_CHANGE / DELETE rows; DELETE row kept after the credential is gone | Pass |
| 39 | Audit privacy | inspect audit details | no passwords or other values, only field names | Pass |
| 40 | Stored function | `vault_security_score()` vs dashboard | equal | Pass |
| 41 | Upgrade of an existing database | start the new version on the old schema | new tables, triggers and function added; existing data kept | Pass |
| 42 | Duplicate detection | same website + username (different case/spaces) | 409 warning; saved only after confirmation | Pass |
| 43 | Optional username | add without username | saved; audit reports "missing username" | Pass |
| 44 | Security audit | entries with each problem | findings for all 8 types with severity, date and advice; filter + sort work | Pass |
| 45 | Resolve / reopen / auto-fix | dismiss, reopen, then fix the password | dismissed stays dismissed; fixed issues close automatically | Pass |
| 46 | History restore | restore an older password after confirmation | becomes current; replaced one kept in history; age reset | Pass |
| 47 | Trash | delete, list, restore, empty without confirm | hidden from vault, restorable, empty needs confirm=true | Pass |
| 48 | Secure notes | create, search, edit, trash, restore | content encrypted at rest; search uses titles only; triggers log each step | Pass |
| 49 | SQL Lab sandbox | DELETE, users table, public schema, 2 statements, set_config, SELECT INTO, encrypted column | all rejected; the role itself gets "permission denied" on real tables | Pass |
| 50 | SQL Lab results | predefined + custom SELECT | rows, row count and execution time shown | Pass |
| 51 | CSV import | 5 rows: duplicate in file, invalid URL, missing password, already in vault, 1 valid | preview shows 1 valid / 4 rejected with reasons; commit needs confirmation; only valid row saved | Pass |
| 52 | Encrypted export / restore | export, wrong passphrase, restore | envelope has no plaintext; wrong passphrase rejected; restore skips existing and adds the deleted note | Pass |
| 53 | Settings | reminder 30 vs 365 days, length, theme, auto-lock never | reminders change; invalid values rejected | Pass |
| 54 | Activity | pagination, oldest-first, search, copy and favorite events | pages don't overlap; no secret values logged | Pass |
| 55 | Lock clears the page | lock from the dashboard | vault table, generator output and dialogs emptied | Pass |

## 14. Conclusion

WordHoard turns a plaintext, single-table prototype into a working local password manager
built on a normalized PostgreSQL schema. Every screen is backed by real SQL: CRUD inside transactions,
filtering with ILIKE, and analytics built from COUNT, SUM, AVG, MIN, MAX, GROUP BY, HAVING, joins,
subqueries, CASE, window functions and a view. Triggers keep a tamper-free audit trail,
a stored function computes the security score, and tags show a properly resolved many-to-many relationship.
Version 3 adds an in-database security audit, soft delete with a Trash, encrypted secure notes, CSV import with validation,
encrypted backups, and a SQL Lab whose custom queries run under a restricted, read-only PostgreSQL role. Secrets never reach the database in readable form, and the analytics
work without decrypting anything, because password metrics are stored separately and a keyed
fingerprint makes reuse detection possible in SQL.

## 15. Future enhancements

* Scheduled automatic encrypted backups (the export format already exists)
* Breach check using the k-anonymity range API (opt-in, since it needs the network)
* TOTP (2FA code) storage and a TOTP generator
* Multiple vault users with per-user categories (the schema already scopes every credential by `user_id`)
* Browser extension for autofill; HTTPS with a local certificate
* Materialized views (refreshed by a trigger) and table partitioning of `audit_log` for very large vaults
* Row-Level Security policies in PostgreSQL as a second layer of per-user isolation
