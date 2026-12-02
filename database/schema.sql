-- =====================================================================
-- WordHoard — Local Password Manager
-- PostgreSQL schema (normalized to 3NF)
--
-- This file is idempotent: it is executed every time the backend starts
-- (see postgreyer.init_db) and only creates objects that do not exist.
-- It never drops tables or deletes data.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. USERS — one row per vault owner
--    master_password_hash : Argon2id hash (PHC-style string), never plaintext
--    kdf_salt             : random salt used to derive the key-encryption key
--    wrapped_vault_key    : random 256-bit vault key, encrypted (AES-256-GCM)
--                           with the key derived from the master password
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id               SERIAL       PRIMARY KEY,
    username              VARCHAR(50)  NOT NULL UNIQUE
                          CHECK (username ~ '^[A-Za-z0-9_.-]{3,50}$'),
    master_password_hash  TEXT         NOT NULL
                          CHECK (master_password_hash LIKE '$argon2id$%'),
    kdf_salt              BYTEA        NOT NULL CHECK (octet_length(kdf_salt) = 16),
    wrapped_vault_key     BYTEA        NOT NULL CHECK (octet_length(wrapped_vault_key) > 28),
    auto_lock_minutes     SMALLINT     NOT NULL DEFAULT 10
                          CONSTRAINT users_auto_lock_minutes_check
                          CHECK (auto_lock_minutes BETWEEN 0 AND 240),   -- 0 = never
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    password_changed_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- 2. CATEGORIES — lookup table shared by all users
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS categories (
    category_id    SERIAL       PRIMARY KEY,
    category_name  VARCHAR(40)  NOT NULL UNIQUE
                   CHECK (length(btrim(category_name)) > 0),
    description    VARCHAR(200)
);

-- ---------------------------------------------------------------------
-- 3. CREDENTIALS — one row per saved login
--    username / password / notes are AES-256-GCM ciphertexts (BYTEA)
-- ---------------------------------------------------------------------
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
    username_encrypted  BYTEA,                    -- NULL = account has no username
    username_fingerprint CHAR(64)      CHECK (username_fingerprint ~ '^[0-9a-f]{64}$'),
    password_encrypted  BYTEA          NOT NULL,
    notes_encrypted     BYTEA,
    is_favorite         BOOLEAN        NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ    NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ    NOT NULL DEFAULT now(),
    last_password_change TIMESTAMPTZ   NOT NULL DEFAULT now(),
    deleted_at          TIMESTAMPTZ,              -- soft delete: NOT NULL = in Trash
    CONSTRAINT chk_credentials_dates CHECK (updated_at >= created_at)
);

-- ---------------------------------------------------------------------
-- 4. PASSWORD_HISTORY — previous passwords of a credential (encrypted)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_history (
    history_id                   SERIAL       PRIMARY KEY,
    credential_id                INTEGER      NOT NULL
                                 REFERENCES credentials(credential_id) ON DELETE CASCADE,
    previous_password_encrypted  BYTEA        NOT NULL,
    changed_at                   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- 5. PASSWORD_METRICS — analytics data, 1:1 with credentials.
--    Contains NO plaintext: only length, a 0-100 strength score and a
--    keyed HMAC-SHA256 fingerprint (used to detect reuse with GROUP BY).
--    The strength label (Weak/Moderate/Strong) is NOT stored: it is
--    derived from strength_score with a CASE expression, which avoids a
--    transitive dependency (credential_id -> score -> label) and keeps 3NF.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_metrics (
    credential_id         INTEGER      PRIMARY KEY
                          REFERENCES credentials(credential_id) ON DELETE CASCADE,
    password_length       SMALLINT     NOT NULL CHECK (password_length BETWEEN 1 AND 512),
    strength_score        SMALLINT     NOT NULL CHECK (strength_score BETWEEN 0 AND 100),
    password_fingerprint  CHAR(64)     NOT NULL CHECK (password_fingerprint ~ '^[0-9a-f]{64}$'),
    analyzed_at           TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- 6. TAGS — user-defined labels (e.g. "2fa", "shared", "work-laptop")
-- 7. CREDENTIAL_TAGS — junction table resolving the M:N relationship
--    credentials <-> tags. Composite primary key = no duplicate links.
-- ---------------------------------------------------------------------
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

-- ---------------------------------------------------------------------
-- 8. AUDIT_LOG — filled automatically by triggers (credential changes,
--    master-password change) and by the API (unlock / lock events).
--    credential_id has NO foreign key on purpose: the log must keep the
--    record of a credential after that credential is deleted.
--    Never contains secrets — only names of the fields that changed.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id       BIGSERIAL    PRIMARY KEY,
    user_id        INTEGER      NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    credential_id  INTEGER,
    action         VARCHAR(30)  NOT NULL CONSTRAINT audit_log_action_check CHECK (action IN (
                       'CREATE', 'UPDATE', 'DELETE', 'PASSWORD_CHANGE', 'MASTER_PASSWORD_CHANGE',
                       'UNLOCK', 'UNLOCK_FAILED', 'LOCK', 'COPY_USERNAME', 'COPY_PASSWORD',
                       'FAVORITE_ADD', 'FAVORITE_REMOVE', 'TRASH', 'RESTORE', 'HISTORY_RESTORE',
                       'NOTE_CREATE', 'NOTE_UPDATE', 'NOTE_TRASH', 'NOTE_RESTORE', 'NOTE_DELETE',
                       'IMPORT', 'EXPORT', 'SETTINGS_CHANGE', 'AUDIT_RESOLVE')),
    website_name   VARCHAR(100),
    details        VARCHAR(300),
    occurred_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Indexes
-- ---------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_credentials_user          ON credentials (user_id);
CREATE INDEX IF NOT EXISTS idx_credentials_category      ON credentials (category_id);
CREATE INDEX IF NOT EXISTS idx_credentials_user_created  ON credentials (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_credentials_user_website  ON credentials (user_id, lower(website_name));
CREATE INDEX IF NOT EXISTS idx_history_credential        ON password_history (credential_id, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_metrics_fingerprint       ON password_metrics (password_fingerprint);
CREATE INDEX IF NOT EXISTS idx_metrics_score             ON password_metrics (strength_score);
CREATE INDEX IF NOT EXISTS idx_credential_tags_tag       ON credential_tags (tag_id);
CREATE INDEX IF NOT EXISTS idx_audit_user_time           ON audit_log (user_id, occurred_at DESC);

-- ---------------------------------------------------------------------
-- Default categories (ON CONFLICT avoids duplicates on every restart)
-- ---------------------------------------------------------------------
INSERT INTO categories (category_name, description) VALUES
    ('Social',        'Social networks and messaging'),
    ('Email',         'Email providers'),
    ('Finance',       'Banking, payments and investments'),
    ('Shopping',      'Online stores and marketplaces'),
    ('Work',          'Work and productivity tools'),
    ('Development',   'Developer tools, cloud and code hosting'),
    ('Entertainment', 'Streaming, games and media'),
    ('Education',     'College portals and learning platforms'),
    ('Other',         'Anything else')
ON CONFLICT (category_name) DO NOTHING;

-- =====================================================================
-- Trigger function: write an audit_log row for every credential change.
-- Only field NAMES are logged, never values (values are ciphertexts).
-- =====================================================================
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

-- =====================================================================
-- VERSION 3 — upgrade an existing database in place (idempotent).
-- Fresh installs already have these columns from the CREATE TABLEs above.
-- =====================================================================
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS last_password_change TIMESTAMPTZ;
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS username_fingerprint CHAR(64);
ALTER TABLE credentials ALTER COLUMN username_encrypted DROP NOT NULL;
UPDATE credentials c
   SET last_password_change = COALESCE((SELECT MAX(h.changed_at) FROM password_history h
                                         WHERE h.credential_id = c.credential_id), c.updated_at)
 WHERE c.last_password_change IS NULL;
ALTER TABLE credentials ALTER COLUMN last_password_change SET DEFAULT now();
ALTER TABLE credentials ALTER COLUMN last_password_change SET NOT NULL;

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_auto_lock_minutes_check;
ALTER TABLE users ADD  CONSTRAINT users_auto_lock_minutes_check CHECK (auto_lock_minutes BETWEEN 0 AND 240);
ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS audit_log_action_check;
ALTER TABLE audit_log ADD  CONSTRAINT audit_log_action_check CHECK (action IN (
                       'CREATE', 'UPDATE', 'DELETE', 'PASSWORD_CHANGE', 'MASTER_PASSWORD_CHANGE',
                       'UNLOCK', 'UNLOCK_FAILED', 'LOCK', 'COPY_USERNAME', 'COPY_PASSWORD',
                       'FAVORITE_ADD', 'FAVORITE_REMOVE', 'TRASH', 'RESTORE', 'HISTORY_RESTORE',
                       'NOTE_CREATE', 'NOTE_UPDATE', 'NOTE_TRASH', 'NOTE_RESTORE', 'NOTE_DELETE',
                       'IMPORT', 'EXPORT', 'SETTINGS_CHANGE', 'AUDIT_RESOLVE'));

CREATE INDEX IF NOT EXISTS idx_credentials_active      ON credentials (user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_credentials_account     ON credentials (user_id, lower(website_name), username_fingerprint);
CREATE INDEX IF NOT EXISTS idx_credentials_pw_change   ON credentials (user_id, last_password_change);

-- ---------------------------------------------------------------------
-- 9. NOTE_CATEGORIES + 10. SECURE_NOTES — encrypted free-text secrets
--    (recovery codes, Wi-Fi keys, security answers ...). The title stays
--    readable so it can be searched with SQL; the content is AES-256-GCM.
-- ---------------------------------------------------------------------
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

-- ---------------------------------------------------------------------
-- 11. AUDIT_ISSUE_TYPES (lookup) + 12. SECURITY_AUDIT
--    Severity and advice depend only on the issue type, so they live in the
--    lookup table (storing them per finding would be a transitive
--    dependency: audit_id -> issue_type -> severity).
-- ---------------------------------------------------------------------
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

-- ---------------------------------------------------------------------
-- 13. SECURITY_SCORE_HISTORY — one row each time the vault score changes
-- 14. SETTINGS — per-user preferences as name/value rows
-- ---------------------------------------------------------------------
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

-- ---------------------------------------------------------------------
-- Views. active_credentials hides rows that are in the Trash; every
-- read query in the app uses it, writes go to the credentials table.
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW active_credentials AS
SELECT * FROM credentials WHERE deleted_at IS NULL;

-- ---------------------------------------------------------------------
-- View: one row per credential with its category and derived strength
-- label (INNER JOIN + CASE). Used by many analytics queries.
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW v_credential_overview AS
SELECT  c.credential_id,
        c.user_id,
        c.website_name,
        c.website_url,
        c.is_favorite,
        c.created_at,
        c.updated_at,
        cat.category_id,
        cat.category_name,
        m.password_length,
        m.strength_score,
        m.password_fingerprint,
        CASE
            WHEN m.strength_score >= 70 THEN 'Strong'
            WHEN m.strength_score >= 40 THEN 'Moderate'
            ELSE 'Weak'
        END AS strength_label,
        c.last_password_change
FROM active_credentials c
INNER JOIN categories       cat ON cat.category_id = c.category_id
INNER JOIN password_metrics m   ON m.credential_id = c.credential_id;


-- =====================================================================
-- Stored function: vault security score, computed entirely in the DB.
--   score = AVG(strength) - 20 * reused/total - 10 * stale/total, 0..100
-- =====================================================================
DROP FUNCTION IF EXISTS vault_security_score(INTEGER);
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

-- =====================================================================
-- Security audit: detection is a set-returning SQL function; the refresh
-- procedure inserts new findings, re-opens findings that came back and
-- auto-resolves ("fixed") findings that are gone. Dismissed findings stay
-- dismissed.
-- =====================================================================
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

-- =====================================================================
-- Trigger: audit trail for secure notes (title only, never content)
-- =====================================================================
CREATE OR REPLACE FUNCTION trg_audit_notes()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO audit_log (user_id, action, website_name, details)
        VALUES (NEW.user_id, 'NOTE_CREATE', NEW.title, 'Secure note created');
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM users WHERE user_id = OLD.user_id) THEN
            INSERT INTO audit_log (user_id, action, website_name, details)
            VALUES (OLD.user_id, 'NOTE_DELETE', OLD.title, 'Secure note permanently deleted');
        END IF;
        RETURN OLD;
    ELSIF OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL THEN
        INSERT INTO audit_log (user_id, action, website_name, details)
        VALUES (NEW.user_id, 'NOTE_TRASH', NEW.title, 'Secure note moved to Trash');
    ELSIF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS NULL THEN
        INSERT INTO audit_log (user_id, action, website_name, details)
        VALUES (NEW.user_id, 'NOTE_RESTORE', NEW.title, 'Secure note restored from Trash');
    ELSIF NEW.title IS DISTINCT FROM OLD.title OR NEW.content_encrypted IS DISTINCT FROM OLD.content_encrypted
          OR NEW.category_id IS DISTINCT FROM OLD.category_id THEN
        INSERT INTO audit_log (user_id, action, website_name, details)
        VALUES (NEW.user_id, 'NOTE_UPDATE', NEW.title, 'Secure note updated');
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER audit_notes
AFTER INSERT OR UPDATE OR DELETE ON secure_notes
FOR EACH ROW EXECUTE FUNCTION trg_audit_notes();

-- =====================================================================
-- SQL Lab sandbox. Custom queries run as the role wordhoard_sqllab, which
-- may read ONLY the views in schema "sqllab". These views contain no
-- encrypted columns, and they only show the current vault owner's rows
-- (set per query with set_config('wordhoard.user_id', ...)).
-- =====================================================================
CREATE SCHEMA IF NOT EXISTS sqllab;

CREATE OR REPLACE VIEW sqllab.credentials AS
SELECT credential_id, category_id, website_name, website_url, is_favorite,
       created_at, updated_at, last_password_change, (username_encrypted IS NOT NULL) AS has_username
FROM credentials
WHERE deleted_at IS NULL AND user_id = NULLIF(current_setting('wordhoard.user_id', true), '')::INTEGER;

CREATE OR REPLACE VIEW sqllab.categories AS
SELECT category_id, category_name, description FROM categories;

CREATE OR REPLACE VIEW sqllab.password_metrics AS
SELECT m.credential_id, m.password_length, m.strength_score, m.password_fingerprint, m.analyzed_at
FROM password_metrics m JOIN sqllab.credentials c ON c.credential_id = m.credential_id;

CREATE OR REPLACE VIEW sqllab.password_history AS
SELECT h.history_id, h.credential_id, h.changed_at
FROM password_history h JOIN sqllab.credentials c ON c.credential_id = h.credential_id;

CREATE OR REPLACE VIEW sqllab.tags AS
SELECT tag_id, tag_name, created_at FROM tags
WHERE user_id = NULLIF(current_setting('wordhoard.user_id', true), '')::INTEGER;

CREATE OR REPLACE VIEW sqllab.credential_tags AS
SELECT ct.credential_id, ct.tag_id, ct.tagged_at
FROM credential_tags ct JOIN sqllab.credentials c ON c.credential_id = ct.credential_id;

CREATE OR REPLACE VIEW sqllab.activity AS
SELECT audit_id AS activity_id, credential_id, action AS activity_type, website_name, details, occurred_at
FROM audit_log WHERE user_id = NULLIF(current_setting('wordhoard.user_id', true), '')::INTEGER;

CREATE OR REPLACE VIEW sqllab.audit_issue_types AS
SELECT issue_type, label, severity, recommended_action FROM audit_issue_types;

CREATE OR REPLACE VIEW sqllab.security_audit AS
SELECT sa.audit_id, sa.credential_id, sa.issue_type, sa.detected_at, sa.resolved_at, sa.resolution
FROM security_audit sa JOIN sqllab.credentials c ON c.credential_id = sa.credential_id;

CREATE OR REPLACE VIEW sqllab.security_score_history AS
SELECT score_id, security_score, recorded_at FROM security_score_history
WHERE user_id = NULLIF(current_setting('wordhoard.user_id', true), '')::INTEGER;

CREATE OR REPLACE VIEW sqllab.note_categories AS
SELECT note_category_id, category_name FROM note_categories;

CREATE OR REPLACE VIEW sqllab.secure_notes AS
SELECT note_id, category_id, title, created_at, updated_at FROM secure_notes
WHERE deleted_at IS NULL AND user_id = NULLIF(current_setting('wordhoard.user_id', true), '')::INTEGER;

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
