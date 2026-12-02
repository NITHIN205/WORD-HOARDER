-- =====================================================================
-- WordHoard — demonstration SQL queries (generated from queries.py)
-- Run in psql:   psql -d wordhoard -v user_id=1 -f database/queries.sql
-- The application runs exactly these statements with parameterized values.
-- =====================================================================
\set month '''2026-12'''
\set start_month '''2025-12'''
\set end_month '''2026-12'''
\set min_count 2
\set threshold 60
\set pattern '''mail'''
\set tag_list '''2fa,personal'''
\set stale_days 180


-- ---------------------------------------------------------------- CORE 10
\echo '>> Query 1 — Total number of saved passwords'
SELECT COUNT(*) AS total_passwords
FROM active_credentials
WHERE user_id = :user_id;

\echo '>> Query 2 — Password count by category'
SELECT cat.category_name, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
ORDER BY passwords DESC, cat.category_name;

\echo '>> Query 3 — Average password strength by category'
SELECT cat.category_name, ROUND(AVG(m.strength_score), 1) AS avg_strength, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
ORDER BY avg_strength DESC;

\echo '>> Query 4 — Strongest and weakest password strength'
SELECT MAX(m.strength_score) AS strongest, MIN(m.strength_score) AS weakest,
       MAX(m.password_length) AS longest, MIN(m.password_length) AS shortest
FROM active_credentials c
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id;

\echo '>> Query 5 — Number of weak passwords'
SELECT COUNT(*) AS weak_passwords
FROM active_credentials c
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id
  AND m.strength_score < 40;

\echo '>> Query 6 — Number of favorite passwords'
SELECT COUNT(*) AS favorite_passwords
FROM active_credentials
WHERE user_id = :user_id
  AND is_favorite = TRUE;

\echo '>> Query 7 — Number of reused passwords'
SELECT COUNT(*) AS reused_password_groups, COALESCE(SUM(accounts), 0) AS accounts_affected
FROM (
    SELECT m.password_fingerprint, COUNT(*) AS accounts
    FROM active_credentials c
    INNER JOIN password_metrics m ON m.credential_id = c.credential_id
    WHERE c.user_id = :user_id
    GROUP BY m.password_fingerprint
    HAVING COUNT(*) > 1
) AS shared;

\echo '>> Query 8 — Monthly password additions'
SELECT to_char(date_trunc('month', created_at), 'YYYY-MM') AS month, COUNT(*) AS added
FROM active_credentials
WHERE user_id = :user_id
GROUP BY date_trunc('month', created_at)
ORDER BY date_trunc('month', created_at);

\echo '>> Query 9 — Categories containing more than N passwords'
SELECT cat.category_name, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
HAVING COUNT(*) > :min_count
ORDER BY passwords DESC;

\echo '>> Query 10 — Passwords requiring updates'
SELECT website_name,
       last_password_change::date                              AS last_changed,
       EXTRACT(DAY FROM now() - last_password_change)::INTEGER AS days_since_change
FROM active_credentials
WHERE user_id = :user_id
  AND last_password_change < now() - :stale_days * INTERVAL '1 day'
ORDER BY last_password_change;


-- ---------------------------------------------------------------- COUNT
\echo '>> Total saved credentials'
SELECT COUNT(*) AS total_credentials
FROM active_credentials
WHERE user_id = :user_id;

\echo '>> Credentials in each category'
SELECT cat.category_name, COUNT(c.credential_id) AS credentials
FROM categories cat
LEFT JOIN active_credentials c
       ON c.category_id = cat.category_id AND c.user_id = :user_id
GROUP BY cat.category_name
ORDER BY credentials DESC, cat.category_name;

\echo '>> Favorite credentials'
SELECT COUNT(*) AS favorite_credentials
FROM active_credentials
WHERE user_id = :user_id AND is_favorite = TRUE;

\echo '>> Credentials added in a given month'
SELECT :month AS month, COUNT(*) AS credentials_added
FROM active_credentials
WHERE user_id = :user_id
  AND date_trunc('month', created_at) = to_date(:month, 'YYYY-MM');

\echo '>> Credentials with weak passwords'
SELECT COUNT(*) AS weak_passwords
FROM v_credential_overview
WHERE user_id = :user_id AND strength_label = 'Weak';


-- ---------------------------------------------------------------- SUM
\echo '>> Total credentials across categories (SUM of per-category counts)'
SELECT SUM(per_category.cnt) AS total_across_categories,
       COUNT(*)              AS categories_used
FROM (
    SELECT category_id, COUNT(*) AS cnt
    FROM active_credentials
    WHERE user_id = :user_id
    GROUP BY category_id
) AS per_category;

\echo '>> Total credentials added in a period (SUM of monthly counts)'
SELECT COALESCE(SUM(monthly.cnt), 0) AS credentials_in_period,
       COUNT(*)                    AS active_months
FROM (
    SELECT date_trunc('month', created_at) AS month, COUNT(*) AS cnt
    FROM active_credentials
    WHERE user_id = :user_id
      AND created_at >= to_date(:start_month, 'YYYY-MM')
      AND created_at <  to_date(:end_month, 'YYYY-MM') + INTERVAL '1 month'
    GROUP BY date_trunc('month', created_at)
) AS monthly;

\echo '>> Security issues detected across the vault'
SELECT
  COALESCE(SUM(CASE WHEN v.strength_label = 'Weak' THEN 1 ELSE 0 END), 0)        AS weak,
  COALESCE(SUM(CASE WHEN v.password_length < 8 THEN 1 ELSE 0 END), 0)            AS too_short,
  COALESCE(SUM(CASE WHEN v.password_fingerprint IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = :user_id
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END), 0) AS reused,
  COALESCE(SUM(CASE WHEN v.last_password_change < now() - :stale_days * INTERVAL '1 day' THEN 1 ELSE 0 END), 0) AS needs_update,
  COALESCE(SUM(
      (CASE WHEN v.strength_label = 'Weak' THEN 1 ELSE 0 END)
    + (CASE WHEN v.password_length < 8 THEN 1 ELSE 0 END)
    + (CASE WHEN v.password_fingerprint IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = :user_id
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END)
    + (CASE WHEN v.last_password_change < now() - :stale_days * INTERVAL '1 day' THEN 1 ELSE 0 END)
  ), 0) AS total_issues
FROM v_credential_overview v
WHERE v.user_id = :user_id;


-- ---------------------------------------------------------------- AVG
\echo '>> Average password length'
SELECT ROUND(AVG(m.password_length), 2) AS avg_password_length
FROM password_metrics m
JOIN active_credentials c ON c.credential_id = m.credential_id
WHERE c.user_id = :user_id;

\echo '>> Average number of credentials per category'
SELECT ROUND(AVG(per_category.cnt), 2) AS avg_credentials_per_category
FROM (
    SELECT cat.category_id, COUNT(c.credential_id) AS cnt
    FROM categories cat
    LEFT JOIN active_credentials c
           ON c.category_id = cat.category_id AND c.user_id = :user_id
    GROUP BY cat.category_id
) AS per_category;

\echo '>> Average password security score'
SELECT ROUND(AVG(strength_score), 1) AS avg_security_score
FROM v_credential_overview
WHERE user_id = :user_id;

\echo '>> Vault security score'
WITH stats AS (
    SELECT COUNT(*)                                       AS total,
           AVG(strength_score)                            AS avg_score,
           SUM(CASE WHEN password_fingerprint IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = :user_id
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
) THEN 1 ELSE 0 END) AS reused,
           SUM(CASE WHEN last_password_change < now() - :stale_days * INTERVAL '1 day' THEN 1 ELSE 0 END) AS stale
    FROM v_credential_overview
    WHERE user_id = :user_id
)
SELECT CASE WHEN total = 0 THEN NULL
            ELSE GREATEST(0, LEAST(100, ROUND(
                   avg_score - 20.0 * reused / total - 10.0 * stale / total)))
       END AS vault_security_score,
       total, ROUND(avg_score, 1) AS avg_score, reused, stale
FROM stats;


-- ---------------------------------------------------------------- MIN
\echo '>> Shortest password, oldest credential, lowest score'
SELECT MIN(password_length) AS shortest_password_length,
       MIN(created_at)      AS oldest_credential_created,
       MIN(strength_score)  AS lowest_security_score
FROM v_credential_overview
WHERE user_id = :user_id;


-- ---------------------------------------------------------------- MAX
\echo '>> Longest password, newest credential, highest score'
SELECT MAX(password_length) AS longest_password_length,
       MAX(created_at)      AS most_recent_credential_created,
       MAX(strength_score)  AS highest_security_score
FROM v_credential_overview
WHERE user_id = :user_id;

\echo '>> Most recently added credential (MAX in a subquery)'
SELECT credential_id, website_name, category_name, created_at
FROM v_credential_overview
WHERE user_id = :user_id
  AND created_at = (SELECT MAX(created_at)
                    FROM active_credentials
                    WHERE user_id = :user_id);


-- ---------------------------------------------------------------- GROUP BY
\echo '>> Credentials grouped by category'
SELECT cat.category_name,
       COUNT(*)                         AS credentials,
       ROUND(AVG(m.strength_score), 1)  AS avg_score,
       SUM(CASE WHEN c.is_favorite THEN 1 ELSE 0 END) AS favorites
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
ORDER BY credentials DESC;

\echo '>> Credentials grouped by month'
SELECT to_char(date_trunc('month', created_at), 'YYYY-MM') AS month,
       COUNT(*) AS credentials_added
FROM active_credentials
WHERE user_id = :user_id
GROUP BY date_trunc('month', created_at)
ORDER BY date_trunc('month', created_at);

\echo '>> Credentials grouped by website'
SELECT MIN(website_name) AS website,
       COUNT(*)          AS credentials,
       MAX(updated_at)   AS last_updated
FROM active_credentials
WHERE user_id = :user_id
GROUP BY lower(website_name)
ORDER BY credentials DESC, website
LIMIT 15;

\echo '>> Password strength distribution'
SELECT strength_label, COUNT(*) AS credentials,
       MIN(strength_score) AS min_score, MAX(strength_score) AS max_score
FROM v_credential_overview
WHERE user_id = :user_id
GROUP BY strength_label
ORDER BY MIN(strength_score);


-- ---------------------------------------------------------------- HAVING
\echo '>> Categories with more than N credentials'
SELECT cat.category_name, COUNT(*) AS credentials
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
HAVING COUNT(*) > :min_count
ORDER BY credentials DESC;

\echo '>> Websites with multiple stored credentials'
SELECT MIN(website_name) AS website, COUNT(*) AS accounts
FROM active_credentials
WHERE user_id = :user_id
GROUP BY lower(website_name)
HAVING COUNT(*) > 1
ORDER BY accounts DESC;

\echo '>> Categories whose average strength is below a threshold'
SELECT cat.category_name,
       ROUND(AVG(m.strength_score), 1) AS avg_score,
       COUNT(*) AS credentials
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
HAVING AVG(m.strength_score) < :threshold
ORDER BY avg_score;

\echo '>> Reused passwords (same keyed fingerprint)'
SELECT string_agg(c.website_name, ', ' ORDER BY c.website_name) AS websites_sharing_a_password,
       COUNT(*) AS accounts
FROM active_credentials c
JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id
GROUP BY m.password_fingerprint
HAVING COUNT(*) > 1
ORDER BY accounts DESC;


-- ---------------------------------------------------------------- JOIN
\echo '>> INNER JOIN active_credentials ⋈ categories'
SELECT c.credential_id, c.website_name, cat.category_name, c.is_favorite, c.created_at
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = :user_id
ORDER BY c.created_at DESC
LIMIT 20;

\echo '>> JOIN users ⋈ credentials'
SELECT u.username, u.created_at AS vault_created,
       COUNT(c.credential_id) AS credentials,
       MIN(c.created_at) AS first_credential,
       MAX(c.updated_at) AS last_activity
FROM users u
LEFT JOIN active_credentials c ON c.user_id = u.user_id
WHERE u.user_id = :user_id
GROUP BY u.user_id, u.username, u.created_at;

\echo '>> credentials ⋈ categories ⋈ password_history'
SELECT c.website_name, cat.category_name,
       COUNT(h.history_id) AS password_changes,
       MAX(h.changed_at)   AS last_password_change
FROM active_credentials c
INNER JOIN categories cat      ON cat.category_id = c.category_id
LEFT  JOIN password_history h  ON h.credential_id = c.credential_id
WHERE c.user_id = :user_id
GROUP BY c.credential_id, c.website_name, cat.category_name
ORDER BY password_changes DESC, c.website_name
LIMIT 20;


-- ---------------------------------------------------------------- SUBQUERY
\echo '>> Credentials in the category with the most credentials'
SELECT c.credential_id, c.website_name, cat.category_name
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = :user_id
  AND c.category_id = (
        SELECT category_id
        FROM active_credentials
        WHERE user_id = :user_id
        GROUP BY category_id
        ORDER BY COUNT(*) DESC, category_id
        LIMIT 1)
ORDER BY c.website_name;

\echo '>> Passwords shorter than the average length'
SELECT v.credential_id, v.website_name, v.password_length
FROM v_credential_overview v
WHERE v.user_id = :user_id
  AND v.password_length < (
        SELECT AVG(m.password_length)
        FROM password_metrics m
        JOIN active_credentials c ON c.credential_id = m.credential_id
        WHERE c.user_id = :user_id)
ORDER BY v.password_length;

\echo '>> Websites with more credentials than the average website'
SELECT MIN(website_name) AS website, COUNT(*) AS credentials
FROM active_credentials
WHERE user_id = :user_id
GROUP BY lower(website_name)
HAVING COUNT(*) > (
    SELECT AVG(per_site.cnt)
    FROM (SELECT COUNT(*) AS cnt
          FROM active_credentials
          WHERE user_id = :user_id
          GROUP BY lower(website_name)) AS per_site)
ORDER BY credentials DESC;


-- ---------------------------------------------------------------- DISTINCT
\echo '>> Number of unique websites'
SELECT COUNT(DISTINCT lower(website_name)) AS unique_websites
FROM active_credentials
WHERE user_id = :user_id;


-- ---------------------------------------------------------------- LIKE / ILIKE
\echo '>> Case-insensitive search on website or category'
SELECT c.credential_id, c.website_name, c.website_url, cat.category_name
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = :user_id
  AND (c.website_name  ILIKE '%' || :pattern || '%'
    OR c.website_url   ILIKE '%' || :pattern || '%'
    OR cat.category_name ILIKE '%' || :pattern || '%')
ORDER BY c.website_name;


-- ---------------------------------------------------------------- CASE
\echo '>> Password age buckets (CASE expression)'
SELECT
  CASE
    WHEN last_password_change >= now() - INTERVAL '90 days'                    THEN '1. Fresh (< 90 days)'
    WHEN last_password_change >= now() - :stale_days * INTERVAL '1 day'      THEN '2. Ageing'
    ELSE '3. Needs update (older than the reminder age)'
  END AS age_bucket,
  COUNT(*) AS credentials
FROM active_credentials
WHERE user_id = :user_id
GROUP BY age_bucket
ORDER BY age_bucket;


-- ---------------------------------------------------------------- WINDOW FUNCTIONS
\echo '>> RANK / DENSE_RANK categories by strength and size'
SELECT cat.category_name,
       COUNT(*)                                            AS credentials,
       ROUND(AVG(m.strength_score), 1)                     AS avg_score,
       RANK()       OVER (ORDER BY AVG(m.strength_score) DESC) AS strength_rank,
       DENSE_RANK() OVER (ORDER BY COUNT(*) DESC)          AS size_rank
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = :user_id
GROUP BY cat.category_name
ORDER BY strength_rank, cat.category_name;

\echo '>> Running total, month-on-month change (LAG) and 3-month moving average'
WITH monthly AS (
    SELECT date_trunc('month', created_at) AS m, COUNT(*) AS added
    FROM active_credentials
    WHERE user_id = :user_id
    GROUP BY date_trunc('month', created_at)
)
SELECT to_char(m, 'YYYY-MM')                                    AS month,
       added,
       SUM(added) OVER (ORDER BY m)                              AS running_total,
       added - LAG(added, 1, 0::BIGINT) OVER (ORDER BY m)        AS change_vs_previous,
       ROUND(AVG(added) OVER (ORDER BY m ROWS BETWEEN 2 PRECEDING AND CURRENT ROW), 2) AS moving_avg_3m
FROM monthly
ORDER BY m;

\echo '>> Newest credential in each category (ROW_NUMBER … PARTITION BY)'
SELECT category_name, website_name, created_at
FROM (
    SELECT v.category_name, v.website_name, v.created_at,
           ROW_NUMBER() OVER (PARTITION BY v.category_name ORDER BY v.created_at DESC) AS rn
    FROM v_credential_overview v
    WHERE v.user_id = :user_id
) ranked
WHERE rn = 1
ORDER BY created_at DESC;

\echo '>> Each password vs its category average (AVG OVER PARTITION)'
SELECT website_name, category_name, strength_score,
       ROUND(AVG(strength_score) OVER (PARTITION BY category_name), 1)                   AS category_avg,
       strength_score - ROUND(AVG(strength_score) OVER (PARTITION BY category_name), 1)  AS difference,
       ROUND(100.0 * COUNT(*) OVER (PARTITION BY category_name) / COUNT(*) OVER (), 1)   AS category_share_pct
FROM v_credential_overview
WHERE user_id = :user_id
ORDER BY difference
LIMIT 15;

\echo '>> Strength quartiles (NTILE) and percentile (PERCENT_RANK)'
SELECT website_name, strength_score,
       NTILE(4) OVER (ORDER BY strength_score)                       AS quartile,
       ROUND((PERCENT_RANK() OVER (ORDER BY strength_score) * 100)::NUMERIC, 1) AS percentile
FROM v_credential_overview
WHERE user_id = :user_id
ORDER BY strength_score, website_name;


-- ---------------------------------------------------------------- M:N (TAGS)
\echo '>> Tag usage — tags ⟕ credential_tags'
SELECT t.tag_name, COUNT(ct.credential_id) AS credentials
FROM tags t
LEFT JOIN credential_tags ct ON ct.tag_id = t.tag_id
WHERE t.user_id = :user_id
GROUP BY t.tag_name
ORDER BY credentials DESC, t.tag_name;

\echo '>> Credentials with their tags (3-table join through the junction table)'
SELECT c.website_name,
       string_agg(t.tag_name, ', ' ORDER BY t.tag_name) AS tags,
       COUNT(t.tag_id)                                  AS tag_count
FROM active_credentials c
INNER JOIN credential_tags ct ON ct.credential_id = c.credential_id
INNER JOIN tags t             ON t.tag_id = ct.tag_id
WHERE c.user_id = :user_id
GROUP BY c.credential_id, c.website_name
ORDER BY tag_count DESC, c.website_name;

\echo '>> Relational division: credentials that have ALL the given tags'
SELECT c.website_name, c.website_url
FROM active_credentials c
INNER JOIN credential_tags ct ON ct.credential_id = c.credential_id
INNER JOIN tags t             ON t.tag_id = ct.tag_id
WHERE c.user_id = :user_id
  AND t.tag_name = ANY (string_to_array(:tag_list, ','))
GROUP BY c.credential_id, c.website_name, c.website_url
HAVING COUNT(DISTINCT t.tag_id) = cardinality(string_to_array(:tag_list, ','))
ORDER BY c.website_name;

\echo '>> Credentials with no tags (NOT EXISTS anti-join)'
SELECT c.credential_id, c.website_name
FROM active_credentials c
WHERE c.user_id = :user_id
  AND NOT EXISTS (SELECT 1 FROM credential_tags ct WHERE ct.credential_id = c.credential_id)
ORDER BY c.website_name;


-- ---------------------------------------------------------------- TRIGGERS & FUNCTIONS
\echo '>> Stored function vault_security_score()'
SELECT vault_security_score(:user_id, :stale_days) AS vault_security_score;

\echo '>> Triggers installed in the database (information_schema)'
SELECT trigger_name, action_timing, event_manipulation, event_object_table, action_statement
FROM information_schema.triggers
WHERE trigger_schema = 'public'
ORDER BY event_object_table, trigger_name, event_manipulation;

\echo '>> Audit log written by the triggers — events per action'
SELECT action, COUNT(*) AS events, MIN(occurred_at) AS first_seen, MAX(occurred_at) AS last_seen
FROM audit_log
WHERE user_id = :user_id
GROUP BY action
ORDER BY events DESC;

\echo '>> Latest audit log entries'
SELECT occurred_at, action, website_name, details
FROM audit_log
WHERE user_id = :user_id
ORDER BY occurred_at DESC, audit_id DESC
LIMIT 15;


-- ---------------------------------------------------------------- SECURITY AUDIT
\echo '>> Open audit findings by severity (JOIN lookup + CASE ordering)'
SELECT t.severity, COUNT(*) AS open_findings,
       SUM(CASE WHEN sa.detected_at > now() - INTERVAL '7 days' THEN 1 ELSE 0 END) AS new_this_week
FROM security_audit sa
INNER JOIN audit_issue_types t   ON t.issue_type = sa.issue_type
INNER JOIN active_credentials c  ON c.credential_id = sa.credential_id
WHERE c.user_id = :user_id AND sa.resolved_at IS NULL
GROUP BY t.severity
ORDER BY CASE t.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END;

\echo '>> Findings per issue type, open vs resolved (SUM of CASE)'
SELECT t.label AS issue,
       SUM(CASE WHEN sa.resolved_at IS NULL THEN 1 ELSE 0 END)            AS open,
       SUM(CASE WHEN sa.resolution = 'fixed' THEN 1 ELSE 0 END)           AS fixed,
       SUM(CASE WHEN sa.resolution = 'dismissed' THEN 1 ELSE 0 END)       AS dismissed
FROM audit_issue_types t
LEFT JOIN security_audit sa      ON sa.issue_type = t.issue_type
LEFT JOIN active_credentials c   ON c.credential_id = sa.credential_id
WHERE c.user_id = :user_id OR sa.audit_id IS NULL
GROUP BY t.label
ORDER BY open DESC, t.label;

\echo '>> Passwords with 2 or more open issues (HAVING)'
SELECT c.website_name, COUNT(*) AS open_issues,
       string_agg(t.label, ', ' ORDER BY t.label) AS issues
FROM security_audit sa
INNER JOIN audit_issue_types t  ON t.issue_type = sa.issue_type
INNER JOIN active_credentials c ON c.credential_id = sa.credential_id
WHERE c.user_id = :user_id AND sa.resolved_at IS NULL
GROUP BY c.credential_id, c.website_name
HAVING COUNT(*) >= 2
ORDER BY open_issues DESC, c.website_name;

\echo '>> Percentage of passwords meeting all requirements'
SELECT COUNT(*) AS passwords,
       SUM(ok) AS meeting_requirements,
       ROUND(100.0 * AVG(ok), 1) AS pct_meeting_requirements
FROM (
    SELECT CASE WHEN v.strength_score >= 70
                 AND v.password_length >= 12
                 AND v.last_password_change >= now() - :stale_days * INTERVAL '1 day'
                 AND v.password_fingerprint NOT IN (
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = :user_id
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
)
                THEN 1 ELSE 0 END AS ok
    FROM v_credential_overview v
    WHERE v.user_id = :user_id
) AS checks;

\echo '>> Security score history (MIN / MAX / AVG per day)'
SELECT recorded_at::date AS day,
       MIN(security_score) AS lowest, MAX(security_score) AS highest,
       ROUND(AVG(security_score), 1) AS average, COUNT(*) AS changes
FROM security_score_history
WHERE user_id = :user_id
GROUP BY recorded_at::date
ORDER BY day;

\echo '>> Secure notes per category (titles only — content stays encrypted)'
SELECT nc.category_name, COUNT(n.note_id) AS notes, MAX(n.updated_at) AS last_updated
FROM note_categories nc
LEFT JOIN secure_notes n ON n.category_id = nc.note_category_id
                        AND n.user_id = :user_id AND n.deleted_at IS NULL
GROUP BY nc.category_name
ORDER BY notes DESC, nc.category_name;


-- ---------------------------------------------------------------- DML used by the API (shown for reference)
-- INSERT  INSERT INTO credentials (user_id, category_id, website_name, website_url, username_encrypted, password_encrypted, notes_encrypted, is_favorite)
--         VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING credential_id;
-- UPDATE  UPDATE credentials SET password_encrypted = %s, updated_at = now() WHERE credential_id = %s AND user_id = %s;
--         (in the same transaction) INSERT INTO password_history (credential_id, previous_password_encrypted) VALUES (%s, %s);
-- UPSERT  INSERT INTO password_metrics (...) VALUES (...) ON CONFLICT (credential_id) DO UPDATE SET ...;
-- DELETE  DELETE FROM credentials WHERE credential_id = %s AND user_id = %s;   -- history + metrics removed by ON DELETE CASCADE
