"""
queries.py — every analytics / demonstration SQL query used by WordHoard.

All queries:
  * are real PostgreSQL SQL executed through psycopg,
  * use named, parameterized placeholders  %(name)s  for every value,
  * are scoped to the logged-in user with  user_id = %(user_id)s,
  * never select an encrypted column, so no secret ever leaves the database
    through analytics (and nothing here could decrypt it anyway).

The same catalogue powers the dashboard, the analytics page and the
"SQL Lab" page, which shows the SQL text next to its live result.
"""
import datetime as _dt
import re
from decimal import Decimal

STALE_DAYS = 180

# Re-usable fragment: fingerprints that appear more than once (= reused).
_REUSED_FPS = """
    SELECT m2.password_fingerprint
    FROM password_metrics m2
    JOIN active_credentials c2 ON c2.credential_id = m2.credential_id
    WHERE c2.user_id = %(user_id)s
    GROUP BY m2.password_fingerprint
    HAVING COUNT(*) > 1
"""

PARAM_RULES = {
    "month":      (str, r"^\d{4}-(0[1-9]|1[0-2])$", "YYYY-MM"),
    "start_month": (str, r"^\d{4}-(0[1-9]|1[0-2])$", "YYYY-MM"),
    "end_month":  (str, r"^\d{4}-(0[1-9]|1[0-2])$", "YYYY-MM"),
    "min_count":  (int, (0, 10000), "integer 0-10000"),
    "threshold":  (int, (0, 100), "integer 0-100"),
    "pattern":    (str, r"^.{1,60}$", "1-60 characters"),
    "tag_list":   (str, r"^[a-z0-9 _-]{1,30}(,[a-z0-9 _-]{1,30}){0,9}$", "comma-separated tags, e.g. 2fa,personal"),
}


def _this_month():
    return _dt.date.today().strftime("%Y-%m")


def _year_ago():
    d = _dt.date.today().replace(day=1)
    return f"{d.year - 1}-{d.month:02d}"


QUERIES = [
    # ------------------------------------------------------------ CORE 10 (the ten queries required by the brief)
    dict(key="q01_total", group="CORE 10", title="Query 1 — Total number of saved passwords",
         explain="COUNT(*) counts every row that passes the WHERE filter. Rows in the Trash are excluded by the active_credentials view.",
         sql="""SELECT COUNT(*) AS total_passwords
FROM active_credentials
WHERE user_id = %(user_id)s;"""),
    dict(key="q02_by_category", group="CORE 10", title="Query 2 — Password count by category",
         explain="GROUP BY puts the rows of each category together and COUNT() counts each group. INNER JOIN brings in the category name.",
         sql="""SELECT cat.category_name, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY passwords DESC, cat.category_name;"""),
    dict(key="q03_avg_by_category", group="CORE 10", title="Query 3 — Average password strength by category",
         explain="AVG() averages strength_score inside each GROUP BY group; ROUND keeps one decimal.",
         sql="""SELECT cat.category_name, ROUND(AVG(m.strength_score), 1) AS avg_strength, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY avg_strength DESC;"""),
    dict(key="q04_min_max", group="CORE 10", title="Query 4 — Strongest and weakest password strength",
         explain="MAX() and MIN() return the highest and lowest strength_score in one pass over the user's passwords.",
         sql="""SELECT MAX(m.strength_score) AS strongest, MIN(m.strength_score) AS weakest,
       MAX(m.password_length) AS longest, MIN(m.password_length) AS shortest
FROM active_credentials c
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s;"""),
    dict(key="q05_weak", group="CORE 10", title="Query 5 — Number of weak passwords",
         explain="WHERE keeps only scores below 40 (the Weak band); COUNT(*) counts them.",
         sql="""SELECT COUNT(*) AS weak_passwords
FROM active_credentials c
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
  AND m.strength_score < 40;"""),
    dict(key="q06_favorites", group="CORE 10", title="Query 6 — Number of favorite passwords",
         explain="A boolean condition in WHERE filters the favorites before COUNT(*).",
         sql="""SELECT COUNT(*) AS favorite_passwords
FROM active_credentials
WHERE user_id = %(user_id)s
  AND is_favorite = TRUE;"""),
    dict(key="q07_reused", group="CORE 10", title="Query 7 — Number of reused passwords",
         explain="Equal passwords share the same keyed fingerprint. GROUP BY fingerprint + HAVING COUNT(*) > 1 keeps only shared ones; the outer SUM adds up the accounts involved.",
         sql="""SELECT COUNT(*) AS reused_password_groups, COALESCE(SUM(accounts), 0) AS accounts_affected
FROM (
    SELECT m.password_fingerprint, COUNT(*) AS accounts
    FROM active_credentials c
    INNER JOIN password_metrics m ON m.credential_id = c.credential_id
    WHERE c.user_id = %(user_id)s
    GROUP BY m.password_fingerprint
    HAVING COUNT(*) > 1
) AS shared;"""),
    dict(key="q08_monthly", group="CORE 10", title="Query 8 — Monthly password additions",
         explain="date_trunc('month', …) maps every timestamp to the first day of its month, so GROUP BY counts additions per month; to_char formats the label.",
         sql="""SELECT to_char(date_trunc('month', created_at), 'YYYY-MM') AS month, COUNT(*) AS added
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY date_trunc('month', created_at)
ORDER BY date_trunc('month', created_at);"""),
    dict(key="q09_big_categories", group="CORE 10", title="Query 9 — Categories containing more than N passwords",
         explain="HAVING filters groups after aggregation (WHERE cannot use COUNT). Change N above and run again.",
         params={"min_count": lambda: 5},
         sql="""SELECT cat.category_name, COUNT(*) AS passwords
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
HAVING COUNT(*) > %(min_count)s
ORDER BY passwords DESC;"""),
    dict(key="q10_need_update", group="CORE 10", title="Query 10 — Passwords requiring updates",
         explain="Date arithmetic: now() minus the reminder age (Settings, default 180 days). EXTRACT(DAY FROM now() - …) gives the age in days.",
         sql="""SELECT website_name,
       last_password_change::date                              AS last_changed,
       EXTRACT(DAY FROM now() - last_password_change)::INTEGER AS days_since_change
FROM active_credentials
WHERE user_id = %(user_id)s
  AND last_password_change < now() - %(stale_days)s * INTERVAL '1 day'
ORDER BY last_password_change;"""),
    # ------------------------------------------------------------ COUNT
    dict(key="count_total", group="COUNT", title="Total saved credentials",
         sql="""SELECT COUNT(*) AS total_credentials
FROM active_credentials
WHERE user_id = %(user_id)s;"""),
    dict(key="count_per_category", group="COUNT", title="Credentials in each category",
         sql="""SELECT cat.category_name, COUNT(c.credential_id) AS credentials
FROM categories cat
LEFT JOIN active_credentials c
       ON c.category_id = cat.category_id AND c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY credentials DESC, cat.category_name;"""),
    dict(key="count_favorites", group="COUNT", title="Favorite credentials",
         sql="""SELECT COUNT(*) AS favorite_credentials
FROM active_credentials
WHERE user_id = %(user_id)s AND is_favorite = TRUE;"""),
    dict(key="count_in_month", group="COUNT", title="Credentials added in a given month",
         params={"month": _this_month},
         sql="""SELECT %(month)s AS month, COUNT(*) AS credentials_added
FROM active_credentials
WHERE user_id = %(user_id)s
  AND date_trunc('month', created_at) = to_date(%(month)s, 'YYYY-MM');"""),
    dict(key="count_weak", group="COUNT", title="Credentials with weak passwords",
         sql="""SELECT COUNT(*) AS weak_passwords
FROM v_credential_overview
WHERE user_id = %(user_id)s AND strength_label = 'Weak';"""),

    # ------------------------------------------------------------ SUM
    dict(key="sum_across_categories", group="SUM", title="Total credentials across categories (SUM of per-category counts)",
         sql="""SELECT SUM(per_category.cnt) AS total_across_categories,
       COUNT(*)              AS categories_used
FROM (
    SELECT category_id, COUNT(*) AS cnt
    FROM active_credentials
    WHERE user_id = %(user_id)s
    GROUP BY category_id
) AS per_category;"""),
    dict(key="sum_in_period", group="SUM", title="Total credentials added in a period (SUM of monthly counts)",
         params={"start_month": _year_ago, "end_month": _this_month},
         sql="""SELECT COALESCE(SUM(monthly.cnt), 0) AS credentials_in_period,
       COUNT(*)                    AS active_months
FROM (
    SELECT date_trunc('month', created_at) AS month, COUNT(*) AS cnt
    FROM active_credentials
    WHERE user_id = %(user_id)s
      AND created_at >= to_date(%(start_month)s, 'YYYY-MM')
      AND created_at <  to_date(%(end_month)s, 'YYYY-MM') + INTERVAL '1 month'
    GROUP BY date_trunc('month', created_at)
) AS monthly;"""),
    dict(key="sum_security_issues", group="SUM", title="Security issues detected across the vault",
         sql=f"""SELECT
  COALESCE(SUM(CASE WHEN v.strength_label = 'Weak' THEN 1 ELSE 0 END), 0)        AS weak,
  COALESCE(SUM(CASE WHEN v.password_length < 8 THEN 1 ELSE 0 END), 0)            AS too_short,
  COALESCE(SUM(CASE WHEN v.password_fingerprint IN ({_REUSED_FPS}) THEN 1 ELSE 0 END), 0) AS reused,
  COALESCE(SUM(CASE WHEN v.last_password_change < now() - %(stale_days)s * INTERVAL '1 day' THEN 1 ELSE 0 END), 0) AS needs_update,
  COALESCE(SUM(
      (CASE WHEN v.strength_label = 'Weak' THEN 1 ELSE 0 END)
    + (CASE WHEN v.password_length < 8 THEN 1 ELSE 0 END)
    + (CASE WHEN v.password_fingerprint IN ({_REUSED_FPS}) THEN 1 ELSE 0 END)
    + (CASE WHEN v.last_password_change < now() - %(stale_days)s * INTERVAL '1 day' THEN 1 ELSE 0 END)
  ), 0) AS total_issues
FROM v_credential_overview v
WHERE v.user_id = %(user_id)s;"""),

    # ------------------------------------------------------------ AVG
    dict(key="avg_length", group="AVG", title="Average password length",
         sql="""SELECT ROUND(AVG(m.password_length), 2) AS avg_password_length
FROM password_metrics m
JOIN active_credentials c ON c.credential_id = m.credential_id
WHERE c.user_id = %(user_id)s;"""),
    dict(key="avg_per_category", group="AVG", title="Average number of credentials per category",
         sql="""SELECT ROUND(AVG(per_category.cnt), 2) AS avg_credentials_per_category
FROM (
    SELECT cat.category_id, COUNT(c.credential_id) AS cnt
    FROM categories cat
    LEFT JOIN active_credentials c
           ON c.category_id = cat.category_id AND c.user_id = %(user_id)s
    GROUP BY cat.category_id
) AS per_category;"""),
    dict(key="avg_score", group="AVG", title="Average password security score",
         sql="""SELECT ROUND(AVG(strength_score), 1) AS avg_security_score
FROM v_credential_overview
WHERE user_id = %(user_id)s;"""),

    dict(key="vault_security_score", group="AVG", title="Vault security score",
         sql=f"""WITH stats AS (
    SELECT COUNT(*)                                       AS total,
           AVG(strength_score)                            AS avg_score,
           SUM(CASE WHEN password_fingerprint IN ({_REUSED_FPS}) THEN 1 ELSE 0 END) AS reused,
           SUM(CASE WHEN last_password_change < now() - %(stale_days)s * INTERVAL '1 day' THEN 1 ELSE 0 END) AS stale
    FROM v_credential_overview
    WHERE user_id = %(user_id)s
)
SELECT CASE WHEN total = 0 THEN NULL
            ELSE GREATEST(0, LEAST(100, ROUND(
                   avg_score - 20.0 * reused / total - 10.0 * stale / total)))
       END AS vault_security_score,
       total, ROUND(avg_score, 1) AS avg_score, reused, stale
FROM stats;"""),

    # ------------------------------------------------------------ MIN
    dict(key="min_stats", group="MIN", title="Shortest password, oldest credential, lowest score",
         sql="""SELECT MIN(password_length) AS shortest_password_length,
       MIN(created_at)      AS oldest_credential_created,
       MIN(strength_score)  AS lowest_security_score
FROM v_credential_overview
WHERE user_id = %(user_id)s;"""),

    # ------------------------------------------------------------ MAX
    dict(key="max_stats", group="MAX", title="Longest password, newest credential, highest score",
         sql="""SELECT MAX(password_length) AS longest_password_length,
       MAX(created_at)      AS most_recent_credential_created,
       MAX(strength_score)  AS highest_security_score
FROM v_credential_overview
WHERE user_id = %(user_id)s;"""),
    dict(key="most_recent_credential", group="MAX", title="Most recently added credential (MAX in a subquery)",
         sql="""SELECT credential_id, website_name, category_name, created_at
FROM v_credential_overview
WHERE user_id = %(user_id)s
  AND created_at = (SELECT MAX(created_at)
                    FROM active_credentials
                    WHERE user_id = %(user_id)s);"""),

    # ------------------------------------------------------------ GROUP BY
    dict(key="group_by_category", group="GROUP BY", title="Credentials grouped by category",
         sql="""SELECT cat.category_name,
       COUNT(*)                         AS credentials,
       ROUND(AVG(m.strength_score), 1)  AS avg_score,
       SUM(CASE WHEN c.is_favorite THEN 1 ELSE 0 END) AS favorites
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY credentials DESC;"""),
    dict(key="group_by_month", group="GROUP BY", title="Credentials grouped by month",
         sql="""SELECT to_char(date_trunc('month', created_at), 'YYYY-MM') AS month,
       COUNT(*) AS credentials_added
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY date_trunc('month', created_at)
ORDER BY date_trunc('month', created_at);"""),
    dict(key="group_by_website", group="GROUP BY", title="Credentials grouped by website",
         sql="""SELECT MIN(website_name) AS website,
       COUNT(*)          AS credentials,
       MAX(updated_at)   AS last_updated
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY lower(website_name)
ORDER BY credentials DESC, website
LIMIT 15;"""),
    dict(key="strength_distribution", group="GROUP BY", title="Password strength distribution",
         sql="""SELECT strength_label, COUNT(*) AS credentials,
       MIN(strength_score) AS min_score, MAX(strength_score) AS max_score
FROM v_credential_overview
WHERE user_id = %(user_id)s
GROUP BY strength_label
ORDER BY MIN(strength_score);"""),

    # ------------------------------------------------------------ HAVING
    dict(key="having_categories_over", group="HAVING", title="Categories with more than N credentials",
         params={"min_count": lambda: 2},
         sql="""SELECT cat.category_name, COUNT(*) AS credentials
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
HAVING COUNT(*) > %(min_count)s
ORDER BY credentials DESC;"""),
    dict(key="having_multi_websites", group="HAVING", title="Websites with multiple stored credentials",
         sql="""SELECT MIN(website_name) AS website, COUNT(*) AS accounts
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY lower(website_name)
HAVING COUNT(*) > 1
ORDER BY accounts DESC;"""),
    dict(key="having_weak_categories", group="HAVING", title="Categories whose average strength is below a threshold",
         params={"threshold": lambda: 60},
         sql="""SELECT cat.category_name,
       ROUND(AVG(m.strength_score), 1) AS avg_score,
       COUNT(*) AS credentials
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
HAVING AVG(m.strength_score) < %(threshold)s
ORDER BY avg_score;"""),

    dict(key="reused_groups", group="HAVING", title="Reused passwords (same keyed fingerprint)",
         sql="""SELECT string_agg(c.website_name, ', ' ORDER BY c.website_name) AS websites_sharing_a_password,
       COUNT(*) AS accounts
FROM active_credentials c
JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY m.password_fingerprint
HAVING COUNT(*) > 1
ORDER BY accounts DESC;"""),

    # ------------------------------------------------------------ JOIN
    dict(key="join_credentials_categories", group="JOIN", title="INNER JOIN active_credentials ⋈ categories",
         sql="""SELECT c.credential_id, c.website_name, cat.category_name, c.is_favorite, c.created_at
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
ORDER BY c.created_at DESC
LIMIT 20;"""),
    dict(key="join_users_credentials", group="JOIN", title="JOIN users ⋈ credentials",
         sql="""SELECT u.username, u.created_at AS vault_created,
       COUNT(c.credential_id) AS credentials,
       MIN(c.created_at) AS first_credential,
       MAX(c.updated_at) AS last_activity
FROM users u
LEFT JOIN active_credentials c ON c.user_id = u.user_id
WHERE u.user_id = %(user_id)s
GROUP BY u.user_id, u.username, u.created_at;"""),
    dict(key="join_history", group="JOIN", title="credentials ⋈ categories ⋈ password_history",
         sql="""SELECT c.website_name, cat.category_name,
       COUNT(h.history_id) AS password_changes,
       MAX(h.changed_at)   AS last_password_change
FROM active_credentials c
INNER JOIN categories cat      ON cat.category_id = c.category_id
LEFT  JOIN password_history h  ON h.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY c.credential_id, c.website_name, cat.category_name
ORDER BY password_changes DESC, c.website_name
LIMIT 20;"""),

    # ------------------------------------------------------------ SUBQUERIES
    dict(key="sub_top_category", group="SUBQUERY", title="Credentials in the category with the most credentials",
         sql="""SELECT c.credential_id, c.website_name, cat.category_name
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
ORDER BY c.website_name;"""),
    dict(key="sub_shorter_than_avg", group="SUBQUERY", title="Passwords shorter than the average length",
         sql="""SELECT v.credential_id, v.website_name, v.password_length
FROM v_credential_overview v
WHERE v.user_id = %(user_id)s
  AND v.password_length < (
        SELECT AVG(m.password_length)
        FROM password_metrics m
        JOIN active_credentials c ON c.credential_id = m.credential_id
        WHERE c.user_id = %(user_id)s)
ORDER BY v.password_length;"""),
    dict(key="sub_websites_above_avg", group="SUBQUERY", title="Websites with more credentials than the average website",
         sql="""SELECT MIN(website_name) AS website, COUNT(*) AS credentials
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY lower(website_name)
HAVING COUNT(*) > (
    SELECT AVG(per_site.cnt)
    FROM (SELECT COUNT(*) AS cnt
          FROM active_credentials
          WHERE user_id = %(user_id)s
          GROUP BY lower(website_name)) AS per_site)
ORDER BY credentials DESC;"""),

    # ------------------------------------------------------------ OTHER
    dict(key="distinct_websites", group="DISTINCT", title="Number of unique websites",
         sql="""SELECT COUNT(DISTINCT lower(website_name)) AS unique_websites
FROM active_credentials
WHERE user_id = %(user_id)s;"""),
    dict(key="ilike_search", group="LIKE / ILIKE", title="Case-insensitive search on website or category",
         params={"pattern": lambda: "mail"},
         sql="""SELECT c.credential_id, c.website_name, c.website_url, cat.category_name
FROM active_credentials c
INNER JOIN categories cat ON cat.category_id = c.category_id
WHERE c.user_id = %(user_id)s
  AND (c.website_name  ILIKE '%%' || %(pattern)s || '%%'
    OR c.website_url   ILIKE '%%' || %(pattern)s || '%%'
    OR cat.category_name ILIKE '%%' || %(pattern)s || '%%')
ORDER BY c.website_name;"""),
    dict(key="case_password_age", group="CASE", title="Password age buckets (CASE expression)",
         sql=f"""SELECT
  CASE
    WHEN last_password_change >= now() - INTERVAL '90 days'                    THEN '1. Fresh (< 90 days)'
    WHEN last_password_change >= now() - %(stale_days)s * INTERVAL '1 day'      THEN '2. Ageing'
    ELSE '3. Needs update (older than the reminder age)'
  END AS age_bucket,
  COUNT(*) AS credentials
FROM active_credentials
WHERE user_id = %(user_id)s
GROUP BY age_bucket
ORDER BY age_bucket;"""),
    # ------------------------------------------------------------ WINDOW FUNCTIONS
    dict(key="win_rank_categories", group="WINDOW FUNCTIONS", title="RANK / DENSE_RANK categories by strength and size",
         sql="""SELECT cat.category_name,
       COUNT(*)                                            AS credentials,
       ROUND(AVG(m.strength_score), 1)                     AS avg_score,
       RANK()       OVER (ORDER BY AVG(m.strength_score) DESC) AS strength_rank,
       DENSE_RANK() OVER (ORDER BY COUNT(*) DESC)          AS size_rank
FROM active_credentials c
INNER JOIN categories cat     ON cat.category_id = c.category_id
INNER JOIN password_metrics m ON m.credential_id = c.credential_id
WHERE c.user_id = %(user_id)s
GROUP BY cat.category_name
ORDER BY strength_rank, cat.category_name;"""),
    dict(key="win_running_total", group="WINDOW FUNCTIONS", title="Running total, month-on-month change (LAG) and 3-month moving average",
         sql="""WITH monthly AS (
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
ORDER BY m;"""),
    dict(key="win_newest_per_category", group="WINDOW FUNCTIONS", title="Newest credential in each category (ROW_NUMBER … PARTITION BY)",
         sql="""SELECT category_name, website_name, created_at
FROM (
    SELECT v.category_name, v.website_name, v.created_at,
           ROW_NUMBER() OVER (PARTITION BY v.category_name ORDER BY v.created_at DESC) AS rn
    FROM v_credential_overview v
    WHERE v.user_id = %(user_id)s
) ranked
WHERE rn = 1
ORDER BY created_at DESC;"""),
    dict(key="win_score_vs_category", group="WINDOW FUNCTIONS", title="Each password vs its category average (AVG OVER PARTITION)",
         sql="""SELECT website_name, category_name, strength_score,
       ROUND(AVG(strength_score) OVER (PARTITION BY category_name), 1)                   AS category_avg,
       strength_score - ROUND(AVG(strength_score) OVER (PARTITION BY category_name), 1)  AS difference,
       ROUND(100.0 * COUNT(*) OVER (PARTITION BY category_name) / COUNT(*) OVER (), 1)   AS category_share_pct
FROM v_credential_overview
WHERE user_id = %(user_id)s
ORDER BY difference
LIMIT 15;"""),
    dict(key="win_quartiles", group="WINDOW FUNCTIONS", title="Strength quartiles (NTILE) and percentile (PERCENT_RANK)",
         sql="""SELECT website_name, strength_score,
       NTILE(4) OVER (ORDER BY strength_score)                       AS quartile,
       ROUND((PERCENT_RANK() OVER (ORDER BY strength_score) * 100)::NUMERIC, 1) AS percentile
FROM v_credential_overview
WHERE user_id = %(user_id)s
ORDER BY strength_score, website_name;"""),

    # ------------------------------------------------------------ M:N TAGS
    dict(key="mn_tag_usage", group="M:N (TAGS)", title="Tag usage — tags ⟕ credential_tags",
         sql="""SELECT t.tag_name, COUNT(ct.credential_id) AS credentials
FROM tags t
LEFT JOIN credential_tags ct ON ct.tag_id = t.tag_id
WHERE t.user_id = %(user_id)s
GROUP BY t.tag_name
ORDER BY credentials DESC, t.tag_name;"""),
    dict(key="mn_credential_tags", group="M:N (TAGS)", title="Credentials with their tags (3-table join through the junction table)",
         sql="""SELECT c.website_name,
       string_agg(t.tag_name, ', ' ORDER BY t.tag_name) AS tags,
       COUNT(t.tag_id)                                  AS tag_count
FROM active_credentials c
INNER JOIN credential_tags ct ON ct.credential_id = c.credential_id
INNER JOIN tags t             ON t.tag_id = ct.tag_id
WHERE c.user_id = %(user_id)s
GROUP BY c.credential_id, c.website_name
ORDER BY tag_count DESC, c.website_name;"""),
    dict(key="mn_division", group="M:N (TAGS)", title="Relational division: credentials that have ALL the given tags",
         params={"tag_list": lambda: "2fa,personal"},
         sql="""SELECT c.website_name, c.website_url
FROM active_credentials c
INNER JOIN credential_tags ct ON ct.credential_id = c.credential_id
INNER JOIN tags t             ON t.tag_id = ct.tag_id
WHERE c.user_id = %(user_id)s
  AND t.tag_name = ANY (string_to_array(%(tag_list)s, ','))
GROUP BY c.credential_id, c.website_name, c.website_url
HAVING COUNT(DISTINCT t.tag_id) = cardinality(string_to_array(%(tag_list)s, ','))
ORDER BY c.website_name;"""),
    dict(key="mn_untagged", group="M:N (TAGS)", title="Credentials with no tags (NOT EXISTS anti-join)",
         sql="""SELECT c.credential_id, c.website_name
FROM active_credentials c
WHERE c.user_id = %(user_id)s
  AND NOT EXISTS (SELECT 1 FROM credential_tags ct WHERE ct.credential_id = c.credential_id)
ORDER BY c.website_name;"""),

    # ------------------------------------------------------------ TRIGGERS & FUNCTIONS
    dict(key="fn_vault_score", group="TRIGGERS & FUNCTIONS", title="Stored function vault_security_score()",
         sql="""SELECT vault_security_score(%(user_id)s, %(stale_days)s) AS vault_security_score;"""),
    dict(key="trg_catalog", group="TRIGGERS & FUNCTIONS", title="Triggers installed in the database (information_schema)",
         sql="""SELECT trigger_name, action_timing, event_manipulation, event_object_table, action_statement
FROM information_schema.triggers
WHERE trigger_schema = 'public'
ORDER BY event_object_table, trigger_name, event_manipulation;"""),
    dict(key="trg_audit_summary", group="TRIGGERS & FUNCTIONS", title="Audit log written by the triggers — events per action",
         sql="""SELECT action, COUNT(*) AS events, MIN(occurred_at) AS first_seen, MAX(occurred_at) AS last_seen
FROM audit_log
WHERE user_id = %(user_id)s
GROUP BY action
ORDER BY events DESC;"""),
    dict(key="trg_audit_recent", group="TRIGGERS & FUNCTIONS", title="Latest audit log entries",
         sql="""SELECT occurred_at, action, website_name, details
FROM audit_log
WHERE user_id = %(user_id)s
ORDER BY occurred_at DESC, audit_id DESC
LIMIT 15;"""),
    # ------------------------------------------------------------ SECURITY AUDIT & NOTES
    dict(key="audit_by_severity", group="SECURITY AUDIT", title="Open audit findings by severity (JOIN lookup + CASE ordering)",
         sql="""SELECT t.severity, COUNT(*) AS open_findings,
       SUM(CASE WHEN sa.detected_at > now() - INTERVAL '7 days' THEN 1 ELSE 0 END) AS new_this_week
FROM security_audit sa
INNER JOIN audit_issue_types t   ON t.issue_type = sa.issue_type
INNER JOIN active_credentials c  ON c.credential_id = sa.credential_id
WHERE c.user_id = %(user_id)s AND sa.resolved_at IS NULL
GROUP BY t.severity
ORDER BY CASE t.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END;"""),
    dict(key="audit_by_type", group="SECURITY AUDIT", title="Findings per issue type, open vs resolved (SUM of CASE)",
         sql="""SELECT t.label AS issue,
       SUM(CASE WHEN sa.resolved_at IS NULL THEN 1 ELSE 0 END)            AS open,
       SUM(CASE WHEN sa.resolution = 'fixed' THEN 1 ELSE 0 END)           AS fixed,
       SUM(CASE WHEN sa.resolution = 'dismissed' THEN 1 ELSE 0 END)       AS dismissed
FROM audit_issue_types t
LEFT JOIN security_audit sa      ON sa.issue_type = t.issue_type
LEFT JOIN active_credentials c   ON c.credential_id = sa.credential_id
WHERE c.user_id = %(user_id)s OR sa.audit_id IS NULL
GROUP BY t.label
ORDER BY open DESC, t.label;"""),
    dict(key="audit_multi_issue", group="SECURITY AUDIT", title="Passwords with 2 or more open issues (HAVING)",
         sql="""SELECT c.website_name, COUNT(*) AS open_issues,
       string_agg(t.label, ', ' ORDER BY t.label) AS issues
FROM security_audit sa
INNER JOIN audit_issue_types t  ON t.issue_type = sa.issue_type
INNER JOIN active_credentials c ON c.credential_id = sa.credential_id
WHERE c.user_id = %(user_id)s AND sa.resolved_at IS NULL
GROUP BY c.credential_id, c.website_name
HAVING COUNT(*) >= 2
ORDER BY open_issues DESC, c.website_name;"""),
    dict(key="pct_meeting_requirements", group="SECURITY AUDIT", title="Percentage of passwords meeting all requirements",
         explain="A password meets the requirements when it is Strong, at least 12 characters, not reused and changed within the reminder age. AVG over a 0/1 CASE gives the share.",
         sql="""SELECT COUNT(*) AS passwords,
       SUM(ok) AS meeting_requirements,
       ROUND(100.0 * AVG(ok), 1) AS pct_meeting_requirements
FROM (
    SELECT CASE WHEN v.strength_score >= 70
                 AND v.password_length >= 12
                 AND v.last_password_change >= now() - %(stale_days)s * INTERVAL '1 day'
                 AND v.password_fingerprint NOT IN (""" + _REUSED_FPS + """)
                THEN 1 ELSE 0 END AS ok
    FROM v_credential_overview v
    WHERE v.user_id = %(user_id)s
) AS checks;"""),
    dict(key="score_history", group="SECURITY AUDIT", title="Security score history (MIN / MAX / AVG per day)",
         sql="""SELECT recorded_at::date AS day,
       MIN(security_score) AS lowest, MAX(security_score) AS highest,
       ROUND(AVG(security_score), 1) AS average, COUNT(*) AS changes
FROM security_score_history
WHERE user_id = %(user_id)s
GROUP BY recorded_at::date
ORDER BY day;"""),
    dict(key="notes_by_category", group="SECURITY AUDIT", title="Secure notes per category (titles only — content stays encrypted)",
         sql="""SELECT nc.category_name, COUNT(n.note_id) AS notes, MAX(n.updated_at) AS last_updated
FROM note_categories nc
LEFT JOIN secure_notes n ON n.category_id = nc.note_category_id
                        AND n.user_id = %(user_id)s AND n.deleted_at IS NULL
GROUP BY nc.category_name
ORDER BY notes DESC, nc.category_name;"""),
]

QUERY_INDEX = {q["key"]: q for q in QUERIES}


def _validate(name, value):
    typ, rule, hint = PARAM_RULES[name]
    try:
        value = typ(value)
    except (TypeError, ValueError):
        raise ValueError(f"Parameter '{name}' must be {hint}")
    if typ is int:
        lo, hi = rule
        if not lo <= value <= hi:
            raise ValueError(f"Parameter '{name}' must be {hint}")
    elif not re.match(rule, value):
        raise ValueError(f"Parameter '{name}' must be {hint}")
    return value


def _jsonable(v):
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (_dt.datetime, _dt.date)):
        return v.isoformat()
    return v


GROUP_EXPLAIN = {
    "COUNT": "COUNT() returns how many rows match; COUNT(column) skips NULLs.",
    "SUM": "SUM() adds values; here it often adds 0/1 results of CASE expressions or per-group counts from a subquery.",
    "AVG": "AVG() returns the arithmetic mean; ROUND() limits the decimals.",
    "MIN": "MIN() returns the smallest value of the column across the selected rows.",
    "MAX": "MAX() returns the largest value; combined with a subquery it finds the row holding that value.",
    "GROUP BY": "GROUP BY collapses rows with equal values into one row per group so aggregates are computed per group.",
    "HAVING": "HAVING filters groups after aggregation, the way WHERE filters rows before it.",
    "JOIN": "JOIN combines rows of two tables on matching keys; LEFT JOIN keeps rows with no match.",
    "SUBQUERY": "A subquery is a SELECT inside another statement; its result is used as a value, a list or a table.",
    "DISTINCT": "DISTINCT removes duplicate values before counting or returning them.",
    "LIKE / ILIKE": "ILIKE is case-insensitive pattern matching; % matches any sequence of characters.",
    "CASE": "CASE returns a value based on conditions, like if/else inside SQL.",
    "WINDOW FUNCTIONS": "A window function (… OVER (…)) computes a value across related rows without collapsing them, unlike GROUP BY.",
    "M:N (TAGS)": "Many-to-many relationships are stored in a junction table (credential_tags) and queried with two joins.",
    "TRIGGERS & FUNCTIONS": "Triggers run automatically on INSERT/UPDATE/DELETE; stored functions run SQL inside the database.",
    "SECURITY AUDIT": "Findings are detected by the stored functions detect_security_issues() and refresh_security_audit().",
}


def run(conn, key: str, user_id: int, params: dict | None = None, stale_days: int = STALE_DAYS) -> dict:
    q = QUERY_INDEX[key]
    values = {"user_id": user_id, "stale_days": int(stale_days)}
    for name, default in q.get("params", {}).items():
        raw = (params or {}).get(name)
        values[name] = _validate(name, raw if raw not in (None, "") else default())
    cur = conn.execute(q["sql"], values)
    cols = [d.name for d in cur.description]
    rows = [[_jsonable(v) for v in r] for r in cur.fetchall()]
    return {
        "key": key, "group": q["group"], "title": q["title"],
        "explain": q.get("explain") or GROUP_EXPLAIN.get(q["group"], ""),
        "sql": q["sql"], "params": {k: v for k, v in values.items() if k not in ("user_id", "stale_days")},
        "columns": cols, "rows": rows,
    }


def scalar_row(conn, key: str, user_id: int, params: dict | None = None, stale_days: int = STALE_DAYS) -> dict:
    """Run a query and return its first row as a dict."""
    res = run(conn, key, user_id, params, stale_days)
    if not res["rows"]:
        return {}
    return dict(zip(res["columns"], res["rows"][0]))


def as_dicts(conn, key: str, user_id: int, params: dict | None = None, stale_days: int = STALE_DAYS) -> list[dict]:
    res = run(conn, key, user_id, params, stale_days)
    return [dict(zip(res["columns"], r)) for r in res["rows"]]
