"""
Tests for the version 3 features (run with the server running):

    python tests/v3_test.py            # asks for username + master password
    WH_USER=... WH_PASS='...' python tests/v3_test.py

Covers: duplicate detection, optional username, Trash (soft delete, restore,
permanent delete), password history restore, secure notes (encrypted at rest),
security audit (findings, resolve, reopen, reminders), settings, favorites,
copy events, activity search + pagination, score history, CSV import
(preview, validation, commit), encrypted export + backup restore, and the
SQL Lab custom editor (allowed queries, rejected queries, role sandbox).
Everything created is tagged "[v3test]" and permanently deleted at the end.
"""
import getpass
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from api_test import PASS, USER, call, check, client, results  # noqa: E402
import postgreyer  # noqa: E402

T = "[v3test]"


def main():
    user, pw = USER, PASS
    if not os.getenv("WH_PASS"):
        user = input("WordHoard username: ").strip() or USER
        pw = getpass.getpass("Master password (hidden): ")
    a = client()
    code, body = call(a, "POST", "/api/auth/unlock", {"username": user, "master_password": pw})
    if code != 200:
        sys.exit(f"Unlock failed ({code}): {body}")
    code, cats = call(a, "GET", "/api/categories")
    cat = {c["category_name"]: c["category_id"] for c in cats}
    made, notes = [], []

    def add(**kw):
        base = {"website_name": f"{T} Site", "password": "Xk9#vB2$qL7!mN4@", "category_id": cat["Other"]}
        base.update(kw)
        code, body = call(a, "POST", "/api/credentials", base)
        if code == 201:
            made.append(body["credential_id"])
        return code, body

    # ---------------------------------------------------------------- duplicates + optional username
    code, c1 = add(website_name=f"{T} Mail", username="Dup.User@Example.com")
    check("Add credential", code == 201, c1)
    code, d = add(website_name=f"{T} MAIL", username="  dup.user@example.com ")
    check("Duplicate website + username detected (409, case/space-insensitive)",
          code == 409 and isinstance(d, dict) and d["detail"]["code"] == "duplicate", (code, d))
    code, d2 = add(website_name=f"{T} Mail", username="dup.user@example.com", allow_duplicate=True)
    check("Duplicate can be saved after confirmation (allow_duplicate)", code == 201, code)
    code, nouser = add(website_name=f"{T} No user", website_url=None, password="abc")
    check("Username is optional", code == 201 and nouser["username"] == "", nouser)

    # ---------------------------------------------------------------- security audit
    code, au = call(a, "GET", "/api/audit?status=open")
    mine = [f for f in au["findings"] if f["website_name"].startswith(T)]
    kinds = {f["issue_type"] for f in mine}
    check("Audit finds duplicate, missing username, missing URL, low score, short",
          {"duplicate", "missing_username", "missing_url", "low_score", "short"} <= kinds, kinds)
    check("Every finding has severity, date and recommended action",
          all(f["severity"] in ("Critical", "High", "Medium", "Low") and f["detected_at"] and f["recommended_action"]
              for f in mine))
    code, filt = call(a, "GET", "/api/audit?severity=Low")
    check("Audit filter by severity", code == 200 and all(f["severity"] == "Low" for f in filt["findings"]))
    code, srt = call(a, "GET", "/api/audit?sort=website&order=asc")
    names = [f["website_name"].lower() for f in srt["findings"]]
    check("Audit sort by website", names == sorted(names))
    fid = next(f["audit_id"] for f in mine if f["issue_type"] == "missing_url")
    code, _ = call(a, "POST", f"/api/audit/{fid}/resolve")
    code2, au2 = call(a, "GET", "/api/audit?status=resolved")
    check("Mark finding resolved (stays dismissed after re-audit)",
          code == 200 and any(f["audit_id"] == fid and f["resolution"] == "dismissed" for f in au2["findings"]))
    code, _ = call(a, "POST", f"/api/audit/{fid}/reopen")
    code2, au3 = call(a, "GET", "/api/audit?status=open")
    check("Re-open finding", code == 200 and any(f["audit_id"] == fid for f in au3["findings"]))
    code, upd = call(a, "PUT", f"/api/credentials/{nouser['credential_id']}",
                     {"website_url": "https://nouser.example", "username": "someone", "password": "Fresh!Pass-For-Test-2027#"})
    code2, au4 = call(a, "GET", "/api/audit?status=resolved")
    fixed = {f["issue_type"] for f in au4["findings"] if f["credential_id"] == nouser["credential_id"] and f["resolution"] == "fixed"}
    check("Fixing the problem auto-resolves the findings (fixed)", {"missing_username", "low_score", "short"} <= fixed, fixed)

    # ---------------------------------------------------------------- password history restore
    hid_cred = c1["credential_id"]
    call(a, "PUT", f"/api/credentials/{hid_cred}", {"password": "Second-Password-Value-77!"})
    code, hist = call(a, "GET", f"/api/credentials/{hid_cred}/history")
    old = next(h for h in hist if h["previous_password"] == "Xk9#vB2$qL7!mN4@")
    code, r = call(a, "POST", f"/api/credentials/{hid_cred}/history/{old['history_id']}/restore")
    code2, d = call(a, "GET", f"/api/credentials/{hid_cred}")
    code3, hist2 = call(a, "GET", f"/api/credentials/{hid_cred}/history")
    check("Restore an older password version", code == 200 and d["password"] == "Xk9#vB2$qL7!mN4@", (code, d.get("password")))
    check("Replaced password moved into history", any(h["previous_password"] == "Second-Password-Value-77!" for h in hist2))
    check("last_password_change updated by restore", d["days_since_change"] == 0)

    # ---------------------------------------------------------------- favorites + copy events
    call(a, "PATCH", f"/api/credentials/{hid_cred}/favorite", {"is_favorite": True})
    code, favs = call(a, "GET", f"/api/credentials?favorites_only=true&search={T}")
    check("Favorites query", any(f["credential_id"] == hid_cred for f in favs))
    code, _ = call(a, "POST", f"/api/credentials/{hid_cred}/copied", {"field": "password"})
    code2, act = call(a, "GET", "/api/activity?action=COPY_PASSWORD&page_size=5")
    check("Copy event logged without the value", code == 204 and act["events"][0]["credential_id"] == hid_cred
          and "Xk9" not in (act["events"][0]["details"] or ""))
    code, act = call(a, "GET", "/api/activity?action=FAVORITE_ADD&page_size=5")
    check("Trigger logged FAVORITE_ADD", act["events"] and act["events"][0]["credential_id"] == hid_cred)

    # ---------------------------------------------------------------- vault filters / sort
    code, r = call(a, "GET", f"/api/credentials?status=weak&search={T}")
    check("Filter weak", code == 200 and all(x["strength_label"] == "Weak" for x in r))
    code, r = call(a, "GET", "/api/credentials?status=reused")
    check("Filter reused", code == 200 and all(x["is_reused"] for x in r))
    code, r = call(a, "GET", "/api/credentials?status=stale")
    check("Filter needs update", code == 200)
    code, r = call(a, "GET", "/api/credentials?sort=category&order=asc")
    cn = [x["category_name"].lower() for x in r]
    check("Sort by category", cn == sorted(cn))

    # ---------------------------------------------------------------- trash
    victim = d2["credential_id"]
    call(a, "DELETE", f"/api/credentials/{victim}")
    code, tr = call(a, "GET", "/api/trash")
    check("Deleted item appears in Trash with a date",
          any(t["credential_id"] == victim and t["deleted_at"] for t in tr["credentials"]))
    code, lst = call(a, "GET", f"/api/credentials?search={T}")
    check("Trashed item hidden from vault", all(x["credential_id"] != victim for x in lst))
    code, _ = call(a, "POST", f"/api/trash/credentials/{victim}/restore")
    code2, dd = call(a, "GET", f"/api/credentials/{victim}")
    check("Restore from Trash", code == 200 and code2 == 200)
    code, _ = call(a, "DELETE", "/api/trash")
    check("Empty Trash requires confirm=true (422)", code == 422, code)

    # ---------------------------------------------------------------- secure notes
    code, ncats = call(a, "GET", "/api/note-categories")
    wifi = next(c["category_id"] for c in ncats if c["category_name"] == "Wi-Fi")
    code, n = call(a, "POST", "/api/notes", {"title": f"{T} Home Wi-Fi", "category_id": wifi,
                                             "content": "SSID HomeNet / key TopSecretWifiKey-4471"})
    check("Create secure note", code == 201, n)
    notes.append(n["note_id"])
    with postgreyer.get_conn() as conn:
        blob = bytes(conn.execute("SELECT content_encrypted FROM secure_notes WHERE note_id = %s", (n["note_id"],)).fetchone()[0])
    check("Note content encrypted at rest (no plaintext in DB)", b"TopSecret" not in blob and blob[0] == 1)
    code, lst = call(a, "GET", f"/api/notes?search=wi-fi")
    check("Search notes (title/category ILIKE) without returning content",
          any(x["note_id"] == n["note_id"] for x in lst) and all(x["content"] is None for x in lst))
    code, e = call(a, "PUT", f"/api/notes/{n['note_id']}", {"content": "changed content 1234"})
    code2, g = call(a, "GET", f"/api/notes/{n['note_id']}")
    check("Edit note and decrypt it", code == 200 and g["content"] == "changed content 1234")
    code, _ = call(a, "DELETE", f"/api/notes/{n['note_id']}")
    code2, tr = call(a, "GET", "/api/trash")
    check("Deleted note goes to Trash", any(t["note_id"] == n["note_id"] for t in tr["notes"]))
    code, _ = call(a, "POST", f"/api/trash/notes/{n['note_id']}/restore")
    check("Restore note", code == 200)
    code, act = call(a, "GET", "/api/activity?q=" + "Home%20Wi-Fi&page_size=50")
    acts = {e["action"] for e in act["events"]}
    check("Note triggers logged create/update/trash/restore", {"NOTE_CREATE", "NOTE_UPDATE", "NOTE_TRASH", "NOTE_RESTORE"} <= acts, acts)
    check("Activity log never contains note content", not any("changed content" in (e["details"] or "") for e in act["events"]))

    # ---------------------------------------------------------------- settings + reminders
    code, st0 = call(a, "GET", "/api/settings")
    code, st = call(a, "PUT", "/api/settings", {"stale_days": 30, "default_length": 24, "theme": "oled", "auto_lock_minutes": 0})
    check("Save settings (reminder age, default length, theme, auto-lock never)",
          code == 200 and st["stale_days"] == 30 and st["default_length"] == 24 and st["theme"] == "oled"
          and st["auto_lock_minutes"] == 0, st)
    code, rem30 = call(a, "GET", "/api/audit/reminders")
    call(a, "PUT", "/api/settings", {"stale_days": 365})
    code, rem365 = call(a, "GET", "/api/audit/reminders")
    check("Reminder age changes the result (30 days ≥ 365 days)",
          len(rem30["items"]) >= len(rem365["items"]) and rem365["stale_days"] == 365)
    call(a, "PUT", "/api/settings", {"stale_days": st0["stale_days"], "default_length": st0["default_length"],
                                     "theme": st0["theme"], "auto_lock_minutes": st0["auto_lock_minutes"]})
    code, bad = call(a, "PUT", "/api/settings", {"stale_days": 5})
    check("Invalid reminder age rejected (422)", code == 422)

    # ---------------------------------------------------------------- generator v3
    code, g = call(a, "POST", "/api/generator", {"length": 16, "count": 5, "exclude_ambiguous": True})
    pws = [x["password"] for x in g["passwords"]]
    check("Generate 5 passwords with composition", code == 200 and len(set(pws)) == 5
          and all(len(p) == 16 for p in pws) and all(sum(x["composition"].values()) == 16 for x in g["passwords"]))
    check("Ambiguous characters excluded", not any(ch in p for p in pws for ch in "Il1O0o"))
    code, _ = call(a, "POST", "/api/generator", {"length": 7})
    check("Length below 8 rejected", code == 422)

    # ---------------------------------------------------------------- CSV import
    csv_text = ("name,url,username,password,category,notes\n"
                f"{T} CSV ok,https://csv-ok.example,csvuser,Csv!Import-Pass-881,Shopping,hello\n"
                f"{T} CSV ok,https://csv-ok.example,csvuser,Another!Pass-11,Shopping,dup in file\n"
                f"{T} CSV nourl,not a url!!,u2,Pass-Xyz-1234!,Work,\n"
                f"{T} CSV nopw,https://x.example,u3,,Work,\n"
                f"{T} Mail,https://m.example,dup.user@example.com,Some-Pass-123!,Email,already in vault\n")
    code, pv = call(a, "POST", "/api/import/preview", {"csv": csv_text})
    reasons = {r["line"]: r["reasons"] for r in pv["rows"]}
    check("Import preview validates rows (1 ok, 4 rejected)", code == 200 and pv["summary"] == {"total": 5, "valid": 1, "rejected": 4}, pv.get("summary"))
    check("Rejection reasons: duplicate in file, invalid URL, missing password, already in vault",
          "duplicate row in this file" in reasons[3] and "invalid website URL" in reasons[4]
          and "missing password" in reasons[5] and "already in your vault" in reasons[6], reasons)
    check("Preview never returns passwords", all("password" not in r for r in pv["rows"]))
    code, _ = call(a, "POST", "/api/import/commit", {"csv": csv_text})
    check("Import requires confirmation (422)", code == 422)
    code, cm = call(a, "POST", "/api/import/commit", {"csv": csv_text, "confirm": True})
    code2, r = call(a, "GET", f"/api/credentials?search={T}%20CSV")
    check("Import commits only valid rows", code == 200 and cm["summary"]["valid"] == 1 and len(r) == 1, (cm, r))
    made.extend(x["credential_id"] for x in r)
    code, bad = call(a, "POST", "/api/import/preview", {"csv": "foo,bar\n1,2\n"})
    check("CSV without required columns rejected (422)", code == 422)

    # ---------------------------------------------------------------- export + backup restore
    code, _ = call(a, "POST", "/api/export", {"passphrase": "backup-pass-123", "confirm": False})
    check("Export requires confirmation (422)", code == 422)
    code, env = call(a, "POST", "/api/export", {"passphrase": "backup-pass-123", "confirm": True})
    raw = json.dumps(env)
    check("Export is an encrypted envelope (no plaintext passwords)",
          code == 200 and env["format"] == "wordhoard-backup" and "Xk9#vB2" not in raw and "csvuser" not in raw)
    code, e = call(a, "POST", "/api/import/backup", {"backup": raw, "passphrase": "wrong-pass-000", "confirm": True})
    check("Wrong backup passphrase rejected", code == 422 and "passphrase" in str(e).lower(), e)
    code, rb = call(a, "POST", "/api/import/backup", {"backup": raw, "passphrase": "backup-pass-123", "confirm": True})
    check("Restoring a backup into the same vault skips existing entries", code == 200 and rb["added"] == 0 and rb["skipped"] > 0, rb)
    # remove one note then restore it from the backup
    call(a, "DELETE", f"/api/notes/{n['note_id']}")
    call(a, "DELETE", f"/api/trash/notes/{n['note_id']}")
    code, rb = call(a, "POST", "/api/import/backup", {"backup": raw, "passphrase": "backup-pass-123", "confirm": True})
    code2, lst = call(a, "GET", "/api/notes?search=" + "Home%20Wi-Fi")
    check("Backup round-trip restores the deleted note (only that one)",
          code == 200 and rb["notes_added"] == 1 and any(x["title"].startswith(T) for x in lst), rb)
    notes.extend(x["note_id"] for x in lst if x["title"].startswith(T))
    code, allnotes = call(a, "GET", "/api/notes")
    titles = [x["title"] for x in allnotes]
    check("Backup restore does not duplicate notes that already exist", len(titles) == len(set(titles)), titles)

    # ---------------------------------------------------------------- SQL Lab
    code, cat_q = call(a, "GET", "/api/sql/queries")
    core = [q for q in cat_q if q["group"] == "CORE 10"]
    check("SQL Lab has the 10 required queries, each with an explanation", len(core) == 10 and all(q["explain"] for q in core))
    code, r = call(a, "GET", "/api/sql/run/q09_big_categories?min_count=0")
    check("Predefined query returns rows, row count and time", code == 200 and r["row_count"] == len(r["rows"]) and r["elapsed_ms"] >= 0)
    code, r = call(a, "POST", "/api/sql/custom", {"sql": "SELECT c.website_name, m.strength_score FROM credentials c "
                                                        "JOIN password_metrics m USING (credential_id) ORDER BY 2 LIMIT 5"})
    check("Custom SELECT runs in the sandbox", code == 200 and r["row_count"] <= 5 and "wordhoard_sqllab" in r["sandbox"], r)
    code, r = call(a, "POST", "/api/sql/custom", {"sql": "SELECT * FROM credentials"})
    check("Sandbox views expose no encrypted columns",
          code == 200 and not any("encrypted" in c for c in r["columns"]), r.get("columns"))
    for bad_sql, why in [("DELETE FROM credentials", "DELETE"), ("SELECT * FROM users", "users table"),
                         ("SELECT * FROM public.credentials", "public schema"), ("SELECT 1; DROP TABLE users", "2 statements"),
                         ("SELECT set_config('wordhoard.user_id','2',true)", "set_config"),
                         ("SELECT * INTO x FROM credentials", "SELECT INTO")]:
        code, r = call(a, "POST", "/api/sql/custom", {"sql": bad_sql})
        check(f"SQL Lab rejects {why}", code == 422, (code, r))
    code, r = call(a, "POST", "/api/sql/custom", {"sql": "SELECT password_encrypted FROM credentials"})
    check("Encrypted column cannot be selected (does not exist in the view)", code == 422 and "PostgreSQL" in str(r), r)
    with postgreyer.get_conn() as conn:
        role = conn.execute("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wordhoard_sqllab')").fetchone()[0]
        denied = False
        if role:
            try:
                with conn.transaction():
                    conn.execute("SET LOCAL ROLE wordhoard_sqllab")
                    conn.execute("SELECT * FROM public.credentials")
            except Exception:
                denied = True
    check("Database role cannot read the real tables (enforced by PostgreSQL)", role and denied)

    # ---------------------------------------------------------------- activity pagination + score history
    code, p1 = call(a, "GET", "/api/activity?page=1&page_size=5")
    code, p2 = call(a, "GET", "/api/activity?page=2&page_size=5")
    check("Activity pagination", len(p1["events"]) == 5 and p1["pages"] >= 2
          and {e["audit_id"] for e in p1["events"]}.isdisjoint({e["audit_id"] for e in p2["events"]}))
    code, asc = call(a, "GET", "/api/activity?order=asc&page_size=3")
    check("Activity sort oldest first", asc["events"][0]["occurred_at"] <= asc["events"][-1]["occurred_at"])
    code, ov = call(a, "GET", "/api/analytics/overview")
    check("Security score history recorded", code == 200 and len(ov["score_history"]) >= 1)
    code, dsh = call(a, "GET", "/api/dashboard")
    check("Dashboard has needs-update, open findings and issues by type",
          "needs_update" in dsh and dsh["open_findings"] >= 1 and dsh["issues_by_type"])

    # ---------------------------------------------------------------- cleanup
    for cid in set(made):
        call(a, "DELETE", f"/api/credentials/{cid}")
        call(a, "DELETE", f"/api/trash/credentials/{cid}")
    for nid in set(notes):
        call(a, "DELETE", f"/api/notes/{nid}")
        call(a, "DELETE", f"/api/trash/notes/{nid}")
    code, tr = call(a, "GET", "/api/trash")
    check("Cleanup: test data permanently removed",
          not any(t["website_name"].startswith(T) for t in tr["credentials"]) and not any(t["title"].startswith(T) for t in tr["notes"]))
    call(a, "POST", "/api/auth/lock")
    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
