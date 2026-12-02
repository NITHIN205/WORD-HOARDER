"""
End-to-end API test for WordHoard (standard library only).

Usage (with the server running):
    python tests/api_test.py                      # fresh database: runs first-time setup
    WH_USER=your_username WH_PASS='...' python tests/api_test.py   # existing vault

Everything the test creates is tagged "[test]" and deleted at the end.
Prints one line per check and exits with status 1 if any check fails.
"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.getenv("WH_URL", "http://127.0.0.1:8000")
USER = os.getenv("WH_USER", "demo_user")
PASS = os.getenv("WH_PASS", "Correct-Horse-Battery-42!")

results = []


def client():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(opener, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")


def check(name, cond, detail=""):
    cond = bool(cond)
    results.append(cond)
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f"  — {detail}" if detail and not cond else ""))


def main():
    a = client()      # authenticated client
    anon = client()   # never logs in

    code, st = call(a, "GET", "/api/health")
    check("Health endpoint reports database connected", code == 200 and st["database_connected"], st)
    if not st.get("database_connected"):
        sys.exit("\nPostgreSQL is not reachable — start it and check .env, then run the test again.")

    code, st = call(a, "GET", "/api/auth/status")
    if st["setup_required"]:
        code, body = call(a, "POST", "/api/auth/setup", {"username": "x", "master_password": "short"})
        check("Setup rejects invalid username/short password (422)", code == 422, code)
        code, body = call(a, "POST", "/api/auth/setup", {"username": USER, "master_password": "aaaaaaaaaaaa"})
        check("Setup rejects a weak master password (422)", code == 422, code)
        code, body = call(a, "POST", "/api/auth/setup", {"username": USER, "master_password": PASS})
        check("First-time setup creates the vault (201)", code == 201, body)
        code, body = call(client(), "POST", "/api/auth/setup", {"username": "other", "master_password": PASS})
        check("Second setup is refused (409)", code == 409, code)
        call(a, "POST", "/api/auth/lock")

    # ---- auth
    code, body = call(anon, "GET", "/api/credentials")
    check("Credentials endpoint requires authentication (401)", code == 401, code)
    code, body = call(anon, "GET", "/api/dashboard")
    check("Dashboard requires authentication (401)", code == 401, code)
    code, body = call(a, "POST", "/api/auth/unlock", {"username": USER, "master_password": "wrong-password"})
    check("Wrong master password is rejected (401)", code == 401, code)
    code, body = call(a, "POST", "/api/auth/unlock", {"username": USER, "master_password": PASS})
    check("Correct master password unlocks (200)", code == 200, body)
    if code != 200:
        sys.exit(f"\nCould not unlock the vault as '{USER}' ({code}: {body.get('detail') if isinstance(body, dict) else body}).\n"
                 "Set WH_USER and WH_PASS to the username and master password you created in the app, e.g.\n"
                 "    WH_USER=your_username WH_PASS='My-Real-Master-Pass' python tests/api_test.py")
    code, st = call(a, "GET", "/api/auth/status")
    check("Status shows unlocked", st.get("unlocked") is True, st)

    # ---- categories
    code, cats = call(a, "GET", "/api/categories")
    check("Default categories exist (>= 9, no duplicates)",
          code == 200 and len(cats) >= 9 and len({c['category_name'] for c in cats}) == len(cats), cats)
    cat = {c["category_name"]: c["category_id"] for c in cats}

    # ---- create
    created = []
    samples = [
        ("[test] Gmail", "mail.google.com", "test@gmail.com", "password123", "Email", True),
        ("[test] GitHub", "https://github.com", "test-dev", "Zq8#mW2!pL5@vR9x", "Development", False),
        ("[test] GitHub", "https://github.com", "test-work", "password123", "Development", False),
        ("[test] Bank", "https://bank.example", "acct01", "Tr0ub4dor&3", "Finance", False),
    ]
    for name, url, usn, pw, c, fav in samples:
        code, body = call(a, "POST", "/api/credentials", {
            "website_name": name, "website_url": url, "username": usn, "password": pw,
            "category_id": cat[c], "notes": "created by api_test", "is_favorite": fav,
            "tags": ["zz-test", "Zz-Test ", "zz-" + c.lower()]})
        if code == 201:
            created.append(body["credential_id"])
    check("Add 4 credentials (201)", len(created) == 4)

    code, body = call(a, "POST", "/api/credentials", {"website_name": "", "username": "u", "password": "p", "category_id": cat["Other"]})
    check("Empty website name rejected (422)", code == 422, code)
    code, body = call(a, "POST", "/api/credentials", {"website_name": "x", "website_url": "not a url", "username": "u", "password": "p", "category_id": cat["Other"]})
    check("Invalid URL rejected (422)", code == 422, code)
    code, body = call(a, "POST", "/api/credentials", {"website_name": "x", "username": "u", "password": "p", "category_id": 99999})
    check("Unknown category rejected (422)", code == 422, code)
    code, body = call(a, "POST", "/api/credentials", {"website_name": "x", "username": "u", "category_id": cat["Other"]})
    check("Missing password rejected (422)", code == 422, code)

    # ---- read
    code, lst = call(a, "GET", "/api/credentials")
    mine = [c for c in lst if c["credential_id"] in created]
    check("List returns the new credentials", code == 200 and len(mine) == 4)
    check("List never includes passwords", all(c.get("password") is None for c in lst))
    gmail = next(c for c in mine if c["website_name"] == "[test] Gmail")
    check("URL without scheme was normalised to https://", gmail["website_url"] == "https://mail.google.com", gmail["website_url"])
    check("Weak password classified Weak", gmail["strength_label"] == "Weak", gmail)
    check("Reused password detected (password123 used twice)", gmail["is_reused"] is True, gmail)
    code, d = call(a, "GET", f"/api/credentials/{gmail['credential_id']}")
    check("Detail view decrypts password and notes", d["password"] == "password123" and d["notes"] == "created by api_test", d)

    # ---- search / filter / sort
    code, r = call(a, "GET", "/api/credentials?search=github")
    check("Search by website (ILIKE)", {x["website_name"] for x in r} >= {"[test] GitHub"} and all("github" in x["website_name"].lower() or "github" in (x["website_url"] or "") for x in r), r)
    code, r = call(a, "GET", "/api/credentials?search=test-work")
    check("Search by (encrypted) username", any(x["username"] == "test-work" for x in r) and all("test-work" in x["username"] for x in r), r)
    code, r = call(a, "GET", "/api/credentials?search=finance")
    check("Search by category name", any(x["website_name"] == "[test] Bank" for x in r), r)
    code, r = call(a, "GET", f"/api/credentials?category_id={cat['Development']}")
    check("Filter by category", r and all(x["category_name"] == "Development" for x in r), r)
    code, r = call(a, "GET", "/api/credentials?favorites_only=true")
    check("Filter favorites", r and all(x["is_favorite"] for x in r), r)
    code, r = call(a, "GET", "/api/credentials?strength_label=Strong")
    check("Filter by strength", all(x["strength_label"] == "Strong" for x in r), r)
    code, r = call(a, "GET", "/api/credentials?sort=website&order=asc")
    names = [x["website_name"].lower() for x in r]
    check("Sort by website A→Z", names == sorted(names), names)
    code, r = call(a, "GET", "/api/credentials?sort=nonsense")
    check("Invalid sort rejected (422)", code == 422, code)

    # ---- update + history
    gid = gmail["credential_id"]
    code, u = call(a, "PUT", f"/api/credentials/{gid}", {"password": "N3w!Secure#Passphrase-2026", "notes": "rotated"})
    check("Edit credential (password + notes)", code == 200 and u["password"] == "N3w!Secure#Passphrase-2026" and u["strength_label"] == "Strong", u)
    check("updated_at moved forward", u["updated_at"] >= u["created_at"])
    code, h = call(a, "GET", f"/api/credentials/{gid}/history")
    check("Old password stored in password_history", code == 200 and len(h) == 1 and h[0]["previous_password"] == "password123", h)
    code, u = call(a, "PUT", f"/api/credentials/{gid}", {"website_name": "[test] Gmail Personal"})
    check("Edit website name only", code == 200 and u["website_name"] == "[test] Gmail Personal")
    code, h = call(a, "GET", f"/api/credentials/{gid}/history")
    check("No history row when password unchanged", len(h) == 1)
    code, f = call(a, "PATCH", f"/api/credentials/{gid}/favorite", {"is_favorite": False})
    check("Unmark favorite", code == 200 and f["is_favorite"] is False)
    code, u = call(a, "PUT", "/api/credentials/999999", {"notes": "x"})
    check("Editing a missing credential gives 404", code == 404, code)

    # ---- tags (M:N)
    code, d = call(a, "GET", f"/api/credentials/{gid}")
    check("Tags saved, normalised and de-duplicated", sorted(d["tags"]) == ["zz-email", "zz-test"], d.get("tags"))
    code, tl = call(a, "GET", "/api/tags")
    zz = {t["tag_name"]: t["credentials"] for t in tl if t["tag_name"].startswith("zz-")}
    check("Tag usage counts (zz-test on 4, zz-development on 2)", zz.get("zz-test") == 4 and zz.get("zz-development") == 2, zz)
    code, r = call(a, "GET", "/api/credentials?tag=zz-development")
    check("Filter by tag", len(r) == 2 and all("zz-development" in x["tags"] for x in r), r)
    code, r = call(a, "GET", "/api/credentials?search=zz-fin")
    check("Search matches tag names", len(r) == 1 and r[0]["website_name"] == "[test] Bank", r)
    code, u = call(a, "PUT", f"/api/credentials/{gid}", {"tags": ["zz-test", "zz-new"]})
    check("Edit tags (replace the set)", code == 200 and sorted(u["tags"]) == ["zz-new", "zz-test"], u.get("tags"))
    code, tl = call(a, "GET", "/api/tags")
    check("Unused tag removed after edit", not any(t["tag_name"] == "zz-email" for t in tl))
    code, body = call(a, "PUT", f"/api/credentials/{gid}", {"tags": ["bad/tag!"]})
    check("Invalid tag rejected (422)", code == 422, code)
    c2, res = call(a, "GET", "/api/sql/run/mn_division?tag_list=zz-test,zz-development")
    check("Relational division: both tags → the 2 GitHub rows", c2 == 200 and len(res["rows"]) == 2, res.get("rows"))

    # ---- audit log written by triggers
    code, act = call(a, "GET", "/api/activity?limit=500")
    mine = [e for e in act["events"] if e["credential_id"] in created]
    kinds = {e["action"] for e in mine}
    check("Trigger logged CREATE, PASSWORD_CHANGE and UPDATE", {"CREATE", "PASSWORD_CHANGE", "UPDATE"} <= kinds, kinds)
    check("Audit log never contains secrets", not any("password123" in (e["details"] or "") or "N3w!" in (e["details"] or "") for e in act["events"]))
    check("Unlock events recorded", any(e["action"] == "UNLOCK" for e in act["events"]) and any(e["action"] == "UNLOCK_FAILED" for e in act["events"]))
    code, r = call(a, "GET", "/api/activity?action=NOPE")
    check("Invalid activity filter rejected (422)", code == 422, code)
    c2, fn = call(a, "GET", "/api/sql/run/fn_vault_score")
    code, dsh0 = call(a, "GET", "/api/dashboard")
    check("Stored function vault_security_score() matches dashboard", fn["rows"][0][0] == dsh0["security_score"], (fn["rows"], dsh0["security_score"]))

    # ---- generator / strength
    code, g = call(a, "POST", "/api/generator", {"length": 24, "symbols": True})
    pw = g["password"]
    check("Generator returns requested length with all classes",
          code == 200 and len(pw) == 24 and any(c.isupper() for c in pw) and any(c.islower() for c in pw)
          and any(c.isdigit() for c in pw) and any(not c.isalnum() for c in pw), g)
    code, g = call(a, "POST", "/api/generator", {"length": 12, "uppercase": False, "lowercase": False, "digits": True, "symbols": False})
    check("Generator digits-only option", code == 200 and g["password"].isdigit(), g)
    code, g = call(a, "POST", "/api/generator", {"length": 12, "uppercase": False, "lowercase": False, "digits": False, "symbols": False})
    check("Generator with no character set rejected (422)", code == 422, code)
    code, g = call(a, "POST", "/api/generator", {"length": 500})
    check("Generator length out of range rejected (422)", code == 422, code)
    code, s1 = call(a, "POST", "/api/strength", {"password": "qwerty"})
    code, s2 = call(a, "POST", "/api/strength", {"password": "Xk9#vB2$qL7!mN4@"})
    check("Strength: 'qwerty' Weak, random 16 chars Strong", s1["label"] == "Weak" and s2["label"] == "Strong", (s1, s2))

    # ---- analytics
    code, dsh = call(a, "GET", "/api/dashboard")
    check("Dashboard aggregates returned", code == 200 and dsh["total_credentials"] >= 4 and len(dsh["activity"]) == 12, dsh)
    code, catan = call(a, "GET", "/api/analytics/categories")
    total_sum = catan["sum_across_categories"]["total_across_categories"]
    check("SUM across categories equals COUNT(*)", total_sum == dsh["total_credentials"], (total_sum, dsh["total_credentials"]))
    code, stren = call(a, "GET", "/api/analytics/strength")
    check("Weak+Moderate+Strong equals total", stren["weak"] + stren["moderate"] + stren["strong"] == dsh["total_credentials"], stren)
    code, ov = call(a, "GET", "/api/analytics/overview")
    check("Overview analytics (GROUP BY month / website)", code == 200 and ov["by_month"], ov)

    code, catalogue = call(a, "GET", "/api/sql/queries")
    ok = True
    for q in catalogue:
        c2, res = call(a, "GET", f"/api/sql/run/{q['key']}")
        if c2 != 200:
            ok = False
            print("   query failed:", q["key"], res)
    check(f"All {len(catalogue)} SQL Lab queries execute", ok)
    c2, res = call(a, "GET", "/api/sql/run/count_in_month?month=2024-13")
    check("SQL Lab validates parameters (422)", c2 == 422, c2)
    c2, res = call(a, "GET", "/api/sql/run/having_categories_over?min_count=0")
    check("HAVING with a parameter", c2 == 200 and res["rows"], res)
    c2, res = call(a, "GET", "/api/sql/run/drop_table")
    check("Unknown SQL Lab query rejected (404)", c2 == 404, c2)
    c2, res = call(a, "GET", "/api/sql/run/ilike_search?pattern=" + urllib.request.quote("'; DROP TABLE users; --"))
    c3, st = call(a, "GET", "/api/auth/status")
    check("SQL injection attempt is treated as plain text", c2 == 200 and res["rows"] == [] and c3 == 200, res)

    # ---- settings
    code, sset = call(a, "PUT", "/api/settings", {"auto_lock_minutes": 999})
    check("Auto-lock 999 minutes rejected (422)", code == 422, code)
    code, sset = call(a, "PUT", "/api/settings", {"auto_lock_minutes": 15})
    check("Auto-lock updated", code == 200 and sset["auto_lock_minutes"] == 15)
    code, body = call(a, "POST", "/api/auth/change-master", {"current_password": "nope-nope-nope", "new_password": "Another-Strong-Pass-99!"})
    check("Change master with wrong current password rejected (401)", code == 401, code)

    # ---- delete
    ok = True
    for cid in created:
        code, _ = call(a, "DELETE", f"/api/credentials/{cid}")
        ok = ok and code == 204
    check("Delete test credentials → moved to Trash (204)", ok)
    code, _ = call(a, "GET", f"/api/credentials/{created[0]}")
    check("Trashed credential is hidden from the vault (404)", code == 404, code)
    code, h = call(a, "GET", f"/api/credentials/{gid}/history")
    check("History of a trashed credential is hidden (404)", code == 404, code)
    code, act = call(a, "GET", "/api/activity?action=TRASH&limit=500")
    check("Trigger logged TRASH for each deleted credential",
          {e["credential_id"] for e in act["events"]} >= set(created))
    ok = True
    for cid in created:
        code, _ = call(a, "DELETE", f"/api/trash/credentials/{cid}")
        ok = ok and code == 204
    check("Permanently delete from the Trash (204)", ok)
    code, act = call(a, "GET", "/api/activity?action=DELETE&limit=500")
    check("Trigger logged DELETE for each purged credential (log row kept after delete)",
          {e["credential_id"] for e in act["events"]} >= set(created))
    code, tl = call(a, "GET", "/api/tags")
    check("Tags cleaned up when their credentials are deleted", not any(t["tag_name"].startswith("zz-") for t in tl), tl)

    # ---- lock
    code, _ = call(a, "POST", "/api/auth/lock")
    check("Lock vault (204)", code == 204, code)
    code, _ = call(a, "GET", "/api/credentials")
    check("After lock, credentials are inaccessible (401)", code == 401, code)

    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
