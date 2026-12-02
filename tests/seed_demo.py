"""
Optional: fill the vault with realistic DEMO credentials for the evaluation.

    python tests/seed_demo.py              # asks for your username and master password

* Credentials are added through the real API, so they are encrypted exactly
  like ones you type in the UI.
* Afterwards created_at / updated_at are spread over the last 12 months with
  one SQL UPDATE, so the "per month" charts have something to show.
* All demo rows have the note "demo data" — delete them from the Vault page
  (or run: python tests/seed_demo.py --remove).
"""
import datetime as dt
import getpass
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from api_test import PASS, USER, call, client  # noqa: E402
import postgreyer  # noqa: E402

DEMO = [
    # website, url, username, password, category, favorite
    ("Gmail", "https://mail.google.com", "aarav.mehta@gmail.com", "Gm@il-Sunset-Orbit-88", "Email", True),
    ("Outlook", "https://outlook.live.com", "aarav.mehta@outlook.com", "summer2023", "Email", False),
    ("GitHub", "https://github.com", "aarav-dev", "q7#Lm2!vZ9@Rk4$wT1", "Development", True),
    ("GitHub", "https://github.com", "aarav-college", "Gh_College#2024!", "Development", False),
    ("AWS Console", "https://console.aws.amazon.com", "aarav-admin", "cL0ud!Vault#9xQ2-Pz", "Development", False),
    ("Stack Overflow", "https://stackoverflow.com", "aarav.mehta@gmail.com", "summer2023", "Development", False),
    ("Instagram", "https://instagram.com", "aarav.clicks", "insta123", "Social", False),
    ("LinkedIn", "https://linkedin.com", "aarav.mehta@gmail.com", "Link3d!n-Career#26", "Social", True),
    ("Discord", "https://discord.com", "aarav#2211", "Disc0rd-Night-Owl!", "Social", False),
    ("X (Twitter)", "https://x.com", "aarav_tweets", "password123", "Social", False),
    ("HDFC NetBanking", "https://netbanking.hdfcbank.com", "aarav_m01", "Hd#Fc!8821-Secure-Bank", "Finance", True),
    ("PayPal", "https://paypal.com", "aarav.mehta@gmail.com", "P@yPal2022", "Finance", False),
    ("Zerodha Kite", "https://kite.zerodha.com", "AM4821", "Kite!Tr4de#Green-77", "Finance", False),
    ("Amazon", "https://amazon.in", "aarav.mehta@gmail.com", "Amaz0n-Prime-Box!42", "Shopping", False),
    ("Flipkart", "https://flipkart.com", "9876543210", "flipkart1", "Shopping", False),
    ("Myntra", "https://myntra.com", "aarav.mehta@gmail.com", "insta123", "Shopping", False),
    ("Slack", "https://slack.com", "aarav@company.io", "Sl@ck-Team-Channel-91", "Work", False),
    ("Jira", "https://company.atlassian.net", "aarav@company.io", "Jira2024", "Work", False),
    ("Netflix", "https://netflix.com", "aarav.mehta@gmail.com", "N3tfl!x&Chill-Couch", "Entertainment", False),
    ("Spotify", "https://spotify.com", "aarav.music", "spotify", "Entertainment", False),
    ("Steam", "https://store.steampowered.com", "am_gamer", "St3am!Gamer#Level-60", "Entertainment", False),
    ("College ERP", "https://erp.college.edu", "21CS1047", "Erp@2021", "Education", True),
    ("Coursera", "https://coursera.org", "aarav.mehta@gmail.com", "C0urs3ra!Learn-Daily", "Education", False),
]


# Tags (many-to-many): website -> tags
DEMO_TAGS = {
    "Gmail": ["2fa", "personal", "recovery-email"],
    "Outlook": ["personal"],
    "GitHub": ["2fa", "coding"],
    "AWS Console": ["2fa", "coding", "work"],
    "Stack Overflow": ["coding"],
    "Instagram": ["personal", "shared"],
    "LinkedIn": ["2fa", "personal", "career"],
    "X (Twitter)": ["personal"],
    "HDFC NetBanking": ["2fa", "personal", "banking"],
    "PayPal": ["2fa", "banking"],
    "Zerodha Kite": ["2fa", "banking"],
    "Amazon": ["personal", "shared"],
    "Slack": ["work"],
    "Jira": ["work"],
    "Netflix": ["shared"],
    "Spotify": ["shared"],
    "College ERP": ["college"],
    "Coursera": ["college", "career"],
}


# Demo secure notes (made-up values)
DEMO_NOTES = [
    ("Home Wi-Fi", "Wi-Fi", "Network: MehtaHome-5G\nPassword: Sunflower-Window-2291\nRouter admin: 192.168.1.1"),
    ("Google account recovery codes", "Recovery codes", "4821 7730\n9914 2286\n6035 1178\n2259 8841\n(each code works once)"),
    ("Bank security questions", "Security questions", "First school: Green Valley\nFavourite teacher: Mrs. Rao"),
]
DEMO_NOTE_TITLES = {t for t, _, _ in DEMO_NOTES}


def main():
    user, pw = USER, PASS
    if not os.getenv("WH_PASS"):
        # No password in the environment: ask for it (input is hidden).
        user = input("WordHoard username: ").strip() or USER
        pw = getpass.getpass("Master password (hidden while typing): ")
    c = client()
    code, body = call(c, "POST", "/api/auth/unlock", {"username": user, "master_password": pw})
    if code != 200:
        sys.exit(f"Unlock failed ({code}): {body.get('detail') if isinstance(body, dict) else body}")
    if "--remove" in sys.argv:
        _, lst = call(c, "GET", "/api/credentials")
        n = 0
        for item in lst:
            _, d = call(c, "GET", f"/api/credentials/{item['credential_id']}")
            if d.get("notes") == "demo data":
                call(c, "DELETE", f"/api/credentials/{item['credential_id']}")
                call(c, "DELETE", f"/api/trash/credentials/{item['credential_id']}")
                n += 1
        _, notes = call(c, "GET", "/api/notes")
        for note in notes:
            if note["title"] in DEMO_NOTE_TITLES:
                call(c, "DELETE", f"/api/notes/{note['note_id']}")
                call(c, "DELETE", f"/api/trash/notes/{note['note_id']}")
        print(f"Removed {n} demo credentials and the demo notes")
        return
    _, cats = call(c, "GET", "/api/categories")
    cat = {x["category_name"]: x["category_id"] for x in cats}
    ids = []
    for name, url, usn, pw, category, fav in DEMO:
        code, body = call(c, "POST", "/api/credentials", {
            "website_name": name, "website_url": url, "username": usn, "password": pw,
            "category_id": cat[category], "notes": "demo data", "is_favorite": fav,
            "tags": DEMO_TAGS.get(name, [])})
        assert code == 201, body
        ids.append(body["credential_id"])
    # rotate two passwords so password_history has rows
    call(c, "PUT", f"/api/credentials/{ids[1]}", {"password": "summer2023!"})
    call(c, "PUT", f"/api/credentials/{ids[1]}", {"password": "Outl00k-Winter-Moon#24"})
    call(c, "PUT", f"/api/credentials/{ids[10]}", {"password": "Hd#Fc!8821-Secure-Bank-v2"})

    rng = random.Random(42)
    now = dt.datetime.now(dt.timezone.utc)
    with postgreyer.get_conn() as conn:
        for i, cid in enumerate(ids):
            created = now - dt.timedelta(days=rng.randint(2, 340), hours=rng.randint(0, 23))
            if i in (1, 10):
                updated = now - dt.timedelta(days=1)
            else:
                updated = min(now, created + dt.timedelta(days=rng.choice([0, 0, 3, 30, 120])))
            conn.execute("""UPDATE credentials SET created_at = %s, updated_at = %s, last_password_change = %s
                            WHERE credential_id = %s""", (created, updated, updated, cid))
    _, ncats = call(c, "GET", "/api/note-categories")
    ncat = {x["category_name"]: x["category_id"] for x in ncats}
    for title, category, content in DEMO_NOTES:
        call(c, "POST", "/api/notes", {"title": title, "category_id": ncat[category], "content": content})
    call(c, "GET", "/api/dashboard")   # refresh audit + score history
    print(f"Added {len(ids)} demo credentials and {len(DEMO_NOTES)} demo notes")


if __name__ == "__main__":
    main()
