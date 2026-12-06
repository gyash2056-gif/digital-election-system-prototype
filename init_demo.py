"""Create keys, database and demo data.   Usage:  python init_demo.py [--reset]"""
import os
import shutil
import sys

import audit
import crypto_utils as cu
import db as dbm
import voting

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("ELECTION_DATA_DIR") or os.path.join(BASE, "data")
KEYDIR = os.path.join(DATA, "keys")
PASSPHRASE = os.environ.get("ELECTION_KEY_PASSPHRASE", "tally-demo-passphrase")

DEMO_USERS = [
    ("admin", "Election Administrator", "Admin@2026", "admin"),
    ("auditor", "Integrity Auditor", "Audit@2026", "auditor"),
    ("voter1", "Aarav Sharma", "Voter@2026", "voter"),
    ("voter2", "Diya Verma", "Voter@2026", "voter"),
    ("voter3", "Kabir Singh", "Voter@2026", "voter"),
    ("voter4", "Meera Gupta", "Voter@2026", "voter"),
    ("voter5", "Rohan Mehta", "Voter@2026", "voter"),
]


def main():
    if "--reset" in sys.argv and os.path.isdir(DATA):
        shutil.rmtree(DATA)
    os.makedirs(DATA, exist_ok=True)
    if not cu.keys_exist(KEYDIR):
        print("Generating RSA-3072 key pair and secrets ...")
        cu.generate_key_material(KEYDIR, PASSPHRASE)
    dbpath = os.path.join(DATA, "election.db")
    dbm.init_db(dbpath)
    conn = dbm.connect(dbpath)
    if conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0:
        for u, name, pw, role in DEMO_USERS:
            conn.execute("INSERT INTO users(username,full_name,password_hash,role) VALUES (?,?,?,?)",
                         (u, name, cu.hash_password(pw), role))
        cur = conn.execute("INSERT INTO elections(title) VALUES (?)", ("Student Council President 2026",))
        eid = cur.lastrowid
        for n in ("Ananya Rao", "Vikram Nair", "Sana Khan"):
            conn.execute("INSERT INTO candidates(election_id, display_name) VALUES (?,?)", (eid, n))
        vkey = cu.read_secret(KEYDIR, "voterref.key")
        for r in conn.execute("SELECT user_id FROM users WHERE role='voter'").fetchall():
            conn.execute("INSERT INTO eligibility(election_id, voter_ref) VALUES (?,?)",
                         (eid, voting.voter_ref(vkey, r["user_id"], eid)))
        audit.append_event(conn, "system_initialised", "ok", "system")
        print("Demo data created.")
    else:
        print("Database already contains data (use --reset to start over).")
    conn.close()
    print("\nSign-in accounts (DEMO ONLY - change before any real use):")
    for u, name, pw, role in DEMO_USERS:
        print(f"  {role:8s} {u:8s} {pw}")
    print(f"\nKey passphrase for tallying (demo): {PASSPHRASE}")
    print("Start the app with:  python app.py   ->  http://127.0.0.1:5000")


if __name__ == "__main__":
    main()
