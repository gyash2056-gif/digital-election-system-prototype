"""Interactively create the first production administrator account."""
import getpass
import os
import re

import audit
import crypto_utils as cu
import db as dbm

DATA_DIR = os.environ.get("ELECTION_DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
KEY_DIR = os.path.join(DATA_DIR, "keys")
DB_PATH = os.path.join(DATA_DIR, "election.db")


def main():
    if not cu.keys_exist(KEY_DIR) or not os.path.exists(DB_PATH):
        raise SystemExit("Production storage is not initialized. Start the deployment first.")
    conn = dbm.connect(DB_PATH)
    try:
        if conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
            raise SystemExit("An administrator already exists. Refusing to create another via bootstrap.")
        username = input("Admin username (3-32 letters/digits/._-): ").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            raise SystemExit("Invalid username format.")
        full_name = input("Admin display name: ").strip()
        if not 2 <= len(full_name) <= 80:
            raise SystemExit("Display name must be 2-80 characters.")
        password = getpass.getpass("Admin password (at least 14 characters): ")
        confirm = getpass.getpass("Confirm password: ")
        if len(password) < 14 or password != confirm:
            raise SystemExit("Password confirmation failed or password is too short.")
        conn.execute("INSERT INTO users(username,full_name,password_hash,role) VALUES (?,?,?,'admin')",
                     (username, full_name, cu.hash_password(password)))
        audit.append_event(conn, "administrator_created", "bootstrap", "system")
        print("Administrator account created.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
