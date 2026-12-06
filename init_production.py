"""Initialize production storage without creating demo users or elections.

This command is safe to rerun: it never deletes an existing database or key set.
"""
import os
import stat

import audit
import crypto_utils as cu
import db as dbm

DATA_DIR = os.environ.get("ELECTION_DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
KEY_DIR = os.path.join(DATA_DIR, "keys")
PASSPHRASE = os.environ.get("ELECTION_KEY_PASSPHRASE", "")
KEY_FILES = (cu.PUBLIC_KEY_FILE, cu.PRIVATE_KEY_FILE, "seal.key", "voterref.key", "flask_secret.key")


def main():
    if len(PASSPHRASE) < 16 or PASSPHRASE == "tally-demo-passphrase":
        raise SystemExit("Set a unique ELECTION_KEY_PASSPHRASE of at least 16 characters in .env.")
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    present = [name for name in KEY_FILES if os.path.exists(os.path.join(KEY_DIR, name))]
    if len(present) not in (0, len(KEY_FILES)):
        raise SystemExit("Key directory is incomplete. Restore the matching full key backup; refusing to replace keys.")
    if not present:
        print("Generating production election keys. Save a separate encrypted backup of /data/keys.")
        cu.generate_key_material(KEY_DIR, PASSPHRASE)
    elif not cu.keys_exist(KEY_DIR):
        raise SystemExit("Key material is incomplete. Refusing to change existing keys.")
    for name in KEY_FILES:
        try:
            os.chmod(os.path.join(KEY_DIR, name), stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    db_path = os.path.join(DATA_DIR, "election.db")
    dbm.init_db(db_path)
    conn = dbm.connect(db_path)
    try:
        if not conn.execute("SELECT 1 FROM audit_events LIMIT 1").fetchone():
            audit.append_event(conn, "production_storage_initialized", "ok", "system")
    finally:
        conn.close()
    print("Production storage is initialized. No demo accounts or elections were created.")


if __name__ == "__main__":
    main()
