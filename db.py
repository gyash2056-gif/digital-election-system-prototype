"""SQLite schema and connection helper (tables follow the report's Table Structure)."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name        TEXT NOT NULL,
    password_hash    TEXT NOT NULL,
    digilocker_id    TEXT UNIQUE,
    identity_ref     TEXT UNIQUE,
    identity_kind    TEXT,
    mock_verified    INTEGER NOT NULL DEFAULT 0,
    role             TEXT NOT NULL CHECK (role IN ('admin','voter','auditor')),
    active           INTEGER NOT NULL DEFAULT 1,
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until     REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS elections (
    election_id INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','open','closed','tallied')),
    opens_at    TEXT,
    closes_at   TEXT
);
CREATE TABLE IF NOT EXISTS candidates (
    candidate_id INTEGER PRIMARY KEY AUTOINCREMENT,
    election_id  INTEGER NOT NULL REFERENCES elections(election_id),
    display_name TEXT NOT NULL,
    UNIQUE (election_id, display_name)
);
-- voter_ref is a keyed pseudonym (HMAC) so this table does not store user ids directly.
CREATE TABLE IF NOT EXISTS eligibility (
    election_id INTEGER NOT NULL REFERENCES elections(election_id),
    voter_ref   TEXT NOT NULL,
    consumed    INTEGER NOT NULL DEFAULT 0,
    consumed_on TEXT,
    PRIMARY KEY (election_id, voter_ref)
);
-- No user id, no timestamp: nothing links a stored ballot to a voter.
CREATE TABLE IF NOT EXISTS encrypted_ballots (
    ballot_id   TEXT PRIMARY KEY,
    election_id INTEGER NOT NULL REFERENCES elections(election_id),
    ciphertext  BLOB NOT NULL,
    wrapped_key BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    tag         BLOB NOT NULL,
    version     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id      INTEGER PRIMARY KEY,
    event_type    TEXT NOT NULL,
    outcome       TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    actor_ref     TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    record_hash   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
    last_event_id INTEGER NOT NULL,
    chain_head    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    signature_ref TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tallies (
    election_id  INTEGER NOT NULL REFERENCES elections(election_id),
    candidate_id INTEGER NOT NULL REFERENCES candidates(candidate_id),
    votes        INTEGER NOT NULL,
    PRIMARY KEY (election_id, candidate_id)
);
"""


def connect(path: str) -> sqlite3.Connection:
    # isolation_level=None -> autocommit; transactions are opened explicitly (BEGIN IMMEDIATE).
    conn = sqlite3.connect(path, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(path: str):
    conn = connect(path)
    conn.executescript(SCHEMA)
    # Migrate databases created before identity-provider and local-demo sign-in fields were added.
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
    if "digilocker_id" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN digilocker_id TEXT")
    if "identity_ref" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN identity_ref TEXT")
    if "identity_kind" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN identity_kind TEXT")
    if "mock_verified" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN mock_verified INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_digilocker_id_unique ON users(digilocker_id)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_identity_ref_unique ON users(identity_ref)")
    conn.close()
