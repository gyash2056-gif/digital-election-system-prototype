"""Tamper-evident audit log: every record stores SHA-256(previous_hash || canonical record).

Checkpoints store the chain head sealed with an HMAC key kept outside the database, and are also
appended to an external text file, so rewriting the table alone is detectable.
"""
import hmac
import json
from datetime import datetime, timezone

from crypto_utils import hmac_hex, sha256_hex

GENESIS = "0" * 64


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(seq, event_type, outcome, created_at, actor_ref) -> str:
    return json.dumps([seq, event_type, outcome, created_at, actor_ref], separators=(",", ":"))


def _hash(prev: str, canon: str) -> str:
    return sha256_hex((prev + canon).encode())


def append_event(conn, event_type: str, outcome: str, actor_ref: str = "system") -> int:
    """Append one event. Call inside the caller's transaction when atomicity matters."""
    last = conn.execute(
        "SELECT event_id, record_hash FROM audit_events ORDER BY event_id DESC LIMIT 1").fetchone()
    seq = (last["event_id"] if last else 0) + 1
    prev = last["record_hash"] if last else GENESIS
    created = now_iso()
    rec = _hash(prev, _canonical(seq, event_type, outcome, created, actor_ref))
    conn.execute(
        "INSERT INTO audit_events(event_id,event_type,outcome,created_at,actor_ref,previous_hash,record_hash)"
        " VALUES (?,?,?,?,?,?,?)", (seq, event_type, outcome, created, actor_ref, prev, rec))
    return seq


def _seal(seal_key: bytes, last_event_id: int, head: str, created_at: str) -> str:
    return hmac_hex(seal_key, f"{last_event_id}|{head}|{created_at}")


def create_checkpoint(conn, seal_key: bytes, log_path: str = None):
    last = conn.execute(
        "SELECT event_id, record_hash FROM audit_events ORDER BY event_id DESC LIMIT 1").fetchone()
    if not last:
        return None
    created = now_iso()
    seal = _seal(seal_key, last["event_id"], last["record_hash"], created)
    conn.execute("INSERT INTO checkpoints(last_event_id,chain_head,created_at,signature_ref) VALUES (?,?,?,?)",
                 (last["event_id"], last["record_hash"], created, seal))
    if log_path:  # external, append-only record of the chain head
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"{created}|{last['event_id']}|{last['record_hash']}|{seal}\n")
    return {"last_event_id": last["event_id"], "chain_head": last["record_hash"], "created_at": created}


def verify_chain(conn, seal_key: bytes) -> dict:
    problems = []
    prev, expected_seq, count = GENESIS, 1, 0
    for row in conn.execute("SELECT * FROM audit_events ORDER BY event_id"):
        count += 1
        if row["event_id"] != expected_seq:
            problems.append(f"Event sequence broken: expected #{expected_seq} but found #{row['event_id']} "
                            "(record deleted, inserted or reordered).")
            expected_seq = row["event_id"]
        if row["previous_hash"] != prev:
            problems.append(f"Event #{row['event_id']}: link to the previous record is broken.")
        calc = _hash(row["previous_hash"], _canonical(row["event_id"], row["event_type"], row["outcome"],
                                                      row["created_at"], row["actor_ref"]))
        if calc != row["record_hash"]:
            problems.append(f"Event #{row['event_id']}: stored hash does not match its contents (record altered).")
        prev, expected_seq = row["record_hash"], expected_seq + 1
        if len(problems) >= 8:
            problems.append("Further problems not listed.")
            break
    cps = conn.execute("SELECT * FROM checkpoints ORDER BY checkpoint_id").fetchall()
    for cp in cps:
        want = _seal(seal_key, cp["last_event_id"], cp["chain_head"], cp["created_at"])
        if not hmac.compare_digest(want, cp["signature_ref"]):
            problems.append(f"Checkpoint #{cp['checkpoint_id']}: seal is invalid (checkpoint altered).")
            continue
        ev = conn.execute("SELECT record_hash FROM audit_events WHERE event_id=?", (cp["last_event_id"],)).fetchone()
        if not ev:
            problems.append(f"Checkpoint #{cp['checkpoint_id']}: covers event #{cp['last_event_id']} which is "
                            "missing (log truncated).")
        elif ev["record_hash"] != cp["chain_head"]:
            problems.append(f"Checkpoint #{cp['checkpoint_id']}: chain head differs from the log (history rewritten).")
    return {"ok": not problems, "events": count, "checkpoints": len(cps), "problems": problems}
