"""Core election logic: casting a ballot (atomic transaction) and tallying."""
import secrets

import audit
from crypto_utils import decrypt_ballot, encrypt_ballot, hmac_hex


class VoteError(Exception):
    """Raised with a short machine code; the web layer maps it to a safe message."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def voter_ref(voterref_key: bytes, user_id: int, election_id: int) -> str:
    """Keyed pseudonym used in the eligibility table (no raw user id stored there)."""
    return hmac_hex(voterref_key, f"voter|{int(user_id)}|{int(election_id)}")


def actor_ref(voterref_key: bytes, user_id: int) -> str:
    return "u-" + hmac_hex(voterref_key, f"actor|{int(user_id)}")[:10]


def insert_ballot(conn, ballot_id, election_id, enc):
    conn.execute(
        "INSERT INTO encrypted_ballots(ballot_id,election_id,ciphertext,wrapped_key,nonce,tag,version)"
        " VALUES (?,?,?,?,?,?,?)",
        (ballot_id, election_id, enc["ciphertext"], enc["wrapped_key"], enc["nonce"], enc["tag"], enc["version"]))


def cast_ballot(conn, public_key, voterref_key, user_id, election_id, candidate_raw):
    """Validate -> consume entitlement -> encrypt -> store -> audit, all in ONE transaction.

    Returns the receipt id. Any failure rolls everything back (no false success, no half-vote).
    """
    try:
        election_id = int(election_id)
        candidate_id = int(str(candidate_raw).strip())
    except (TypeError, ValueError):
        _log_reject(conn, "invalid_input")
        raise VoteError("invalid")
    ref = voter_ref(voterref_key, user_id, election_id)
    conn.execute("BEGIN IMMEDIATE")
    try:
        el = conn.execute("SELECT status FROM elections WHERE election_id=?", (election_id,)).fetchone()
        if not el or el["status"] != "open":
            raise VoteError("closed")
        elig = conn.execute("SELECT consumed FROM eligibility WHERE election_id=? AND voter_ref=?",
                            (election_id, ref)).fetchone()
        if not elig:
            raise VoteError("not_eligible")
        if elig["consumed"]:
            raise VoteError("duplicate")
        if not conn.execute("SELECT 1 FROM candidates WHERE candidate_id=? AND election_id=?",
                            (candidate_id, election_id)).fetchone():
            raise VoteError("invalid")
        cur = conn.execute("UPDATE eligibility SET consumed=1, consumed_on=date('now') "
                           "WHERE election_id=? AND voter_ref=? AND consumed=0", (election_id, ref))
        if cur.rowcount != 1:                      # lost a race with a parallel submission
            raise VoteError("duplicate")
        enc = encrypt_ballot(public_key, election_id, candidate_id)
        receipt = "BAL-" + secrets.token_hex(6).upper()
        insert_ballot(conn, receipt, election_id, enc)
        audit.append_event(conn, "ballot_accepted", "success", "role:voter")
        conn.execute("COMMIT")
        return receipt
    except VoteError as e:
        conn.execute("ROLLBACK")
        _log_reject(conn, e.code)
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        _log_reject(conn, "system_error")
        raise VoteError("system")


def _log_reject(conn, reason):
    try:
        audit.append_event(conn, "ballot_rejected", reason, "role:voter")
    except Exception:
        pass


def tally(conn, private_key, election_id):
    """Decrypt every ballot of a CLOSED election, count votes, cross-check turnout, store results."""
    el = conn.execute("SELECT status FROM elections WHERE election_id=?", (election_id,)).fetchone()
    if not el or el["status"] != "closed":
        raise VoteError("not_closed")
    cands = {r["candidate_id"]: r["display_name"] for r in
             conn.execute("SELECT candidate_id, display_name FROM candidates WHERE election_id=?", (election_id,))}
    counts = {cid: 0 for cid in cands}
    invalid = 0
    rows = conn.execute("SELECT * FROM encrypted_ballots WHERE election_id=?", (election_id,)).fetchall()
    for row in rows:
        try:
            p = decrypt_ballot(private_key, election_id, row)
            if p.get("election_id") == election_id and p.get("candidate_id") in counts:
                counts[p["candidate_id"]] += 1
            else:
                invalid += 1
        except Exception:
            invalid += 1                            # failed authentication tag => tampered ballot
    consumed = conn.execute("SELECT COUNT(*) c FROM eligibility WHERE election_id=? AND consumed=1",
                            (election_id,)).fetchone()["c"]
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM tallies WHERE election_id=?", (election_id,))
        for cid, n in counts.items():
            conn.execute("INSERT INTO tallies(election_id,candidate_id,votes) VALUES (?,?,?)", (election_id, cid, n))
        conn.execute("UPDATE elections SET status='tallied' WHERE election_id=?", (election_id,))
        audit.append_event(conn, "tally_completed",
                           "ok" if (invalid == 0 and consumed == len(rows)) else "discrepancy", "role:admin")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {"ballots": len(rows), "invalid": invalid, "consumed": consumed,
            "consistent": invalid == 0 and consumed == len(rows),
            "counts": {cands[c]: n for c, n in counts.items()}}
