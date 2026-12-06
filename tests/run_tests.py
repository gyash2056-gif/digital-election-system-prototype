"""Runs the test-case register from Chapter 8 of the report (AUTH-01 ... OPS-01) plus extra checks.

Usage:  python tests/run_tests.py
Each test runs against its own throw-away database, so your real data is never touched.
"""
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module
import audit
import crypto_utils as cu
import db as dbm
import init_demo
import voting

PASSPHRASE = "tally-demo-passphrase"


def make_env():
    """Fresh data dir with keys + demo data (key generation cached once for speed)."""
    d = tempfile.mkdtemp(prefix="es_test_")
    keys = os.path.join(d, "keys")
    if make_env.cache is None:
        make_env.cache = tempfile.mkdtemp(prefix="es_keys_")      # generated once, reused by every test
        cu.generate_key_material(make_env.cache, PASSPHRASE)
        import atexit
        atexit.register(shutil.rmtree, make_env.cache, True)
    shutil.copytree(make_env.cache, keys)
    old = (init_demo.DATA, init_demo.KEYDIR)
    init_demo.DATA, init_demo.KEYDIR = d, keys
    sys.argv = ["init_demo.py"]
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        init_demo.main()
    init_demo.DATA, init_demo.KEYDIR = old
    return d


make_env.cache = None


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = make_env()
        self.app = app_module.create_app(self.dir, testing=True)
        self.c = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    # helpers ---------------------------------------------------------------
    def db(self):
        return dbm.connect(os.path.join(self.dir, "election.db"))

    def token(self, client=None):
        client = client or self.c
        r = client.get("/login")
        return re.search(r'name="csrf_token" value="([^"]+)"', r.get_data(as_text=True)).group(1)

    def login(self, user, pw, client=None):
        client = client or self.c
        return client.post("/login", data={"username": user, "password": pw, "csrf_token": self.token(client)})

    def post(self, path, data=None, client=None):
        client = client or self.c
        with client.session_transaction() as s:
            tok = s.get("csrf") or ""
        d = dict(data or {})
        d["csrf_token"] = tok
        return client.post(path, data=d)

    def new_client(self):
        return self.app.test_client()

    def admin(self):
        self.login("admin", "Admin@2026")

    def open_election(self):
        self.admin()
        self.post("/admin/election/1/status", {"action": "open"})
        self.c.post("/logout", data={"csrf_token": self.token()})

    def vote_as(self, username, cand_id, eid=1):
        cl = self.new_client()
        self.login(username, "Voter@2026", cl)
        r = self.post(f"/vote/{eid}/submit", {"candidate_id": cand_id}, cl)
        return cl, r

    def count(self, table, where="1=1"):
        c = self.db()
        n = c.execute(f"SELECT COUNT(*) n FROM {table} WHERE {where}").fetchone()["n"]
        c.close()
        return n


class Tests(Base):
    # ---------------------------------------------------------------- AUTH
    def test_AUTH_01_valid_login(self):
        """AUTH-01 | Valid credentials | Session created and correct role assigned"""
        r = self.login("voter1", "Voter@2026")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/")
        self.assertEqual(self.c.get("/", follow_redirects=False).headers["Location"], "/voter")
        self.login("admin", "Admin@2026", self.new_client())

    def test_AUTH_02_invalid_password(self):
        """AUTH-02 | Invalid password | Access denied; no sensitive detail exposed"""
        r1 = self.login("voter1", "wrong-password")
        r2 = self.login("no_such_user", "whatever1")
        self.assertEqual((r1.status_code, r2.status_code), (401, 401))
        t1, t2 = r1.get_data(as_text=True), r2.get_data(as_text=True)
        self.assertIn("Invalid username or password.", t1)
        self.assertIn("Invalid username or password.", t2)         # same message: no user enumeration
        self.assertEqual(self.c.get("/voter").status_code, 302)    # still not signed in

    def test_AUTH_02b_lockout(self):
        """AUTH-02b | Repeated failures | Account temporarily locked"""
        for _ in range(5):
            self.login("voter2", "bad-password1")
        r = self.login("voter2", "Voter@2026")                     # correct password, but locked
        self.assertEqual(r.status_code, 429)

    def test_AUTH_03_expired_session(self):
        """AUTH-03 | Expired session | Protected request rejected"""
        self.login("voter1", "Voter@2026")
        with self.c.session_transaction() as s:
            s["last_seen"] = time.time() - 10_000
        r = self.c.get("/voter")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/login"))

    def test_AUTHZ_01_role_enforcement(self):
        """AUTHZ-01 | Voter requests admin endpoint | Request denied server-side"""
        self.login("voter1", "Voter@2026")
        for path in ("/admin", "/admin/election/1", "/audit"):
            self.assertEqual(self.c.get(path).status_code, 403, path)
        r = self.post("/admin/users", {"username": "evil", "full_name": "x", "password": "Password1", "role": "admin"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.count("users", "username='evil'"), 0)

    def test_CSRF_01_missing_token(self):
        """CSRF-01 | POST without CSRF token | Request rejected"""
        self.login("voter1", "Voter@2026")
        self.assertEqual(self.c.post("/logout", data={}).status_code, 400)

    # ---------------------------------------------------------------- VOTING
    def test_VOTE_01_eligible_voter(self):
        """VOTE-01 | Eligible voter submits ballot | Exactly one ballot accepted"""
        self.open_election()
        cl, r = self.vote_as("voter1", 1)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/receipt")
        self.assertIn("BAL-", cl.get("/receipt").get_data(as_text=True))
        self.assertEqual(self.count("encrypted_ballots"), 1)
        self.assertEqual(self.count("eligibility", "consumed=1"), 1)

    def test_VOTE_02_duplicate(self):
        """VOTE-02 | Same voter submits again | Second ballot rejected"""
        self.open_election()
        cl, _ = self.vote_as("voter1", 1)
        r = self.post("/vote/1/submit", {"candidate_id": 2}, cl)
        self.assertEqual(r.status_code, 302)
        self.assertIn("already voted", cl.get("/voter").get_data(as_text=True))
        self.assertEqual(self.count("encrypted_ballots"), 1)

    def test_VOTE_03_closed_election(self):
        """VOTE-03 | Election is closed | Ballot rejected"""
        self.open_election()
        self.admin()
        self.post("/admin/election/1/status", {"action": "close"})
        cl, r = self.vote_as("voter1", 1)
        self.assertIn("not open", cl.get("/voter").get_data(as_text=True))
        self.assertEqual(self.count("encrypted_ballots"), 0)

    def test_VOTE_04_unknown_candidate(self):
        """VOTE-04 | Unknown candidate identifier | Ballot rejected safely"""
        self.open_election()
        for bad in ("999", "-1", "abc", "", "1 OR 1=1"):
            cl, r = self.vote_as("voter3", bad)
            self.assertEqual(r.status_code, 302)
        self.assertEqual(self.count("encrypted_ballots"), 0)
        self.assertEqual(self.count("eligibility", "consumed=1"), 0)   # entitlement not burnt by a bad request

    def test_VOTE_05_not_registered(self):
        """VOTE-05 | Voter not on the eligibility list | Ballot rejected"""
        self.admin()
        self.post("/admin/users", {"username": "outsider", "full_name": "Out Sider", "password": "Outsider1", "role": "voter"})
        self.open_election()
        cl = self.new_client()
        self.login("outsider", "Outsider1", cl)
        self.post("/vote/1/submit", {"candidate_id": 1}, cl)
        self.assertEqual(self.count("encrypted_ballots"), 0)

    # ---------------------------------------------------------------- DB / INPUT
    def test_DB_01_sql_injection(self):
        """DB-01 | SQL injection-style input | Input handled safely; no query manipulation"""
        for payload in ("' OR '1'='1", "admin'--", "x'; DROP TABLE users;--"):
            r = self.login(payload, payload)
            self.assertEqual(r.status_code, 401)
        self.admin()
        self.post("/admin/election/create", {"title": "Robert'); DROP TABLE elections;--"})
        self.assertGreaterEqual(self.count("users"), 7)
        self.assertGreaterEqual(self.count("elections"), 1)             # tables intact
        self.assertEqual(self.count("elections", "title LIKE 'Robert%'"), 1)   # stored as plain text

    def test_XSS_01_output_escaping(self):
        """XSS-01 | Script in candidate name | Rendered as text, not executed"""
        self.admin()
        self.post("/admin/election/1/candidate", {"display_name": "<script>alert(1)</script>"})
        html = self.c.get("/admin/election/1").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    # ---------------------------------------------------------------- AUDIT
    def _populate(self):
        self.open_election()
        self.vote_as("voter1", 1); self.vote_as("voter2", 2); self.vote_as("voter3", 1)
        self.admin()
        self.post("/admin/election/1/status", {"action": "close"})

    def test_AUD_00_clean_chain_verifies(self):
        """AUD-00 | Untouched database | Integrity check passes"""
        self._populate()
        c = self.db()
        r = audit.verify_chain(c, self.app.seal_key)
        self.assertTrue(r["ok"], r["problems"])
        self.assertGreater(r["events"], 5)
        self.assertGreaterEqual(r["checkpoints"], 1)

    def test_AUD_01_alter_record(self):
        """AUD-01 | Alter a record in a copied DB | Integrity check reports mismatch"""
        self._populate()
        c = self.db()
        c.execute("UPDATE audit_events SET outcome='success' WHERE event_type='ballot_accepted' AND event_id=(SELECT MIN(event_id) FROM audit_events WHERE event_type='ballot_accepted')")
        c.execute("UPDATE audit_events SET event_type='ballot_rejected' WHERE event_id=3")
        r = audit.verify_chain(c, self.app.seal_key)
        self.assertFalse(r["ok"])
        self.assertTrue(any("altered" in p for p in r["problems"]), r["problems"])
        # deleting a record is detected too
        c2 = self.db()
        c2.execute("DELETE FROM audit_events WHERE event_id=4")
        self.assertFalse(audit.verify_chain(c2, self.app.seal_key)["ok"])

    def test_AUD_02_alter_chain_and_checkpoint(self):
        """AUD-02 | Alter chain and checkpoint together | Limitation documented (expected threat boundary)"""
        self._populate()
        c = self.db()
        # Attacker rewrites a record, recomputes every later hash, and rewrites the checkpoint row...
        rows = c.execute("SELECT * FROM audit_events ORDER BY event_id").fetchall()
        prev = audit.GENESIS
        for row in rows:
            outcome = "altered-by-attacker" if row["event_id"] == 2 else row["outcome"]
            h = audit._hash(prev, audit._canonical(row["event_id"], row["event_type"], outcome, row["created_at"], row["actor_ref"]))
            c.execute("UPDATE audit_events SET outcome=?, previous_hash=?, record_hash=? WHERE event_id=?", (outcome, prev, h, row["event_id"]))
            prev = h
        c.execute("UPDATE checkpoints SET chain_head=?, last_event_id=?", (prev, rows[-1]["event_id"]))
        # (a) ...without the sealing key, the forged checkpoint is still caught:
        r = audit.verify_chain(c, self.app.seal_key)
        self.assertFalse(r["ok"])
        self.assertTrue(any("seal is invalid" in p for p in r["problems"]))
        # (b) ...but an attacker who ALSO steals the key file can forge a consistent seal (documented limitation):
        for cp in c.execute("SELECT * FROM checkpoints").fetchall():
            seal = audit._seal(self.app.seal_key, cp["last_event_id"], cp["chain_head"], cp["created_at"])
            c.execute("UPDATE checkpoints SET signature_ref=? WHERE checkpoint_id=?", (seal, cp["checkpoint_id"]))
        self.assertTrue(audit.verify_chain(c, self.app.seal_key)["ok"])   # undetected -> keep the key & external log safe

    def test_AUD_03_external_log_exists(self):
        """AUD-03 | Checkpoint written outside the database | External record available"""
        self._populate()
        log = open(os.path.join(self.dir, "checkpoints.log")).read().strip().splitlines()
        self.assertGreaterEqual(len(log), 1)
        self.assertEqual(len(log[-1].split("|")), 4)

    # ---------------------------------------------------------------- CRYPTO / SECRECY
    def test_CRYPTO_01_tally_correct(self):
        """CRYPTO-01 | Close, tally with correct passphrase | Counts match the votes cast"""
        self._populate()
        self.admin()
        r = self.post("/admin/election/1/tally", {"passphrase": PASSPHRASE})
        self.assertEqual(r.status_code, 302)
        c = self.db()
        got = {r["display_name"]: r["votes"] for r in c.execute(
            "SELECT c.display_name, t.votes FROM tallies t JOIN candidates c USING(candidate_id)")}
        self.assertEqual(got, {"Ananya Rao": 2, "Vikram Nair": 1, "Sana Khan": 0})
        self.assertEqual(c.execute("SELECT status FROM elections WHERE election_id=1").fetchone()["status"], "tallied")
        self.assertIn("Ananya Rao", self.c.get("/results/1").get_data(as_text=True))

    def test_CRYPTO_02_wrong_passphrase(self):
        """CRYPTO-02 | Tally with wrong key passphrase | Refused; nothing decrypted"""
        self._populate()
        self.admin()
        self.post("/admin/election/1/tally", {"passphrase": "guess"})
        self.assertEqual(self.count("tallies"), 0)
        self.assertEqual(self.count("elections", "status='closed'"), 1)

    def test_CRYPTO_03_tampered_ballot_detected(self):
        """CRYPTO-03 | Ciphertext modified in the database | Tag check fails; flagged in tally"""
        self._populate()
        c = self.db()
        row = c.execute("SELECT ballot_id, ciphertext FROM encrypted_ballots LIMIT 1").fetchone()
        ct = bytearray(row["ciphertext"]); ct[0] ^= 0x01
        c.execute("UPDATE encrypted_ballots SET ciphertext=? WHERE ballot_id=?", (bytes(ct), row["ballot_id"]))
        priv = cu.load_private_key(os.path.join(self.dir, "keys"), PASSPHRASE)
        summary = voting.tally(c, priv, 1)
        self.assertEqual(summary["invalid"], 1)
        self.assertFalse(summary["consistent"])

    def test_SECRECY_01_no_link_between_voter_and_ballot(self):
        """SECRECY-01 | Inspect stored data | No user id, name or timestamp in ballot records"""
        self._populate()
        c = self.db()
        cols = [r["name"] for r in c.execute("PRAGMA table_info(encrypted_ballots)")]
        self.assertEqual(set(cols), {"ballot_id", "election_id", "ciphertext", "wrapped_key", "nonce", "tag", "version"})
        eligcols = [r["name"] for r in c.execute("PRAGMA table_info(eligibility)")]
        self.assertNotIn("user_id", eligcols)
        raw = b"".join(bytes(r["ciphertext"]) for r in c.execute("SELECT ciphertext FROM encrypted_ballots"))
        self.assertNotIn(b"candidate_id", raw)                     # plaintext fields are not visible
        # audit events for accepted ballots carry only a role label, never a user pseudonym
        actors = {r["actor_ref"] for r in c.execute("SELECT actor_ref FROM audit_events WHERE event_type='ballot_accepted'")}
        self.assertEqual(actors, {"role:voter"})

    def test_CRYPTO_04_each_ballot_unique(self):
        """CRYPTO-04 | Two identical choices | Different ciphertext, nonce and wrapped key"""
        pub = cu.load_public_key(os.path.join(self.dir, "keys"))
        a, b = cu.encrypt_ballot(pub, 1, 1), cu.encrypt_ballot(pub, 1, 1)
        for k in ("ciphertext", "nonce", "wrapped_key"):
            self.assertNotEqual(a[k], b[k])

    def test_CRYPTO_05_ballot_bound_to_election(self):
        """CRYPTO-05 | Ballot replayed into another election | Authentication fails"""
        keys = os.path.join(self.dir, "keys")
        pub, priv = cu.load_public_key(keys), cu.load_private_key(keys, PASSPHRASE)
        enc = cu.encrypt_ballot(pub, 1, 1)
        with self.assertRaises(Exception):
            cu.decrypt_ballot(priv, 2, enc)

    # ---------------------------------------------------------------- OPS
    def test_OPS_01_write_failure_rolls_back(self):
        """OPS-01 | Database write failure | Transaction rolls back; no false success"""
        self.open_election()
        original = voting.insert_ballot
        def boom(*a, **k):
            raise sqlite3.OperationalError("disk I/O error (simulated)")
        voting.insert_ballot = boom
        try:
            cl, r = self.vote_as("voter4", 1)
        finally:
            voting.insert_ballot = original
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.count("encrypted_ballots"), 0)
        self.assertEqual(self.count("eligibility", "consumed=1"), 0)    # entitlement NOT consumed
        self.assertIn("nothing was saved", cl.get("/voter").get_data(as_text=True))
        cl2, r2 = self.vote_as("voter4", 1)                              # voter can retry successfully
        self.assertEqual(r2.headers["Location"], "/receipt")

    def test_OPS_02_security_headers(self):
        """OPS-02 | Response headers | CSP, frame and sniffing protections present"""
        h = self.c.get("/login").headers
        self.assertIn("default-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")

    def test_OPS_03_concurrent_double_submit(self):
        """OPS-03 | Two simultaneous submissions | Only one ballot stored"""
        import threading
        self.open_election()
        clients = []
        for _ in range(2):
            cl = self.new_client(); self.login("voter5", "Voter@2026", cl); clients.append(cl)
        out = []
        def go(cl):
            out.append(self.post("/vote/1/submit", {"candidate_id": 1}, cl).headers["Location"])
        ts = [threading.Thread(target=go, args=(cl,)) for cl in clients]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(self.count("encrypted_ballots"), 1)
        self.assertEqual(sorted(out), ["/receipt", "/voter"])


class Result(unittest.TextTestResult):
    pass


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    results = []
    class R(unittest.TextTestResult):
        def addSuccess(s, t): super().addSuccess(t); results.append((t, "PASS", ""))
        def addFailure(s, t, e): super().addFailure(t, e); results.append((t, "FAIL", s._exc_info_to_string(e, t).splitlines()[-1]))
        def addError(s, t, e): super().addError(t, e); results.append((t, "ERROR", s._exc_info_to_string(e, t).splitlines()[-1]))
    runner = unittest.TextTestRunner(resultclass=R, verbosity=0, stream=open(os.devnull, "w"))
    t0 = time.time()
    out = runner.run(suite)
    print(f"\n{'ID':10s} {'Scenario / expected result':95s} Status")
    print("-" * 118)
    for t, st, msg in sorted(results, key=lambda x: x[0]._testMethodName):
        doc = (t._testMethodDoc or "").strip().split("|")
        tid = doc[0].strip() if doc else t._testMethodName
        desc = " -> ".join(x.strip() for x in doc[1:3]) if len(doc) > 2 else t._testMethodName
        print(f"{tid:10s} {desc[:93]:95s} {st}" + (f"   {msg}" if msg else ""))
    print("-" * 118)
    print(f"{out.testsRun} tests, {len(out.failures)} failed, {len(out.errors)} errors in {time.time()-t0:.1f}s")
    sys.exit(0 if out.wasSuccessful() else 1)
