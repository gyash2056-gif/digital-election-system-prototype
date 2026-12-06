# Digital Election System with Cryptographic Encoding — working prototype

A locally hosted web application that implements the design in the mini-project report:
role-based access (Administrator / Voter / Auditor), eligibility enforcement, **hybrid ballot
encryption (AES-256-GCM + RSA-3072/OAEP)**, a **SHA-256 hash-chained audit log** with sealed
checkpoints, and a tally that is only possible with the election key passphrase.

> **Academic prototype.** It demonstrates the concepts on one machine. It is not certified for real
> elections (see *Known limitations*).

## 1. Run it (about 2 minutes)

Requires Python 3.9+.

```bash
pip install -r requirements.txt
python init_demo.py          # creates RSA keys, the SQLite database and demo accounts
python app.py                # then open http://127.0.0.1:5000
```

Start over at any time with `python init_demo.py --reset`.

### DigiLocker sandbox sign-in

The login page uses DigiLocker when sandbox settings are present. The first time each existing
account signs in, the user links it with the username and password already issued by the election
administrator. Later sign-ins use DigiLocker. The password is not used as a regular sign-in method.

Register the exact callback URL in the DigiLocker sandbox portal. For a local run on port 5000, it is:
`http://127.0.0.1:5000/login/digilocker/callback` (use the same host and port to open the app).
Set the values issued for your sandbox app in PowerShell before starting Flask:

```powershell
$env:DIGILOCKER_CLIENT_ID = "your-sandbox-client-id"
$env:DIGILOCKER_CLIENT_SECRET = "your-sandbox-client-secret"
$env:DIGILOCKER_REDIRECT_URI = "http://127.0.0.1:5000/login/digilocker/callback"
python app.py
```

The sandbox authorization/token URLs default to the `dev-meripehchaan.dl6.in` endpoints in the
provided API specification. The flow uses OAuth `state` and PKCE (S256), exchanges the code on the
server, and stores only the returned DigiLocker account ID for linking. DigiLocker handles its OTP;
the app does not collect it. Keep the client secret private and never commit it. A DigiLocker sandbox
account and credentials are required; the sample values in API documentation are not credentials
for this project. Remove `data/election.db` only if you intentionally want to reset all demo data and
links.

### Demo accounts (demo only)

| Role | Username | Password |
|---|---|---|
| Administrator | `admin` | `Admin@2026` |
| Auditor | `auditor` | `Audit@2026` |
| Voters | `voter1` … `voter5` | `Voter@2026` |

Key passphrase needed for the tally: `tally-demo-passphrase`
(set your own *before* the first `init_demo.py` with the environment variable `ELECTION_KEY_PASSPHRASE`).

## 2. Suggested demo for the viva (5 minutes)

1. Sign in as **admin** → *Manage* the sample election → **Open voting**.
2. Sign out, sign in as **voter1** → *Vote now* → choose a candidate → *Review* → *Confirm and submit*.
   Note the **receipt number**. Open `/vote/1` again: the system refuses a second vote.
3. Let voter2–voter4 vote too (voter5 can stay silent to show turnout).
4. Sign in as **admin** → **Close voting** → enter a wrong passphrase (refused) → enter
   `tally-demo-passphrase` → results appear.
5. Sign in as **auditor** → **Verify audit chain** → green “verified”.
6. Show tamper detection: close the app, open `data/election.db` in any SQLite viewer, change the
   `outcome` of any row in `audit_events`, reopen the app and press **Verify audit chain** again → red
   “Integrity problem detected” naming the altered event.

## 3. How the code maps to the report

| Report chapter | Where in the code |
|---|---|
| Hybrid AES + RSA ballot protection | `crypto_utils.py` (`encrypt_ballot`, `decrypt_ballot`) |
| Ballot acceptance algorithm (validate → encrypt → store → mark eligibility → audit, one transaction) | `voting.py` → `cast_ballot()` |
| Duplicate-vote prevention | `eligibility` table + atomic `UPDATE … WHERE consumed=0` in `cast_ballot()` |
| Hash chain / checkpoints (DFD P5, P6) | `audit.py` (`append_event`, `create_checkpoint`, `verify_chain`) |
| Tally and cross-check (DFD P6) | `voting.py` → `tally()` |
| Authentication, lock-out, sessions, CSRF, headers, RBAC | `app.py` |
| Table structure (Chapter 4.8) | `db.py` |
| Screens (Chapter 6) | `templates/` |
| Test-case register (Chapter 8) | `tests/run_tests.py` |

### Security features implemented
* Passwords hashed with scrypt (PBKDF2 fallback); generic login errors; 3 failures → 5-minute lock-out.
* Server-side role checks on every route; denied attempts are written to the audit log.
* CSRF token on every POST; browser-session cookie is non-permanent; reloading an authenticated page signs out; session id resets at login.
* Parameterised SQL only; output auto-escaped; strict Content-Security-Policy and other headers.
* Ballot = AES-256-GCM(random key, random 96-bit nonce, AAD binds it to its election); key wrapped with
  RSA-OAEP(SHA-256). A modified ciphertext fails authentication and is flagged at tally.
* The stored ballot has **no user id and no timestamp**; the eligibility table stores only a keyed
  pseudonym (HMAC) of the voter; accepted-ballot audit events carry only the label `role:voter`.
* The RSA private key is stored **encrypted with a passphrase**; the app can encrypt but cannot decrypt
  until an administrator supplies the passphrase at tally time.
* Audit checkpoints are sealed with an HMAC key and also appended to `data/checkpoints.log`
  (keep a copy of that file outside the machine for stronger evidence).

## 4. Tests

```bash
python tests/run_tests.py
```

Runs 26 automated tests against throw-away databases (your real data is never touched) and prints a
table using the same IDs as the report (AUTH-01 … OPS-01) so the results can be pasted into
*Chapter 8 → Functional Test Results*. Last run: **26 / 26 passed**.

## 5. Files

```
app.py            Flask routes, authentication, sessions, RBAC
voting.py         cast_ballot() and tally()
crypto_utils.py   AES-GCM, RSA-OAEP, key management, password hashing
audit.py          hash-chained log, checkpoints, verification
db.py             SQLite schema
init_demo.py      creates keys, database and demo data
templates/ static/  user interface
tests/run_tests.py  automated test register
data/             created on first run (database, keys, checkpoints.log) – never share this folder
```

## 6. Known limitations (state these honestly in the report)

* **Single machine / localhost only.** No TLS; for any network use, run behind HTTPS.
* The administrator registers voters; **real-world identity proofing is out of scope**.
* The server process can encrypt ballots, so a *compromised server during voting* could in theory
  alter what is encrypted. End-to-end verifiability (voter-side encryption, zero-knowledge proofs,
  mix-nets) is future work.
* An attacker who steals **both** the database and the seal key / external checkpoint log can rewrite
  history undetected (see test AUD-02). Protect `data/keys/` and keep the external log elsewhere.
* Turnout (who voted, not what) is inherently visible to the system because eligibility is consumed.
* Flask’s built-in server is used; use a production WSGI server for anything beyond a demo.
