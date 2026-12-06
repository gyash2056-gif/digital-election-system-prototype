"""Digital Election System with Cryptographic Encoding - Flask prototype (local-first)."""
import os
import re
import secrets
import time
import base64
import hashlib
import hmac
import json
import urllib.parse
import urllib.request
import urllib.error
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request, session, url_for)
from werkzeug.security import check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

import audit
import crypto_utils as cu
import db as dbm
import voting

MAX_ATTEMPTS = 3
LOCK_SECONDS = 300
DUMMY_HASH = cu.hash_password("not-a-real-password")   # equalises timing for unknown users

VOTE_MESSAGES = {
    "closed": "This election is not open for voting.",
    "not_eligible": "You are not eligible to vote in this election.",
    "duplicate": "You have already voted in this election. A vote can be cast only once.",
    "invalid": "Invalid selection. Please choose a candidate from the list.",
    "system": "Your ballot could not be recorded and nothing was saved. Please try again or contact the administrator.",
}

# Fixed sample code for the local classroom simulation only. No SMS is sent.
MOCK_LOGIN_OTP = "123456"


def create_app(data_dir=None, testing=False):
    base = os.path.dirname(os.path.abspath(__file__))
    data_dir = data_dir or os.environ.get("ELECTION_DATA_DIR") or os.path.join(base, "data")
    keydir = os.path.join(data_dir, "keys")
    if not cu.keys_exist(keydir):
        raise RuntimeError("Keys not found. Run:  python init_demo.py")
    app = Flask(__name__)
    app.config.update(
        DB_PATH=os.path.join(data_dir, "election.db"), KEYDIR=keydir,
        LOG_PATH=os.path.join(data_dir, "checkpoints.log"),
        SECRET_KEY=cu.read_secret(keydir, "flask_secret.key"),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        TESTING=testing)
    app.config.update(
        DIGILOCKER_CLIENT_ID=os.environ.get("DIGILOCKER_CLIENT_ID", ""),
        DIGILOCKER_CLIENT_SECRET=os.environ.get("DIGILOCKER_CLIENT_SECRET", ""),
        DIGILOCKER_REDIRECT_URI=os.environ.get("DIGILOCKER_REDIRECT_URI", ""),
        DIGILOCKER_AUTHORIZE_URL=os.environ.get(
            "DIGILOCKER_AUTHORIZE_URL", "https://dev-meripehchaan.dl6.in/public/oauth2/1/authorize"),
        DIGILOCKER_TOKEN_URL=os.environ.get(
            "DIGILOCKER_TOKEN_URL", "https://dev-meripehchaan.dl6.in/public/oauth2/1/token"),
        LOCAL_DEMO_MODE=os.environ.get("LOCAL_DEMO_MODE", "0") == "1",
        TURNSTILE_REQUIRED=os.environ.get("TURNSTILE_REQUIRED", "0") == "1",
        TURNSTILE_SITE_KEY=os.environ.get("TURNSTILE_SITE_KEY", ""),
        TURNSTILE_SECRET_KEY=os.environ.get("TURNSTILE_SECRET_KEY", ""),
        TURNSTILE_HOSTNAME=os.environ.get("TURNSTILE_HOSTNAME", ""),
    )
    if app.config["TURNSTILE_REQUIRED"] and not all((app.config["TURNSTILE_SITE_KEY"], app.config["TURNSTILE_SECRET_KEY"], app.config["TURNSTILE_HOSTNAME"])):
        raise RuntimeError("TURNSTILE_REQUIRED needs TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY, and TURNSTILE_HOSTNAME.")
    if os.environ.get("TRUST_PROXY") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    dbm.init_db(app.config["DB_PATH"])
    app.public_key = cu.load_public_key(keydir)
    app.voterref_key = cu.read_secret(keydir, "voterref.key")
    app.seal_key = cu.read_secret(keydir, "seal.key")

    # ------------------------------------------------------------ helpers
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    def bot_challenge_ok():
        if not app.config["TURNSTILE_REQUIRED"]:
            return True
        token = (request.form.get("cf-turnstile-response") or "").strip()
        if not token or len(token) > 2048:
            return False
        values = {"secret": app.config["TURNSTILE_SECRET_KEY"], "response": token}
        if request.remote_addr:
            values["remoteip"] = request.remote_addr
        body = urllib.parse.urlencode(values).encode("ascii")
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify", data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                result = json.loads(response.read(16384).decode("utf-8"))
            return (result.get("success") is True and
                    result.get("hostname", "").casefold() == app.config["TURNSTILE_HOSTNAME"].casefold())
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
            app.logger.warning("Turnstile validation failed or was unavailable.")
            return False

    def actor(uid):
        return voting.actor_ref(app.voterref_key, uid)

    def log(event, outcome, uid=None):
        audit.append_event(g.db, event, outcome, actor(uid) if uid else "anonymous")

    def require(*roles):
        def deco(f):
            @wraps(f)
            def wrapper(*a, **k):
                if not g.user:
                    return redirect(url_for("login"))
                if roles and g.user["role"] not in roles:
                    log("authorization_denied", request.endpoint or "?", g.user["user_id"])
                    abort(403)
                return f(*a, **k)
            return wrapper
        return deco

    # ------------------------------------------------------------ lifecycle
    @app.before_request
    def load_user():
        g.db = dbm.connect(app.config["DB_PATH"])
        g.user = None
        uid = session.get("uid")
        if uid:
            u = g.db.execute("SELECT * FROM users WHERE user_id=? AND active=1", (uid,)).fetchone()
            if u:
                g.user = u
            else:
                session.clear()
        if request.method == "POST":
            tok = request.form.get("csrf_token", "")
            if not tok or not secrets.compare_digest(tok, session.get("csrf", "")):
                abort(400)

    @app.teardown_request
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def inject():
        return {"user": g.get("user"), "turnstile_required": app.config["TURNSTILE_REQUIRED"],
                "turnstile_site_key": app.config["TURNSTILE_SITE_KEY"]}

    for code, text in ((400, "The request could not be processed."), (403, "You do not have permission to open this page."),
                       (404, "The page you asked for does not exist."), (500, "Something went wrong. Nothing sensitive was shown.")):
        app.register_error_handler(code, lambda e, code=code, text=text: (render_template("error.html", code=code, text=text), code))

    # ------------------------------------------------------------ auth
    @app.route("/healthz")
    def healthz():
        g.db.execute("SELECT 1")
        return "ok", 200

    @app.route("/")
    def home():
        if not g.user:
            return redirect(url_for("login"))
        return redirect({"admin": "/admin", "auditor": "/audit", "voter": "/voter"}[g.user["role"]])

    @app.route("/account")
    @require()
    def account():
        return render_template("account.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            if not app.config["LOCAL_DEMO_MODE"]:
                abort(405)
            if not bot_challenge_ok():
                flash("Please complete the bot verification and try again.", "error")
                return render_template("login.html", digilocker_configured=False, demo_mode=True), 400
            username = (request.form.get("username") or "").strip()[:64]
            password = request.form.get("password") or ""
            u = g.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            now = time.time()
            if u and u["active"] and u["locked_until"] > now:
                check_password_hash(DUMMY_HASH, password)
                wait_minutes = max(1, (int(u["locked_until"] - now) + 59) // 60)
                flash(f"This account is temporarily locked. Try again in about {wait_minutes} minute(s).", "error")
                return render_template("login.html", digilocker_configured=False,
                                       demo_mode=True), 429
            if u and u["active"] and check_password_hash(u["password_hash"], password):
                session.clear()
                session["pending_demo_login"] = {
                    "uid": u["user_id"],
                    "step": "aadhaar" if u["identity_kind"] == "aadhaar" and u["identity_ref"] else "otp",
                    "expires": now + 300,
                    "attempts": 0,
                }
                csrf_token()
                log("demo_login", "password_ok", u["user_id"])
                return redirect(url_for("demo_login_aadhaar" if u["identity_kind"] == "aadhaar" and u["identity_ref"] else "demo_login_otp"))
            if u:
                n = u["failed_attempts"] + 1
                lock = now + LOCK_SECONDS if n >= MAX_ATTEMPTS else 0
                g.db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE user_id=?",
                             (0 if lock else n, lock, u["user_id"]))
                log("demo_login", "failed", u["user_id"])
                if lock:
                    flash(f"Incorrect password. This account is locked for {LOCK_SECONDS // 60} minutes after {MAX_ATTEMPTS} failed attempts.", "error")
                else:
                    remaining = MAX_ATTEMPTS - n
                    flash(f"Incorrect password. {remaining} attempt(s) left before a {LOCK_SECONDS // 60}-minute lockout.", "error")
            else:
                check_password_hash(DUMMY_HASH, password)
                log("demo_login", "failed")
                flash("Invalid demo username or password.", "error")
            return render_template("login.html", digilocker_configured=False,
                                   demo_mode=True), 401
        configured = all((app.config["DIGILOCKER_CLIENT_ID"], app.config["DIGILOCKER_CLIENT_SECRET"],
                          app.config["DIGILOCKER_REDIRECT_URI"]))
        return render_template("login.html", digilocker_configured=configured,
                               demo_mode=app.config["LOCAL_DEMO_MODE"])

    def _finish_login(u):
        g.db.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE user_id=?", (u["user_id"],))
        session.clear()  # prevents session fixation
        session.permanent = False
        session["uid"] = u["user_id"]
        csrf_token()
        audit.append_event(g.db, "login", "success", actor(u["user_id"]))
        return redirect(url_for("home"))

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if not app.config["LOCAL_DEMO_MODE"]:
            abort(404)
        if request.method == "GET":
            return render_template("signup.html")
        if not bot_challenge_ok():
            flash("Please complete the bot verification and try again.", "error")
            return render_template("signup.html"), 400
        username = (request.form.get("username") or "").strip()
        full_name = (request.form.get("full_name") or "").strip()
        password = request.form.get("password") or ""
        confirmation = request.form.get("confirm_password") or ""
        aadhaar_number = (request.form.get("aadhaar_number") or "").strip()
        identity_ref = (hmac.new(app.config["SECRET_KEY"], aadhaar_number.encode("ascii"), hashlib.sha256).hexdigest()
                        if re.fullmatch(r"[0-9]{12}", aadhaar_number) else "")
        valid_username = re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username)
        valid_password = re.fullmatch(r"(?=.*[A-Za-z])(?=.*\d).{8,128}", password)
        errors = []
        if not valid_username:
            errors.append("Username must be 3-32 letters, digits, dots, underscores or hyphens.")
        if not 2 <= len(full_name) <= 80:
            errors.append("Enter your name (2-80 characters).")
        if not valid_password or password.lower() == username.lower():
            errors.append("Password must be 8-128 characters with at least one letter and one number.")
        if password != confirmation:
            errors.append("The passwords do not match.")
        if not re.fullmatch(r"[0-9]{12}", aadhaar_number):
            errors.append("Enter exactly 12 digits for the fake demo Aadhaar number.")
        if valid_username and g.db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            errors.append("That username is already in use.")
        if re.fullmatch(r"[0-9]{12}", aadhaar_number) and g.db.execute(
                "SELECT 1 FROM users WHERE identity_ref=?", (identity_ref,)).fetchone():
            errors.append("That fake demo number has already been used.")
        if errors:
            for message in errors:
                flash(message, "error")
            return render_template("signup.html"), 400
        try:
            cur = g.db.execute(
                "INSERT INTO users(username,full_name,password_hash,identity_ref,identity_kind,"
                "mock_verified,role) VALUES (?,?,?,?,?,1,'voter')",
                (username, full_name, cu.hash_password(password), identity_ref, "aadhaar"))
        except Exception:
            app.logger.exception("Local demo signup failed")
            flash("Signup could not be completed. Check that the username and mock ID are unused.", "error")
            return render_template("signup.html"), 400
        log("demo_signup", "fake_identity_saved", cur.lastrowid)
        flash("Demo account created. An administrator must add you to an election before you can vote.", "ok")
        return redirect(url_for("login"))

    @app.route("/login/verify-otp", methods=["GET", "POST"])
    def demo_login_otp():
        pending = session.get("pending_demo_login")
        if not app.config["LOCAL_DEMO_MODE"] or not pending or pending.get("step") != "otp":
            return redirect(url_for("login"))
        if time.time() > pending.get("expires", 0) or pending.get("attempts", 0) >= 5:
            session.pop("pending_demo_login", None)
            flash("The sample OTP expired. Sign in again.", "error")
            return redirect(url_for("login"))
        if request.method == "GET":
            return render_template("login_otp.html")
        entered = (request.form.get("otp") or "").strip()
        if not re.fullmatch(r"[0-9]{6}", entered) or not secrets.compare_digest(entered, MOCK_LOGIN_OTP):
            pending["attempts"] += 1
            session["pending_demo_login"] = pending
            log("demo_login", "bad_otp", pending["uid"])
            flash("Incorrect sample OTP. For this local demo, enter 123456.", "error")
            return render_template("login_otp.html"), 401
        session.pop("pending_demo_login", None)
        u = g.db.execute("SELECT * FROM users WHERE user_id=? AND active=1", (pending["uid"],)).fetchone()
        if not u:
            flash("This account is inactive. Contact the administrator.", "error")
            return redirect(url_for("login"))
        log("demo_login", "otp_verified", u["user_id"])
        return _finish_login(u)

    @app.route("/login/verify-aadhaar", methods=["GET", "POST"])
    def demo_login_aadhaar():
        pending = session.get("pending_demo_login")
        if not app.config["LOCAL_DEMO_MODE"] or not pending or pending.get("step") != "aadhaar":
            return redirect(url_for("login"))
        if time.time() > pending.get("expires", 0) or pending.get("attempts", 0) >= 5:
            session.pop("pending_demo_login", None)
            flash("Verification expired. Sign in again.", "error")
            return redirect(url_for("login"))
        if request.method == "GET":
            return render_template("login_aadhaar.html")
        aadhaar_number = (request.form.get("aadhaar_number") or "").strip()
        if re.fullmatch(r"[0-9]{12}", aadhaar_number):
            digest = hmac.new(app.config["SECRET_KEY"], aadhaar_number.encode("ascii"), hashlib.sha256).hexdigest()
        else:
            digest = ""
        u = g.db.execute("SELECT * FROM users WHERE user_id=? AND active=1", (pending["uid"],)).fetchone()
        if not u or not digest or not secrets.compare_digest(digest, u["identity_ref"] or ""):
            pending["attempts"] += 1
            session["pending_demo_login"] = pending
            log("demo_login", "aadhaar_mismatch", pending["uid"])
            flash("Number does not match this account. Enter the correct 12-digit demo number and try again.", "error")
            return render_template("login_aadhaar.html"), 401
        pending["step"] = "otp"
        pending["attempts"] = 0
        session["pending_demo_login"] = pending
        log("demo_login", "aadhaar_matched", pending["uid"])
        flash("Demo number matched. Continue with the sample OTP: 123456.", "ok")
        return redirect(url_for("demo_login_otp"))

    @app.route("/login/digilocker", methods=["GET", "POST"])
    def digilocker_login():
        if request.method == "GET" and app.config["TURNSTILE_REQUIRED"]:
            abort(405)
        if request.method == "POST" and not bot_challenge_ok():
            flash("Please complete the bot verification and try again.", "error")
            return render_template("login.html", digilocker_configured=True, demo_mode=False), 400
        if not all((app.config["DIGILOCKER_CLIENT_ID"], app.config["DIGILOCKER_CLIENT_SECRET"],
                    app.config["DIGILOCKER_REDIRECT_URI"])):
            flash("DigiLocker sandbox settings are missing. Ask the administrator to configure the app.", "error")
            return redirect(url_for("login"))
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        state = secrets.token_urlsafe(32)
        session["dl_oauth"] = {"state": state, "verifier": verifier, "started": time.time()}
        params = {
            "client_id": app.config["DIGILOCKER_CLIENT_ID"], "response_type": "code",
            "redirect_uri": app.config["DIGILOCKER_REDIRECT_URI"], "state": state,
            "Code_challenge": challenge, "Code_challenge_method": "S256",
        }
        return redirect(app.config["DIGILOCKER_AUTHORIZE_URL"] + "?" + urllib.parse.urlencode(params))

    @app.route("/login/digilocker/callback")
    def digilocker_callback():
        oauth = session.pop("dl_oauth", None)
        returned_state = request.args.get("state", "")
        code = request.args.get("code", "")
        if (not oauth or time.time() - oauth.get("started", 0) > 600 or not returned_state
                or not secrets.compare_digest(returned_state, oauth.get("state", ""))):
            flash("DigiLocker sign-in could not be verified. Please start again.", "error")
            return redirect(url_for("login"))
        if request.args.get("error") or not code:
            flash("DigiLocker sign-in was cancelled or not completed.", "error")
            return redirect(url_for("login"))
        form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": app.config["DIGILOCKER_REDIRECT_URI"],
            "code_verifier": oauth["verifier"], "client_id": app.config["DIGILOCKER_CLIENT_ID"],
            "client_secret": app.config["DIGILOCKER_CLIENT_SECRET"],
        }).encode("ascii")
        req = urllib.request.Request(app.config["DIGILOCKER_TOKEN_URL"], data=form,
                                     headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                payload = json.loads(response.read(65536).decode("utf-8"))
            locker_id = payload.get("digilocker_id")
            name = (payload.get("name") or "").strip()[:120]
            if not isinstance(locker_id, str) or not locker_id or len(locker_id) > 128:
                raise ValueError("DigiLocker response did not include an identity")
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, json.JSONDecodeError):
            app.logger.exception("DigiLocker token exchange failed")
            flash("DigiLocker could not complete sign-in. Please try again.", "error")
            return redirect(url_for("login"))
        u = g.db.execute("SELECT * FROM users WHERE digilocker_id=? AND active=1", (locker_id,)).fetchone()
        if u:
            return _finish_login(u)
        session["pending_digilocker"] = {"id": locker_id, "name": name, "started": time.time()}
        return redirect(url_for("link_digilocker"))

    @app.route("/login/link-digilocker", methods=["GET", "POST"])
    def link_digilocker():
        pending = session.get("pending_digilocker")
        if not pending or time.time() - pending.get("started", 0) > 600:
            session.pop("pending_digilocker", None)
            flash("Start with DigiLocker before linking an account.", "error")
            return redirect(url_for("login"))
        if request.method == "GET":
            return render_template("link_digilocker.html", name=pending.get("name", ""))
        if not bot_challenge_ok():
            flash("Please complete the bot verification and try again.", "error")
            return render_template("link_digilocker.html", name=pending.get("name", "")), 400
        username = (request.form.get("username") or "").strip()[:64]
        password = request.form.get("password") or ""
        u = g.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        now = time.time()
        if u and u["active"] and u["locked_until"] > now:
            check_password_hash(DUMMY_HASH, password)
            wait_minutes = max(1, (int(u["locked_until"] - now) + 59) // 60)
            flash(f"This account is temporarily locked. Try again in about {wait_minutes} minute(s).", "error")
            return render_template("link_digilocker.html", name=pending.get("name", "")), 429
        if not u or not u["active"] or not check_password_hash(u["password_hash"], password):
            if u:
                n = u["failed_attempts"] + 1
                lock = now + LOCK_SECONDS if n >= MAX_ATTEMPTS else 0
                g.db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE user_id=?",
                             (0 if lock else n, lock, u["user_id"]))
                log("digilocker_link", "failed", u["user_id"])
                if lock:
                    flash(f"Incorrect account password. This account is locked for {LOCK_SECONDS // 60} minutes after {MAX_ATTEMPTS} failed attempts.", "error")
                else:
                    remaining = MAX_ATTEMPTS - n
                    flash(f"Incorrect account password. {remaining} attempt(s) left before a {LOCK_SECONDS // 60}-minute lockout.", "error")
            else:
                check_password_hash(DUMMY_HASH, password)
                log("digilocker_link", "failed")
                flash("Account details could not be verified.", "error")
            return render_template("link_digilocker.html", name=pending.get("name", "")), 401
        try:
            cur = g.db.execute("UPDATE users SET digilocker_id=? WHERE user_id=? AND digilocker_id IS NULL",
                               (pending["id"], u["user_id"]))
            if cur.rowcount != 1:
                flash("This account is already linked. Sign in with its linked DigiLocker account.", "error")
                return redirect(url_for("login"))
        except Exception:
            app.logger.exception("DigiLocker account link failed")
            flash("This DigiLocker account may already be linked to another user.", "error")
            return redirect(url_for("login"))
        session.pop("pending_digilocker", None)
        log("digilocker_link", "success", u["user_id"])
        return _finish_login(u)

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.user:
            log("logout", "success", g.user["user_id"])
        session.clear()
        return redirect(url_for("login"))

    # ------------------------------------------------------------ voter
    @app.route("/voter")
    @require("voter")
    def voter_home():
        items = []
        for e in g.db.execute("SELECT * FROM elections WHERE status!='draft' ORDER BY election_id DESC"):
            ref = voting.voter_ref(app.voterref_key, g.user["user_id"], e["election_id"])
            el = g.db.execute("SELECT consumed FROM eligibility WHERE election_id=? AND voter_ref=?",
                              (e["election_id"], ref)).fetchone()
            if el is None:
                continue
            items.append({"e": e, "voted": bool(el["consumed"])})
        return render_template("voter.html", items=items)

    def _voter_election(eid):
        e = g.db.execute("SELECT * FROM elections WHERE election_id=?", (eid,)).fetchone()
        if not e:
            abort(404)
        ref = voting.voter_ref(app.voterref_key, g.user["user_id"], eid)
        el = g.db.execute("SELECT consumed FROM eligibility WHERE election_id=? AND voter_ref=?", (eid, ref)).fetchone()
        return e, el

    @app.route("/vote/<int:eid>")
    @require("voter")
    def vote(eid):
        e, el = _voter_election(eid)
        if e["status"] != "open" or el is None or el["consumed"]:
            flash(VOTE_MESSAGES["closed" if e["status"] != "open" else ("not_eligible" if el is None else "duplicate")], "error")
            return redirect(url_for("voter_home"))
        cands = g.db.execute("SELECT * FROM candidates WHERE election_id=? ORDER BY display_name", (eid,)).fetchall()
        return render_template("vote.html", e=e, cands=cands)

    @app.route("/vote/<int:eid>/confirm", methods=["POST"])
    @require("voter")
    def vote_confirm(eid):
        e, el = _voter_election(eid)
        cand = None
        try:
            cand = g.db.execute("SELECT * FROM candidates WHERE candidate_id=? AND election_id=?",
                                (int(request.form.get("candidate_id", "")), eid)).fetchone()
        except ValueError:
            pass
        if e["status"] != "open" or el is None or el["consumed"] or not cand:
            flash(VOTE_MESSAGES["invalid"], "error")
            return redirect(url_for("vote", eid=eid))
        return render_template("confirm.html", e=e, cand=cand)

    @app.route("/vote/<int:eid>/submit", methods=["POST"])
    @require("voter")
    def vote_submit(eid):
        try:
            receipt = voting.cast_ballot(g.db, app.public_key, app.voterref_key, g.user["user_id"], eid,
                                         request.form.get("candidate_id"))
        except voting.VoteError as e:
            flash(VOTE_MESSAGES.get(e.code, VOTE_MESSAGES["system"]), "error")
            return redirect(url_for("voter_home"))
        session["receipt"] = {"id": receipt, "election_id": eid}
        return redirect(url_for("receipt"))

    @app.route("/receipt")
    @require("voter")
    def receipt():
        r = session.pop("receipt", None)
        if not r:
            return redirect(url_for("voter_home"))
        e = g.db.execute("SELECT title FROM elections WHERE election_id=?", (r["election_id"],)).fetchone()
        return render_template("receipt.html", r=r, e=e)

    @app.route("/receipt/check", methods=["GET", "POST"])
    @require("voter")
    def receipt_check():
        found = None
        if request.method == "POST":
            rid = (request.form.get("receipt") or "").strip().upper()[:32]
            row = g.db.execute("SELECT b.ballot_id, e.title FROM encrypted_ballots b JOIN elections e "
                               "ON e.election_id=b.election_id WHERE b.ballot_id=?", (rid,)).fetchone()
            found = {"ok": bool(row), "title": row["title"] if row else None, "id": rid}
        return render_template("check_receipt.html", found=found)

    @app.route("/results/<int:eid>")
    @require()
    def results(eid):
        e = g.db.execute("SELECT * FROM elections WHERE election_id=?", (eid,)).fetchone()
        if not e or e["status"] != "tallied":
            abort(404)
        rows = g.db.execute("SELECT c.display_name, t.votes FROM tallies t JOIN candidates c ON c.candidate_id=t.candidate_id "
                            "WHERE t.election_id=? ORDER BY t.votes DESC, c.display_name", (eid,)).fetchall()
        total = sum(r["votes"] for r in rows)
        registered = g.db.execute("SELECT COUNT(*) c FROM eligibility WHERE election_id=?", (eid,)).fetchone()["c"]
        top = rows[0]["votes"] if rows else 0
        winners = [r["display_name"] for r in rows if r["votes"] == top and top > 0]
        return render_template("results.html", e=e, rows=rows, total=total, registered=registered, winners=winners)

    # ------------------------------------------------------------ admin
    PASSWORD_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*\d).{8,128}$")

    @app.route("/admin")
    @require("admin")
    def admin():
        elections = g.db.execute(
            "SELECT e.*, (SELECT COUNT(*) FROM candidates c WHERE c.election_id=e.election_id) AS n_cands,"
            " (SELECT COUNT(*) FROM eligibility l WHERE l.election_id=e.election_id) AS n_elig,"
            " (SELECT COUNT(*) FROM encrypted_ballots b WHERE b.election_id=e.election_id) AS n_ballots "
            "FROM elections e ORDER BY election_id DESC").fetchall()
        users = g.db.execute("SELECT user_id, username, full_name, role, active FROM users ORDER BY role, username").fetchall()
        return render_template("admin.html", elections=elections, users=users)

    @app.route("/admin/users", methods=["POST"])
    @require("admin")
    def admin_user_create():
        username = (request.form.get("username") or "").strip()
        full = (request.form.get("full_name") or "").strip()
        pw = request.form.get("password") or ""
        role = request.form.get("role")
        if not re.match(r"^[A-Za-z0-9_.-]{3,32}$", username) or not full or len(full) > 80 or role not in ("admin", "voter", "auditor"):
            flash("Enter a valid username (3-32 letters/digits), full name and role.", "error")
        elif not PASSWORD_RE.match(pw) or pw.lower() == username.lower():
            flash("Password must be at least 8 characters and contain letters and digits.", "error")
        elif g.db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            flash("That username is already in use.", "error")
        else:
            g.db.execute("INSERT INTO users(username,full_name,password_hash,role) VALUES (?,?,?,?)",
                         (username, full, cu.hash_password(pw), role))
            log("user_created", role, g.user["user_id"])
            flash(f"Account '{username}' created.", "ok")
        return redirect(url_for("admin"))

    @app.route("/admin/election/create", methods=["POST"])
    @require("admin")
    def election_create():
        title = (request.form.get("title") or "").strip()
        if not 3 <= len(title) <= 120:
            flash("Election title must be 3-120 characters.", "error")
            return redirect(url_for("admin"))
        cur = g.db.execute("INSERT INTO elections(title) VALUES (?)", (title,))
        log("election_created", "draft", g.user["user_id"])
        return redirect(url_for("election_admin", eid=cur.lastrowid))

    def _election_or_404(eid):
        e = g.db.execute("SELECT * FROM elections WHERE election_id=?", (eid,)).fetchone()
        if not e:
            abort(404)
        return e

    @app.route("/admin/election/<int:eid>")
    @require("admin")
    def election_admin(eid):
        e = _election_or_404(eid)
        cands = g.db.execute("SELECT * FROM candidates WHERE election_id=? ORDER BY display_name", (eid,)).fetchall()
        registered, available = [], []
        refs = {r["voter_ref"] for r in g.db.execute("SELECT voter_ref FROM eligibility WHERE election_id=?", (eid,))}
        for u in g.db.execute("SELECT user_id, username, full_name FROM users WHERE role='voter' AND active=1 ORDER BY full_name"):
            (registered if voting.voter_ref(app.voterref_key, u["user_id"], eid) in refs else available).append(u)
        n_ballots = g.db.execute("SELECT COUNT(*) c FROM encrypted_ballots WHERE election_id=?", (eid,)).fetchone()["c"]
        n_voted = g.db.execute("SELECT COUNT(*) c FROM eligibility WHERE election_id=? AND consumed=1", (eid,)).fetchone()["c"]
        return render_template("election_admin.html", e=e, cands=cands, registered=registered, available=available,
                               n_ballots=n_ballots, n_voted=n_voted)

    @app.route("/admin/election/<int:eid>/candidate", methods=["POST"])
    @require("admin")
    def candidate_add(eid):
        e = _election_or_404(eid)
        name = (request.form.get("display_name") or "").strip()
        if e["status"] != "draft":
            flash("Candidates can only be changed while the election is in draft.", "error")
        elif not 2 <= len(name) <= 80:
            flash("Candidate name must be 2-80 characters.", "error")
        elif g.db.execute("SELECT 1 FROM candidates WHERE election_id=? AND display_name=?", (eid, name)).fetchone():
            flash("That candidate is already listed.", "error")
        else:
            g.db.execute("INSERT INTO candidates(election_id, display_name) VALUES (?,?)", (eid, name))
            log("candidate_added", "ok", g.user["user_id"])
        return redirect(url_for("election_admin", eid=eid))

    @app.route("/admin/election/<int:eid>/eligible", methods=["POST"])
    @require("admin")
    def eligible_add(eid):
        e = _election_or_404(eid)
        if e["status"] != "draft":
            flash("The voter list can only be changed while the election is in draft.", "error")
            return redirect(url_for("election_admin", eid=eid))
        added = 0
        for raw in request.form.getlist("user_id"):
            try:
                uid = int(raw)
            except ValueError:
                continue
            if g.db.execute("SELECT 1 FROM users WHERE user_id=? AND role='voter' AND active=1", (uid,)).fetchone():
                cur = g.db.execute("INSERT OR IGNORE INTO eligibility(election_id, voter_ref) VALUES (?,?)",
                                   (eid, voting.voter_ref(app.voterref_key, uid, eid)))
                added += cur.rowcount
        if added:
            log("eligibility_added", str(added), g.user["user_id"])
            flash(f"{added} voter(s) added to the eligibility list.", "ok")
        return redirect(url_for("election_admin", eid=eid))

    @app.route("/admin/election/<int:eid>/eligible/remove", methods=["POST"])
    @require("admin")
    def eligible_remove(eid):
        e = _election_or_404(eid)
        if e["status"] != "draft":
            flash("The voter list can only be changed while the election is in draft.", "error")
            return redirect(url_for("election_admin", eid=eid))
        removed = 0
        for raw in request.form.getlist("user_id"):
            try:
                uid = int(raw)
            except ValueError:
                continue
            if not g.db.execute("SELECT 1 FROM users WHERE user_id=? AND role='voter'", (uid,)).fetchone():
                continue
            ref = voting.voter_ref(app.voterref_key, uid, eid)
            removed += g.db.execute("DELETE FROM eligibility WHERE election_id=? AND voter_ref=?",
                                     (eid, ref)).rowcount
        if removed:
            log("eligibility_removed", str(removed), g.user["user_id"])
            flash(f"{removed} voter(s) removed from the eligibility list.", "ok")
        else:
            flash("Select at least one registered voter to remove.", "info")
        return redirect(url_for("election_admin", eid=eid))

    @app.route("/admin/election/<int:eid>/status", methods=["POST"])
    @require("admin")
    def election_status(eid):
        e = _election_or_404(eid)
        action = request.form.get("action")
        if action == "open" and e["status"] == "draft":
            n_c = g.db.execute("SELECT COUNT(*) c FROM candidates WHERE election_id=?", (eid,)).fetchone()["c"]
            n_e = g.db.execute("SELECT COUNT(*) c FROM eligibility WHERE election_id=?", (eid,)).fetchone()["c"]
            if n_c < 2 or n_e < 1:
                flash("Add at least two candidates and one eligible voter before opening.", "error")
            else:
                g.db.execute("UPDATE elections SET status='open', opens_at=? WHERE election_id=?", (audit.now_iso(), eid))
                log("election_opened", "ok", g.user["user_id"])
                flash("Election is now open for voting.", "ok")
        elif action == "close" and e["status"] == "open":
            g.db.execute("UPDATE elections SET status='closed', closes_at=? WHERE election_id=?", (audit.now_iso(), eid))
            log("election_closed", "ok", g.user["user_id"])
            audit.create_checkpoint(g.db, app.seal_key, app.config["LOG_PATH"])
            flash("Election closed. An audit checkpoint was recorded.", "ok")
        else:
            flash("That action is not available in the current state.", "error")
        return redirect(url_for("election_admin", eid=eid))

    @app.route("/admin/election/<int:eid>/tally", methods=["POST"])
    @require("admin")
    def election_tally(eid):
        e = _election_or_404(eid)
        if e["status"] != "closed":
            flash("Only a closed election can be tallied.", "error")
            return redirect(url_for("election_admin", eid=eid))
        try:
            priv = cu.load_private_key(app.config["KEYDIR"], request.form.get("passphrase") or "")
        except Exception:
            log("tally_attempt", "bad_passphrase", g.user["user_id"])
            flash("The key passphrase is incorrect. Tally not started.", "error")
            return redirect(url_for("election_admin", eid=eid))
        summary = voting.tally(g.db, priv, eid)
        audit.create_checkpoint(g.db, app.seal_key, app.config["LOG_PATH"])
        if not summary["consistent"]:
            flash("Tally finished with a DISCREPANCY: ballots stored, invalid ballots and votes cast do not agree. "
                  "Run the audit verification.", "error")
        else:
            flash(f"Tally complete: {summary['ballots']} ballots decrypted and verified.", "ok")
        return redirect(url_for("results", eid=eid))

    # ------------------------------------------------------------ audit
    @app.route("/audit")
    @require("auditor", "admin")
    def audit_home():
        events = g.db.execute("SELECT * FROM audit_events ORDER BY event_id DESC LIMIT 40").fetchall()
        n_events = g.db.execute("SELECT COUNT(*) c FROM audit_events").fetchone()["c"]
        head = g.db.execute("SELECT record_hash FROM audit_events ORDER BY event_id DESC LIMIT 1").fetchone()
        cps = g.db.execute("SELECT COUNT(*) c FROM checkpoints").fetchone()["c"]
        board = g.db.execute(
            "SELECT e.election_id, e.title, e.status,"
            " (SELECT COUNT(*) FROM encrypted_ballots b WHERE b.election_id=e.election_id) AS stored,"
            " (SELECT COUNT(*) FROM eligibility l WHERE l.election_id=e.election_id AND l.consumed=1) AS consumed "
            "FROM elections e WHERE e.status!='draft' ORDER BY e.election_id DESC").fetchall()
        return render_template("audit.html", events=events, n_events=n_events, head=head["record_hash"] if head else "-",
                               cps=cps, board=board)

    @app.route("/audit/verify", methods=["POST"])
    @require("auditor", "admin")
    def audit_verify():
        result = audit.verify_chain(g.db, app.seal_key)
        log("integrity_check", "pass" if result["ok"] else "FAIL", g.user["user_id"])
        return render_template("audit_result.html", r=result)

    @app.route("/audit/checkpoint", methods=["POST"])
    @require("auditor", "admin")
    def audit_checkpoint():
        cp = audit.create_checkpoint(g.db, app.seal_key, app.config["LOG_PATH"])
        log("checkpoint_created", "ok", g.user["user_id"])
        flash(f"Checkpoint saved at event #{cp['last_event_id']}." if cp else "Nothing to checkpoint yet.", "ok")
        return redirect(url_for("audit_home"))

    @app.route("/audit/ballots/<int:eid>")
    @require("auditor", "admin")
    def audit_ballots(eid):
        e = _election_or_404(eid)
        rows = g.db.execute("SELECT ballot_id, ciphertext FROM encrypted_ballots WHERE election_id=? ORDER BY ballot_id", (eid,)).fetchall()
        items = [{"id": r["ballot_id"], "digest": cu.sha256_hex(bytes(r["ciphertext"]))[:24]} for r in rows]
        return render_template("audit_ballots.html", e=e, items=items)

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
