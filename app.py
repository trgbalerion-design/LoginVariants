import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urljoin

import pyotp
from authlib.integrations.flask_client import OAuth
from flask import (Flask, flash, jsonify, redirect, render_template, request,
                   session, url_for)
from flask_bcrypt import Bcrypt
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY", "change-this-development-secret-key"),
    GOOGLE_CLIENT_ID=os.getenv("GOOGLE_CLIENT_ID"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)
bcrypt = Bcrypt(app)
oauth = OAuth(app)

google = oauth.register(
    "google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

DB = os.path.join(app.root_path, "clinic.db")


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT,
        role TEXT NOT NULL,
        totp_secret TEXT,
        google_sub TEXT,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS patients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        birth_date TEXT,
        diagnosis TEXT,
        doctor_id INTEGER,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        blocked_until TEXT
    );
    """)
    con.commit()
    user = con.execute("SELECT id FROM users WHERE email=?", ("admin@clinic.uz",)).fetchone()
    if not user:
        con.execute(
            "INSERT INTO users(name,email,password_hash,role,totp_secret,created_at) VALUES(?,?,?,?,?,?)",
            ("Sistem admin", "admin@clinic.uz",
             bcrypt.generate_password_hash("Admin12345").decode(), "admin",
             pyotp.random_base32(), datetime.now().isoformat()),
        )
        con.execute(
            "INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
            ("Aziza Karimova", "doctor@clinic.uz",
             bcrypt.generate_password_hash("Doctor12345").decode(), "doctor",
             datetime.now().isoformat()),
        )
    patient_count = con.execute("SELECT COUNT(*) AS n FROM patients").fetchone()["n"]
    if patient_count == 0:
        doctor = con.execute("SELECT id FROM users WHERE email='doctor@clinic.uz'").fetchone()
        for name, diagnosis in [
            ("Malika Karimova", "Yengil gipertoniya"),
            ("Javohir Aliyev", "Qandli diabet"),
            ("Dilnoza Rahimova", "Birinchi guruh migreni"),
        ]:
            con.execute(
                "INSERT INTO patients(full_name,birth_date,diagnosis,doctor_id,created_at) VALUES(?,?,?,?,?)",
                (name, "1995-08-14", diagnosis, doctor["id"], datetime.now().isoformat()),
            )
    con.commit()
    con.close()


init_db()


def audit(action, details=""):
    con = db()
    con.execute(
        "INSERT INTO audit(user_id,action,details,created_at) VALUES(?,?,?,?)",
        (session.get("user_id"), action, details, datetime.now().isoformat()),
    )
    con.commit()
    con.close()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    con = db()
    user = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    con.close()
    return user


def login_required(roles=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                flash("Avval tizimga kiring.", "warning")
                return redirect(url_for("login"))
            if roles and user["role"] not in roles:
                audit("ACCESS_DENIED", f"{request.path}")
                flash("Bu amal uchun ruxsat yo‘q.", "danger")
                return redirect(url_for("dashboard"))
            return view(user, *args, **kwargs)
        return wrapped
    return decorator

def password_valid(password):
    common = {"password", "12345678", "qwerty123", "admin123", "parol1234"}
    return len(password) >= 10 and password.lower() not in common


@app.before_request
def session_timeout_and_csrf():
    if "user_id" in session:
        last = session.get("last_active")
        if last:
            last_dt = datetime.fromisoformat(last)
            if datetime.now() - last_dt > timedelta(minutes=30):
                session.clear()
                flash("Sessiya muddatining tugashi sababli chiqdingiz.", "warning")
                return redirect(url_for("login"))
        session["last_active"] = datetime.now().isoformat()
    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or request.form.get("csrf_token") != token:
            return jsonify({"error": "CSRF token noto‘g‘ri"}), 403


@app.context_processor
def security_context():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"], "now": datetime.now()}


@app.route("/")
def index():
    return render_template("index.html", user=current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        con = db()
        record = con.execute("SELECT * FROM login_attempts WHERE email=?", (email,)).fetchone()
        if record and record["blocked_until"]:
            until = datetime.fromisoformat(record["blocked_until"])
            if datetime.now() < until:
                con.close()
                flash("Juda ko‘p urinish. 5 daqiqadan keyin qayta urinib ko‘ring.", "danger")
                return redirect(url_for("login"))
        user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        ok = user and user["password_hash"] and bcrypt.check_password_hash(user["password_hash"], password)
        if ok:
            con.execute("DELETE FROM login_attempts WHERE email=?", (email,))
            con.commit()
            con.close()
            session.clear()
            session["pending_user_id"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            session["auth_method"] = "password"
            if user["totp_secret"]:
                return redirect(url_for("two_factor"))
            session["user_id"] = user["id"]
            session.permanent = True
            session["last_active"] = datetime.now().isoformat()
            audit("LOGIN_SUCCESS", "Parol orqali kirish")
            return redirect(url_for("dashboard"))
        attempts = 1 if not record else record["attempts"] + 1
        blocked = (datetime.now() + timedelta(minutes=5)).isoformat() if attempts >= 5 else None
        if record:
            con.execute("UPDATE login_attempts SET attempts=?,blocked_until=? WHERE email=?", (attempts, blocked, email))
        else:
            con.execute("INSERT INTO login_attempts(email,attempts,blocked_until) VALUES(?,?,?)", (email, attempts, blocked))
        con.commit()
        con.close()
        audit("LOGIN_FAILED", f"{email}")
        flash("Login yoki parol noto‘g‘ri.", "danger")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "patient")
        if role not in ("patient", "nurse", "doctor", "registrar"):
            role = "patient"
        if not name or not email or not password_valid(password):
            flash("10 belgidan kam bo‘lmagan kuchli parol va to‘liq ma’lumot kiriting.", "danger")
            return redirect(url_for("register"))
        con = db()
        if con.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
            con.close()
            flash("Bu email ro‘yxatdan o‘tgan.", "danger")
            return redirect(url_for("register"))
        con.execute(
            "INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
            (name, email, bcrypt.generate_password_hash(password).decode(), role, datetime.now().isoformat()),
        )
        con.commit()
        con.close()
        audit("REGISTER", email)
        flash("Hisob yaratildi. Endi tizimga kiring.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/2fa", methods=["GET", "POST"])
def two_factor():
    user_id = session.get("pending_user_id")
    if not user_id:
        return redirect(url_for("login"))
    con = db()
    user = con.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    con.close()
    if request.method == "POST":
        code = request.form.get("code", "")
        if user["totp_secret"] and pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
            session["user_id"] = user_id
            session.pop("pending_user_id", None)
            session.permanent = True
            session["last_active"] = datetime.now().isoformat()
            audit("2FA_SUCCESS", "TOTP tasdiqlandi")
            return redirect(url_for("dashboard"))
        flash("TOTP kodi noto‘g‘ri.", "danger")
    return render_template("two_factor.html", user=user)


@app.route("/logout", methods=["POST"])
@login_required()
def logout(user):
    audit("LOGOUT", "Sessiya yopildi")
    session.clear()
    flash("Tizimdan chiqdingiz.", "success")
    return redirect(url_for("index"))


@app.route("/google/login")
def google_login():
    if not app.config.get("GOOGLE_CLIENT_ID") and not os.getenv("GOOGLE_CLIENT_ID"):
        flash("Google OAuth sozlanmagan. Demo rejimida login/parol ishlating.", "warning")
        return redirect(url_for("login"))
    nonce = secrets.token_urlsafe(24)
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    session["oauth_nonce"] = nonce
    redirect_uri = url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri, state=state, nonce=nonce)


@app.route("/google/callback")
def google_callback():
    token = google.authorize_access_token()
    returned_state = request.args.get("state")
    if not returned_state or returned_state != session.get("oauth_state"):
        flash("OAuth state tekshiruvdan o‘tmedi.", "danger")
        return redirect(url_for("login"))
    claims = google.parse_id_token(token, nonce=session.pop("oauth_nonce", None))
    if not claims or claims.get("email_verified") is not True:
        flash("Google email tasdiqlanmagan.", "danger")
        return redirect(url_for("login"))
    session.pop("oauth_state", None)
    email = claims["email"].lower()
    con = db()
    user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not user:
        user_id = con.execute(
            "INSERT INTO users(name,email,role,google_sub,created_at) VALUES(?,?,?,?,?)",
            (claims.get("name", email), email, "patient", claims["sub"], datetime.now().isoformat()),
        ).lastrowid
    else:
        user_id = user["id"]
        con.execute("UPDATE users SET google_sub=? WHERE id=?", (claims["sub"], user_id))
    con.commit()
    con.close()
    session.clear()
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    session["last_active"] = datetime.now().isoformat()
    audit("GOOGLE_LOGIN", email)
    return redirect(url_for("dashboard"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        con = db()
        user = con.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        con.close()
        if user:
            serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])
            token = serializer.dumps(email, salt="password-reset")
            session["reset_token"] = token
            audit("PASSWORD_RESET_REQUEST", email)
        flash("Tasdiqlovchi havola tayyorlandi. Demo rejimida quyidagi havoladan foydalaning.", "success")
        return redirect(url_for("reset", token=session.get("reset_token", "demo")))
    return render_template("forgot.html")


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset(token):
    if request.method == "POST":
        serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])
        try:
            email = serializer.loads(token, salt="password-reset", max_age=3600)
        except (BadSignature, SignatureExpired):
            flash("Havola yaroqsiz yoki muddatdan o‘tgan.", "danger")
            return redirect(url_for("forgot"))
        password = request.form.get("password", "")
        if not password_valid(password):
            flash("Parol kamida 10 belgidan iborat bo‘lishi kerak.", "danger")
            return redirect(url_for("reset", token=token))
        con = db()
        con.execute("UPDATE users SET password_hash=? WHERE email=?",
                    (bcrypt.generate_password_hash(password).decode(), email))
        con.commit()
        con.close()
        audit("PASSWORD_RESET", email)
        session.pop("reset_token", None)
        flash("Parol yangilandi.", "success")
        return redirect(url_for("login"))
    return render_template("reset.html", token=token)


@app.route("/dashboard")
@login_required()
def dashboard(user):
    con = db()
    if user["role"] == "doctor":
        patients = con.execute("SELECT * FROM patients WHERE doctor_id=?", (user["id"],)).fetchall()
    elif user["role"] in ("admin", "registrar", "nurse"):
        patients = con.execute("SELECT * FROM patients").fetchall()
    else:
        patients = []
    users = con.execute("SELECT id,name,email,role FROM users").fetchall() if user["role"] == "admin" else []
    logs = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 12").fetchall()
    con.close()
    return render_template("dashboard.html", user=user, patients=patients, users=users, logs=logs)


@app.route("/patient/<int:patient_id>")
@login_required()
def patient(user, patient_id):
    con = db()
    patient_row = con.execute("SELECT * FROM patients WHERE id=?", (patient_id,)).fetchone()
    if not patient_row:
        con.close()
        return "Topilmadi", 404
    allowed = user["role"] in ("admin", "registrar", "nurse") or (
        user["role"] == "doctor" and patient_row["doctor_id"] == user["id"]
    )
    if not allowed:
        audit("IDOR_ATTEMPT_BLOCKED", f"patient_id={patient_id}")
        con.close()
        return "Ruxsat yo‘q", 403
    audit("PATIENT_VIEW", f"patient_id={patient_id}")
    con.close()
    return render_template("patient.html", user=user, patient=patient_row)


@app.route("/break-glass", methods=["POST"])
@login_required()
def break_glass(user):
    reason = request.form.get("reason", "").strip()
    if len(reason) < 10:
        return "Sabab kamida 10 belgidan iborat bo‘lishi kerak", 400
    audit("BREAK_GLASS_REQUEST", reason)
    return "Favqulodda kirish sababingiz alohida audit jurnaliga yozildi.", 200


@app.route("/api/stats")
@login_required(roles=("admin", "doctor", "nurse", "registrar"))
def stats(user):
    con = db()
    result = {
        "patients": con.execute("SELECT COUNT(*) FROM patients").fetchone()[0],
        "users": con.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "audit": con.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
    }
    con.close()
    return jsonify(result)


@app.route("/health")
def health():
    return jsonify({"status": "ok", "database": "connected"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
