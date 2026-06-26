import hashlib
import hmac
import io
import os
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps

import ssl as _ssl_module
from urllib.parse import urlparse

import pg8000.dbapi

import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment
import qrcode
from flask import (Flask, flash, g, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "xK9#mP2@vL5nQ8rT1wY4zJ7bH6cF3dA0")

DATABASE_URL = os.environ.get("DATABASE_URL", "")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL environment variable is not set. "
        "Add it in the Render dashboard under Environment Variables."
    )
QR_EXPIRY_MINUTES = 30
QR_ROTATION_SECONDS = 120   # QR URL rotates every 2 min


# ---------------------------------------------------------------------------
# Rolling QR signature (anti-screenshot)
# ---------------------------------------------------------------------------

def _qr_bucket():
    return int(time.time()) // QR_ROTATION_SECONDS

def _make_sig(token, bucket):
    key = app.secret_key.encode()
    msg = f"{token}:{bucket}".encode()
    return hmac.new(key, msg, digestmod=hashlib.sha256).hexdigest()[:16]

def make_qr_params(token):
    bucket = _qr_bucket()
    return bucket, _make_sig(token, bucket)

def verify_qr_params(token, ts_str, sig):
    try:
        ts = int(ts_str)
    except (TypeError, ValueError):
        return False
    now = _qr_bucket()
    for b in [now, now - 1]:
        if ts == b:
            if hmac.compare_digest(_make_sig(token, b), sig):
                return True
    return False


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def _pg_connect():
    p = urlparse(DATABASE_URL)
    if not p.username:
        raise RuntimeError(
            f"DATABASE_URL could not be parsed — "
            f"scheme={p.scheme!r}, host={p.hostname!r}, user={p.username!r}. "
            f"Expected format: postgresql://user:password@host/dbname"
        )
    ctx = _ssl_module.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = _ssl_module.CERT_NONE
    return pg8000.dbapi.connect(
        host=p.hostname,
        port=p.port or 5432,
        database=p.path.lstrip("/"),
        user=p.username,
        password=p.password,
        ssl_context=ctx,
    )


class _DictCursor:
    """Wraps a pg8000 cursor; returns dict rows with datetime→ISO-string conversion."""
    def __init__(self, cur):
        self._cur = cur

    def _to_dict(self, row):
        if row is None:
            return None
        cols = [d[0] for d in self._cur.description]
        return {
            col: val.strftime("%Y-%m-%d %H:%M:%S") if isinstance(val, datetime) else val
            for col, val in zip(cols, row)
        }

    def fetchone(self):
        return self._to_dict(self._cur.fetchone())

    def fetchall(self):
        return [self._to_dict(r) for r in self._cur.fetchall()]


class _PgDb:
    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, params=None):
        cur = self._conn.cursor()
        cur.execute(sql, list(params) if params else [])
        return _DictCursor(cur)

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = _PgDb(_pg_connect())
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    conn = _pg_connect()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id            SERIAL PRIMARY KEY,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name  TEXT NOT NULL DEFAULT '',
            role          TEXT NOT NULL DEFAULT 'staff',
            created_at    TIMESTAMP DEFAULT NOW()
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS courses (
            id         SERIAL PRIMARY KEY,
            name       TEXT NOT NULL,
            code       TEXT NOT NULL UNIQUE,
            created_at TIMESTAMP DEFAULT NOW()
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id         SERIAL PRIMARY KEY,
            course_id  INTEGER REFERENCES courses(id),
            created_by INTEGER REFERENCES admins(id),
            token      TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT NOW(),
            expires_at TIMESTAMP NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS attendance (
            id            SERIAL PRIMARY KEY,
            session_id    INTEGER REFERENCES sessions(id),
            student_name  TEXT NOT NULL,
            matric_number TEXT NOT NULL,
            school_email  TEXT NOT NULL,
            ip_address    TEXT,
            marked_at     TIMESTAMP DEFAULT NOW(),
            UNIQUE(session_id, matric_number)
        )
    """)

    for sql in [
        "ALTER TABLE admins ADD COLUMN IF NOT EXISTS display_name TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE admins ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'staff'",
        "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS created_by INTEGER REFERENCES admins(id)",
        "ALTER TABLE attendance ADD COLUMN IF NOT EXISTS ip_address TEXT",
    ]:
        cur.execute(sql)

    cur.execute("SELECT id FROM admins LIMIT 1")
    existing = cur.fetchone()
    if not existing:
        cur.execute(
            "INSERT INTO admins (username, password_hash, display_name, role) VALUES (%s, %s, %s, %s)",
            ["admin", generate_password_hash("admin123"), "Administrator", "superadmin"],
        )
    else:
        cur.execute("SELECT id FROM admins WHERE role='superadmin' LIMIT 1")
        has_super = cur.fetchone()
        if not has_super:
            cur.execute("UPDATE admins SET role='superadmin' WHERE id=(SELECT MIN(id) FROM admins)")

    conn.commit()
    cur.close()
    conn.close()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated


def superadmin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("admin_login"))
        if session.get("admin_role") != "superadmin":
            flash("Access denied. Superadmin privileges required.", "danger")
            return redirect(url_for("admin_dashboard"))
        return f(*args, **kwargs)
    return decorated


def student_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("student_name"):
            return redirect(url_for("student_login"))
        return f(*args, **kwargs)
    return decorated


def _get_client_ip():
    return (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()


# ---------------------------------------------------------------------------
# Landing
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# Admin: auth
# ---------------------------------------------------------------------------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin_id"):
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        admin = db.execute("SELECT * FROM admins WHERE username = %s", (username,)).fetchone()
        if admin and check_password_hash(admin["password_hash"], password):
            session["admin_id"]       = admin["id"]
            session["admin_username"] = admin["username"]
            session["admin_name"]     = admin["display_name"] or admin["username"]
            session["admin_role"]     = admin["role"]
            return redirect(url_for("admin_dashboard"))
        flash("Incorrect username or password.", "danger")

    return render_template("admin/login.html")


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_id", None)
    session.pop("admin_username", None)
    session.pop("admin_name", None)
    session.pop("admin_role", None)
    return redirect(url_for("admin_login"))


# ---------------------------------------------------------------------------
# Admin: dashboard
# ---------------------------------------------------------------------------

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    db = get_db()
    courses = db.execute("SELECT * FROM courses ORDER BY created_at DESC").fetchall()
    recent_sessions = db.execute("""
        SELECT s.id, s.created_at, s.expires_at,
               c.name AS course_name, c.code AS course_code,
               COUNT(a.id) AS attendee_count,
               COALESCE(adm.display_name, adm.username) AS created_by_name
        FROM sessions s
        JOIN courses c ON c.id = s.course_id
        LEFT JOIN attendance a ON a.session_id = s.id
        LEFT JOIN admins adm ON adm.id = s.created_by
        GROUP BY s.id, s.created_at, s.expires_at, c.name, c.code, adm.display_name, adm.username
        ORDER BY s.created_at DESC
        LIMIT 20
    """).fetchall()
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    total_students = db.execute("SELECT COUNT(DISTINCT matric_number) FROM attendance").fetchone()["count"]
    total_sessions = db.execute("SELECT COUNT(*) FROM sessions").fetchone()["count"]
    return render_template(
        "admin/dashboard.html",
        courses=courses,
        recent_sessions=recent_sessions,
        now=now,
        total_students=total_students,
        total_sessions=total_sessions,
    )


# ---------------------------------------------------------------------------
# Admin: courses
# ---------------------------------------------------------------------------

@app.route("/admin/courses/new", methods=["GET", "POST"])
@admin_required
def admin_new_course():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        code = request.form.get("code", "").strip().upper()
        if not name or not code:
            flash("Course name and code are required.", "warning")
        else:
            db = get_db()
            try:
                db.execute("INSERT INTO courses (name, code) VALUES (%s, %s)", (name, code))
                db.commit()
                flash(f'Course "{name}" added successfully.', "success")
                return redirect(url_for("admin_dashboard"))
            except pg8000.dbapi.IntegrityError:
                flash(f'Course code "{code}" already exists.', "danger")
    return render_template("admin/create_course.html")


# ---------------------------------------------------------------------------
# Admin: QR sessions
# ---------------------------------------------------------------------------

@app.route("/admin/sessions/generate/<int:course_id>", methods=["POST"])
@admin_required
def admin_generate_session(course_id):
    db = get_db()
    course = db.execute("SELECT * FROM courses WHERE id = %s", (course_id,)).fetchone()
    if not course:
        flash("Course not found.", "danger")
        return redirect(url_for("admin_dashboard"))

    token = str(uuid.uuid4())
    now = datetime.utcnow()
    expires_at = now + timedelta(minutes=QR_EXPIRY_MINUTES)

    db.execute(
        "INSERT INTO sessions (course_id, created_by, token, created_at, expires_at) VALUES (%s, %s, %s, %s, %s)",
        (course_id, session["admin_id"], token,
         now.strftime("%Y-%m-%d %H:%M:%S"),
         expires_at.strftime("%Y-%m-%d %H:%M:%S")),
    )
    db.commit()
    new_sess = db.execute("SELECT id FROM sessions WHERE token = %s", (token,)).fetchone()
    return redirect(url_for("admin_qr_display", session_id=new_sess["id"]))


@app.route("/admin/qr/<int:session_id>")
@admin_required
def admin_qr_display(session_id):
    db = get_db()
    sess = db.execute("""
        SELECT s.*, c.name AS course_name, c.code AS course_code
        FROM sessions s JOIN courses c ON c.id = s.course_id
        WHERE s.id = %s
    """, (session_id,)).fetchone()
    if not sess:
        flash("Session not found.", "danger")
        return redirect(url_for("admin_dashboard"))
    return render_template("admin/qr_display.html", sess=sess,
                           rotation_seconds=QR_ROTATION_SECONDS)


@app.route("/admin/attendance/<int:session_id>")
@admin_required
def admin_attendance(session_id):
    db = get_db()
    sess = db.execute("""
        SELECT s.*, c.name AS course_name, c.code AS course_code
        FROM sessions s JOIN courses c ON c.id = s.course_id
        WHERE s.id = %s
    """, (session_id,)).fetchone()
    if not sess:
        flash("Session not found.", "danger")
        return redirect(url_for("admin_dashboard"))
    records = db.execute(
        "SELECT * FROM attendance WHERE session_id = %s ORDER BY marked_at ASC",
        (session_id,),
    ).fetchall()
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    return render_template("admin/attendance.html", sess=sess, records=records, now=now)


# ---------------------------------------------------------------------------
# Admin: download attendance as Excel
# ---------------------------------------------------------------------------

@app.route("/admin/attendance/<int:session_id>/download")
@admin_required
def admin_attendance_download(session_id):
    db = get_db()
    sess = db.execute("""
        SELECT s.*, c.name AS course_name, c.code AS course_code
        FROM sessions s JOIN courses c ON c.id = s.course_id
        WHERE s.id = %s
    """, (session_id,)).fetchone()
    if not sess:
        flash("Session not found.", "danger")
        return redirect(url_for("admin_dashboard"))

    records = db.execute(
        "SELECT * FROM attendance WHERE session_id = %s ORDER BY marked_at ASC",
        (session_id,),
    ).fetchall()

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Attendance"

    # Title block
    ws.merge_cells("A1:F1")
    ws["A1"] = f"Attendance Register — {sess['course_name']} ({sess['course_code']})"
    ws["A1"].font = Font(bold=True, size=13)
    ws["A1"].alignment = Alignment(horizontal="center")

    ws.merge_cells("A2:F2")
    ws["A2"] = f"Session: {sess['created_at']} UTC  |  Expires: {sess['expires_at']} UTC"
    ws["A2"].font = Font(size=9, color="888888")
    ws["A2"].alignment = Alignment(horizontal="center")

    ws.append([])  # blank row

    # Header row
    headers = ["#", "Full Name", "Matric Number", "School Email", "Time Marked", "IP Address"]
    header_fill = PatternFill("solid", fgColor="6D28D9")
    header_font = Font(bold=True, color="FFFFFF")
    ws.append(headers)
    for cell in ws[4]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center")

    # Data rows
    for i, r in enumerate(records, 1):
        ws.append([
            i,
            r["student_name"],
            r["matric_number"],
            r["school_email"],
            r["marked_at"],
            r["ip_address"] or "",
        ])

    # Summary row
    ws.append([])
    ws.append(["", f"Total Present: {len(records)}", "", "", "", ""])
    last = ws.max_row
    ws.cell(last, 2).font = Font(bold=True)

    # Column widths
    for col, width in zip("ABCDEF", [5, 28, 18, 32, 22, 16]):
        ws.column_dimensions[col].width = width

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    filename = f"attendance_{sess['course_code']}_{sess['created_at'][:10]}.xlsx"
    return send_file(
        buf,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=filename,
    )


# ---------------------------------------------------------------------------
# Admin: staff management (superadmin only)
# ---------------------------------------------------------------------------

@app.route("/admin/staff")
@superadmin_required
def admin_staff_list():
    db = get_db()
    staff = db.execute(
        "SELECT id, username, display_name, role, created_at FROM admins ORDER BY role DESC, created_at ASC"
    ).fetchall()
    return render_template("admin/staff.html", staff=staff)


@app.route("/admin/staff/new", methods=["GET", "POST"])
@superadmin_required
def admin_staff_new():
    if request.method == "POST":
        username     = request.form.get("username", "").strip()
        display_name = request.form.get("display_name", "").strip()
        password     = request.form.get("password", "")
        role         = request.form.get("role", "staff")

        errors = []
        if not username:
            errors.append("Username is required.")
        if not display_name:
            errors.append("Display name is required.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if role not in ("superadmin", "staff"):
            role = "staff"

        if errors:
            for e in errors:
                flash(e, "warning")
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO admins (username, password_hash, display_name, role) VALUES (%s, %s, %s, %s)",
                    (username, generate_password_hash(password), display_name, role),
                )
                db.commit()
                flash(f'Staff account "{display_name}" created.', "success")
                return redirect(url_for("admin_staff_list"))
            except pg8000.dbapi.IntegrityError:
                flash(f'Username "{username}" is already taken.', "danger")

    return render_template("admin/staff_new.html")


@app.route("/admin/staff/<int:staff_id>/delete", methods=["POST"])
@superadmin_required
def admin_staff_delete(staff_id):
    if staff_id == session["admin_id"]:
        flash("You cannot delete your own account.", "danger")
        return redirect(url_for("admin_staff_list"))
    db = get_db()
    db.execute("DELETE FROM admins WHERE id = %s", (staff_id,))
    db.commit()
    flash("Staff account removed.", "success")
    return redirect(url_for("admin_staff_list"))


# ---------------------------------------------------------------------------
# QR image (no-cache, includes rolling sig)
# ---------------------------------------------------------------------------

@app.route("/qr-image/<int:session_id>")
def qr_image(session_id):
    db = get_db()
    sess = db.execute("SELECT token FROM sessions WHERE id = %s", (session_id,)).fetchone()
    if not sess:
        return "Not found", 404

    token = sess["token"]
    bucket, sig = make_qr_params(token)
    host = request.host_url.rstrip("/")
    mark_url = f"{host}/api/mark?token={token}&ts={bucket}&sig={sig}"

    img = qrcode.make(mark_url, error_correction=qrcode.constants.ERROR_CORRECT_H)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    resp = send_file(buf, mimetype="image/png")
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


# ---------------------------------------------------------------------------
# Student routes
# ---------------------------------------------------------------------------

@app.route("/student/")
def student_index():
    if not session.get("student_name"):
        return redirect(url_for("student_login"))
    return redirect(url_for("student_scan"))


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    if request.method == "POST":
        name   = request.form.get("name", "").strip()
        matric = request.form.get("matric", "").strip().upper()
        email  = request.form.get("email", "").strip().lower()

        errors = []
        if not name:
            errors.append("Full name is required.")
        if not matric:
            errors.append("Matric number is required.")
        if not email or "@" not in email:
            errors.append("A valid school email is required.")

        if errors:
            for e in errors:
                flash(e, "warning")
        else:
            session["student_name"]   = name
            session["student_matric"] = matric
            session["student_email"]  = email
            next_url = request.args.get("next") or url_for("student_scan")
            return redirect(next_url)

    return render_template("student/login.html")


@app.route("/student/logout")
def student_logout():
    session.pop("student_name", None)
    session.pop("student_matric", None)
    session.pop("student_email", None)
    return redirect(url_for("student_login"))


@app.route("/student/scan")
@student_required
def student_scan():
    return render_template("student/scan.html")


# ---------------------------------------------------------------------------
# API: mark attendance
# ---------------------------------------------------------------------------

@app.route("/api/mark", methods=["GET", "POST"])
def api_mark():
    if request.method == "POST":
        body   = request.get_json(silent=True) or {}
        token  = body.get("token", "")
        ts_str = body.get("ts", "")
        sig    = body.get("sig", "")
    else:
        token  = request.args.get("token", "")
        ts_str = request.args.get("ts", "")
        sig    = request.args.get("sig", "")

    if not token:
        if request.method == "GET":
            flash("Invalid attendance link — token missing.", "danger")
            return redirect(url_for("student_login"))
        return jsonify(success=False, message="Missing token."), 400

    # Require student login
    if not session.get("student_name"):
        if request.method == "GET":
            return redirect(url_for("student_login", next=request.url))
        return jsonify(success=False, message="Not logged in.", redirect=url_for("student_login")), 401

    db = get_db()

    # Validate session token
    db_sess = db.execute("SELECT * FROM sessions WHERE token = %s", (token,)).fetchone()
    if not db_sess:
        msg = "Invalid QR code. Please ask your lecturer for the correct code."
        if request.method == "GET":
            return render_template("student/result.html", success=False, message=msg)
        return jsonify(success=False, message=msg), 404

    # Check 30-min session expiry
    now        = datetime.utcnow()
    expires_at = datetime.strptime(db_sess["expires_at"], "%Y-%m-%d %H:%M:%S")
    if now > expires_at:
        msg = "This QR code has expired. The attendance window has closed."
        if request.method == "GET":
            return render_template("student/result.html", success=False, message=msg)
        return jsonify(success=False, message=msg), 403

    # POST must carry a valid rolling signature (anti-screenshot-sharing)
    if request.method == "POST":
        if not ts_str or not sig or not verify_qr_params(token, ts_str, sig):
            msg = "QR code is outdated — please scan the live code on the projector."
            return jsonify(success=False, message=msg), 403

    # Record attendance
    try:
        db.execute(
            """INSERT INTO attendance
               (session_id, student_name, matric_number, school_email, ip_address)
               VALUES (%s, %s, %s, %s, %s)""",
            (db_sess["id"], session["student_name"],
             session["student_matric"], session["student_email"],
             _get_client_ip()),
        )
        db.commit()
        msg = f"Attendance recorded for {session['student_name']} ({session['student_matric']})."
        if request.method == "GET":
            return render_template("student/result.html", success=True, message=msg)
        return jsonify(success=True, message=msg)
    except pg8000.dbapi.IntegrityError:
        msg = f"Attendance already recorded for matric {session['student_matric']} in this session."
        if request.method == "GET":
            return render_template("student/result.html", success=False, message=msg, already=True)
        return jsonify(success=False, message=msg, already=True), 409


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)
