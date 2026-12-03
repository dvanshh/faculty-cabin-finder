#!/usr/bin/env python3
"""Faculty Cabin Finder Pro - one-file web application (Flask + SQLite).

Run
    pip install flask
    python faculty_finder.py                  # http://127.0.0.1:5000
    python faculty_finder.py --host 0.0.0.0   # also reachable from phones on the same Wi-Fi

Everything (backend, database set-up, web page) is in this one file, so there is no
templates folder to get wrong.

Roles
    Student   no login. Search, filters, campus map, appointment requests.
    Teacher   log in with faculty ID + PIN. Set status and a note, office hours,
              approve or decline appointment requests, change PIN.
    Admin     log in with username + password. Add, edit and delete faculty,
              reset PINs, import/export CSV, read the audit log.

Environment variables (all optional)
    FF_DB          path of the SQLite file          (default: faculty_finder.db next to this file)
    FF_ADMIN_USER  first admin's username           (default: admin)
    FF_ADMIN_PASS  first admin's password           (default: admin123 -> CHANGE IT)
    FF_SECRET      session-signing secret           (default: generated and saved in .ff_secret)

Default teacher PIN is 1234. Teachers are told to change it after the first login.

Security measures: salted password hashes, signed HttpOnly session cookies, JSON-only
write endpoints, per-IP rate limits on logins and appointment requests, parameterised SQL,
input validation, output escaping in the page, CSV-injection protection on export,
security headers and an audit log.
"""
from __future__ import annotations

import argparse
import csv
import io
import logging
import os
import re
import secrets
import sqlite3
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from functools import wraps
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, Response, g, jsonify, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

# ============================================================================
# Configuration
# ============================================================================
BASE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("FF_DB", BASE / "faculty_finder.db"))
ADMIN_USER = os.environ.get("FF_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("FF_ADMIN_PASS", "admin123")
DEFAULT_PIN = "1234"

STATUSES = {"in": "In cabin", "out": "Out", "class": "In class", "leave": "On leave"}
ROLES = ("Professor", "Associate Professor", "Assistant Professor", "Lecturer", "Lab Instructor")
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

# Assumed walking distances in metres from landmarks to each block (replace with measured values)
DIST = {
    "Main Gate": {"A": 60, "B": 140, "C": 220},
    "Library": {"A": 150, "B": 70, "C": 110},
    "Canteen": {"A": 200, "B": 120, "C": 50},
    "Parking": {"A": 110, "B": 180, "C": 90},
}
FLOOR_COST_M = 15   # extra metres per floor above the first
ROOM_COST_M = 2     # extra metres per room number along the corridor
SLOT_MINUTES = 15   # length of one appointment

CABIN_RE = re.compile(r"([A-C])-([12])(0[1-6])")
ID_RE = re.compile(r"F\d{3,4}")
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
ROLL_RE = re.compile(r"[A-Za-z0-9\-]{3,20}")
TIME_RE = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

SEED = [  # dummy data: (id, name, department, designation, cabin)
    ("F001", "Dr. Rajesh Kumar", "Computer Science", "Professor", "A-101"),
    ("F002", "Dr. Anita Sharma", "Computer Science", "Associate Professor", "A-102"),
    ("F003", "Mr. Vikram Singh", "Computer Science", "Assistant Professor", "A-103"),
    ("F004", "Dr. Priya Verma", "Information Technology", "Professor", "A-104"),
    ("F005", "Ms. Neha Gupta", "Information Technology", "Assistant Professor", "A-105"),
    ("F006", "Dr. Amit Joshi", "Electronics", "Professor", "A-201"),
    ("F007", "Dr. Sunita Mehta", "Electronics", "Associate Professor", "A-202"),
    ("F008", "Mr. Rohit Malhotra", "Electronics", "Assistant Professor", "A-203"),
    ("F009", "Dr. Kavita Nair", "Mechanical", "Professor", "B-101"),
    ("F010", "Dr. Sanjay Patel", "Mechanical", "Associate Professor", "B-102"),
    ("F011", "Mr. Arjun Reddy", "Mechanical", "Assistant Professor", "B-103"),
    ("F012", "Dr. Meera Iyer", "Civil", "Professor", "B-104"),
    ("F013", "Ms. Pooja Chauhan", "Civil", "Assistant Professor", "B-201"),
    ("F014", "Dr. Manoj Tiwari", "Mathematics", "Professor", "B-202"),
    ("F015", "Dr. Deepa Krishnan", "Mathematics", "Associate Professor", "B-203"),
    ("F016", "Mr. Karan Bhatia", "Physics", "Assistant Professor", "C-101"),
    ("F017", "Dr. Shalini Rao", "Physics", "Professor", "C-102"),
    ("F018", "Dr. Harish Mishra", "Chemistry", "Associate Professor", "C-103"),
    ("F019", "Ms. Ritu Agarwal", "Management", "Assistant Professor", "C-201"),
    ("F020", "Dr. Faizan Ahmed", "Management", "Professor", "C-202"),
]
START_STATUS = ["in", "out", "class", "in", "in", "out", "leave"]


def load_secret() -> str:
    """Session-signing key: env var, else a random key saved next to the script."""
    if os.environ.get("FF_SECRET"):
        return os.environ["FF_SECRET"]
    path = BASE / ".ff_secret"
    try:
        if path.exists():
            return path.read_text().strip()
        key = secrets.token_hex(32)
        path.write_text(key)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return key
    except OSError:  # read-only folder: fall back to a per-run key
        return secrets.token_hex(32)


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=512 * 1024,
    JSON_SORT_KEYS=False,
)

log = logging.getLogger("faculty_finder")


def setup_logging() -> None:
    if log.handlers:
        return
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    log.addHandler(console)
    try:
        file_handler = RotatingFileHandler(BASE / "faculty_finder.log", maxBytes=500_000, backupCount=2)
        file_handler.setFormatter(fmt)
        log.addHandler(file_handler)
    except OSError:
        pass


# ============================================================================
# Database
# ============================================================================
SCHEMA = """
CREATE TABLE IF NOT EXISTS faculty (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    dept        TEXT NOT NULL,
    role        TEXT NOT NULL,
    cabin       TEXT NOT NULL UNIQUE,
    email       TEXT NOT NULL,
    pin_hash    TEXT NOT NULL,
    must_change INTEGER NOT NULL DEFAULT 1,
    status      TEXT NOT NULL DEFAULT 'in',
    note        TEXT NOT NULL DEFAULT '',
    updated     INTEGER
);
CREATE TABLE IF NOT EXISTS office_hours (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    faculty_id TEXT NOT NULL REFERENCES faculty(id) ON DELETE CASCADE,
    weekday    INTEGER NOT NULL,
    start_time TEXT NOT NULL,
    end_time   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS appointments (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    faculty_id   TEXT NOT NULL REFERENCES faculty(id) ON DELETE CASCADE,
    student_name TEXT NOT NULL,
    roll_no      TEXT NOT NULL,
    purpose      TEXT NOT NULL,
    slot         TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    created      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admins (
    username TEXT PRIMARY KEY,
    pw_hash  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_appt_faculty ON appointments(faculty_id, slot);
CREATE INDEX IF NOT EXISTS idx_hours_faculty ON office_hours(faculty_id);
"""


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def db() -> sqlite3.Connection:
    """One connection per request."""
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc) -> None:
    con = g.pop("db", None)
    if con is not None:
        con.close()


def now_ms() -> int:
    return int(time.time() * 1000)


def audit(actor: str, action: str, detail: str = "") -> None:
    db().execute("INSERT INTO audit (ts, actor, action, detail) VALUES (?,?,?,?)",
                 (now_ms(), actor, action, detail[:300]))
    db().commit()
    log.info("audit actor=%s action=%s %s", actor, action, detail[:120])


def init_db() -> None:
    """Create tables and seed the dummy data on the first run."""
    con = connect()
    con.executescript(SCHEMA)
    if con.execute("SELECT COUNT(*) FROM faculty").fetchone()[0] == 0:
        pin_hash = generate_password_hash(DEFAULT_PIN)
        for fid, name, dept, role, cabin in SEED:
            n = int(fid[1:])
            con.execute(
                "INSERT INTO faculty (id, name, dept, role, cabin, email, pin_hash, status) VALUES (?,?,?,?,?,?,?,?)",
                (fid, name, dept, role, cabin, make_email(name), pin_hash, START_STATUS[n % 7]),
            )
            days = (0, 2) if n % 2 else (1, 3)          # odd IDs Mon/Wed, even IDs Tue/Thu
            start, end = ("14:00", "16:00") if n % 2 else ("11:00", "13:00")
            for d in days:
                con.execute("INSERT INTO office_hours (faculty_id, weekday, start_time, end_time) VALUES (?,?,?,?)",
                            (fid, d, start, end))
    if con.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0:
        con.execute("INSERT INTO admins VALUES (?,?)", (ADMIN_USER, generate_password_hash(ADMIN_PASS)))
    con.commit()
    con.close()


def make_email(name: str) -> str:
    plain = re.sub(r"^(dr|mr|ms|mrs|prof)\.?\s+", "", name.lower()).strip()
    return re.sub(r"[^a-z]+", ".", plain).strip(".") + "@univ.edu"


# ============================================================================
# Errors, validation helpers
# ============================================================================
class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "Send a JSON object.")
    return data


def text(value, field: str, lo: int = 1, hi: int = 100, pattern: re.Pattern | None = None) -> str:
    """Validate a single-line text field and return it cleaned."""
    if not isinstance(value, str):
        raise ApiError(400, f"{field} is required.")
    value = CONTROL_RE.sub("", value).strip()
    if not lo <= len(value) <= hi:
        raise ApiError(400, f"{field} must be {lo}-{hi} characters." if lo else f"{field} is too long (max {hi}).")
    if pattern and not pattern.fullmatch(value):
        raise ApiError(400, f"{field} has an invalid format.")
    return value


def parse_cabin(cabin: str) -> tuple[str, int, int]:
    m = CABIN_RE.fullmatch(cabin or "")
    if not m:
        raise ApiError(400, "Cabin must look like A-101 (block A-C, floor 1-2, room 01-06).")
    return m.group(1), int(m.group(2)), int(m.group(3))


class RateLimiter:
    """Allow at most `limit` hits per `window` seconds for each key (kept in memory)."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window, self.hits = limit, window, defaultdict(deque)

    def allow(self, key: str) -> bool:
        now, q = time.monotonic(), self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True

    def reset(self) -> None:
        self.hits.clear()


LOGIN_LIMIT = RateLimiter(8, 300)
BOOKING_LIMIT = RateLimiter(6, 600)
DUMMY_HASH = generate_password_hash("not-a-real-password")  # keeps login timing similar for unknown users


def login_required(role: str):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if session.get("role") != role:
                raise ApiError(401, "Please log in.")
            return fn(*args, **kwargs)
        return wrapper
    return deco


def actor() -> str:
    return f"{session.get('role', 'student')}:{session.get('uid', '-')}"


# ============================================================================
# Domain logic: search, ranking, distance, office hours
# ============================================================================
def levenshtein(a: str, b: str) -> int:
    """Minimum number of single-character edits that turn a into b."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def match_score(f: dict, query: str) -> int:
    """0 = no match. Every query word must match. Exact word start 3, inside 2, typo 1."""
    hay = f"{f['name']} {f['dept']} {f['role']} {f['cabin']} {f['cabin'].replace('-', '')}".lower()
    words = re.split(r"[\s.\-]+", hay)
    total = 0
    for t in query.lower().split():
        if t in hay:
            total += 3 if any(w.startswith(t) for w in words) else 2
            continue
        tolerance = 2 if len(t) >= 7 else 1 if len(t) >= 4 else 0
        if tolerance and any(levenshtein(t, w[: len(t) + 1]) <= tolerance for w in words):
            total += 1
            continue
        return 0
    return total


def walk_distance(f: dict, landmark: str) -> int:
    return DIST[landmark][f["block"]] + (f["floor"] - 1) * FLOOR_COST_M + f["room"] * ROOM_COST_M


def hours_text(slots: list[dict]) -> str:
    groups: dict[tuple[str, str], list[str]] = {}
    for s in slots:
        groups.setdefault((s["start"], s["end"]), []).append(DAYS[s["weekday"]])
    return "; ".join(f"{', '.join(days)} {a}-{b}" for (a, b), days in groups.items())


def hours_by_faculty() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = defaultdict(list)
    rows = db().execute("SELECT faculty_id, weekday, start_time, end_time FROM office_hours ORDER BY weekday, start_time")
    for r in rows:
        out[r["faculty_id"]].append({"weekday": r["weekday"], "start": r["start_time"], "end": r["end_time"]})
    return out


def public(row: sqlite3.Row, slots: list[dict] | None = None) -> dict:
    """The fields safe to show to anyone (never the PIN hash)."""
    block, floor, room = parse_cabin(row["cabin"])
    return {
        "id": row["id"], "name": row["name"], "dept": row["dept"], "role": row["role"],
        "cabin": row["cabin"], "block": block, "floor": floor, "room": room,
        "email": row["email"], "status": row["status"], "note": row["note"],
        "updated": row["updated"], "hours": hours_text(slots or []),
    }


def all_public() -> list[dict]:
    hours = hours_by_faculty()
    return [public(r, hours.get(r["id"])) for r in db().execute("SELECT * FROM faculty ORDER BY id")]


def find(faculty: list[dict], query: str = "", dept: str = "", block: str = "", floor: str = "",
         status: str = "", landmark: str = "") -> list[dict]:
    rows = [f for f in faculty
            if (not dept or f["dept"] == dept) and (not block or f["block"] == block)
            and (not floor or str(f["floor"]) == floor) and (not status or f["status"] == status)]
    if query.strip():
        scored = sorted(((match_score(f, query), f) for f in rows), key=lambda x: -x[0])
        rows = [f for s, f in scored if s]
    out = []
    for f in rows:
        item = dict(f)
        item["walk"] = walk_distance(f, landmark) if landmark else None
        out.append(item)
    if landmark:
        out.sort(key=lambda f: f["walk"])
    return out


# ============================================================================
# Appointment rules
# ============================================================================
def parse_slot(value) -> datetime:
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M")
    except (TypeError, ValueError):
        raise ApiError(400, "Pick a valid date and time.")
    now = datetime.now()
    if dt < now + timedelta(minutes=30):
        raise ApiError(400, "The time must be at least 30 minutes from now.")
    if dt > now + timedelta(days=30):
        raise ApiError(400, "Appointments can be booked up to 30 days ahead.")
    return dt


def inside_office_hours(slots: list[dict], dt: datetime) -> bool:
    start = dt.strftime("%H:%M")
    end = (dt + timedelta(minutes=SLOT_MINUTES)).strftime("%H:%M")
    return any(s["weekday"] == dt.weekday() and s["start"] <= start and end <= s["end"] for s in slots)


def slot_conflicts(faculty_id: str, dt: datetime, statuses: tuple[str, ...], skip_id: int = 0) -> bool:
    marks = ",".join("?" * len(statuses))
    rows = db().execute(f"SELECT id, slot FROM appointments WHERE faculty_id=? AND status IN ({marks})",
                        (faculty_id, *statuses))
    for r in rows:
        if r["id"] == skip_id:
            continue
        other = datetime.strptime(r["slot"], "%Y-%m-%dT%H:%M")
        if abs((other - dt).total_seconds()) < SLOT_MINUTES * 60:
            return True
    return False


# ============================================================================
# Hooks
# ============================================================================
@app.before_request
def require_json_for_writes():
    if request.path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE") and not request.is_json:
        raise ApiError(415, "Content-Type must be application/json.")


@app.after_request
def add_headers(resp: Response) -> Response:
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                               "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(ApiError)
def handle_api_error(e: ApiError):
    return jsonify(ok=False, error=e.message), e.status


@app.errorhandler(HTTPException)
def handle_http_error(e: HTTPException):
    return jsonify(ok=False, error=e.description or e.name), e.code


@app.errorhandler(Exception)
def handle_unexpected(e: Exception):
    log.exception("unhandled error")
    return jsonify(ok=False, error="Something went wrong on the server."), 500


# ============================================================================
# Public API
# ============================================================================
@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/health")
def health():
    db().execute("SELECT 1")
    return jsonify(ok=True)


@app.get("/api/meta")
def api_meta():
    depts = [r["dept"] for r in db().execute("SELECT DISTINCT dept FROM faculty ORDER BY dept")]
    return jsonify(ok=True, depts=depts, landmarks=list(DIST), statuses=STATUSES, roles=list(ROLES), days=DAYS)


@app.get("/api/faculty")
def api_faculty():
    return jsonify(ok=True, faculty=all_public())


@app.get("/api/search")
def api_search():
    q = request.args.get("q", "")[:60]
    dept = request.args.get("dept", "")[:60]
    block = request.args.get("block", "")
    floor = request.args.get("floor", "")
    status = request.args.get("status", "")
    at = request.args.get("at", "")
    if block not in ("", "A", "B", "C") or floor not in ("", "1", "2") or status not in ("", *STATUSES) \
            or at not in ("", *DIST):
        raise ApiError(400, "Invalid filter value.")
    results = find(all_public(), q, dept, block, floor, status, at)
    return jsonify(ok=True, count=len(results), results=results)


@app.post("/api/appointments")
def api_book():
    if not BOOKING_LIMIT.allow(request.remote_addr or "?"):
        raise ApiError(429, "Too many requests. Please try again later.")
    d = body()
    fid = text(d.get("faculty_id"), "Faculty", 1, 10)
    name = text(d.get("student_name"), "Your name", 2, 60)
    roll = text(d.get("roll_no"), "Roll number", 3, 20, ROLL_RE).upper()
    purpose = text(d.get("purpose"), "Purpose", 5, 200)
    dt = parse_slot(d.get("slot"))
    if not db().execute("SELECT 1 FROM faculty WHERE id=?", (fid,)).fetchone():
        raise ApiError(404, "Faculty member not found.")
    slots = hours_by_faculty().get(fid, [])
    if slots and not inside_office_hours(slots, dt):
        raise ApiError(400, f"Please choose a time inside office hours ({hours_text(slots)}).")
    if slot_conflicts(fid, dt, ("pending", "approved")):
        raise ApiError(409, "That time is already taken. Please pick another.")
    pending = db().execute("SELECT COUNT(*) FROM appointments WHERE roll_no=? AND status='pending'", (roll,)).fetchone()[0]
    if pending >= 3:
        raise ApiError(409, "You already have 3 pending requests. Wait for a reply first.")
    cur = db().execute(
        "INSERT INTO appointments (faculty_id, student_name, roll_no, purpose, slot, created) VALUES (?,?,?,?,?,?)",
        (fid, name, roll, purpose, dt.strftime("%Y-%m-%dT%H:%M"), now_ms()))
    db().commit()
    audit(f"student:{roll}", "appointment_requested", f"id={cur.lastrowid} faculty={fid} slot={dt:%Y-%m-%d %H:%M}")
    return jsonify(ok=True, id=cur.lastrowid), 201


# ============================================================================
# Login and session
# ============================================================================
@app.post("/api/login")
def api_login():
    if not LOGIN_LIMIT.allow(request.remote_addr or "?"):
        raise ApiError(429, "Too many attempts. Try again in a few minutes.")
    d = body()
    role = d.get("role")
    uid = text(d.get("id"), "ID", 1, 40)
    secret = d.get("secret")
    if role not in ("teacher", "admin") or not isinstance(secret, str) or not 1 <= len(secret) <= 128:
        raise ApiError(400, "Invalid login details.")
    if role == "teacher":
        row = db().execute("SELECT pin_hash FROM faculty WHERE id=?", (uid,)).fetchone()
    else:
        row = db().execute("SELECT pw_hash AS pin_hash FROM admins WHERE username=?", (uid,)).fetchone()
    ok = check_password_hash(row["pin_hash"] if row else DUMMY_HASH, secret) and row is not None
    if not ok:
        audit(f"{role}:{uid}", "login_failed")
        raise ApiError(401, "Wrong ID or PIN." if role == "teacher" else "Wrong username or password.")
    session.clear()
    session.permanent = True
    session["role"], session["uid"] = role, uid
    audit(f"{role}:{uid}", "login")
    return jsonify(ok=True)


@app.post("/api/logout")
def api_logout():
    if session.get("role"):
        audit(actor(), "logout")
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
def api_me():
    role, uid = session.get("role"), session.get("uid")
    if role == "teacher":
        r = db().execute("SELECT * FROM faculty WHERE id=?", (uid,)).fetchone()
        if r:
            return jsonify(ok=True, user={"role": "teacher", "uid": uid, "name": r["name"],
                                          "must_change": bool(r["must_change"]),
                                          "status": r["status"], "note": r["note"]})
        session.clear()
    elif role == "admin":
        return jsonify(ok=True, user={"role": "admin", "uid": uid, "name": uid})
    return jsonify(ok=True, user=None)


# ============================================================================
# Teacher API
# ============================================================================
@app.post("/api/status")
@login_required("teacher")
def api_status():
    d = body()
    status = d.get("status")
    if status not in STATUSES:
        raise ApiError(400, "Invalid status.")
    note = text(d.get("note", ""), "Note", 0, 80)
    db().execute("UPDATE faculty SET status=?, note=?, updated=? WHERE id=?",
                 (status, note, now_ms(), session["uid"]))
    db().commit()
    audit(actor(), "status", f"{status} {note}")
    return jsonify(ok=True)


@app.post("/api/change-pin")
@login_required("teacher")
def api_change_pin():
    d = body()
    current, new = d.get("current"), d.get("new")
    row = db().execute("SELECT pin_hash FROM faculty WHERE id=?", (session["uid"],)).fetchone()
    if not isinstance(current, str) or not check_password_hash(row["pin_hash"], current):
        raise ApiError(400, "Your current PIN is wrong.")
    if not isinstance(new, str) or not re.fullmatch(r"\d{4,8}", new):
        raise ApiError(400, "The new PIN must be 4 to 8 digits.")
    if new == DEFAULT_PIN or new == current:
        raise ApiError(400, "Choose a PIN different from the old and default one.")
    db().execute("UPDATE faculty SET pin_hash=?, must_change=0 WHERE id=?",
                 (generate_password_hash(new), session["uid"]))
    db().commit()
    audit(actor(), "pin_changed")
    return jsonify(ok=True)


@app.get("/api/office-hours")
@login_required("teacher")
def api_hours_get():
    return jsonify(ok=True, hours=hours_by_faculty().get(session["uid"], []))


@app.put("/api/office-hours")
@login_required("teacher")
def api_hours_put():
    items = body().get("hours")
    if not isinstance(items, list) or len(items) > 10:
        raise ApiError(400, "Send up to 10 office-hour slots.")
    clean = []
    for it in items:
        if not isinstance(it, dict):
            raise ApiError(400, "Invalid slot.")
        wd, s, e = it.get("weekday"), it.get("start"), it.get("end")
        if not (isinstance(wd, int) and 0 <= wd <= 6 and isinstance(s, str) and isinstance(e, str)
                and TIME_RE.fullmatch(s) and TIME_RE.fullmatch(e) and s < e):
            raise ApiError(400, "Each slot needs a weekday and a start time earlier than the end time.")
        clean.append((session["uid"], wd, s, e))
    con = db()
    con.execute("DELETE FROM office_hours WHERE faculty_id=?", (session["uid"],))
    con.executemany("INSERT INTO office_hours (faculty_id, weekday, start_time, end_time) VALUES (?,?,?,?)", clean)
    con.commit()
    audit(actor(), "office_hours", f"{len(clean)} slots")
    return jsonify(ok=True)


@app.get("/api/appointments")
def api_appointments():
    role = session.get("role")
    if role not in ("teacher", "admin"):
        raise ApiError(401, "Please log in.")
    sql = ("SELECT a.*, f.name AS faculty_name FROM appointments a "
           "JOIN faculty f ON f.id = a.faculty_id")
    args: tuple = ()
    if role == "teacher":
        sql += " WHERE a.faculty_id = ?"
        args = (session["uid"],)
    sql += " ORDER BY a.slot DESC LIMIT 200"
    rows = [dict(r) for r in db().execute(sql, args)]
    return jsonify(ok=True, appointments=rows)


@app.post("/api/appointments/<int:appt_id>")
@login_required("teacher")
def api_decide(appt_id: int):
    action = body().get("action")
    if action not in ("approve", "decline"):
        raise ApiError(400, "Action must be approve or decline.")
    row = db().execute("SELECT * FROM appointments WHERE id=? AND faculty_id=?", (appt_id, session["uid"])).fetchone()
    if not row:
        raise ApiError(404, "Appointment not found.")
    if row["status"] != "pending":
        raise ApiError(409, f"This request is already {row['status']}.")
    if action == "approve":
        dt = datetime.strptime(row["slot"], "%Y-%m-%dT%H:%M")
        if slot_conflicts(session["uid"], dt, ("approved",), skip_id=appt_id):
            raise ApiError(409, "You already approved another appointment at that time.")
    new_status = "approved" if action == "approve" else "declined"
    db().execute("UPDATE appointments SET status=? WHERE id=?", (new_status, appt_id))
    db().commit()
    audit(actor(), f"appointment_{new_status}", f"id={appt_id}")
    return jsonify(ok=True, status=new_status)


# ============================================================================
# Admin API
# ============================================================================
def validate_faculty(d: dict, current_id: str = "") -> dict:
    cabin = text(d.get("cabin"), "Cabin", 5, 5).upper()
    parse_cabin(cabin)
    role = text(d.get("role"), "Designation", 3, 40)
    if role not in ROLES:
        raise ApiError(400, "Designation must be one of: " + ", ".join(ROLES))
    return {
        "name": text(d.get("name"), "Name", 2, 60),
        "dept": text(d.get("dept"), "Department", 2, 40),
        "role": role,
        "cabin": cabin,
        "email": text(d.get("email"), "Email", 5, 80, EMAIL_RE).lower(),
    }


def cabin_taken(cabin: str, current_id: str = "") -> bool:
    return db().execute("SELECT 1 FROM faculty WHERE cabin=? AND id<>?", (cabin, current_id)).fetchone() is not None


@app.post("/api/admin/faculty")
@login_required("admin")
def admin_add():
    d = body()
    clean = validate_faculty(d)
    if cabin_taken(clean["cabin"]):
        raise ApiError(409, f"Cabin {clean['cabin']} already belongs to someone else.")
    last = db().execute("SELECT MAX(CAST(SUBSTR(id, 2) AS INTEGER)) FROM faculty").fetchone()[0] or 0
    fid = f"F{last + 1:03d}"
    db().execute(
        "INSERT INTO faculty (id, name, dept, role, cabin, email, pin_hash) VALUES (?,?,?,?,?,?,?)",
        (fid, clean["name"], clean["dept"], clean["role"], clean["cabin"], clean["email"],
         generate_password_hash(DEFAULT_PIN)))
    db().commit()
    audit(actor(), "faculty_added", f"{fid} {clean['name']} {clean['cabin']}")
    return jsonify(ok=True, id=fid), 201


@app.put("/api/admin/faculty/<fid>")
@login_required("admin")
def admin_edit(fid: str):
    if not db().execute("SELECT 1 FROM faculty WHERE id=?", (fid,)).fetchone():
        raise ApiError(404, "Faculty member not found.")
    clean = validate_faculty(body(), fid)
    if cabin_taken(clean["cabin"], fid):
        raise ApiError(409, f"Cabin {clean['cabin']} already belongs to someone else.")
    db().execute("UPDATE faculty SET name=?, dept=?, role=?, cabin=?, email=? WHERE id=?",
                 (clean["name"], clean["dept"], clean["role"], clean["cabin"], clean["email"], fid))
    db().commit()
    audit(actor(), "faculty_edited", f"{fid} {clean['name']} {clean['cabin']}")
    return jsonify(ok=True)


@app.delete("/api/admin/faculty/<fid>")
@login_required("admin")
def admin_delete(fid: str):
    cur = db().execute("DELETE FROM faculty WHERE id=?", (fid,))
    db().commit()
    if not cur.rowcount:
        raise ApiError(404, "Faculty member not found.")
    audit(actor(), "faculty_deleted", fid)
    return jsonify(ok=True)


@app.post("/api/admin/reset-pin/<fid>")
@login_required("admin")
def admin_reset_pin(fid: str):
    cur = db().execute("UPDATE faculty SET pin_hash=?, must_change=1 WHERE id=?",
                       (generate_password_hash(DEFAULT_PIN), fid))
    db().commit()
    if not cur.rowcount:
        raise ApiError(404, "Faculty member not found.")
    audit(actor(), "pin_reset", fid)
    return jsonify(ok=True, pin=DEFAULT_PIN)


def csv_safe(value: str) -> str:
    """Stop spreadsheet formula injection when the CSV is opened in Excel."""
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


@app.get("/api/admin/export.csv")
@login_required("admin")
def admin_export():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "name", "dept", "role", "cabin", "email"])
    for r in db().execute("SELECT id, name, dept, role, cabin, email FROM faculty ORDER BY id"):
        w.writerow([csv_safe(str(v)) for v in r])
    audit(actor(), "export")
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=faculty.csv"})


def import_rows(rows: list[dict], who: str) -> tuple[int, int]:
    """Validate every row first; apply all of them only if every row is valid."""
    if not rows:
        raise ApiError(400, "The CSV has no data rows.")
    if len(rows) > 500:
        raise ApiError(400, "Import at most 500 rows at a time.")
    errors, cleaned, seen_cabins = [], [], {}
    for n, raw in enumerate(rows, start=2):
        row = {(k or "").strip().lower(): (v or "") for k, v in raw.items()}
        try:
            clean = validate_faculty(row)
            fid = row.get("id", "").strip().upper()
            if fid and not ID_RE.fullmatch(fid):
                raise ApiError(400, "ID must look like F001.")
            if clean["cabin"] in seen_cabins:
                raise ApiError(400, f"Cabin {clean['cabin']} appears twice in the file.")
            seen_cabins[clean["cabin"]] = fid
            if cabin_taken(clean["cabin"], fid):
                raise ApiError(400, f"Cabin {clean['cabin']} belongs to another faculty member.")
            cleaned.append((fid, clean))
        except ApiError as e:
            errors.append(f"Row {n}: {e.message}")
    if errors:
        raise ApiError(400, " | ".join(errors[:5]) + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""))
    added = updated = 0
    last = db().execute("SELECT MAX(CAST(SUBSTR(id, 2) AS INTEGER)) FROM faculty").fetchone()[0] or 0
    for fid, c in cleaned:
        exists = fid and db().execute("SELECT 1 FROM faculty WHERE id=?", (fid,)).fetchone()
        if exists:
            db().execute("UPDATE faculty SET name=?, dept=?, role=?, cabin=?, email=? WHERE id=?",
                         (c["name"], c["dept"], c["role"], c["cabin"], c["email"], fid))
            updated += 1
        else:
            if not fid:
                last += 1
                fid = f"F{last:03d}"
            db().execute("INSERT INTO faculty (id, name, dept, role, cabin, email, pin_hash) VALUES (?,?,?,?,?,?,?)",
                         (fid, c["name"], c["dept"], c["role"], c["cabin"], c["email"],
                          generate_password_hash(DEFAULT_PIN)))
            added += 1
    db().commit()
    audit(who, "import", f"added={added} updated={updated}")
    return added, updated


@app.post("/api/admin/import")
@login_required("admin")
def admin_import():
    raw = body().get("csv")
    if not isinstance(raw, str) or len(raw) > 200_000:
        raise ApiError(400, "Send the CSV text (max 200 KB).")
    reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff")))
    needed = {"name", "dept", "role", "cabin", "email"}
    if not reader.fieldnames or not needed <= {(h or "").strip().lower() for h in reader.fieldnames}:
        raise ApiError(400, "The first line must contain: id (optional), name, dept, role, cabin, email.")
    added, updated = import_rows(list(reader), actor())
    return jsonify(ok=True, added=added, updated=updated)


@app.get("/api/admin/audit")
@login_required("admin")
def admin_audit():
    rows = db().execute("SELECT ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT 60")
    return jsonify(ok=True, log=[dict(r) for r in rows])


# ============================================================================
# The web page (single file, no templates folder). All dynamic text is escaped.
# ============================================================================
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Faculty Cabin Finder</title>
<style>
:root{--bg:#f5f6fb;--sf:#fff;--tx:#161a2b;--mu:#6a7090;--ln:#e3e6f2;--ac:#4f46e5;--soft:#eceafd;--sh:0 6px 24px rgba(40,44,90,.08);color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#0f1120;--sf:#181b30;--tx:#eceefb;--mu:#9096b8;--ln:#272b48;--ac:#8b86ff;--soft:#25264d;--sh:0 6px 24px rgba(0,0,0,.4);color-scheme:dark}}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--tx);font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.5}
.wrap{max-width:1000px;margin:0 auto;padding:22px 16px 70px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}
h1{font-size:clamp(1.4rem,4vw,2rem);margin:0;letter-spacing:-.02em}h2{margin:0 0 10px;font-size:1.1rem}h3{margin:14px 0 8px;font-size:.95rem}
.sub,.meta{color:var(--mu);font-size:.85rem;margin:0}
nav{display:flex;gap:8px;margin:16px 0;flex-wrap:wrap}
nav button,.chip{border:1px solid var(--ln);background:var(--sf);color:var(--tx);border-radius:999px;padding:8px 15px;cursor:pointer;font:inherit;font-size:.9rem}
nav button.on,.chip.on{background:var(--ac);border-color:var(--ac);color:#fff}
.chip.danger{color:#dc2626;border-color:#dc2626}
input,select,textarea{width:100%;padding:10px 12px;border-radius:12px;border:1px solid var(--ln);background:var(--sf);color:var(--tx);font:inherit}
input:focus,select:focus,textarea:focus{outline:2px solid var(--ac);border-color:transparent}
label{display:block;font-size:.72rem;text-transform:uppercase;letter-spacing:.06em;color:var(--mu);margin:12px 0 5px}
.search input{font-size:1.05rem;padding:15px 16px;border-width:2px;border-radius:16px;box-shadow:var(--sh)}
.filters{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin:12px 0}
.bar{display:flex;justify-content:space-between;margin:10px 2px;color:var(--mu);font-size:.9rem}
.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(290px,1fr))}
.card,.panel{background:var(--sf);border:1px solid var(--ln);border-radius:16px;padding:16px;box-shadow:var(--sh)}
.card{display:flex;gap:14px}.panel{margin-bottom:14px}.narrow{max-width:420px}
.av{flex:none;width:48px;height:48px;border-radius:14px;display:grid;place-items:center;font-weight:700;color:#fff}
.info{min-width:0;flex:1}.name{font-weight:650}.row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin:8px 0 4px}
.cabin{background:var(--soft);color:var(--ac);font-weight:700;border-radius:10px;padding:3px 10px;font-size:.9rem}
.btns{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}.btns .chip{padding:5px 11px;font-size:.8rem}
.pill{--c:#6b7280;display:inline-flex;align-items:center;gap:6px;margin-top:6px;font-size:.75rem;font-weight:600;color:var(--c);background:color-mix(in srgb,var(--c) 14%,transparent);border-radius:999px;padding:2px 10px}
.pill i{width:8px;height:8px;border-radius:50%;background:var(--c)}
.pill.in,.dot.in,.pill.approved{--c:#16a34a}.pill.out,.dot.out,.pill.declined{--c:#dc2626}.pill.class,.dot.class,.pill.pending{--c:#d97706}.pill.leave,.dot.leave{--c:#6b7280}
.note{font-size:.8rem;color:var(--mu);font-style:italic}
.empty{grid-column:1/-1;text-align:center;padding:40px;color:var(--mu);border:1px dashed var(--ln);border-radius:16px}
.rooms{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.room{position:relative;border:2px solid var(--ln);background:var(--bg);color:var(--tx);border-radius:12px;padding:10px;text-align:left;cursor:pointer;display:flex;flex-direction:column;gap:2px;min-height:84px;font:inherit}
.room b{color:var(--ac);font-size:.9rem}.room span{font-size:.85rem;font-weight:600}.room i{font-style:normal;font-size:.72rem;color:var(--mu)}
.room:hover{border-color:var(--ac)}.room.sel{background:var(--ac);border-color:var(--ac);color:#fff}.room.sel b,.room.sel i{color:#fff}
.room.vac{cursor:default;border-style:dashed;opacity:.55}
.dot{position:absolute;top:8px;right:8px;width:10px;height:10px;border-radius:50%;background:var(--c,#6b7280);box-shadow:0 0 0 2px var(--sf);text-decoration:none}
.corr{display:flex;justify-content:space-between;margin:10px 0;padding:8px 14px;border-radius:10px;background:var(--soft);color:var(--ac);font-size:.8rem}
.inl{display:flex;gap:8px}.inl .chip{flex:none}.hrow{display:flex;gap:6px;margin-bottom:6px}.hrow select{flex:1.2}.hrow input{flex:1}
.err{color:#dc2626;font-size:.85rem;min-height:1.2em;margin:8px 0 0}.warn{background:#fef3c7;color:#92400e;border-radius:10px;padding:10px 12px;font-size:.9rem;margin-bottom:10px}
table{width:100%;border-collapse:collapse;font-size:.85rem}th,td{text-align:left;padding:7px 6px;border-bottom:1px solid var(--ln);vertical-align:top}.tw{overflow-x:auto}
.li{padding:9px 0;border-bottom:1px solid var(--ln);font-size:.9rem}.li:last-child{border:0}
.modal{position:fixed;inset:0;background:rgba(10,12,30,.55);display:grid;place-items:center;z-index:20;padding:16px}
.dlg{background:var(--sf);border:1px solid var(--ln);border-radius:18px;padding:22px;width:100%;max-width:400px;max-height:90vh;overflow:auto}
.acts{display:flex;justify-content:flex-end;gap:8px;margin-top:12px}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);padding:10px 18px;border-radius:12px;color:#fff;z-index:30;font-size:.9rem}.toast.ok{background:#16a34a}.toast.bad{background:#dc2626}
</style></head>
<body><div class="wrap">
<header><div><h1>Faculty Cabin Finder</h1><p class="sub">Find a cabin, see who is in, and book a time to meet.</p></div><div class="meta" id="who"></div></header>
<nav id="tabs"><button class="on" data-act="tab" data-v="find">Find</button><button data-act="tab" data-v="map">Campus map</button><button data-act="tab" data-v="teacher">Teacher</button><button data-act="tab" data-v="admin">Admin</button></nav>

<section id="find">
 <div class="search"><input id="q" type="search" placeholder="Search name, department or cabin (typos are fine)" autocomplete="off"></div>
 <div class="filters">
  <select id="dept"></select>
  <select id="blk"><option value="">All blocks</option><option>A</option><option>B</option><option>C</option></select>
  <select id="flr"><option value="">All floors</option><option>1</option><option>2</option></select>
  <select id="sts"></select>
  <select id="at"></select>
 </div>
 <div class="bar"><span id="count"></span><button class="chip" id="reset">Reset</button></div>
 <div class="grid" id="results"></div>
</section>

<section id="map" hidden>
 <div class="panel"><div class="bar" style="margin-top:0"><h2>Campus map</h2><div id="mtabs"></div></div><div id="mapbody"></div></div>
 <div id="mapcard"></div>
</section>
<section id="teacher" hidden></section>
<section id="admin" hidden></section>
</div>
<div class="modal" id="modal" hidden><div class="dlg" id="dlg"></div></div>
<div class="toast" id="toast" hidden></div>

<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ST={in:"In cabin",out:"Out",class:"In class",leave:"On leave"};
const COL=["#4f46e5","#0ea5a4","#e11d74","#d97706","#2563eb","#7c3aed","#059669"];
let META={depts:[],landmarks:[],roles:[],days:[]},ALL=[],ME=null,mapB="A",mapF=1,hi=null,sig="",tab="find",timer=null;

async function api(url,method="GET",body){
  const o={method,headers:{"Content-Type":"application/json"}};
  if(body!==undefined)o.body=JSON.stringify(body);
  try{const r=await fetch(url,o);return await r.json()}catch(e){return{ok:false,error:"Cannot reach the server."}}
}
function toast(msg,bad){const t=$("#toast");t.textContent=msg;t.className="toast "+(bad?"bad":"ok");t.hidden=false;clearTimeout(toast.t);toast.t=setTimeout(()=>t.hidden=true,3500)}
const initials=n=>n.replace(/^(Dr|Mr|Ms|Mrs|Prof)\.?\s+/i,"").split(/\s+/).map(w=>w[0]).slice(0,2).join("").toUpperCase();
const clock=ms=>ms?" · "+new Date(ms).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}):"";

function card(f){
  const c=COL[(parseInt(f.id.slice(1),10)||0)%COL.length];
  return `<div class="card"><div class="av" style="background:${c}">${esc(initials(f.name))}</div><div class="info">
   <div class="name">${esc(f.name)}</div><div class="meta">${esc(f.role)} · ${esc(f.dept)}</div>
   <span class="pill ${esc(f.status)}"><i></i>${esc(ST[f.status])}${clock(f.updated)}</span>${f.note?`<div class="note">“${esc(f.note)}”</div>`:""}
   <div class="row"><span class="cabin">Cabin ${esc(f.cabin)}</span><span class="meta">Block ${esc(f.block)}, floor ${f.floor}${f.walk!=null?` · ~${f.walk} m`:""}</span></div>
   <div class="meta">${f.hours?"Office hours: "+esc(f.hours):"No office hours set"}</div>
   <div class="btns"><button class="chip" data-act="showmap" data-id="${esc(f.id)}">Show on map</button><button class="chip on" data-act="book" data-id="${esc(f.id)}">Request appointment</button></div></div></div>`;
}

/* ---------- Find tab ---------- */
function fillFilters(){
  $("#dept").innerHTML='<option value="">All departments</option>'+META.depts.map(d=>`<option>${esc(d)}</option>`).join("");
  $("#sts").innerHTML='<option value="">Any status</option>'+Object.entries(ST).map(([k,v])=>`<option value="${k}">${v}</option>`).join("");
  $("#at").innerHTML='<option value="">I’m at: don’t sort</option>'+META.landmarks.map(l=>`<option>${esc(l)}</option>`).join("");
}
async function search(){
  const p=new URLSearchParams({q:$("#q").value,dept:$("#dept").value,block:$("#blk").value,floor:$("#flr").value,status:$("#sts").value,at:$("#at").value});
  const r=await api("/api/search?"+p);
  if(!r.ok){$("#results").innerHTML=`<div class="empty">${esc(r.error)}</div>`;return}
  $("#count").textContent=r.count+" faculty found"+($("#at").value?" · nearest first":"");
  $("#results").innerHTML=r.results.length?r.results.map(card).join(""):'<div class="empty">No matches. Try another spelling or clear a filter.</div>';
}
let deb;$("#q").addEventListener("input",()=>{clearTimeout(deb);deb=setTimeout(search,150)});
["dept","blk","flr","sts","at"].forEach(i=>$("#"+i).addEventListener("change",search));
$("#reset").onclick=()=>{$("#q").value="";["dept","blk","flr","sts","at"].forEach(i=>$("#"+i).value="");search()};

/* ---------- Map tab ---------- */
function drawMap(){
  $("#mtabs").innerHTML=["A","B","C"].map(b=>`<button class="chip${b===mapB?" on":""}" data-act="mapb" data-v="${b}">Block ${b}</button>`).join(" ")+" "+[1,2].map(f=>`<button class="chip${f===mapF?" on":""}" data-act="mapf" data-v="${f}">Floor ${f}</button>`).join(" ");
  const room=n=>{const cab=`${mapB}-${mapF}0${n}`,f=ALL.find(x=>x.cabin===cab);
    if(!f)return `<div class="room vac"><b>${cab}</b><span>Vacant</span></div>`;
    return `<button class="room${f.id===hi?" sel":""}" data-act="room" data-id="${esc(f.id)}"><u class="dot ${esc(f.status)}"></u><b>${cab}</b><span>${esc(f.name.replace(/^(Dr|Mr|Ms|Mrs|Prof)\.?\s+/,""))}</span><i>${esc(f.dept)}</i></button>`};
  $("#mapbody").innerHTML=`<div class="rooms">${[1,3,5].map(room).join("")}</div><div class="corr"><span>Stairs</span><span>Corridor</span><span>Lift</span></div><div class="rooms">${[2,4,6].map(room).join("")}</div>`;
  const f=ALL.find(x=>x.id===hi);$("#mapcard").innerHTML=f?card(f):"";
}

/* ---------- Booking dialog ---------- */
const closeModal=()=>{$("#modal").hidden=true};
function openBooking(id){
  const f=ALL.find(x=>x.id===id);if(!f)return;
  $("#dlg").innerHTML=`<h2>Request appointment</h2><p class="meta">${esc(f.name)} · Cabin ${esc(f.cabin)}<br>${f.hours?"Office hours: "+esc(f.hours):"No office hours set. The teacher will review any time."}</p>
   <label>Your name</label><input id="b_name" maxlength="60"><label>Roll number</label><input id="b_roll" maxlength="20">
   <label>Purpose</label><input id="b_purpose" maxlength="200"><label>Date and time</label><input id="b_slot" type="datetime-local">
   <p class="err" id="b_err"></p><div class="acts"><button class="chip" data-act="closem">Cancel</button><button class="chip on" data-act="dobook" data-id="${esc(f.id)}">Send request</button></div>`;
  $("#modal").hidden=false;
}

/* ---------- Teacher tab ---------- */
const hourRow=(d,s,e)=>`<div class="hrow"><select class="h_d">${META.days.map((n,i)=>`<option value="${i}"${i===d?" selected":""}>${n}</option>`).join("")}</select><input class="h_s" type="time" value="${esc(s)}"><input class="h_e" type="time" value="${esc(e)}"><button class="chip" data-act="hdel">✕</button></div>`;
function apptList(list,canDecide){
  if(!list.length)return '<p class="meta">Nothing yet.</p>';
  return list.map(a=>`<div class="li"><b>${esc(a.student_name)}</b> (${esc(a.roll_no)}) · ${esc(a.slot.replace("T"," "))}${a.faculty_name&&!canDecide?" · with "+esc(a.faculty_name):""}<br>${esc(a.purpose)}
   <span class="pill ${esc(a.status)}">${esc(a.status)}</span>${canDecide&&a.status==="pending"?` <button class="chip on" data-act="decide" data-id="${a.id}" data-v="approve">Approve</button> <button class="chip" data-act="decide" data-id="${a.id}" data-v="decline">Decline</button>`:""}</div>`).join("");
}
async function renderTeacher(){
  const el=$("#teacher");
  if(!ME||ME.role!=="teacher"){
    el.innerHTML=`<div class="panel narrow"><h2>Teacher login</h2><label>Your name</label><select id="t_id">${ALL.map(f=>`<option value="${esc(f.id)}">${esc(f.name)}</option>`).join("")}</select>
    <label>PIN</label><input id="t_pin" type="password" inputmode="numeric" maxlength="8" placeholder="Default PIN: 1234" data-enter="tlogin"><p class="err" id="t_err"></p><button class="chip on" data-act="tlogin">Log in</button></div>`;return;
  }
  const [h,a]=await Promise.all([api("/api/office-hours"),api("/api/appointments")]);
  el.innerHTML=`<div class="panel"><h2>Hello, ${esc(ME.name)}</h2>${ME.must_change?'<div class="warn">You are using the default PIN. Please change it below.</div>':""}
   <h3>My status</h3><div class="btns">${Object.entries(ST).map(([k,v])=>`<button class="chip${ME.status===k?" on":""}" data-act="setst" data-v="${k}">${v}</button>`).join("")}</div>
   <label>Note (optional), e.g. back at 3 PM</label><div class="inl"><input id="t_note" maxlength="80" value="${esc(ME.note)}"><button class="chip" data-act="savenote">Save note</button></div></div>
  <div class="panel"><h3>Office hours</h3><div id="hrows">${(h.hours||[]).map(x=>hourRow(x.weekday,x.start,x.end)).join("")}</div>
   <div class="btns"><button class="chip" data-act="hadd">+ Add slot</button><button class="chip on" data-act="hsave">Save hours</button></div></div>
  <div class="panel"><h3>Appointment requests</h3>${apptList(a.appointments||[],true)}</div>
  <div class="panel narrow"><h3>Change PIN</h3><label>Current PIN</label><input id="p_cur" type="password" inputmode="numeric" maxlength="8"><label>New PIN (4 to 8 digits)</label><input id="p_new" type="password" inputmode="numeric" maxlength="8" data-enter="chpin">
   <p class="err" id="p_err"></p><button class="chip on" data-act="chpin">Change PIN</button></div>
  <button class="chip" data-act="logout">Log out</button>`;
}

/* ---------- Admin tab ---------- */
async function renderAdmin(){
  const el=$("#admin");
  if(!ME||ME.role!=="admin"){
    el.innerHTML=`<div class="panel narrow"><h2>Admin login</h2><label>Username</label><input id="a_user" autocomplete="username"><label>Password</label><input id="a_pass" type="password" autocomplete="current-password" data-enter="alogin">
    <p class="err" id="a_err"></p><button class="chip on" data-act="alogin">Log in</button></div>`;return;
  }
  const [ap,au]=await Promise.all([api("/api/appointments"),api("/api/admin/audit")]);
  el.innerHTML=`<div class="panel"><h2>Add or edit faculty</h2><input type="hidden" id="f_id">
   <label>Name</label><input id="f_name" maxlength="60"><label>Department</label><input id="f_dept" list="dl" maxlength="40"><datalist id="dl">${META.depts.map(d=>`<option value="${esc(d)}">`).join("")}</datalist>
   <label>Designation</label><select id="f_role">${META.roles.map(r=>`<option>${esc(r)}</option>`).join("")}</select>
   <label>Cabin (e.g. A-101)</label><input id="f_cabin" maxlength="5"><label>Email</label><input id="f_email" maxlength="80">
   <p class="err" id="f_err"></p><div class="btns"><button class="chip on" data-act="fsave">Save</button><button class="chip" data-act="fclear">Clear</button></div></div>
  <div class="panel"><h2>Faculty (${ALL.length})</h2><div class="tw"><table><tr><th>ID</th><th>Name</th><th>Cabin</th><th>Status</th><th></th></tr>
   ${ALL.map(f=>`<tr><td>${esc(f.id)}</td><td>${esc(f.name)}<br><span class="meta">${esc(f.dept)}</span></td><td>${esc(f.cabin)}</td><td>${esc(ST[f.status])}</td>
   <td><div class="btns"><button class="chip" data-act="fedit" data-id="${esc(f.id)}">Edit</button><button class="chip" data-act="fpin" data-id="${esc(f.id)}">Reset PIN</button><button class="chip danger" data-act="fdel" data-id="${esc(f.id)}">Delete</button></div></td></tr>`).join("")}</table></div></div>
  <div class="panel"><h2>Import / export CSV</h2><p class="meta">Columns: id (optional), name, dept, role, cabin, email. Nothing is saved unless every row is valid.</p>
   <input type="file" id="a_file" accept=".csv,text/csv"><textarea id="a_csv" rows="5" placeholder="Paste CSV here"></textarea><p class="err" id="i_err"></p>
   <div class="btns"><button class="chip on" data-act="fimport">Import</button><a class="chip" href="/api/admin/export.csv" style="text-decoration:none">Download CSV</a></div></div>
  <div class="panel"><h2>All appointments</h2>${apptList(ap.appointments||[],false)}</div>
  <div class="panel"><h2>Activity log</h2>${(au.log||[]).map(l=>`<div class="li"><span class="meta">${esc(new Date(l.ts).toLocaleString())}</span> · <b>${esc(l.actor)}</b> ${esc(l.action)} <span class="meta">${esc(l.detail)}</span></div>`).join("")}</div>
  <button class="chip" data-act="logout">Log out</button>`;
}

/* ---------- Tabs, session, polling ---------- */
function drawWho(){$("#who").textContent=ME?`${ME.name} (${ME.role})`:""}
async function loadMe(){const r=await api("/api/me");ME=r.user||null;drawWho()}
async function loadFaculty(){const r=await api("/api/faculty");if(r.ok){ALL=r.faculty;sig=JSON.stringify(ALL)}}
function showTab(t){
  tab=t;
  ["find","map","teacher","admin"].forEach(s=>$("#"+s).hidden=s!==t);
  document.querySelectorAll("#tabs button").forEach(b=>b.classList.toggle("on",b.dataset.v===t));
  if(t==="find")search();if(t==="map")drawMap();if(t==="teacher")renderTeacher();if(t==="admin")renderAdmin();
}
async function refreshAll(){await Promise.all([loadMe(),loadFaculty()]);showTab(tab)}
async function poll(){
  const r=await api("/api/faculty");if(!r.ok)return;
  const s=JSON.stringify(r.faculty);if(s===sig)return;
  sig=s;ALL=r.faculty;if(tab==="find")search();if(tab==="map")drawMap();
}

/* ---------- Click handlers (event delegation) ---------- */
const val=id=>($("#"+id)||{}).value||"";
const H={
  tab:b=>showTab(b.dataset.v),
  mapb:b=>{mapB=b.dataset.v;drawMap()},
  mapf:b=>{mapF=+b.dataset.v;drawMap()},
  room:b=>{hi=hi===b.dataset.id?null:b.dataset.id;drawMap()},
  showmap:b=>{const f=ALL.find(x=>x.id===b.dataset.id);if(!f)return;hi=f.id;mapB=f.block;mapF=f.floor;showTab("map")},
  book:b=>openBooking(b.dataset.id),
  closem:closeModal,
  dobook:async b=>{
    const r=await api("/api/appointments","POST",{faculty_id:b.dataset.id,student_name:val("b_name"),roll_no:val("b_roll"),purpose:val("b_purpose"),slot:val("b_slot")});
    if(!r.ok){$("#b_err").textContent=r.error;return}
    closeModal();toast("Request sent. The teacher will approve or decline it.");
  },
  tlogin:async()=>{
    const r=await api("/api/login","POST",{role:"teacher",id:val("t_id"),secret:val("t_pin")});
    if(!r.ok){$("#t_err").textContent=r.error;return}
    await refreshAll();
  },
  alogin:async()=>{
    const r=await api("/api/login","POST",{role:"admin",id:val("a_user"),secret:val("a_pass")});
    if(!r.ok){$("#a_err").textContent=r.error;return}
    await refreshAll();
  },
  logout:async()=>{await api("/api/logout","POST",{});hi=null;await refreshAll()},
  setst:async b=>{
    const r=await api("/api/status","POST",{status:b.dataset.v,note:val("t_note")});
    if(!r.ok)return toast(r.error,true);
    await refreshAll();toast("Status updated.");
  },
  savenote:async()=>{
    const r=await api("/api/status","POST",{status:ME.status,note:val("t_note")});
    if(!r.ok)return toast(r.error,true);
    await refreshAll();toast("Note saved.");
  },
  hadd:()=>$("#hrows").insertAdjacentHTML("beforeend",hourRow(0,"14:00","16:00")),
  hdel:b=>b.closest(".hrow").remove(),
  hsave:async()=>{
    const hours=[...document.querySelectorAll(".hrow")].map(r=>({weekday:+r.querySelector(".h_d").value,start:r.querySelector(".h_s").value,end:r.querySelector(".h_e").value}));
    const r=await api("/api/office-hours","PUT",{hours});
    if(!r.ok)return toast(r.error,true);
    await refreshAll();toast("Office hours saved.");
  },
  decide:async b=>{
    const r=await api("/api/appointments/"+b.dataset.id,"POST",{action:b.dataset.v});
    if(!r.ok)return toast(r.error,true);
    await renderTeacher();toast("Request "+r.status+".");
  },
  chpin:async()=>{
    const r=await api("/api/change-pin","POST",{current:val("p_cur"),new:val("p_new")});
    if(!r.ok){$("#p_err").textContent=r.error;return}
    await refreshAll();toast("PIN changed.");
  },
  fclear:()=>{["f_id","f_name","f_dept","f_cabin","f_email"].forEach(i=>$("#"+i).value="")},
  fedit:b=>{const f=ALL.find(x=>x.id===b.dataset.id);if(!f)return;
    $("#f_id").value=f.id;$("#f_name").value=f.name;$("#f_dept").value=f.dept;$("#f_role").value=f.role;$("#f_cabin").value=f.cabin;$("#f_email").value=f.email;
    $("#f_name").scrollIntoView({behavior:"smooth",block:"center"})},
  fsave:async()=>{
    const id=val("f_id"),d={name:val("f_name"),dept:val("f_dept"),role:val("f_role"),cabin:val("f_cabin"),email:val("f_email")};
    const r=id?await api("/api/admin/faculty/"+id,"PUT",d):await api("/api/admin/faculty","POST",d);
    if(!r.ok){$("#f_err").textContent=r.error;return}
    META=await api("/api/meta");await refreshAll();toast(id?"Faculty updated.":"Faculty added.");
  },
  fdel:async b=>{
    if(!confirm("Delete this faculty member and their appointments?"))return;
    const r=await api("/api/admin/faculty/"+b.dataset.id,"DELETE");
    if(!r.ok)return toast(r.error,true);
    META=await api("/api/meta");await refreshAll();toast("Deleted.");
  },
  fpin:async b=>{
    if(!confirm("Reset this teacher's PIN to the default?"))return;
    const r=await api("/api/admin/reset-pin/"+b.dataset.id,"POST",{});
    toast(r.ok?"PIN reset to "+r.pin:r.error,!r.ok);
  },
  fimport:async()=>{
    const r=await api("/api/admin/import","POST",{csv:val("a_csv")});
    if(!r.ok){$("#i_err").textContent=r.error;return}
    META=await api("/api/meta");await refreshAll();toast(`Imported: ${r.added} added, ${r.updated} updated.`);
  }
};
document.addEventListener("click",e=>{const b=e.target.closest("[data-act]");if(b&&H[b.dataset.act])H[b.dataset.act](b)});
document.addEventListener("keydown",e=>{const a=e.target.dataset&&e.target.dataset.enter;if(a&&e.key==="Enter")H[a](e.target)});
document.addEventListener("change",e=>{
  if(e.target.id!=="a_file"||!e.target.files[0])return;
  const rd=new FileReader();rd.onload=()=>{$("#a_csv").value=rd.result};rd.readAsText(e.target.files[0]);
});
$("#modal").addEventListener("click",e=>{if(e.target.id==="modal")closeModal()});

(async function boot(){
  const [m]=await Promise.all([api("/api/meta"),loadFaculty(),loadMe()]);
  META=m;fillFilters();search();timer=setInterval(poll,5000);
})();
</script></body></html>
"""


# ============================================================================
# Command line
# ============================================================================
def main() -> None:
    parser = argparse.ArgumentParser(description="Faculty Cabin Finder Pro")
    parser.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to allow other devices (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--debug", action="store_true", help="auto-reload and error pages (development only)")
    parser.add_argument("--reset-db", action="store_true", help="delete the database and start again with dummy data")
    parser.add_argument("--import-csv", metavar="FILE", help="import faculty from a CSV file, then exit")
    args = parser.parse_args()

    setup_logging()
    if args.reset_db and DB_PATH.exists():
        DB_PATH.unlink()
        log.info("database deleted")
    init_db()

    if args.import_csv:
        with app.app_context(), open(args.import_csv, newline="", encoding="utf-8-sig") as fh:
            try:
                added, updated = import_rows(list(csv.DictReader(fh)), "cli")
            except ApiError as e:
                sys.exit(f"Import failed: {e.message}")
        print(f"Imported: {added} added, {updated} updated.")
        return

    if ADMIN_PASS == "admin123":
        log.warning("Admin password is the default. Set FF_ADMIN_PASS before the first run (or delete the DB).")
    log.info("Open http://%s:%s", "127.0.0.1" if args.host == "0.0.0.0" else args.host, args.port)
    app.run(host=args.host, port=args.port, debug=args.debug)


setup_logging()
init_db()

if __name__ == "__main__":
    main()
