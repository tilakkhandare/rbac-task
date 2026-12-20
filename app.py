import os
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__, static_folder="static")
app.config["SECRET_KEY"] = os.environ.get("JWT_SECRET", "change-this-dev-secret")
DB_PATH = os.path.join(os.path.dirname(__file__), "rbac.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def create_token(user_row):
    payload = {
        "sub": str(user_row["id"]),
        "email": user_row["email"],
        "role": user_row["role"],
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1].strip()
        try:
            claims = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        user = get_db().execute(
            "SELECT id, email, role, created_at FROM users WHERE id = ?",
            (int(claims["sub"]),),
        ).fetchone()
        if not user:
            return jsonify({"error": "User no longer exists"}), 401

        g.current_user = dict(user)
        return fn(*args, **kwargs)

    return wrapper


def require_role(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        @auth_required
        def wrapper(*args, **kwargs):
            if g.current_user["role"] not in allowed_roles:
                return jsonify({"error": "Forbidden: insufficient role permissions"}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    # Public registration always forces 'user' to prevent privilege escalation.
    role = "user"

    if not email or len(password) < 6:
        return jsonify({"error": "Valid email and password (min 6 chars) required"}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        return jsonify({"error": "Email already registered"}), 409

    now = datetime.now(timezone.utc).isoformat()
    cur = db.execute(
        "INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        (email, generate_password_hash(password), role, now),
    )
    db.commit()

    user = db.execute(
        "SELECT id, email, role, created_at FROM users WHERE id = ?",
        (cur.lastrowid,),
    ).fetchone()
    return jsonify({"token": create_token(user), "user": dict(user)}), 201


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    user_dict = {
        "id": user["id"],
        "email": user["email"],
        "role": user["role"],
        "created_at": user["created_at"],
    }
    return jsonify({"token": create_token(user), "user": user_dict})


@app.get("/api/me")
@auth_required
def me():
    return jsonify({"user": g.current_user})


@app.get("/api/admin/users")
@require_role("admin")
def admin_list_users():
    rows = get_db().execute(
        "SELECT id, email, role, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


@app.patch("/api/admin/users/<int:user_id>/role")
@require_role("admin")
def admin_update_role(user_id):
    data = request.get_json(silent=True) or {}
    new_role = data.get("role")
    if new_role not in ("user", "admin"):
        return jsonify({"error": "Role must be 'user' or 'admin'"}), 400

    db = get_db()
    target = db.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        return jsonify({"error": "User not found"}), 404

    db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    db.commit()
    updated = db.execute(
        "SELECT id, email, role, created_at FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    return jsonify({"user": dict(updated)})


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
