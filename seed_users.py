import sqlite3
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash
from app import DB_PATH, init_db


def seed():
    init_db()
    now = datetime.now(timezone.utc).isoformat()
    accounts = [
        ("admin@example.com", "Admin@123", "admin"),
        ("alice@example.com", "User@123", "user"),
        ("bob@example.com", "User@123", "user"),
    ]
    conn = sqlite3.connect(DB_PATH)
    for email, pwd, role in accounts:
        conn.execute(
            """
            INSERT OR IGNORE INTO users (email, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (email, generate_password_hash(pwd), role, now),
        )
    conn.commit()
    conn.close()
    print("Seeded admin@example.com (admin), alice@example.com (user), bob@example.com (user).")


if __name__ == "__main__":
    seed()
