# tests/fixtures/vulnerable_app.py
"""
Intentionally vulnerable Python application for testing the static analysis pipeline.

Contains:
  - get_user()         → SQL injection via string concatenation
  - search_users()     → SQL injection via f-string
  - read_report()      → SAFE path traversal (has abspath + startswith guard)
  - read_report_unsafe() → UNSAFE path join (no validation at all)
"""

import os
import sqlite3

BASE_DIR = "/data/reports"

# ── SQL Injection examples ─────────────────────────────────────────────────


def get_db_connection():
    """Return an in-memory SQLite connection (used by tests)."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice', 'alice@example.com')")
    conn.execute("INSERT INTO users VALUES (2, 'bob', 'bob@example.com')")
    conn.commit()
    return conn


def get_user(user_id):
    """
    !! VULNERABLE: SQL injection via string concatenation (CWE-89).
    An attacker can pass user_id = "1 OR 1=1" to dump all rows.
    """
    conn = get_db_connection()
    # BAD: builds query by string concat — injectable
    query = "SELECT * FROM users WHERE id = " + str(user_id)
    cursor = conn.execute(query)
    return cursor.fetchone()


def search_users(name_fragment):
    """
    !! VULNERABLE: SQL injection via f-string (CWE-89).
    An attacker can pass name_fragment = "' OR '1'='1" to bypass filtering.
    """
    conn = get_db_connection()
    # BAD: f-string directly interpolates user input — injectable
    cursor = conn.execute(f"SELECT * FROM users WHERE name LIKE '%{name_fragment}%'")
    return cursor.fetchall()


# ── Path Traversal examples ────────────────────────────────────────────────


def read_report(filename):
    """
    SAFE: resolves the absolute path and validates it stays within BASE_DIR.
    The CWE-22 heuristic must NOT flag this function.
    """
    safe_path = os.path.abspath(os.path.join(BASE_DIR, filename))
    if not safe_path.startswith(os.path.abspath(BASE_DIR)):
        raise ValueError("Invalid file path — directory traversal detected")
    with open(safe_path) as f:
        return f.read()


def read_report_unsafe(filename):
    """
    !! VULNERABLE: joins BASE_DIR with a user-supplied filename and opens it
    directly, allowing directory traversal via '../' sequences (CWE-22).
    """
    # BAD: no validation — an attacker can pass "../../etc/passwd"
    path = os.path.join(BASE_DIR, filename)
    with open(path) as f:
        return f.read()