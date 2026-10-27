"""NAVIPROBE Demo App — intentionally vulnerable FastAPI application.

WARNING: This app contains deliberate security vulnerabilities for
demonstration purposes. NEVER deploy this to a real environment.

Vulnerabilities included:
  1. SQL Injection in /api/users/search (CWE-89)
  2. SQL Injection in /api/login (CWE-89)
  3. Command Injection in /api/tools/ping (CWE-78)
  4. Path Traversal in /api/files (CWE-22)
  5. Stored XSS in /api/feedback (CWE-79)
  6. Hardcoded AWS credentials (CWE-798)
  7. Hardcoded database password (CWE-798)
  8. Vulnerable dependency: requests 2.25.0 (CVE-2023-32681)
"""

import os
import sqlite3
import subprocess
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="Demo App", version="0.1.0")

# ─── VULNERABILITY: Hardcoded credentials (CWE-798) ─────────────────────────
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DB_PASSWORD = "super_secret_production_password_123"
JWT_SECRET = "my-jwt-secret-do-not-share"

DATABASE_URL = f"sqlite:///./demo.db"


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect("demo.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT,
            role TEXT DEFAULT 'user'
        );
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            content TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        INSERT OR IGNORE INTO users (username, password, email, role)
        VALUES
            ('admin', 'admin123', 'admin@example.com', 'admin'),
            ('alice', 'password', 'alice@example.com', 'user'),
            ('bob', 'hunter2', 'bob@example.com', 'user');
    """)
    conn.commit()
    conn.close()


init_db()


# ─── VULNERABILITY 1: SQL Injection in search (CWE-89) ──────────────────────

@app.get("/api/users/search")
async def search_users(q: str = ""):
    """Search users by name. VULNERABLE: raw string interpolation into SQL."""
    conn = get_db()
    # BAD: user input directly interpolated into SQL query
    query = f"SELECT id, username, email, role FROM users WHERE username LIKE '%{q}%'"
    try:
        results = conn.execute(query).fetchall()
        return [dict(r) for r in results]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


# ─── VULNERABILITY 2: SQL Injection in login (CWE-89) ───────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/api/login")
async def login(creds: LoginRequest):
    """Authenticate user. VULNERABLE: SQL injection via username and password."""
    conn = get_db()
    # BAD: user input directly interpolated into SQL query
    query = f"SELECT * FROM users WHERE username = '{creds.username}' AND password = '{creds.password}'"
    try:
        user = conn.execute(query).fetchone()
        if user:
            return {"message": "Login successful", "user": dict(user)}
        raise HTTPException(status_code=401, detail="Invalid credentials")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


# ─── VULNERABILITY 3: Command Injection (CWE-78) ────────────────────────────

@app.get("/api/tools/ping")
async def ping_host(host: str):
    """Ping a host. VULNERABLE: user input passed to shell command."""
    # BAD: user input directly interpolated into shell command
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}


# ─── VULNERABILITY 4: Path Traversal (CWE-22) ───────────────────────────────

@app.get("/api/files")
async def read_file(path: str):
    """Read a file. VULNERABLE: no path validation, allows directory traversal."""
    # BAD: user-controlled path with no validation
    try:
        content = Path(path).read_text()
        return {"path": path, "content": content}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─── VULNERABILITY 5: Stored XSS (CWE-79) ───────────────────────────────────

class FeedbackRequest(BaseModel):
    content: str


@app.post("/api/feedback")
async def submit_feedback(feedback: FeedbackRequest):
    """Submit feedback. VULNERABLE: stored XSS — content rendered without escaping."""
    conn = get_db()
    conn.execute("INSERT INTO feedback (user_id, content) VALUES (1, ?)", (feedback.content,))
    conn.commit()
    conn.close()
    return {"message": "Feedback submitted"}


@app.get("/api/feedback", response_class=HTMLResponse)
async def view_feedback():
    """View all feedback. VULNERABLE: renders user content as raw HTML."""
    conn = get_db()
    rows = conn.execute("SELECT content, created_at FROM feedback ORDER BY created_at DESC").fetchall()
    conn.close()
    # BAD: user content rendered as raw HTML without escaping
    items = "".join(f"<li>{row['content']} <small>({row['created_at']})</small></li>" for row in rows)
    return f"<html><body><h1>Feedback</h1><ul>{items}</ul></body></html>"


# ─── Safe endpoint (should NOT be flagged) ───────────────────────────────────

@app.get("/api/users/{user_id}")
async def get_user(user_id: int):
    """Get user by ID. SAFE: parameterized query."""
    conn = get_db()
    user = conn.execute("SELECT id, username, email, role FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return dict(user)
