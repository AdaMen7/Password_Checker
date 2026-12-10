"""Local educational authentication example; not a production service."""
import hashlib
import os
import re
import secrets
import sqlite3
import time
from collections import deque
from contextlib import closing
from threading import Lock

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, SecretStr

from security import evaluate_password

SESSION_SECONDS = 30 * 60


class Credentials(BaseModel):
    username: str
    password: SecretStr


def token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_app(db_path=None):
    db_path = db_path or os.getenv("AUTH_DEMO_DB", ".auth-demo.sqlite3")
    hasher = PasswordHasher()
    dummy_hash = hasher.hash(secrets.token_urlsafe(32))
    bearer = HTTPBearer(auto_error=False)
    app = FastAPI(title="Password Checker - Local Auth Demo")
    attempts = {}
    lock = Lock()

    def connect():
        connection = sqlite3.connect(db_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    with closing(connect()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL REFERENCES users(username),
                expires_at INTEGER NOT NULL
            );
        """)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        # Do not echo the submitted request body or password.
        return JSONResponse(status_code=422, content={"detail": "Invalid request fields."})

    def limit(request, operation):
        # Small, process-local throttle for the single-worker demo.
        now = time.monotonic()
        host = request.client.host if request.client else "unknown"
        key = (host, operation)
        with lock:
            for old_key in list(attempts):
                if now - attempts[old_key][-1] >= 60:
                    del attempts[old_key]
            if key not in attempts and len(attempts) >= 10000:
                raise HTTPException(429, "Try again later.")
            recent = attempts.setdefault(key, deque())
            while recent and now - recent[0] >= 60:
                recent.popleft()
            if len(recent) >= 10:
                raise HTTPException(429, "Too many attempts. Try again later.")
            recent.append(now)

    def unauthorized():
        return HTTPException(401, "Invalid credentials or session.",
                             headers={"WWW-Authenticate": "Bearer"})

    def current_session(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
        if credentials is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", credentials.credentials):
            raise unauthorized()
        digest = token_digest(credentials.credentials)
        with closing(connect()) as db:
            row = db.execute(
                "SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?",
                (digest, int(time.time())),
            ).fetchone()
        if row is None:
            raise unauthorized()
        return row[0], digest

    @app.post("/register", status_code=201)
    def register(data: Credentials, request: Request):
        limit(request, "register")
        username = data.username.strip().lower()
        password = data.password.get_secret_value()
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
            raise HTTPException(400, "Use 3-32 ASCII letters, numbers or underscores.")
        if not 15 <= len(password) <= 128:
            raise HTTPException(400, "Use a password between 15 and 128 characters.")
        if evaluate_password(password)["score"] < 3:
            raise HTTPException(400, "Choose a less predictable password.")
        password_hash = hasher.hash(password)
        try:
            with closing(connect()) as db, db:
                db.execute("INSERT INTO users VALUES (?, ?)", (username, password_hash))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Username unavailable.") from None
        return {"username": username}

    @app.post("/login")
    def login(data: Credentials, request: Request, response: Response):
        limit(request, "login")
        username = data.username.strip().lower()
        password = data.password.get_secret_value()
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username) or not 1 <= len(password) <= 128:
            raise unauthorized()
        with closing(connect()) as db:
            row = db.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
        stored_hash = row[0] if row else dummy_hash
        try:
            valid = hasher.verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            valid = False
        if row is None or not valid:
            raise unauthorized()
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with closing(connect()) as db, db:
            if hasher.check_needs_rehash(stored_hash):
                db.execute("UPDATE users SET password_hash = ? WHERE username = ? AND password_hash = ?",
                           (hasher.hash(password), username, stored_hash))
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                       (token_digest(token), username, now + SESSION_SECONDS))
        response.headers["Cache-Control"] = "no-store"
        return {"access_token": token, "token_type": "bearer", "expires_in": SESSION_SECONDS}

    @app.get("/me")
    def me(session=Depends(current_session)):
        return {"username": session[0]}

    @app.post("/logout", status_code=204)
    def logout(session=Depends(current_session)):
        with closing(connect()) as db, db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (session[1],))
        return Response(status_code=204)

    return app
