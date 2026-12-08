"""Local scholarship application server. Use a TLS reverse proxy for deployment."""
import argparse
import base64
import binascii
from contextlib import closing
from datetime import datetime, timezone
import getpass
import hashlib
from hmac import compare_digest
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
MAX_DOCUMENT = 2 * 1024 * 1024
EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,185}\.[a-zA-Z]{2,63}")
COOKIE = "scholarship_session"
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','admin'))
);
CREATE TABLE IF NOT EXISTS sessions (
 digest TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires INTEGER NOT NULL, csrf TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 statement TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'submitted'
 CHECK(status IN ('submitted','approved','rejected')), created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
 id INTEGER PRIMARY KEY, application_id INTEGER NOT NULL REFERENCES applications(id),
 name TEXT NOT NULL, mime TEXT NOT NULL, content BLOB NOT NULL, created TEXT NOT NULL
);
"""


class RequestError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


def verify_password(password, stored):
    salt = bytes.fromhex(stored.split(":")[0])
    return compare_digest(hash_password(password, salt), stored)


def text_field(data, key, minimum, maximum):
    value = data.get(key)
    if not isinstance(value, str) or not minimum <= len(value.strip()) <= maximum:
        raise RequestError(400, f"Enter a valid {key}.")
    return value.strip()


def create_user(db, data, role):
    email = text_field(data, "email", 5, 254).lower()
    password = data.get("password")
    if not EMAIL.fullmatch(email) or not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise RequestError(400, "Use a valid email and a password of 12 to 128 characters.")
    name = text_field(data, "name", 1, 100)
    try:
        db.execute("INSERT INTO users(email,name,password_hash,role) VALUES(?,?,?,?)",
                   (email, name, hash_password(password), role))
    except sqlite3.IntegrityError:
        raise RequestError(409, "Could not register this address.") from None


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Handler(BaseHTTPRequestHandler):
    server_version = "Scholarship"
    sys_version = ""

    def send_payload_headers(self, status, mime, length, cookie=None, disposition=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if disposition:
            self.send_header("Content-Disposition", disposition)
        self.end_headers()

    def respond(self, message, status=200, cookie=None):
        body = json.dumps(message).encode()
        self.send_payload_headers(status, "application/json; charset=utf-8", len(body), cookie)
        self.wfile.write(body)

    def body(self):
        if self.headers.get_content_type() != "application/json":
            raise RequestError(415, "JSON required.")
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 1 <= size <= 3 * 1024 * 1024:
                raise RequestError(413, "Request too large.")
            result = json.loads(self.rfile.read(size))
        except (ValueError, UnicodeError):
            raise RequestError(400, "Invalid request body.") from None
        if not isinstance(result, dict):
            raise RequestError(400, "Invalid request body.")
        return result

    def session(self, db):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            token = cookies[COOKIE].value
        except (CookieError, KeyError):
            return None
        digest = hashlib.sha256(token.encode()).hexdigest()
        return db.execute(
            "SELECT users.id,name,email,role,csrf,digest FROM sessions JOIN users "
            "ON users.id=sessions.user_id WHERE digest=? AND expires>?", (digest, int(time.time()))
        ).fetchone()

    def cookie(self, token, expiry):
        secure = "; Secure" if self.server.secure_cookie else ""
        return f"{COOKIE}={token}; Max-Age={expiry}; Path=/; HttpOnly; SameSite=Strict{secure}"

    def login(self, db, data):
        email, password = data.get("email"), data.get("password")
        if not isinstance(email, str) or not isinstance(password, str) or len(email) > 254 or len(password) > 128:
            raise RequestError(400, "Enter valid credentials.")
        email = email.strip().lower()
        with self.server.rate_lock:
            now = time.monotonic()
            attempts = self.server.attempts
            expired = [key for key, values in attempts.items() if now - values[0] >= 60]
            for key in expired:
                del attempts[key]
            key = self.client_address[0]
            reset, count = attempts.get(key, (now, 0))
            if count >= 12:
                raise RequestError(429, "Try again in one minute.")
            attempts[key] = (reset, count + 1)
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        matches = verify_password(password, user["password_hash"] if user else self.server.dummy_hash)
        if not user or not matches:
            raise RequestError(401, "Email or password is incorrect.")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        db.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
        db.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                   (hashlib.sha256(token.encode()).hexdigest(), user["id"], int(time.time()) + 3600, csrf))
        db.commit()
        response = {k: user[k] for k in ("name", "email", "role")}
        self.respond({**response, "csrf": csrf}, cookie=self.cookie(token, 3600))

    def dispatch(self, db, path, method, user):
        if path == "/api/session" and method == "GET":
            self.respond({k: user[k] for k in ("name","email","role","csrf")} if user else {})
            return
        if method == "POST":
            origin = self.headers.get("Origin")
            if origin and origin not in self.server.origins:
                raise RequestError(403, "Origin rejected.")
            data = self.body()
            if path == "/api/register":
                create_user(db, data, "student")
                db.commit()
                self.respond({"message":"Account created. Sign in to continue."}, 201)
                return
            if path == "/api/login":
                self.login(db, data)
                return
        if not user:
            raise RequestError(401, "Sign in to continue.")
        if method == "POST" and not compare_digest(self.headers.get("X-CSRF-Token", ""), user["csrf"]):
            raise RequestError(403, "Request token rejected.")
        admin = user["role"] == "admin"
        if path == "/api/logout" and method == "POST":
            db.execute("DELETE FROM sessions WHERE digest=?", (user["digest"],))
            db.commit()
            self.respond({}, cookie=self.cookie("", 0))
        elif path == "/api/applications" and method == "GET":
            where = "" if admin else " WHERE a.user_id=?"
            params = () if admin else (user["id"],)
            rows = db.execute("SELECT a.id, a.statement, a.status, a.created, u.name FROM applications a "
                              "JOIN users u ON u.id=a.user_id" + where + " ORDER BY a.id DESC", params)
            result = []
            for row in rows:
                docs = db.execute("SELECT id,name,created FROM documents WHERE application_id=? ORDER BY id",
                                  (row["id"],))
                result.append({**dict(row), "documents":[dict(doc) for doc in docs]})
            self.respond(result)
        elif path == "/api/applications" and method == "POST" and not admin:
            statement = text_field(data, "statement", 20, 3500)
            cursor = db.execute("INSERT INTO applications(user_id,statement,created) VALUES(?,?,?)",
                                (user["id"], statement, stamp()))
            db.commit()
            self.respond({"id":cursor.lastrowid}, 201)
        elif (match := re.fullmatch(r"/api/applications/(\d+)/review", path)) and method == "POST" and admin:
            decision = data.get("status")
            if decision not in ("approved","rejected"):
                raise RequestError(400, "Choose a valid decision.")
            cursor = db.execute("UPDATE applications SET status=? WHERE id=? AND status='submitted'",
                                (decision, match[1]))
            if cursor.rowcount != 1:
                raise RequestError(409, "Application is unavailable for review.")
            db.commit()
            self.respond({})
        elif (match := re.fullmatch(r"/api/applications/(\d+)/documents", path)) and method == "POST" and not admin:
            owner = db.execute("SELECT id FROM applications WHERE id=? AND user_id=? AND status='submitted'",
                               (match[1], user["id"])).fetchone()
            if not owner:
                raise RequestError(404, "Application not found or already reviewed.")
            name = text_field(data, "name", 1, 100)
            if not re.fullmatch(r"[a-zA-Z0-9 _.-]+\.(pdf|png|jpe?g)", name, re.IGNORECASE):
                raise RequestError(400, "Choose a PDF, PNG, or JPG with a simple filename.")
            try:
                content = base64.b64decode(data.get("content",""), validate=True)
            except (TypeError, ValueError, binascii.Error):
                raise RequestError(400, "Invalid document encoding.") from None
            if not 1 <= len(content) <= MAX_DOCUMENT:
                raise RequestError(413, "Documents must be 2 MB or smaller.")
            file_type = Path(name).suffix.lower()
            mime, prefix = {".pdf":("application/pdf",b"%PDF-"), ".png":("image/png",b"\x89PNG\r\n\x1a\n"),
                            ".jpg":("image/jpeg",b"\xff\xd8\xff"), ".jpeg":("image/jpeg",b"\xff\xd8\xff")}[file_type]
            if not content.startswith(prefix):
                raise RequestError(400, "File contents do not match the extension.")
            db.execute("INSERT INTO documents(application_id,name,mime,content,created) VALUES(?,?,?,?,?)",
                       (match[1], name, mime, content, stamp()))
            db.commit()
            self.respond({},201)
        elif (match := re.fullmatch(r"/api/documents/(\d+)", path)) and method == "GET":
            doc = db.execute("SELECT d.* FROM documents d JOIN applications a ON a.id=d.application_id "
                             "WHERE d.id=? AND (a.user_id=? OR ?)", (match[1],user["id"],admin)).fetchone()
            if not doc:
                raise RequestError(404, "Document not found.")
            self.send_payload_headers(200, "application/octet-stream", len(doc["content"]),
                         disposition=f'attachment; filename="{doc["name"]}"')
            self.wfile.write(doc["content"])
        else:
            raise RequestError(404, "Page not found.")

    def handle_request(self, method):
        path = urlsplit(self.path).path
        if method == "GET" and path in ("/", "/scholarship-app.html", "/app.js"):
            filename = "app.js" if path == "/app.js" else "scholarship-app.html"
            body = (ROOT / filename).read_bytes()
            mime = "text/javascript" if filename.endswith(".js") else "text/html"
            self.send_payload_headers(200, mime+"; charset=utf-8", len(body))
            self.wfile.write(body)
            return
        try:
            with closing(connect(self.server.database)) as db, db:
                self.dispatch(db, path, method, self.session(db))
        except RequestError as failure:
            self.respond({"error":failure.message}, failure.status)

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")


def make_server(database, port=8094, secure_cookie=False, origin=None):
    with closing(connect(database)) as db, db:
        db.executescript(SCHEMA)
    server = ThreadingHTTPServer(("127.0.0.1",port),Handler)
    server.database, server.secure_cookie = database, secure_cookie
    server.origins = {origin} if origin else {
        f"http://127.0.0.1:{server.server_port}", f"http://localhost:{server.server_port}"
    }
    server.rate_lock, server.attempts = threading.Lock(), {}
    server.dummy_hash = hash_password(secrets.token_urlsafe(16))
    return server


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=ROOT/"private"/"scholarship.sqlite")
    parser.add_argument("--port", type=int, default=8094)
    parser.add_argument("--origin", help="HTTPS origin when serving behind a trusted reverse proxy")
    parser.add_argument("--create-admin", metavar="EMAIL")
    args=parser.parse_args()
    if args.origin and not args.origin.startswith("https://"):
        parser.error("--origin must use HTTPS")
    args.database.parent.mkdir(parents=True,exist_ok=True)
    if args.create_admin:
        try:
            with closing(connect(args.database)) as db, db:
                db.executescript(SCHEMA)
                create_user(db, {"name":input("Display name: "), "email":args.create_admin,
                                 "password":getpass.getpass("Password: ")}, "admin")
        except RequestError as failure:
            parser.error(failure.message)
        print("Administrator created.")
        return
    with make_server(args.database,args.port,bool(args.origin),args.origin) as server:
        print(f"Scholarship Platform listening on http://127.0.0.1:{server.server_port}")
        server.serve_forever()


if __name__ == "__main__":
    main()
