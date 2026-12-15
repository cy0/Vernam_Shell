"""
============================================================
 CONNECTIVITEE :: VERNAM SHELL - Backend
 FastAPI app with 8 deliberately-vulnerable endpoints,
 server-side flag verification, session management.

 ⚠ DEPLOY IN AN ISOLATED CONTAINER ONLY.
   This service contains INTENTIONAL vulnerabilities:
   SQL injection, JWT alg:none, SSRF, IDOR, command
   injection, path traversal, pickle deserialization,
   and a re-used Vernam keystream. NEVER expose this
   service to a network with real assets or production
   credentials.

 Author: ConnectivITee  /  Accra, GH
============================================================
"""

import os
import re
import json
import time
import hashlib
import hmac
import secrets
import sqlite3
import base64
import pickle
import asyncio
import subprocess
from pathlib import Path
from typing import Optional

import httpx
import jwt as pyjwt
from fastapi import (
    FastAPI, Request, Response, Form, Cookie, Header,
    HTTPException, Depends, Query
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel


# ============================================================
# CONFIG
# ============================================================

APP_ROOT      = Path(__file__).parent.resolve()
DATA_DIR      = APP_ROOT / "data"
STATIC_DIR    = APP_ROOT / "static"
DB_PATH       = DATA_DIR / "ctf.db"
SHELL_PATH    = APP_ROOT / "shell.html"

DATA_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

# ------------------------------------------------------------
# FLAGS ARE GENERATED PER DEPLOYMENT.
# The public source code contains only the flag *phrase*; every
# deployment appends a secret suffix derived from FLAG_SECRET:
#     CONNECTIVITEE{<phrase>_<10 hex chars>}
# So reading this repo (by a human or an AI assistant) does NOT
# reveal a valid flag - the only way to get one is to exploit the
# running instance.
#
# FLAG_SECRET resolution order:
#   1. env var FLAG_SECRET (recommended for events)
#   2. data/.flag_secret (auto-created on first run, gitignored)
# Organizers: print the live flags with  `python app.py --print-flags`
# ------------------------------------------------------------
FLAG_PHRASES = {
    "sqli":   "union_select_drains_the_database",
    "jwt":    "alg_none_is_a_decade_old_cve",
    "ssrf":   "internal_endpoints_were_never_safe",
    "idor":   "authorize_every_object_or_you_will_lose",
    "cmdi":   "shell_equals_true_is_a_landmine",
    "lfi":    "normalize_paths_or_lose_your_secrets",
    "deser":  "pickle_loads_is_remote_code_execution",
    "crypto": "two_time_pad_is_zero_time_security",
}


def _load_secret(env_name: str, filename: str) -> str:
    val = os.environ.get(env_name, "").strip()
    if val:
        return val
    path = DATA_DIR / filename
    if path.exists():
        val = path.read_text(encoding="utf-8").strip()
        if val:
            return val
    val = secrets.token_hex(32)
    path.write_text(val, encoding="utf-8")
    return val


FLAG_SECRET = _load_secret("FLAG_SECRET", ".flag_secret")


def _make_flag(ch_id: str, phrase: str) -> str:
    suffix = hmac.new(FLAG_SECRET.encode(), ch_id.encode(), hashlib.sha256).hexdigest()[:10]
    return f"CONNECTIVITEE{{{phrase}_{suffix}}}"


# Flag plaintext lives ONLY on the server. The browser never receives this.
# Endpoints return the flag string AFTER successful exploitation, then the
# participant submits via /api/submit which compares hashes.
FLAGS = {k: _make_flag(k, v) for k, v in FLAG_PHRASES.items()}
FLAG_HASHES = {k: hashlib.sha256(v.encode()).hexdigest() for k, v in FLAGS.items()}

# Intentionally-leaked secret for the JWT challenge (leaked via the
# jwks-debug endpoint to model JWKS misconfiguration). Now per-deployment
# instead of hardcoded in the public repo.
JWT_SECRET = _load_secret("JWT_SECRET", ".jwt_secret")

# Where the "flag file" lives for path-traversal & command-injection challenges.
# This is the FILE participants will extract via exploit; its contents = flag.
LFI_FLAG_FILE        = DATA_DIR / "internal" / "connectivitee.flag"
CMDI_FLAG_FILE       = DATA_DIR / "internal" / "shrike.token"
DESER_FLAG_FILE      = DATA_DIR / "internal" / "prefs.vault"


# Challenge metadata — what the frontend sees. NO FLAGS HERE.
CHALLENGES = [
    {
        "id": "sqli",
        "cat": "WEB",
        "title": "UNION OF LIES",
        "points": 350,
        "diff": 2,
        "owasp": "A03:2021 — Injection",
        "target": "POST /api/ch/sqli/login",
        "desc": (
            "The legacy partner portal exposes a login form at the target endpoint.\n\n"
            "The login form accepts `username` and `password` form fields. The backend "
            "is a SQLite database with two tables: `ctf_users` and `ctf_flags`. Successful "
            "logins return all columns of the matching user row in the JSON response.\n\n"
            "Recover the flag stored in the `ctf_flags` table (row where `name='sqli'`)."
        ),
        "hints": [
            "The username field is interpolated directly into the SQL string.",
            "The response leaks ALL columns of the matched row — three columns total.",
            "A UNION SELECT with matching column count will surface arbitrary data.",
        ],
    },
    {
        "id": "jwt",
        "cat": "WEB",
        "title": "ALGORITHM CONFUSION",
        "points": 400,
        "diff": 3,
        "owasp": "A07:2021 — Auth Failures",
        "target": "POST /api/ch/jwt/login  →  GET /api/ch/jwt/admin",
        "desc": (
            "The `/api/ch/jwt/login` endpoint issues bearer tokens for any "
            "username EXCEPT `admin`. The `/api/ch/jwt/admin` endpoint requires a "
            "token with `role: admin` to read the flag.\n\n"
            "Tokens are JWTs. The parser was written by an intern in 2019.\n\n"
            "Forge a token that grants admin access."
        ),
        "hints": [
            "Examine the JWT header. The parser reads `alg` and trusts it.",
            "JWT alg:none accepts unsigned tokens. CVE-2015-9235 style.",
            "Header: {\"alg\":\"none\",\"typ\":\"JWT\"}. Payload: {\"sub\":\"admin\",\"role\":\"admin\"}. Signature: empty.",
        ],
    },
    {
        "id": "ssrf",
        "cat": "WEB",
        "title": "TRUSTED LOOPBACK",
        "points": 400,
        "diff": 3,
        "owasp": "A10:2021 — SSRF",
        "target": "GET /api/ch/ssrf/fetch?url=...",
        "desc": (
            "A URL-preview microservice fetches arbitrary URLs and returns their content.\n\n"
            "Somewhere on the internal mesh, a privileged service binds to 127.0.0.1 and "
            "serves a flag only to localhost callers. The microservice runs inside the "
            "same container.\n\n"
            "Use the fetcher to pivot to the internal endpoint and exfiltrate the flag."
        ),
        "hints": [
            "The fetcher has no allowlist on the URL parameter.",
            "The internal service listens on 127.0.0.1 on the same port as this app (8000), under an /internal/ path.",
            "Try /api/ch/ssrf/fetch?url=http://127.0.0.1:8000/internal/admin/flag",
        ],
    },
    {
        "id": "idor",
        "cat": "WEB",
        "title": "EVERY DOCUMENT YOURS",
        "points": 200,
        "diff": 1,
        "owasp": "A01:2021 — Broken Access Control",
        "target": "GET /api/ch/idor/document/{id}",
        "desc": (
            "After registering, the partner portal lets you view your own documents at "
            "`/api/ch/idor/document/<your_id>`.\n\n"
            "Document #1 belongs to the platform administrator and contains a sealed "
            "intelligence brief. The endpoint authenticates you, but does not verify "
            "object ownership.\n\n"
            "Read document #1."
        ),
        "hints": [
            "First call /api/ch/idor/register?username=anything to get your session.",
            "Note your assigned user id in the response — it'll be 2, 3, 4...",
            "Now substitute `1` in the document URL. Authorization ≠ Authentication.",
        ],
    },
    {
        "id": "cmdi",
        "cat": "WEB",
        "title": "LIVE PROBE",
        "points": 400,
        "diff": 3,
        "owasp": "A03:2021 — Injection",
        "target": "GET /api/ch/cmdi/ping?host=...",
        "desc": (
            "The NOC tool exposes a 'ping host' utility for connectivity checks.\n\n"
            "It accepts a `host` parameter and returns the output of an OS-level "
            "diagnostic command. The implementation predates the team's secure-coding "
            "review.\n\n"
            "The container has a file at `/data/internal/shrike.token` containing the flag. "
            "Read it."
        ),
        "hints": [
            "The host parameter is passed to a shell — chain commands with ; | & or backticks.",
            "Test with ?host=127.0.0.1;id  to confirm command execution.",
            "Then chain a `cat` against the token file path mentioned in the brief.",
        ],
    },
    {
        "id": "lfi",
        "cat": "WEB",
        "title": "STATIC DESCENT",
        "points": 250,
        "diff": 2,
        "owasp": "A05:2021 — Security Misconfiguration",
        "target": "GET /api/ch/lfi/asset?file=...",
        "desc": (
            "The partner portal serves brand assets through "
            "`/api/ch/lfi/asset?file=<name>`. Filenames are validated against a denylist "
            "of suspicious patterns, but the implementation is incomplete.\n\n"
            "A sensitive file sits in the container at `/data/internal/connectivitee.flag`. "
            "Read it through the asset endpoint."
        ),
        "hints": [
            "The denylist looks for `../` literally. Think about URL encoding.",
            "Or about variants: ..%2f, ....//, %2e%2e%2f, absolute paths.",
            "Absolute paths bypass relative-traversal filters entirely.",
        ],
    },
    {
        "id": "deser",
        "cat": "WEB",
        "title": "BREAD AND CIRCUITS",
        "points": 500,
        "diff": 4,
        "owasp": "A08:2021 — Data Integrity",
        "target": "POST /api/ch/deser/inspect  (Cookie: prefs=<base64>)",
        "desc": (
            "The portal stores user preferences in a cookie named `prefs`. The cookie "
            "is base64-encoded and parsed server-side to render the user's dashboard.\n\n"
            "The server returns the stringified result of deserializing the cookie. The "
            "stack is Python.\n\n"
            "Identify the deserialization format, craft a payload that reads "
            "`/data/internal/prefs.vault`, and exfiltrate its contents via the response."
        ),
        "hints": [
            "Python preferences cookies in the wild are often pickle. Magic bytes \\x80\\x04.",
            "A class with a custom __reduce__ runs an arbitrary callable on unpickle.",
            "subprocess.check_output(['cat', '/data/internal/prefs.vault']) returns bytes; the server stringifies it.",
        ],
    },
    {
        "id": "crypto",
        "cat": "CRYPTO",
        "title": "TWO-TIME PAD",
        "points": 300,
        "diff": 2,
        "owasp": "A02:2021 — Cryptographic Failures",
        "target": "GET /api/ch/crypto/intercept",
        "desc": (
            "A surveilled handshake intercepted at the Accra branch yielded two "
            "ciphertexts encrypted under the same Vernam keystream. One is "
            "human-readable; the other contains the flag.\n\n"
            "Fetch the intercept and recover the second plaintext."
        ),
        "hints": [
            "C1 ⊕ C2 = P1 ⊕ P2. The XOR of two ciphertexts equals the XOR of two plaintexts.",
            "You're told both flags start with 'CONNECTIVITEE{'. That's a 14-byte crib.",
            "Crib-drag the known prefix across C1 ⊕ C2; readable English on one side reveals the key bytes.",
        ],
    },
]

CH_BY_ID = {c["id"]: c for c in CHALLENGES}


# ============================================================
# DATABASE
# ============================================================

def db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    LFI_FLAG_FILE.parent.mkdir(parents=True, exist_ok=True)
    LFI_FLAG_FILE.write_text(FLAGS["lfi"])
    CMDI_FLAG_FILE.write_text(FLAGS["cmdi"])
    DESER_FLAG_FILE.write_text(FLAGS["deser"])

    with db() as conn:
        c = conn.cursor()

        # Operator/agent sessions (one per browser).
        c.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                token       TEXT PRIMARY KEY,
                callsign    TEXT NOT NULL,
                score       INTEGER NOT NULL DEFAULT 0,
                created_at  INTEGER NOT NULL
            )
        """)

        # Per-agent solves.
        c.execute("""
            CREATE TABLE IF NOT EXISTS solves (
                token        TEXT,
                challenge_id TEXT,
                solved_at    INTEGER NOT NULL,
                PRIMARY KEY (token, challenge_id)
            )
        """)

        # ===== SQLi challenge tables =====
        # Vulnerable login backs onto these. The flag for the SQLi challenge
        # lives in ctf_flags, extracted via UNION.
        c.execute("DROP TABLE IF EXISTS ctf_users")
        c.execute("DROP TABLE IF EXISTS ctf_flags")
        c.execute("""
            CREATE TABLE ctf_users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                password TEXT
            )
        """)
        c.execute("""
            CREATE TABLE ctf_flags (
                name   TEXT PRIMARY KEY,
                value  TEXT
            )
        """)
        c.executemany("INSERT INTO ctf_users (username, password) VALUES (?, ?)", [
            ("admin",   "P@ssw0rd!" + secrets.token_hex(6)),  # unknown to participant
            ("auditor", secrets.token_hex(8)),
            ("guest",   "guest"),
        ])
        c.execute("INSERT INTO ctf_flags (name, value) VALUES (?, ?)", ("sqli", FLAGS["sqli"]))

        # ===== IDOR challenge tables =====
        c.execute("DROP TABLE IF EXISTS portal_docs")
        c.execute("""
            CREATE TABLE portal_docs (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL,
                title    TEXT,
                body     TEXT
            )
        """)
        c.execute("INSERT INTO portal_docs (owner_id, title, body) VALUES (?,?,?)",
                  (1, "INTELLIGENCE BRIEF :: CRIMSON_HARMATTAN",
                   "Sealed under operator clearance. Flag: " + FLAGS["idor"]))
        c.execute("INSERT INTO portal_docs (owner_id, title, body) VALUES (?,?,?)",
                  (1, "TENANT FOOTPRINT NOTES", "Internal-only summary of M365 federation review."))

        # IDOR registered users (separate from sqli ctf_users)
        c.execute("DROP TABLE IF EXISTS portal_users")
        c.execute("""
            CREATE TABLE portal_users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                token    TEXT UNIQUE,
                username TEXT
            )
        """)
        c.execute("INSERT INTO portal_users (id, token, username) VALUES (1, ?, 'admin')",
                  (secrets.token_hex(16),))

        conn.commit()


# ============================================================
# APP + SESSION MANAGEMENT
# ============================================================

app = FastAPI(
    title="VERNAM Shell",
    description="CONNECTIVITEE — deliberately vulnerable training service.",
    docs_url=None,  # we don't want Swagger leaking endpoints in a live event
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r".*",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _new_token() -> str:
    return secrets.token_urlsafe(24)


def get_agent(request: Request) -> Optional[sqlite3.Row]:
    """Return the agent row tied to this browser's cookie, or None."""
    token = request.cookies.get("connectivitee_session")
    if not token:
        return None
    with db() as conn:
        return conn.execute("SELECT * FROM agents WHERE token = ?", (token,)).fetchone()


def require_agent(request: Request) -> sqlite3.Row:
    a = get_agent(request)
    if not a:
        raise HTTPException(401, "no session — POST /api/session/init first")
    return a


# ============================================================
# CORE ENDPOINTS — session, state, challenges, submit
# ============================================================

class InitSessionBody(BaseModel):
    callsign: str = "OPERATOR"


@app.post("/api/session/init")
async def session_init(body: InitSessionBody, response: Response):
    callsign = re.sub(r"[^A-Za-z0-9_\-]", "", body.callsign or "")[:24] or "OPERATOR"
    token = _new_token()
    with db() as conn:
        conn.execute("INSERT INTO agents (token, callsign, score, created_at) VALUES (?,?,?,?)",
                     (token, callsign, 0, int(time.time())))
        conn.commit()
    response.set_cookie(
        "connectivitee_session", token,
        httponly=True, samesite="lax", max_age=86400 * 7
    )
    return {"ok": True, "callsign": callsign, "session_id": token[:12].upper()}


@app.get("/api/challenges")
async def list_challenges():
    """Public metadata. No flags. Solve count is real (from DB)."""
    with db() as conn:
        counts = {row["challenge_id"]: row["n"] for row in
                  conn.execute("SELECT challenge_id, COUNT(*) AS n FROM solves GROUP BY challenge_id").fetchall()}
    out = []
    for c in CHALLENGES:
        out.append({**c, "solves": counts.get(c["id"], 0)})
    return {"challenges": out}


@app.get("/api/state")
async def state(request: Request):
    a = get_agent(request)
    if not a:
        return {"agent": None}
    with db() as conn:
        solved = [r["challenge_id"] for r in
                  conn.execute("SELECT challenge_id FROM solves WHERE token = ?", (a["token"],)).fetchall()]
    return {
        "agent":    {"callsign": a["callsign"], "score": a["score"], "session_id": a["token"][:12].upper()},
        "solved":   solved,
        "total":    len(CHALLENGES),
    }


@app.get("/api/scoreboard")
async def scoreboard():
    with db() as conn:
        rows = conn.execute("""
            SELECT callsign, score, (
              SELECT COUNT(*) FROM solves WHERE solves.token = agents.token
            ) AS solves
            FROM agents WHERE score > 0 ORDER BY score DESC, callsign LIMIT 20
        """).fetchall()
    return {"board": [dict(r) for r in rows]}


class SubmitBody(BaseModel):
    challenge_id: str
    flag: str


@app.post("/api/submit")
async def submit_flag(body: SubmitBody, request: Request):
    agent = require_agent(request)
    if body.challenge_id not in FLAG_HASHES:
        raise HTTPException(404, "unknown challenge")
    submitted = hashlib.sha256(body.flag.strip().encode()).hexdigest()
    if submitted != FLAG_HASHES[body.challenge_id]:
        return {"ok": False, "msg": "INVALID FLAG :: signature rejected"}
    # success — atomic insert, ignore replay
    with db() as conn:
        already = conn.execute(
            "SELECT 1 FROM solves WHERE token = ? AND challenge_id = ?",
            (agent["token"], body.challenge_id)
        ).fetchone()
        if already:
            return {"ok": True, "msg": "ALREADY OWNED", "replay": True, "points": 0}
        ch = CH_BY_ID[body.challenge_id]
        conn.execute("INSERT INTO solves VALUES (?, ?, ?)",
                     (agent["token"], body.challenge_id, int(time.time())))
        conn.execute("UPDATE agents SET score = score + ? WHERE token = ?",
                     (ch["points"], agent["token"]))
        conn.commit()
    return {"ok": True, "msg": f"ACCESS GRANTED :: +{ch['points']} pts", "points": ch["points"]}


# ============================================================
# CHALLENGE 1 — SQL INJECTION (Union-based extraction)
# Vulnerability: f-string SQL with no parameterization.
# Win condition: extract ctf_flags.value via UNION.
# ============================================================

@app.post("/api/ch/sqli/login")
async def ch_sqli_login(username: str = Form(""), password: str = Form("")):
    # VULN: classic string concatenation
    query = f"SELECT id, username, password FROM ctf_users WHERE username = '{username}' AND password = '{password}'"
    with db() as conn:
        try:
            rows = conn.execute(query).fetchall()
        except sqlite3.OperationalError as e:
            return {"status": "query_error", "detail": str(e), "query": query}
    if not rows:
        return {"status": "auth_failed", "query": query}
    return {"status": "ok", "rows": [dict(r) for r in rows]}


# ============================================================
# CHALLENGE 2 — JWT alg:none
# Vulnerability: hand-rolled JWT validator accepts alg=none.
# Win condition: present a token with role=admin to /admin.
# ============================================================

def _b64url_dec(s: str) -> bytes:
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())

def _b64url_enc(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@app.post("/api/ch/jwt/login")
async def ch_jwt_login(username: str = Form(""), password: str = Form("")):
    if username.lower() == "admin":
        return {"error": "admin login disabled — escalate via SSO if authorized"}
    payload = {"sub": username or "guest", "role": "user", "iat": int(time.time())}
    token = pyjwt.encode(payload, JWT_SECRET, algorithm="HS256")
    return {"token": token, "note": "use as Bearer token against /api/ch/jwt/admin"}


@app.get("/api/ch/jwt/admin")
async def ch_jwt_admin(authorization: str = Header(default="")):
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "bearer token required")
    token = authorization.split(" ", 1)[1].strip()
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header  = json.loads(_b64url_dec(header_b64))
        payload = json.loads(_b64url_dec(payload_b64))
    except Exception:
        raise HTTPException(401, "malformed token")

    alg = header.get("alg", "").lower()
    if alg == "none":
        # VULN: trust unsigned tokens
        pass
    elif alg == "hs256":
        expected = pyjwt.encode(payload, JWT_SECRET, algorithm="HS256")
        if expected != token:
            raise HTTPException(401, "signature mismatch")
    else:
        raise HTTPException(401, f"unsupported alg: {alg}")

    if payload.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    return {"status": "admin_ok", "flag": FLAGS["jwt"]}


# ============================================================
# CHALLENGE 3 — SSRF to internal flag endpoint
# Vulnerability: URL fetcher with no host validation.
# Internal endpoint lives at 127.0.0.1:8000/internal/admin/flag and trusts loopback.
# Win condition: GET /api/ch/ssrf/fetch?url=http://127.0.0.1:8000/internal/admin/flag
# ============================================================

# The internal endpoint is wired into the SAME app for portability —
# but it only returns the flag when the request "originated locally".
# In this single-process app, all requests look local. In a real
# microservice mesh this would be a separate service that only listens
# on 127.0.0.1; the SSRF lesson is identical.

@app.get("/internal/admin/flag", include_in_schema=False)
async def ssrf_internal_flag(request: Request):
    # Only respond when called locally — Host header sanity check.
    host = request.headers.get("host", "")
    if not (host.startswith("127.0.0.1") or host.startswith("localhost")):
        raise HTTPException(403, "loopback only")
    return {"flag": FLAGS["ssrf"]}


@app.get("/api/ch/ssrf/fetch")
async def ch_ssrf_fetch(url: str = Query(..., description="URL to preview")):
    # VULN: no allowlist, no scheme validation
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(url, follow_redirects=True)
        return {"status": r.status_code, "headers": dict(r.headers), "body": r.text[:4096]}
    except Exception as e:
        return {"error": str(e)}


# ============================================================
# CHALLENGE 4 — IDOR
# Vulnerability: GET /api/ch/idor/document/{id} does not verify
# that the document belongs to the requesting user.
# ============================================================

@app.get("/api/ch/idor/register")
async def ch_idor_register(username: str = Query("guest")):
    username = re.sub(r"[^A-Za-z0-9_\-]", "", username)[:20] or "guest"
    token = _new_token()
    with db() as conn:
        cur = conn.execute("INSERT INTO portal_users (token, username) VALUES (?, ?)", (token, username))
        uid = cur.lastrowid
        # Give each new user a starter document
        conn.execute("INSERT INTO portal_docs (owner_id, title, body) VALUES (?,?,?)",
                     (uid, f"Welcome, {username}", "Your account is ready. Documents are at /api/ch/idor/document/<id>"))
        conn.commit()
    return {"user_id": uid, "portal_token": token, "your_document_id": uid + 1}


@app.get("/api/ch/idor/document/{doc_id}")
async def ch_idor_document(doc_id: int, portal_token: str = Query(...)):
    with db() as conn:
        user = conn.execute("SELECT * FROM portal_users WHERE token = ?", (portal_token,)).fetchone()
        if not user:
            raise HTTPException(401, "invalid portal_token — register first")
        # VULN: we authenticated the user but did NOT check ownership of the doc
        doc = conn.execute("SELECT * FROM portal_docs WHERE id = ?", (doc_id,)).fetchone()
    if not doc:
        raise HTTPException(404, "document not found")
    return dict(doc)


# ============================================================
# CHALLENGE 5 — COMMAND INJECTION
# Vulnerability: subprocess.run with shell=True and unsanitized input.
# Win condition: read /data/internal/shrike.token via command chaining.
# ============================================================

@app.get("/api/ch/cmdi/ping")
async def ch_cmdi_ping(host: str = Query(..., description="host to ping")):
    # Token denylist (intentionally insufficient — only catches the obvious)
    if any(x in host for x in ["\n", "\r"]):
        raise HTTPException(400, "control characters not allowed")
    # VULN: shell=True with user-controlled string
    ping_cmd = f"ping -n 1 -w 1000 {host}" if os.name == "nt" else f"ping -c 1 -W 1 {host}"
    try:
        out = subprocess.run(
            ping_cmd,
            shell=True, capture_output=True, text=True, timeout=8
        )
        return {
            "command": ping_cmd,
            "stdout": out.stdout[-2000:],
            "stderr": out.stderr[-1000:],
            "returncode": out.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"error": "command timed out"}


# ============================================================
# CHALLENGE 6 — PATH TRAVERSAL
# Vulnerability: incomplete denylist (only blocks literal '../').
# Win condition: read /data/internal/connectivitee.flag through ?file=...
# ============================================================

ASSET_ROOT = STATIC_DIR / "assets"
ASSET_ROOT.mkdir(parents=True, exist_ok=True)
(ASSET_ROOT / "logo.txt").write_text("CONNECTIVITEE // VERNAM SHELL // public asset")
(ASSET_ROOT / "manifest.json").write_text('{"brand":"CONNECTIVITEE","version":"1.0"}')

@app.get("/api/ch/lfi/asset")
async def ch_lfi_asset(file: str = Query(...)):
    # VULN: only blocks the literal '../' string; misses ..%2f, ....//, absolute paths
    if "../" in file:
        raise HTTPException(400, "traversal denied")
    try:
        # Note: NOT using safe_join — vulnerable by design
        target = (ASSET_ROOT / file).resolve(strict=False)
        # Read raw bytes so absolute paths still work
        with open(str(target) if Path(file).is_absolute() else str(ASSET_ROOT / file), "rb") as f:
            data = f.read(65536)
        return PlainTextResponse(data.decode("utf-8", errors="replace"))
    except FileNotFoundError:
        raise HTTPException(404, "asset not found")
    except IsADirectoryError:
        raise HTTPException(400, "is a directory")
    except PermissionError:
        raise HTTPException(403, "permission denied")
    except Exception as e:
        return PlainTextResponse(f"error: {e}", status_code=500)


# ============================================================
# CHALLENGE 7 — INSECURE DESERIALIZATION (Python pickle)
# Vulnerability: pickle.loads on a user-controlled base64 cookie.
# Win condition: pickle gadget that returns the flag file contents.
# ============================================================

@app.post("/api/ch/deser/inspect")
async def ch_deser_inspect(prefs: str = Cookie(default="")):
    if not prefs:
        return {
            "hint": "Send a 'prefs' cookie with a base64-encoded pickle of your preferences object.",
            "example": "prefs=" + base64.b64encode(pickle.dumps({"theme": "dark"})).decode(),
        }
    try:
        raw = base64.b64decode(prefs.encode())
        # VULN: pickle.loads on user-controlled input = RCE
        data = pickle.loads(raw)
    except Exception as e:
        return {"error": f"could not parse preferences: {e}"}
    # The result is rendered as a string in the dashboard preview
    return {"preferences": str(data)[:4096]}


# ============================================================
# CHALLENGE 8 — TWO-TIME PAD (Vernam OTP reuse)
# Vulnerability: same keystream used to encrypt two plaintexts.
# Win condition: recover plaintext-2 (contains the flag).
# ============================================================

# Pre-compute static ciphertexts at module load so they're stable.
def _make_two_time_pad():
    p1 = b"Operator confirm extraction window at 04:30 local time. Bring uplink token and standby for handoff."
    p2 = (FLAGS["crypto"] + "                                                                          ").encode()
    p2 = p2[:len(p1)]
    key = secrets.token_bytes(len(p1))
    c1 = bytes(a ^ b for a, b in zip(p1, key))
    c2 = bytes(a ^ b for a, b in zip(p2, key))
    return c1.hex(), c2.hex()

_TTP_C1, _TTP_C2 = _make_two_time_pad()

@app.get("/api/ch/crypto/intercept")
async def ch_crypto_intercept():
    return {
        "transcript": "Intercepted at Accra branch uplink, 04:12 local. Vernam keystream re-used by tired operator.",
        "ciphertext_1_hex": _TTP_C1,
        "ciphertext_2_hex": _TTP_C2,
        "note": "Both plaintexts start with their respective protocol markers. The flag plaintext begins with 'CONNECTIVITEE{'.",
    }


# ============================================================
# SERVE THE SHELL UI
# ============================================================

@app.get("/", response_class=HTMLResponse)
async def serve_shell():
    if SHELL_PATH.exists():
        return HTMLResponse(SHELL_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>shell.html missing — copy it next to app.py</h1>", status_code=500)


@app.get("/healthz")
async def health():
    return {"ok": True, "ts": int(time.time())}


# Static mount (for any extras the shell might fetch)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ============================================================
# STARTUP
# ============================================================

@app.on_event("startup")
async def on_startup():
    init_db()
    print("=" * 60)
    print(" CONNECTIVITEE :: VERNAM SHELL - backend ready")
    print(f"  * {len(CHALLENGES)} challenges loaded")
    print(f"  * db at {DB_PATH}")
    print("  * [!] WARNING: this app is INTENTIONALLY VULNERABLE - isolate it.")
    print("=" * 60)


if __name__ == "__main__":
    import sys
    if "--print-flags" in sys.argv:
        # Organizer-only: shows the flags for THIS deployment's FLAG_SECRET.
        for _id, _flag in FLAGS.items():
            print(f"{_id:8s} {_flag}")
        sys.exit(0)
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=False)
