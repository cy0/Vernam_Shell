# CONNECTIVITEE :: VERNAM SHELL

> Swordfish-styled CTF platform with eight real, working vulnerabilities — backed by FastAPI, SQLite, and a polished single-page operator console. Flags live server-side; the HTML view-source contains zero flag material.

```
╔══════════════════════════════════════════════════════════╗
║  V E R N A M  ::  CONNECTIVITEE SECURE SHELL  ::  v1.0    ║
║  ConnectivITee × Cyber Connectivitee Solutions × Accra, GH             ║
╚══════════════════════════════════════════════════════════╝
```

---

## ⚠ READ THIS FIRST

**This service contains INTENTIONAL vulnerabilities.** Among them:

- Unparameterized SQL queries (SQL injection)
- A hand-rolled JWT parser that accepts `alg: none`
- Server-Side Request Forgery against the loopback interface
- Broken Object-Level Authorization (IDOR)
- `subprocess.run(..., shell=True)` with user-controlled strings (RCE)
- A path-traversal denylist that filters only `../` (LFI)
- `pickle.loads` on a base64 cookie (RCE)
- Re-used Vernam keystream (crypto)

**Never** deploy this on a network that touches production assets, real credentials, paid cloud accounts, or any system you don't own. The Docker compose file isolates the container by default — keep it that way.

---

## Quick start

```bash
# clone or unzip into a working directory, then:
docker compose up --build -d

# the shell will be live at:
open http://127.0.0.1:8000
```

You'll see the boot sequence → callsign prompt → main shell. Enter a callsign, click ENGAGE, click any orbiting node, exploit the target endpoint, submit the flag.

### Native (no Docker)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

---

## File layout

```
vernam-shell/
├── app.py              # FastAPI backend + 8 vulnerable endpoints + flag verification
├── shell.html          # Operator console (the Vernam shell UI)
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── README.md           # this file
└── data/               # runtime — SQLite + planted flag files
    └── internal/
        ├── connectivitee.flag
        ├── shrike.token
        └── prefs.vault
```

---

## Endpoint map

### Operator / scoring

| Method | Path                  | Purpose                                                |
|--------|-----------------------|--------------------------------------------------------|
| GET    | `/`                   | Serves `shell.html`                                    |
| GET    | `/healthz`            | Liveness probe                                         |
| POST   | `/api/session/init`   | Create operator session (sets `connectivitee_session` cookie) |
| GET    | `/api/challenges`     | Challenge catalogue (no flags)                         |
| GET    | `/api/state`          | Current operator's score + solved list                 |
| POST   | `/api/submit`         | Submit a flag; backend hashes and compares             |
| GET    | `/api/scoreboard`     | Top 20 operators                                       |

### Vulnerable challenge endpoints

| Cat      | Endpoint                                  | Vulnerability                       |
|----------|-------------------------------------------|-------------------------------------|
| WEB      | `POST /api/ch/sqli/login`                 | SQL injection (UNION extraction)    |
| WEB      | `POST /api/ch/jwt/login` → `GET /admin`   | JWT `alg: none`                     |
| WEB      | `GET  /api/ch/ssrf/fetch?url=`            | SSRF to `127.0.0.1:8000/internal/*` |
| WEB      | `GET  /api/ch/idor/document/{id}`         | Broken object-level authorization   |
| WEB      | `GET  /api/ch/cmdi/ping?host=`            | OS command injection (`shell=True`) |
| WEB      | `GET  /api/ch/lfi/asset?file=`            | Path traversal (denylist bypass)    |
| WEB      | `POST /api/ch/deser/inspect` (cookie)     | Python pickle deserialization       |
| CRYPTO   | `GET  /api/ch/crypto/intercept`           | Vernam keystream re-use             |

---

## For organizers

Solutions and the end-to-end solver are **not** in this public repo. Flags are generated per deployment from `FLAG_SECRET`, so the source code contains no valid flag.

```bash
export FLAG_SECRET="$(openssl rand -hex 32)"   # optional; otherwise auto-generated into data/.flag_secret
python app.py --print-flags                     # show the live flags for this deployment
```

---

## What's hidden, and what isn't

**Hidden from clients:**

- The plaintext flags. Only the flag *phrase* is in `app.py`; the full flag gets a secret per-deployment suffix (HMAC of `FLAG_SECRET`), so reading the source code (by a person or an AI assistant) gives you nothing you can submit.
- The hash list (`FLAG_HASHES`) — also server-side only.
- The internal SSRF endpoint (`/internal/admin/flag` is intentionally undocumented in `/api/challenges`).
- Swagger / OpenAPI docs are disabled to avoid leaking the endpoint surface.

**Visible (by design):**

- The challenge metadata: title, category, points, hints, OWASP class, target endpoint URL.
- The target endpoint URL — participants need it to attack.
- The exploit's *output* once successful (response contains the flag string).

A participant submitting a flag goes through `POST /api/submit`, which SHA-256-hashes their input and compares it against `FLAG_HASHES[challenge_id]`. The plaintext flag never round-trips through verification.

---

## Production hardening notes

The shipped backend is suitable for a workshop or a small private event. Before running a competition with prizes or certification credit:

1. **Rate-limit `/api/submit`.** Add `slowapi` or put it behind nginx/Caddy with a 10 req/min cap per IP and per session cookie. The current backend has no rate limit.
2. **Use a real reverse proxy with TLS.** Caddy is the fastest path: `caddy reverse-proxy --from yourevent.local --to 127.0.0.1:8000`.
3. **Rotate the JWT secret.** `JWT_SECRET` at the top of `app.py` is a placeholder. Setting it from an env var would be cleaner; for the challenge it doesn't matter (the bug is `alg: none`, not the secret strength), but for the rest of the auth it does.
4. **Persistent volume backups.** The `vernam-data` Docker volume holds the SQLite DB. Snapshot it every 5 minutes during a live event.
5. **Egress controls.** The compose file has `internal: true` commented out — uncomment it if your container shouldn't reach the public internet during the event.
6. **Disable `/api/scoreboard` if you want a frozen leaderboard.** The shipped version is always live.

---

## Customising / extending

### Add a 9th challenge

1. In `app.py`, append a dict to `CHALLENGES` with `id`, `cat`, `title`, `points`, `diff`, `owasp`, `target`, `desc`, `hints`.
2. Add the flag phrase to the `FLAG_PHRASES` dict under the same `id` (the secret suffix is added automatically).
3. Implement the vulnerable endpoint with a `@app.<method>("/api/ch/<id>/...")` decorator. The exploit response should contain the flag string somewhere visible.
4. Restart the container. The orbit auto-rebalances around the cube.

### Replace the existing challenges

The same pattern. Just change the `FLAGS` entry and the corresponding endpoint logic. Flag hashes are computed at startup.

### Theme

CSS variables at the top of `shell.html`:

| Variable    | Purpose             |
|-------------|---------------------|
| `--cy`      | primary cyan        |
| `--mint`    | success green       |
| `--amber`   | warning amber       |
| `--red`     | failure red         |
| `--display` | display font        |

Swap them to match event branding. The hex grid, scanlines, and code rain derive from `--cy`.

---

## Anti-cheat notes

The shipped backend logs every submission server-side. Suggested additions for a competitive event:

- Log `submit` attempts with timestamp, token, IP, challenge id, and submitted string. The mitmproxy + Flask CTF monitor can slot in front of `/api/submit`.
- Watch for sub-5-second submissions on hard challenges (PWN-equivalent, here: DESER) — a strong heuristic for out-of-band help.
- Watch for identical flags submitted across multiple tokens within seconds (team-flag-sharing).

---

## License & attribution

This package is produced under the **ConnectivITee** brand at Cyber Connectivitee Solutions.

Use for training, education, and authorised competitive events. **Do not** deploy on networks you do not control, and **do not** expose this service to the public internet without an explicit written engagement scope.

```
                     CONNECTIVITEE :: VERNAM SHELL :: v1.0
                            END OF README
```
