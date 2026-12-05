# Athena — Design

Date: 2026-12-05
Status: Approved (2026-12-05)

Athena is a lightweight, self-hosted secrets manager for a single person. You log in with one
password, organise secrets into **projects** and **environments**, and give deploy jobs
(GitHub Actions, docker compose, scripts) scoped tokens to fetch an environment's secrets over HTTP.

Items marked **(call)** are decisions made during design that the owner did not explicitly
choose; they are reasonable defaults and can be revisited.

---

## 1. Intent

Existing secrets managers are either paid (Doppler, Infisical Cloud) or heavy (Vault: policies,
plugins, HCL, unseal ceremonies). The owner wants something free, simple, and strongly secure that
they run on their own VPS and that others can also self-host from the same public repository.

**Success:** GitHub Actions workflows and docker compose deploys pull secrets from Athena with a
copy-paste snippet; the owner manages everything through a small web UI; a stolen database or
backup reveals nothing; a leaked token exposes one environment and can be revoked instantly.

## 2. Goals, non-goals, anti-goals

**Goals (v1)**
- Single user, single password, no registration. Optional TOTP 2FA.
- Projects → named environments → key/value secrets. Create, rename, edit, delete.
- Import a `.env` file (upload or paste) with a preview diff before saving; export an environment as `.env`.
- Copy all secrets from one environment into an empty one.
- Read-only consumer tokens scoped to exactly one environment, with expiry, optional IP allowlist, revocation.
- HTTP API for consumers returning `dotenv`, `json` or `shell` output.
- Audit log of all security-relevant actions and every consumer read.
- Encryption at rest with envelope encryption; master key supplied to the container at start.
- Dockerised from day one; Kamal deployment via GitHub Actions; also runnable with plain docker compose.

**Non-goals (v1)**
- Multiple users, roles, teams, SSO.
- Write access for tokens; any API besides reading secrets.
- Environment inheritance / shared secrets / references between secrets.
- Secret value history and restore (schema must allow adding it later without pain).
- Automatic secret rotation, dynamic secrets, leasing.
- A CLI client for consumers (HTTP + curl is the client). A published GitHub Action.
- High availability / multiple replicas. Athena is always a single instance.
- API versioning (owner's decision: self-hosted, owner controls all consumers). If a breaking change is ever needed, add a new endpoint beside the old one.
- Dark mode **(call)**.

**Anti-goals — failure even if it "works"**
- Becoming Vault-like in complexity (policy languages, plugins, multi-step setup).
- A secret value ever appearing in plaintext in: the database, logs, the audit log, error messages,
  HTML sent before the user explicitly reveals it, URLs, or HTTP caches.
- Any unauthenticated endpoint other than the login page, static assets and `/up`.
- A first-run web setup screen (on a public server a stranger could claim it).

## 3. Constraints

- Backend: Go (current stable). Database: SQLite. Frontend: server-rendered Go templates + htmx.
- Must be reachable from the public internet (GitHub-hosted runners use large, changing IP ranges).
- The owner's VPS runs Kamal (kamal-proxy terminates TLS for all containers). Athena itself speaks plain HTTP.
- One public repository serves both the owner's own deployment and other self-hosters; no personal
  configuration (IPs, domains) may be committed.

## 4. Approaches considered

### 4.1 Unlock model (where the encryption key lives)
- **A. Sealed:** key derived from the password; locked after every restart until the owner logs in.
  Strongest against disk theft, but a 3 a.m. reboot breaks every deploy.
- **B. Auto-unseal (chosen by owner):** a 32-byte master key file is supplied to the container,
  separate from the data volume. Restarts are invisible; the database and its backups are useless
  without the key file. Root on the host can read secrets (as in A while unlocked).
- **C. Both, per install:** more code for a mode the owner won't use.

### 4.2 Frontend
- **A. Go `html/template` + htmx (chosen by owner):** one binary, no Node toolchain, minimal
  JavaScript, strict Content-Security-Policy is easy. UI is forms and tables, which suits it.
- **B. Svelte SPA embedded in the binary:** smoother interactions; adds Node build, separate API
  surface, more JS to keep patched.
- **C. React + Vite:** as B, heavier.

### 4.3 Exposure / TLS
- **A. Behind a reverse proxy (chosen):** the owner already runs Kamal, whose kamal-proxy handles
  TLS (Let's Encrypt) and zero-downtime switching. A docker compose example is shipped for others.
- **B. Athena terminates TLS itself:** more code and attack surface for no benefit to the owner.
- **C. Private only (Tailscale/WireGuard):** every workflow would need a VPN step.

### 4.4 Consumer access
- **HTTP only (chosen by owner).** GitHub Actions and compose consume it via `curl`. No CLI in v1.

### 4.5 Single repo for public code and personal deployment (chosen)
Kamal's `config/deploy.yml` is ERB, so all deployment-specific values come from environment
variables populated from GitHub repository **variables and secrets**. The deploy job only runs when
those variables are set, so forks and PRs skip it. Alternatives (separate private config repo,
git-ignored destination file) were rejected: the owner doesn't want a second repo, and a
git-ignored file can't be used from CI.

---

## 5. Architecture

A single static Go binary, `athena`, packaged in a minimal non-root container image.

```
GitHub Actions / compose ──HTTPS──▶ kamal-proxy ──HTTP──▶ athena (container) ──▶ /data/athena.db (SQLite)
Browser (owner)          ──HTTPS──▶ kamal-proxy ──HTTP──▶        │
                                                                └── master key (read-only file mount)
```

### 5.1 Binary and subcommands
- `athena serve` — run the server (default command in the image).
- `athena keygen` — print a new random 32-byte master key (base64) to stdout, with a warning on stderr
  that losing it means losing all secrets.
- `athena set-password` — interactive (no echo, asks twice), sets or resets the admin password and
  invalidates all sessions. This is the only way to set the first password.
- `athena disable-2fa` — turns off TOTP and deletes recovery codes (escape hatch for a lost phone
  with no recovery codes). Audited.
- Master key rotation is done from the web UI, not the CLI (owner's preference) — see §6.2.
- `athena backup <path>` **(call)** — consistent online backup via `VACUUM INTO`.

Admin subcommands run inside the container (`kamal app exec -i 'athena set-password'` or
`docker compose exec athena athena set-password`) against the same database file.

### 5.2 Technology choices
- HTTP routing: standard library `net/http` `ServeMux` with method patterns. Minimal dependencies.
- SQLite driver: `modernc.org/sqlite` (pure Go, no CGO → static binary, distroless image) **(call)**.
  Open in WAL mode with `busy_timeout`, `foreign_keys=ON`, `synchronous=NORMAL`.
- Migrations: embedded SQL files applied in order at startup, tracked in a `schema_version` row.
  Migrations should be additive where possible: during a Kamal deploy the old container briefly runs
  against the migrated database.
- Templates: `html/template` (context-aware auto-escaping). htmx 2.x vendored and embedded (no CDN).
  A small external `app.js` for clipboard copy. Hand-written CSS matching the mockups. All assets
  embedded with `embed`.
- Crypto: Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/hkdf` or
  `golang.org/x/crypto/hkdf`), `golang.org/x/crypto/argon2`.
- TOTP: `github.com/pquerna/otp` for code generation and `otpauth://` URIs; a small QR library
  (e.g. `github.com/skip2/go-qrcode`) rendering a PNG served as a data URI or same-origin image.
- `.env` parsing/serialisation: builder's choice of library (e.g. `joho/godotenv` or compose-go's
  `dotenv` package) as long as the round-trip requirements in §8 hold.

### 5.3 Configuration (environment variables)
| Variable | Default | Purpose |
|---|---|---|
| `ATHENA_LISTEN` | `:8080` | Listen address |
| `ATHENA_DATA_DIR` | `/data` | Directory holding `athena.db` |
| `ATHENA_MASTER_KEY_FILE` | `/run/secrets/athena/master.keys` | Keyring file: one base64 key (32 bytes decoded) per line; blank lines and `#` comments allowed. Normally holds one key; holds two during a rotation. Mounted via its **directory** so edits on the host are visible without recreating the container. |
| `ATHENA_MASTER_KEY` | — | Alternative: comma-separated base64 keys in an env var (changes need a restart). If both set, refuse to start. |
| `ATHENA_BASE_URL` | — (required) | Public URL, e.g. `https://athena.example.com`. Used for Origin checks and generated snippets. |
| `ATHENA_TRUSTED_PROXIES` | — | CIDRs whose `X-Forwarded-For` is trusted (the docker network kamal-proxy is on). If empty, use the TCP peer address. |
| `ATHENA_AUDIT_RETENTION_DAYS` | `365` | Audit entries older than this are deleted daily |
| `ATHENA_SESSION_IDLE` | `30m` | Session idle timeout |
| `ATHENA_SESSION_MAX` | `12h` | Session absolute lifetime |
| `ATHENA_INSECURE_COOKIES` | `false` | Local development over plain HTTP only; logs a loud warning |

Startup refuses to run if: no keys, any key is not exactly 32 bytes, or none of the keys matches the
**active key fingerprint** stored in the database. The error names the expected fingerprint (short ID)
so the owner knows which key to put back. On first start with an empty database, the keyring must
contain exactly one key, which becomes active.

---

## 6. Security design

### 6.1 Threat model
**Protects against**
- Theft of the database file or backups → all secret values, data keys and the TOTP secret are encrypted.
- Network eavesdropping → TLS at kamal-proxy; HSTS.
- A leaked consumer token → scoped to one environment, read-only, expiring, revocable, IP-restrictable, every use audited.
- Password guessing → Argon2id, rate limiting/lockout, optional TOTP.
- Browser attacks (XSS, CSRF, clickjacking) → auto-escaping templates, strict CSP, SameSite cookies,
  CSRF tokens, Origin checks, `frame-ancestors 'none'`.
- Ciphertext tampering or swapping inside the database → AES-GCM authentication with associated data.

**Does not protect against (documented)**
- Root / docker access on the VPS (can read the key file and process memory).
- Anyone who can push to the deploy branch: they can ship code that exfiltrates secrets. The CI
  pipeline is inside the trust boundary. Docs recommend branch protection and a GitHub
  `production` environment (optionally with required reviewers) for the deploy job.
- **Tampering with the database or a restored backup (owner's decision).** Encryption protects
  confidentiality only. Someone able to *write* `athena.db` could insert a token, replace the password
  hash or disable 2FA without knowing the master key. README: only restore backups you trust.
- Loss of the master key: unrecoverable by design. Docs instruct storing it offline / in a password manager.

### 6.2 Encryption at rest (envelope encryption)
- **Master key (MK):** 32 random bytes, never stored in the database. On startup derive subkeys with
  HKDF-SHA256:
  - `KEK = HKDF(MK, info="athena/kek/v1")` — wraps data keys and the TOTP secret.
  - `FP  = HMAC-SHA256(HKDF(MK, info="athena/fingerprint/v1"), "athena")` — the key's fingerprint.
    The active key's fingerprint is stored in `meta`; its first 8 hex chars are shown in the UI as the key's short ID.
  - Every key in the keyring gets its subkeys derived; the **active** key (the one matching `meta`) is
    used for all wrapping. Unwrapped DEKs are not cached across requests (an unwrap is one cheap AES-GCM
    operation), so a rotation is seen immediately, including by a second container during a deploy overlap.
- **Data key (DEK):** 32 random bytes per environment, stored wrapped:
  `AES-256-GCM(KEK, nonce, DEK, aad="athena/dek/v1|env:<environment_id>")`.
- **Secret values:** `AES-256-GCM(DEK, nonce, value, aad="athena/secret/v1|env:<environment_id>|key:<KEY_NAME>")`.
  - Random 96-bit nonce per encryption, stored alongside the ciphertext.
  - AAD uses the immutable environment ID, so renaming a project/environment needs no re-encryption;
    including the key name means renaming a secret re-encrypts it, and moving a ciphertext to
    another row or environment fails authentication.
- **TOTP secret:** `AES-256-GCM(KEK, nonce, secret, aad="athena/totp/v1")`.
- Copying an environment decrypts with the source DEK and re-encrypts with the target DEK.
- **Master key rotation is a full re-key (call):** new DEKs, every value re-encrypted. Merely re-wrapping
  DEKs would not help after a key leak (old backups + old key → old DEKs → current values). Data volumes
  are tiny (hundreds of values), so a full re-key is a fast single transaction. Docs say: if the old key
  leaked, also rotate the real secrets themselves.
- **Rotation from the UI, no downtime (owner's preference):**
  1. On the host: `openssl rand -base64 32 >> /etc/athena/master.keys` (append a second line) and save
     an offline copy. The key is generated on the host so it never passes through a browser or clipboard **(call)**.
  2. Settings → Master key: shows the active key's short ID and the keyring status. Clicking
     **Reload keyring** re-reads the file; the new key appears as "available".
  3. **Rotate to `<new short ID>`** → confirm with password (+ TOTP if enabled). In one SQLite
     transaction Athena generates new DEKs, re-encrypts every value and the TOTP secret under the new
     key, and updates the active fingerprint in `meta`. Deploys keep working throughout.
  4. The UI then says the old key is no longer used: remove its line from the file, update the offline
     copy. Reload keyring confirms only the active key remains (a leftover unused key is shown as a warning, not an error).
- **Failure handling:** the re-key is a single transaction, so a crash, error or power loss mid-rotation
  leaves the database entirely under the old key (SQLite rolls back the journal). Because Athena holds
  both keys during rotation, it keeps serving in either state, and the owner can simply retry.
  Before committing, Athena decrypts every re-encrypted value with the new key and compares it to the
  original. Any mismatch aborts the transaction. Failures are audited (`master_key.rotation_failed`)
  with the error, never values. The only way to lose access is removing the *active* key from the
  file; startup then refuses to run and names the fingerprint it needs, so the offline copy matters.
- Rotation does not touch tokens, the password hash, recovery codes or sessions (they are hashes, not
  encrypted with the master key), so consumers are unaffected. No bulk "revoke all tokens" action in v1 (owner's decision).
- A rotation is refused if the keyring holds more than one unused key (ambiguous) or if the chosen key
  is already active.
- Decryption failures are hard errors (logged without values), never silently skipped.
- Best effort only on memory hygiene (Go can't guarantee zeroing). Core dumps disabled in the container.

### 6.3 Admin password
- Argon2id, PHC-format string, parameters m=64 MiB, t=3, p=2, 16-byte salt, 32-byte output **(call)**;
  parameters stored with the hash so they can be raised later (rehash on next successful login).
- Length 12–1024 characters. No other composition rules.
- Until a password has been set via `athena set-password`, the login page shows "Athena isn't set up
  yet. Run `athena set-password` in the container." and login is impossible.

### 6.4 Login, lockout, 2FA
- Single form: password + (if enabled) TOTP code or recovery code. Any failure returns the same
  "Invalid credentials" message; no hint which part was wrong.
- Rate limiting (in memory, resets on restart — acceptable):
  - Per IP: 5 failures within 15 minutes → that IP is locked for 15 minutes.
  - Global: **slow down, never reject (call).** Once failures across all IPs exceed ~20/minute, every
    login attempt is delayed (e.g. 2 s, growing to a cap of ~10 s) and Argon2 verifications are limited
    to a small number running at once (bounds CPU). A hard global reject was rejected because anyone
    could then keep the owner locked out indefinitely; the delay keeps distributed guessing hopeless
    against a 12+ character password while the owner can still get in.
  - Lockouts are audited (`login.locked`).
- TOTP (RFC 6238): SHA-1, 6 digits, 30 s period, accept ±1 step. Constant-time comparison.
  Replay protection: store the last accepted time step; reject codes at or below it.
- Enrolment: Settings shows QR + manual secret; 2FA is enabled only after a valid code is entered.
  Then 8 recovery codes (random, ~10 chars, grouped for readability) are shown once, stored as
  SHA-256 hashes, single-use. Regenerating codes replaces all of them.
- Disabling 2FA in the UI requires the current password and a valid code.

### 6.5 Sessions
- Server-side sessions. Cookie `__Host-athena_session`: 32 random bytes, `HttpOnly`, `Secure`,
  `SameSite=Strict`, `Path=/`, no `Domain`. Database stores only SHA-256 of the cookie value.
- New session ID on every login. Idle timeout 30 min, absolute 12 h. `last_seen` updated at most once per minute.
- Password change and `set-password` delete all other sessions. Settings lists sessions
  (browser, IP, last seen) with remote logout.

### 6.6 Browser hardening
- CSRF: per-session synchronizer token in every form and sent by htmx via a header; plus `Origin`
  (fallback `Referer`) must match `ATHENA_BASE_URL` on all non-GET requests. GET handlers never change state.
- Headers on every response:
  `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `Strict-Transport-Security: max-age=63072000; includeSubDomains`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy` denying everything.
- `Cache-Control: no-store` on every authenticated page, every fragment and every API response.
- htmx configured for CSP: `allowEval=false`, `includeIndicatorStyles=false`, no `hx-on` attributes, no inline scripts/styles.
- Secret values are not in the environment page HTML. "Reveal", "copy", "edit" and "compare" fetch
  the value on demand and are audited as `secret.revealed` (with `via` = reveal/copy/edit/compare).

### 6.7 Consumer tokens
- Format: `ath_` + 43 base62 chars (32 random bytes). The `ath_` prefix makes leaks greppable and
  recognisable. The first 8 characters after the prefix are stored in clear as a display prefix
  (e.g. `ath_7Kq2xV9m…`) so the owner can tell tokens apart.
- Stored as SHA-256 hash (high-entropy tokens don't need a slow hash), unique index, looked up by hash.
- Fields: unique name, environment, expiry (presets 30 d / **90 d default** / 1 y / custom date / never),
  optional allowed CIDRs (IPv4/IPv6 list), created, last used (time + IP), revoked.
- Tokens cannot be extended or edited — create a new one and swap it.
- Expired/revoked tokens stay listed (greyed) until deleted. Deleting an environment revokes its tokens
  (reason recorded; environment label kept as text so the list stays readable).
- Failed token attempts: per-IP rate limit (e.g. 30 invalid attempts / 5 min → 429 for 5 min) to reduce noise.

---

## 7. Consumer HTTP API

`GET /api/secrets?format=dotenv|json|shell` with `Authorization: Bearer ath_…`.

- The token determines project and environment; nothing in the URL.
- Default format: `dotenv`.
- Success: `200`, `Cache-Control: no-store`, keys sorted alphabetically.
- Any auth failure (unknown, expired, revoked, IP not allowed): `401` with a generic body
  `{"error":"unauthorized"}`. The specific reason is recorded in the audit log only.
- Rate-limited: `429`.
- Every success is audited as `secrets.read` (token, environment, IP, user agent, format).

**Formats**
- `json`: flat object `{"KEY":"value",…}`.
- `dotenv`: one `KEY="value"` per line, escaped so that docker compose's env-file parser and the
  chosen Go dotenv library read back exactly the original value — including newlines, quotes,
  backslashes, `$` (must not trigger compose interpolation), `#` and leading/trailing spaces.
  Round-trip tests are required (see §11).
- `shell`: `export KEY='value'` with single-quote escaping (`'` → `'\''`); safe to `eval`/`source`.

**Health:** `GET /up` → `200 ok`, unauthenticated, reveals nothing (used by kamal-proxy).

**Consumer recipes** (shown in the UI after creating a token, tabs: GitHub Actions / docker compose / curl,
with `ATHENA_BASE_URL` filled in). GitHub Actions uses `format=json` + `jq` (preinstalled on hosted runners)
— this replaces the `format=github` shown in the early mockup **(call)**:

```yaml
- name: Load secrets from Athena
  env:
    ATHENA_TOKEN: ${{ secrets.ATHENA_TOKEN }}
  run: |
    json=$(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets?format=json")
    for k in $(jq -r 'keys[]' <<<"$json"); do
      v=$(jq -r --arg k "$k" '.[$k]' <<<"$json")
      while IFS= read -r line; do [ -n "$line" ] && echo "::add-mask::$line"; done <<<"$v"
      d="ATHENA_$(openssl rand -hex 16)"
      printf '%s<<%s\n%s\n%s\n' "$k" "$d" "$v" "$d" >> "$GITHUB_ENV"
    done
```
(Builder should verify and harden this snippet — e.g. values with trailing newlines — and test it in a real workflow.)

docker compose (the recipe notes that the compose file must consume the variables, via `env_file: .env`
or `${KEY}` interpolation):
```sh
curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets" -o .env
chmod 600 .env && docker compose up -d && rm .env
# or without touching disk:
docker compose --env-file <(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" https://athena.example.com/api/secrets) up -d
```

---

## 8. Web UI

Layout **A** (owner's pick): top bar (logo, Tokens, Audit log, Settings, Log out); left sidebar
listing projects (+ New project); main area shows the selected project with environments as tabs
(+ to add) and the secrets table. Mockups are in `.superpowers/brainstorm/*/content/`
(`layout.html`, `screens.html`, `states.html`) and are the visual reference.

### 8.1 Screens and states
- **Login** — password, plus authenticator code field when 2FA is on. "Not set up" state (§6.3).
- **Empty states** — no projects (CTA: create first project); empty environment (CTAs: import .env,
  add one secret, copy from another environment).
- **New project dialog** — name + initial environments (prefilled `dev, staging, prod`).
- **Environment page** — table: key, masked value, updated, actions (reveal/hide, copy, edit, delete).
  Footer: count of secrets and active tokens that can read it. Buttons: Import .env, Export, + Add secret.
- **Add / edit secret** — inline row; key input with live validation; multi-line value textarea.
- **Import .env** — upload a file or paste text → preview table: new / changed / unchanged, a checkbox
  per new/changed row, all preselected — the owner unticks what to skip **(call)**; unchanged rows have no checkbox.
  "Compare" on changed rows reveals old vs new (audited). Keys present in the environment but absent
  from the file are left alone. Confirm imports selected keys in one transaction.
  - Parsed import is held server-side in memory, keyed by a random ID bound to the session, TTL 10 min;
    values never round-trip through hidden form fields.
  - Limits: 1 MiB file, 1000 keys. Invalid lines are listed with line numbers and the import is
    blocked until fixed. `${VAR}` references are stored literally, never expanded.
- **Export** — downloads `<project>-<env>.env` in the dotenv format; audited.
- **Copy from environment** — only offered for an empty environment; copies all secrets.
- **Rename** project/environment/secret key; **delete** project/environment requires typing
  `project/env` (or project name) and shows counts of secrets and tokens affected.
- **Tokens** — list (name, can read, status: active / expires in Nd (≤7 days highlighted) / expired /
  revoked, last used + IP, expires, actions). New token dialog (§6.7). One-time reveal banner with
  Copy and "Show snippet". Snippet dialog also reachable later from a token's menu (without the token value).
- **Audit log** — table (when, who, event, target, IP), filters by project and event type, paginated;
  failures highlighted.
- **Settings** — change password (current + new), 2FA enable/disable/regenerate recovery codes,
  active sessions with remote logout, **master key** panel (active short ID, keyring status, Reload
  keyring, Rotate — see §6.2; step-by-step instructions shown inline).

### 8.2 Naming rules
- Project and environment names: `^[a-z0-9][a-z0-9-]{0,62}$`.
- Secret keys: `^[A-Za-z_][A-Za-z0-9_]{0,255}$` — lowercase allowed so arbitrary `.env` files import **(call)**.
- Secret values: up to 64 KiB, any UTF-8, multi-line allowed.

---

## 9. Data model (SQLite)

All timestamps UTC. Names in the audit log are text snapshots, not foreign keys, so the log survives deletes.

```
meta(key TEXT PK, value TEXT)                       -- schema_version, mk_fingerprint, created_at
admin(id INTEGER PK CHECK(id=1), password_hash, password_changed_at,
      totp_enabled, totp_secret_ct, totp_secret_nonce, totp_last_step)
recovery_codes(id PK, code_hash UNIQUE, used_at NULL)
sessions(id_hash PK, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent)
projects(id PK, name UNIQUE, created_at, updated_at)
environments(id PK, project_id FK→projects ON DELETE CASCADE, name, dek_ct, dek_nonce,
             created_at, updated_at, UNIQUE(project_id, name))
secrets(id PK, environment_id FK→environments ON DELETE CASCADE, key, value_ct, value_nonce,
        version INTEGER DEFAULT 1, created_at, updated_at, UNIQUE(environment_id, key))
tokens(id PK, name UNIQUE, display_prefix, token_hash UNIQUE,
       environment_id FK→environments ON DELETE SET NULL, env_label, allowed_cidrs,
       expires_at NULL, created_at, last_used_at, last_used_ip, revoked_at NULL, revoke_reason)
audit_log(id PK, ts, actor_type, actor_label, event, project, environment, detail, ip, user_agent, meta_json)
```
The `version` column on `secrets` is there so a `secret_versions` table can be added later for history.
Deleting an environment must revoke its tokens in the same transaction (application logic, before the FK sets NULL).

---

## 10. Audit log

Each entry: time, actor (`admin`, `token:<name>`, `cli`, `anonymous`), event, project/environment
names, detail (key names only — **never values**), IP, user agent, extra JSON. Read-only in the UI.
Daily cleanup deletes entries older than `ATHENA_AUDIT_RETENTION_DAYS`.

| Area | Events |
|---|---|
| Auth | `login.succeeded`, `login.failed`, `login.locked`, `logout`, `session.revoked`, `totp.enabled`, `totp.disabled`, `recovery_code.used`, `recovery_codes.regenerated`, `password.changed` |
| CLI / system | `password.set` (CLI), `totp.disabled` (CLI), `master_key.rotated` (old → new short ID), `master_key.rotation_failed`, `keyring.reloaded`, `backup.created`, `server.started` (with version) |
| Projects / envs | `project.created`, `project.renamed`, `project.deleted`, `environment.created`, `environment.renamed`, `environment.deleted`, `environment.copied` |
| Secrets (UI) | `secret.created`, `secret.updated`, `secret.renamed`, `secret.deleted`, `secret.revealed` (via reveal/copy/edit/compare), `env.imported` (key names + counts), `env.exported` |
| Tokens | `token.created`, `token.revoked`, `token.deleted` |
| Consumers | `secrets.read` (format), `token.rejected` (reason: unknown / expired / revoked / ip_not_allowed), `api.rate_limited` |

---

## 11. Testing

- Crypto: encrypt/decrypt round-trip; ciphertext moved to another environment or key name fails;
  wrong master key refused at startup; rotation keeps all secrets readable; a failure injected mid-rotation
  leaves everything readable under the old key; startup with only the old key after rotation fails with the expected short ID.
- Auth: Argon2id verify; lockout per IP and global; TOTP window and replay rejection; recovery code single use;
  session idle/absolute expiry; password change kills other sessions.
- Web: CSRF token and Origin enforcement on every state-changing route; security headers present;
  secret values absent from environment page HTML; `no-store` on authenticated responses.
- API: each token rejection reason → 401 + correct audit reason; IP allowlist with trusted-proxy handling;
  formats round-trip — dotenv output parsed by the Go library and by compose's parser equals the original
  map for nasty values (newlines, quotes, `$`, `#`, backslashes, spaces, unicode); shell output sourced by `sh`
  reproduces values.
- Import: diff classification, limits, invalid lines, no interpolation.
- Integration tests with `httptest` against a temporary SQLite file. `go test -race` in CI.

## 12. Packaging, CI and deployment

### 12.1 Repository layout (suggested)
```
cmd/athena/            main + subcommands
internal/crypto/       envelope encryption, HKDF, AEAD helpers
internal/store/        SQLite access, migrations
internal/auth/         password, sessions, TOTP, rate limiting, CSRF
internal/api/          consumer API + formatters
internal/web/          handlers, templates rendering
internal/audit/
internal/dotenv/       parse + serialise wrappers
web/templates/  web/static/   (embedded)
migrations/            (embedded)
Dockerfile  docker-compose.yml  config/deploy.yml  .kamal/secrets  .github/workflows/
```

### 12.2 Container
- Multi-stage build; final image `gcr.io/distroless/static-debian12:nonroot` (UID 65532) **(call)**.
- Data volume `/data`; key directory mounted read-only at `/run/secrets/athena` (file `master.keys`).
- Host prep: `/var/lib/athena` and the key file owned by UID 65532, key file mode `0400`.
- Read-only root filesystem compatible.

### 12.3 docker compose (for self-hosters without Kamal)
`docker-compose.yml` runs the published GHCR image with the volume, key file (compose `secrets:`),
and env vars. Documented to sit behind any TLS-terminating proxy; a commented Caddy service example
is included **(call)**.

### 12.4 GitHub Actions
- On every PR and push: `go vet`, `golangci-lint` (incl. staticcheck/gosec), `govulncheck`, `go test -race`, docker build.
- On push to `main`: build and push `ghcr.io/<owner>/athena:<sha>` and `:latest`. On tag `v*`: also `:vX.Y.Z`.
- Deploy job (after image push on `main`), runs only `if: vars.ATHENA_DEPLOY_HOST != ''`, in GitHub
  environment `production`:
  installs pinned Kamal (Ruby), loads SSH key into an agent, runs
  `kamal deploy --skip-push --version=$GITHUB_SHA`.
- Repo variables: `ATHENA_DEPLOY_HOST`, `ATHENA_DOMAIN`, `ATHENA_DEPLOY_USER` (optional).
  Secrets: `SSH_PRIVATE_KEY`, `SSH_KNOWN_HOSTS`. Registry credentials: `github.actor` + `GITHUB_TOKEN`.

### 12.5 Kamal (`config/deploy.yml`, ERB-driven)
- `service: athena`, `image` from env (defaults to `ghcr.io/<repo owner>/athena`), `servers.web: [<%= ENV["ATHENA_DEPLOY_HOST"] %>]`.
- `proxy: { ssl: true, host: <%= ENV["ATHENA_DOMAIN"] %>, app_port: 8080, healthcheck: { path: /up } }`.
- `volumes: ["/var/lib/athena:/data", "/etc/athena:/run/secrets/athena:ro"]` (directory mount, so keyring edits are visible live).
- `env.clear`: `ATHENA_BASE_URL`, `ATHENA_TRUSTED_PROXIES` (the kamal docker network CIDR).
- `registry: ghcr.io` with username/password from env; `builder.arch: amd64`.
- Single server; SQLite WAL tolerates the brief old/new container overlap during deploy.

### 12.6 First-time setup (documented in README)
1. On the VPS: create `/var/lib/athena` and `/etc/athena`; generate the key with
   `openssl rand -base64 32 > /etc/athena/master.keys` (works before any image is published;
   `athena keygen` is the equivalent for later use); `chown 65532 …; chmod 400 …`. **Store a copy of the key offline.**
   README notes that a new GHCR package is private by default — make it public if others should pull it
   (Kamal itself authenticates with the registry, so the owner's deploy works either way).
2. Point DNS at the VPS; set GitHub repo variables/secrets; push to `main` → CI builds and deploys.
3. `kamal app exec -i 'athena set-password'`.
4. Log in; optionally enable 2FA; create projects and tokens.
5. Backups: copy `athena backup` output (or `/var/lib/athena`) anywhere — it is useless without the key.

## 13. Left to the builder
- Exact library picks within the constraints above (dotenv, QR, lint config).
- CSS details and copy text, following the mockups.
- Pagination size, filter UX details in the audit log.
- Internal package boundaries and handler structure.
- Exact rate-limit numbers within the spirit of §6.4/§6.7.
