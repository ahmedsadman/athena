# Athena

## What Athena is

Athena is a single-user, self-hosted secrets manager. You keep secrets in
projects and environments (for example `billing-api` / `prod`), manage them in a
small web UI, and hand them to CI jobs and `docker compose` deployments through
scoped, read-only, expiring API tokens. It ships as one Go binary in a
distroless container, stores everything in a single SQLite file, and encrypts
secret values at rest with a master key that lives outside the database.

License: not yet chosen.

## Security model

**Protects against**

- Theft of the database file or backups: all secret values, data keys and the TOTP secret are encrypted.
- Network eavesdropping: TLS at kamal-proxy; HSTS.
- A leaked consumer token: it is scoped to one environment, read-only, expiring, revocable, IP-restrictable, and every use is audited.
- Password guessing: Argon2id, rate limiting and lockout, optional TOTP.
- Browser attacks (XSS, CSRF, clickjacking): auto-escaping templates, strict CSP, SameSite cookies, CSRF tokens, Origin checks, `frame-ancestors 'none'`.
- Ciphertext tampering or swapping inside the database: AES-GCM authentication with associated data.

**Does not protect against (documented)**

- Root or docker access on the VPS (can read the key file and process memory).
- Anyone who can push to the deploy branch: they can ship code that exfiltrates secrets. The CI
  pipeline is inside the trust boundary. Use branch protection and a GitHub `production`
  environment (optionally with required reviewers) for the deploy job; see
  [Branch protection and the production environment](#branch-protection-and-the-production-environment).
- **Tampering with the database or a restored backup.** Encryption protects confidentiality only.
  Someone able to *write* `athena.db` could insert a token, replace the password hash or disable 2FA
  without knowing the master key. **Only restore backups you trust.**
- Loss of the master key: unrecoverable by design. Store it offline or in a password manager.

Implementation notes that differ from a naive reading of the above:

- `Referrer-Policy` is `same-origin` (not `no-referrer`), because the Origin check on form POSTs needs it.
- Reveal, copy, edit, compare and export fail closed: if the audit entry cannot be written, the action is refused.
- The in-app keyring reload refuses a keyring file that lacks the active key.

## Deploy with Kamal

Two GitHub Actions workflows share one test suite (`.github/workflows/test.yml`):

- `ci.yml` runs on pull requests: tests and linters only. Nothing is built or deployed.
- `deploy.yml` runs on every push to `main`, and can be started by hand (Actions, deploy,
  "Run workflow"). It runs the tests, then builds and pushes the image to GHCR as
  `ghcr.io/<owner>/athena:<full commit sha>`, then runs `kamal deploy --skip-push --version=<sha>`.
  Only runs on `main` deploy. A `v*` tag runs tests and pushes a `vX.Y.Z` image without deploying.

You can also run Kamal from your own machine with the same environment variables.

### 1. Prepare the host

On the VPS (Docker installed, ports 80 and 443 open, DNS for `athena.example.com` pointing at it):

```bash
sudo mkdir -p /var/lib/athena /etc/athena
openssl rand -base64 32 | sudo tee /etc/athena/master.keys >/dev/null
sudo chown -R 65532:65532 /var/lib/athena /etc/athena && sudo chmod 400 /etc/athena/master.keys && sudo chmod 500 /etc/athena
```

`athena keygen` prints an equivalent key once an image is available. **Store a copy of the key
offline now.** Without it the database cannot be read. The container runs as UID 65532, hence the `chown`.

### 2. GitHub variables and secrets

Deployment settings (Settings, Secrets and variables, Actions). Each can be a repository
variable or, if you prefer not to expose your host and domain, a secret; the workflow reads the
secret first, then the variable. Secret values are masked as `***` in workflow logs.

| Setting | Example | Notes |
|---|---|---|
| `ATHENA_DEPLOY_HOST` | `203.0.113.10` | Required. Without it (and `ATHENA_DOMAIN`) the deploy job skips itself. |
| `ATHENA_DOMAIN` | `athena.example.com` | Public host name; kamal-proxy gets a Let's Encrypt certificate for it. |
| `ATHENA_DEPLOY_USER` | `deploy` | Optional, defaults to `root`. |
| `ATHENA_TRUSTED_PROXIES` | `172.16.0.0/12` | CIDR of the docker network kamal-proxy runs on. Kamal always runs Athena behind kamal-proxy, so the deploy config falls back to `172.16.0.0/12` (Docker's default bridge range) when this is unset; override it only if your docker networks use another range. |

Secrets (best set on the `production` environment):

| Secret | Value |
|---|---|
| `SSH_PRIVATE_KEY` | Private key that can log in to the host as the deploy user. |
| `SSH_KNOWN_HOSTS` | Output of `ssh-keyscan -t ed25519 203.0.113.10`, verified out of band. |

Registry credentials are the workflow's `github.actor` and `GITHUB_TOKEN` (the deploy job is granted `packages: read` so the host can pull the image); nothing to configure.

### 3. First deploy

Local Kamal commands (`set-password`, `disable-2fa`, `backup`, `deploy`) need the deploy
environment exported in your local shell, with placeholders replaced by your values:

```bash
export ATHENA_IMAGE=<owner>/athena            # Kamal adds the ghcr.io/ prefix
export ATHENA_DEPLOY_HOST=203.0.113.10
export ATHENA_DOMAIN=athena.example.com
export KAMAL_REGISTRY_USERNAME=<github-user>
export KAMAL_REGISTRY_PASSWORD=<ghcr-token-with-read:packages>
```


Push to `main` (or run the deploy workflow by hand). It runs tests and linters, pushes the image, and deploys. Then set the
admin password inside the running app's image (prompts twice, no echo):

```bash
kamal app exec -i 'athena set-password'
```

Open `https://athena.example.com`, log in, optionally enable 2FA in Settings, and create projects
and tokens. `https://athena.example.com/up` returns `ok` for health checks.

To deploy from your own machine instead, export `ATHENA_IMAGE=<owner>/athena` (Kamal adds the
`ghcr.io/` prefix), `ATHENA_DEPLOY_HOST`, `ATHENA_DOMAIN`, `KAMAL_REGISTRY_USERNAME` and
`KAMAL_REGISTRY_PASSWORD` (a token with `read:packages`), then run
`kamal deploy --skip-push --version=<sha>` for an image CI already pushed.

## Deploy with docker compose

For hosts without Kamal. `docker-compose.yml` runs the GHCR image with the data and key
directories mounted. Edit the `image:` line (replace `OWNER`), or switch to `build: .`.

```bash
mkdir -p data keys
openssl rand -base64 32 > keys/master.keys
sudo chown -R 65532:65532 data keys && sudo chmod 400 keys/master.keys && sudo chmod 500 keys
echo 'ATHENA_BASE_URL=https://athena.example.com' > .env
docker compose up -d
docker compose exec athena athena set-password
```

`./data` and `./keys` must exist and be owned by UID 65532. Compose reads `ATHENA_BASE_URL` and
`ATHENA_TRUSTED_PROXIES` from `.env` or the environment. **`ATHENA_TRUSTED_PROXIES` is required as soon
as anything proxies to Athena** (the Caddy service below, or nginx/Caddy on the host): without it every
client appears with the proxy's address, so one person's failed logins lock everyone out, token IP
allow-lists cannot work and audit IPs are useless. Use `172.16.0.0/12` (Docker's default bridge range,
which covers both a proxy container on the compose network and a host proxy reaching the container
through the network gateway), or the exact subnet from `docker network inspect <project>_default`.
Athena logs a warning if it sees `X-Forwarded-For` while this is empty. The keys are mounted as a
**directory** rather than a compose secret so that edits to `keys/master.keys` (key rotation) are
visible to the running server. Athena listens on `127.0.0.1:8080`; put a TLS-terminating proxy in front
(a commented Caddy service is included in the compose file).

## Consumer recipes

Create a token in the UI (per environment, read-only, with an expiry and optional IP allow-list). The
UI shows these recipes with your URL filled in.

**Token scoping advice.** Create one token per consumer and per environment, give it the shortest
expiry that is practical, restrict it to the consumer's egress IPs where you can, and revoke it
when the consumer goes away. Hosted GitHub runners have wide, changing IP ranges, so for those rely
on short expiry and revocation. Every use is in the audit log.

**GitHub Actions.** Store the token as the repository secret `ATHENA_TOKEN`. The step masks every
line of every value and writes them to `GITHUB_ENV` with a random delimiter, so multi-line values
survive:

```yaml
- name: Load secrets from Athena
  shell: bash
  env:
    ATHENA_TOKEN: ${{ secrets.ATHENA_TOKEN }}
  run: |
    set -euo pipefail
    json="$(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets?format=json")"
    jq -r '.[] | split("\n")[] | select(length > 0) | gsub("%";"%25") | gsub("\r";"%0D") | "::add-mask::" + .' <<<"$json"
    delim="ATHENA_$(openssl rand -hex 16)"
    jq -r --arg d "$delim" 'to_entries[] | "\(.key)<<\($d)\n\(.value)\n\($d)"' <<<"$json" >> "$GITHUB_ENV"
```

**docker compose.** Your compose file must consume the variables, through `env_file: .env` or
`${KEY}` interpolation.

```sh
curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets" -o .env
chmod 600 .env && docker compose up -d && rm .env
# or without touching disk:
docker compose --env-file <(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" https://athena.example.com/api/secrets) up -d
```

**curl.**

```sh
# dotenv (default), json or shell
curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets?format=dotenv"
curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets?format=json"
# shell: load into the current shell; a failed request stops the script
out="$(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "https://athena.example.com/api/secrets?format=shell")" || exit 1
eval "$out"
```

Any authentication failure returns a generic `401`; the reason is only in the audit log.

## Rotating the master key

From the web UI, with no downtime:

1. On the host, append a second key and save an offline copy. The key is generated on the host so it
   never passes through a browser or clipboard:
   `openssl rand -base64 32 | sudo tee -a /etc/athena/master.keys >/dev/null`
   (for docker compose, append to `keys/master.keys`; the file must stay readable by UID 65532).
2. Settings, Master key: click **Reload keyring**. The new key appears as "available".
3. Click **Rotate to `<new short ID>`** and confirm with your password (and TOTP if enabled). In one
   SQLite transaction Athena re-encrypts every value and the TOTP secret under the new key, verifies the
   result, and switches the active key. A failure leaves the database under the old key, and you can retry.
4. Remove the old key's line from the file, update your offline copy, and click Reload keyring again.
   Athena refuses to reload a file that lacks the active key. If you remove the active key and
   restart, startup refuses to run and names the fingerprint it needs, so keep that offline copy.

Tokens, the password hash, recovery codes and sessions are not encrypted with the master key, so
consumers are unaffected.

Env-var variant: instead of a key file you can set `ATHENA_MASTER_KEY` to a comma-separated list of
base64 keys. Changes need a container restart, so rotate by setting both keys (`old,new`), restarting,
rotating in the UI, then setting only the new key and restarting. Do not set both
`ATHENA_MASTER_KEY` and `ATHENA_MASTER_KEY_FILE`; Athena refuses to start.

## Backups

```bash
kamal app exec "athena backup /data/backup-$(date +%F).db"
```

This writes a consistent online copy (via `VACUUM INTO`, mode 0600) into `/var/lib/athena` on the
host. The date is expanded on your machine because the image has no shell. Copy the file off the host
(for example with `sudo cp` then `scp`). With compose use
`docker compose exec athena athena backup /data/backup-$(date +%F).db`.

**A backup is useless without the master key, so store the key separately** (offline or in a password
manager), not next to the backups. Only restore backups you trust: a database file that someone has
tampered with can contain tokens or settings you did not create.

## Recovering from a lost phone

If you lost your authenticator and your recovery codes, turn 2FA off from the server:

```bash
kamal app exec -i 'athena disable-2fa'
# docker compose: docker compose exec athena athena disable-2fa
```

This deletes the TOTP secret and recovery codes and is audited. Re-enable 2FA in Settings afterwards.
A forgotten password is reset with `athena set-password` the same way (it also ends all sessions).

## Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `ATHENA_LISTEN` | `:8080` | Listen address |
| `ATHENA_DATA_DIR` | `/data` | Directory holding `athena.db` |
| `ATHENA_MASTER_KEY_FILE` | `/run/secrets/athena/master.keys` | Keyring file: one base64 key (32 bytes decoded) per line; blank lines and `#` comments allowed. Normally holds one key; holds two during a rotation. Mounted via its **directory** so edits on the host are visible without recreating the container. |
| `ATHENA_MASTER_KEY` | none | Alternative: comma-separated base64 keys in an env var (changes need a restart). If both are set, Athena refuses to start. |
| `ATHENA_BASE_URL` | none (required) | Public URL, e.g. `https://athena.example.com`. Used for Origin checks and generated snippets. |
| `ATHENA_TRUSTED_PROXIES` | none | CIDRs (or addresses) whose `X-Forwarded-For` is trusted. If empty, the TCP peer address is used. **Required behind any reverse proxy**, otherwise all clients share the proxy's IP (login lockout hits everyone, token IP allow-lists break, audit IPs are useless). Typical values: `172.16.0.0/12` for a proxy on a docker network (kamal-proxy, a compose Caddy service, or a host proxy reaching the container through the docker gateway), or the host proxy's own address. Athena logs a one-time warning when it receives `X-Forwarded-For` while this is empty. |
| `ATHENA_AUDIT_RETENTION_DAYS` | `365` | Audit entries older than this are deleted daily |
| `ATHENA_SESSION_IDLE` | `30m` | Session idle timeout |
| `ATHENA_SESSION_MAX` | `12h` | Session absolute lifetime |
| `ATHENA_INSECURE_COOKIES` | `false` | Local development over plain HTTP only; logs a loud warning |

Startup refuses to run if there are no keys, any key is not exactly 32 bytes, or none of the keys
matches the active key fingerprint stored in the database (the error names the expected short ID).
On first start with an empty database the keyring must contain exactly one key.

## Branch protection and the production environment

The CI pipeline can deploy code that reads every secret, so protect the path to it:

- Protect `main`: require pull requests and the passing `test / test` check from `ci.yml`, block force pushes.
- In Settings, Environments, create `production`: restrict deployment branches to `main` and, if
  others can push, add required reviewers. Put `SSH_PRIVATE_KEY` and `SSH_KNOWN_HOSTS` in this
  environment's secrets so that only the deploy job can read them.
- Use a deploy SSH key that is used for nothing else.

## Making the GHCR package public

A package pushed for the first time is private. Kamal authenticates with the registry, so your own
deploy works either way. If others should pull the image (for example for the compose setup), open
the package's settings on GitHub (your profile or organisation, Packages, `athena`, Package settings)
and change its visibility to public.
