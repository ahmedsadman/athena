CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE admin (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash       TEXT    NOT NULL,
    password_changed_at INTEGER NOT NULL,
    totp_enabled        INTEGER NOT NULL DEFAULT 0,
    totp_secret_ct      BLOB,
    totp_secret_nonce   BLOB,
    totp_last_step      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE recovery_codes (
    id        INTEGER PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    used_at   INTEGER
);

CREATE TABLE sessions (
    id_hash      TEXT PRIMARY KEY,
    csrf_token   TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    ip           TEXT    NOT NULL DEFAULT '',
    user_agent   TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE projects (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE environments (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    dek_ct     BLOB    NOT NULL,
    dek_nonce  BLOB    NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE secrets (
    id             INTEGER PRIMARY KEY,
    environment_id INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    key            TEXT    NOT NULL,
    value_ct       BLOB    NOT NULL,
    value_nonce    BLOB    NOT NULL,
    version        INTEGER NOT NULL DEFAULT 1,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (environment_id, key)
);

CREATE TABLE tokens (
    id             INTEGER PRIMARY KEY,
    name           TEXT    NOT NULL UNIQUE,
    display_prefix TEXT    NOT NULL,
    token_hash     TEXT    NOT NULL UNIQUE,
    environment_id INTEGER REFERENCES environments(id) ON DELETE SET NULL,
    env_label      TEXT    NOT NULL DEFAULT '',
    allowed_cidrs  TEXT    NOT NULL DEFAULT '',
    expires_at     INTEGER,
    created_at     INTEGER NOT NULL,
    last_used_at   INTEGER,
    last_used_ip   TEXT    NOT NULL DEFAULT '',
    revoked_at     INTEGER,
    revoke_reason  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_tokens_environment_id ON tokens(environment_id);

CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    actor_type  TEXT    NOT NULL,
    actor_label TEXT    NOT NULL DEFAULT '',
    event       TEXT    NOT NULL,
    project     TEXT    NOT NULL DEFAULT '',
    environment TEXT    NOT NULL DEFAULT '',
    detail      TEXT    NOT NULL DEFAULT '',
    ip          TEXT    NOT NULL DEFAULT '',
    user_agent  TEXT    NOT NULL DEFAULT '',
    meta_json   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_log_ts ON audit_log(ts);
CREATE INDEX idx_audit_log_event ON audit_log(event);
CREATE INDEX idx_audit_log_project ON audit_log(project);

INSERT INTO meta(key, value) VALUES ('schema_version', '1');
