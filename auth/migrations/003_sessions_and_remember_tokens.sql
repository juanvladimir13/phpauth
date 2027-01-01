CREATE TABLE IF NOT EXISTS phpauth.user_sessions (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES phpauth.users(id) ON DELETE CASCADE,
    token_hash CHAR(64) UNIQUE NOT NULL,
    ip_address VARCHAR(45),
    user_agent VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMPTZ DEFAULT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active
    ON phpauth.user_sessions(user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS phpauth.remember_tokens (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES phpauth.users(id) ON DELETE CASCADE,
    selector VARCHAR(32) UNIQUE NOT NULL,
    validator_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_remember_tokens_user
    ON phpauth.remember_tokens(user_id);

CREATE INDEX IF NOT EXISTS idx_remember_tokens_expires
    ON phpauth.remember_tokens(expires_at);
