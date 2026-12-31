CREATE SCHEMA IF NOT EXISTS phpauth;

CREATE TABLE IF NOT EXISTS phpauth.roles (
    id SERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS phpauth.permissions (
    id SERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS phpauth.role_permissions (
    id SERIAL PRIMARY KEY,
    role_id INTEGER NOT NULL REFERENCES phpauth.roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES phpauth.permissions(id) ON DELETE CASCADE,
    UNIQUE (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS phpauth.users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    celular      VARCHAR(15),
    activo        BOOLEAN      NOT NULL DEFAULT TRUE,
    role_id INTEGER REFERENCES phpauth.roles(id) ON DELETE SET NULL,
    phone_verified BOOLEAN     NOT NULL DEFAULT FALSE,
    editable BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    last_access_at TIMESTAMPTZ DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS phpauth.login_attempts (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    username VARCHAR(50) NOT NULL,
    attempt_time TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    successful BOOLEAN DEFAULT FALSE
);

CREATE OR REPLACE FUNCTION phpauth.update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

DROP TRIGGER IF EXISTS update_users_updated_at ON phpauth.users;
CREATE TRIGGER update_users_updated_at
    BEFORE UPDATE ON phpauth.users
    FOR EACH ROW
    EXECUTE FUNCTION phpauth.update_updated_at_column();

CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
    ON phpauth.login_attempts(ip_address, successful, attempt_time);

CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time
    ON phpauth.login_attempts(username, successful, attempt_time);
