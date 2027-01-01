CREATE TABLE IF NOT EXISTS phpauth.user_roles (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES phpauth.users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES phpauth.roles(id) ON DELETE CASCADE,
    UNIQUE (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS phpauth.user_permissions (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES phpauth.users(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES phpauth.permissions(id) ON DELETE CASCADE,
    granted BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (user_id, permission_id)
);

CREATE INDEX IF NOT EXISTS idx_user_roles_user ON phpauth.user_roles(user_id);
CREATE INDEX IF NOT EXISTS idx_user_permissions_user ON phpauth.user_permissions(user_id);
