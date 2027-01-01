ALTER TABLE phpauth.login_attempts
    ADD COLUMN IF NOT EXISTS action VARCHAR(32) NOT NULL DEFAULT 'login';

CREATE INDEX IF NOT EXISTS idx_login_attempts_action_ip_time
    ON phpauth.login_attempts(action, ip_address, successful, attempt_time);

CREATE INDEX IF NOT EXISTS idx_login_attempts_action_user_time
    ON phpauth.login_attempts(action, username, successful, attempt_time);
