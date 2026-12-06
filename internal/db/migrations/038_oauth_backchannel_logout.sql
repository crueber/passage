-- +goose Up
ALTER TABLE apps ADD COLUMN backchannel_logout_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_codes ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_codes ADD COLUMN impersonated_by TEXT NOT NULL DEFAULT '';

CREATE TABLE oauth_backchannel_sessions (
    session_id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    PRIMARY KEY (session_id, user_id, app_id)
);
CREATE INDEX idx_oauth_bcl_user ON oauth_backchannel_sessions(user_id);
CREATE INDEX idx_oauth_bcl_app ON oauth_backchannel_sessions(app_id);
CREATE INDEX idx_oauth_bcl_expires ON oauth_backchannel_sessions(expires_at);

INSERT OR IGNORE INTO settings (key, value) VALUES ('oauth_access_token_ttl_minutes', '60');

-- +goose Down
DROP TABLE IF EXISTS oauth_backchannel_sessions;
