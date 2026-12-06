-- +goose Up
ALTER TABLE sessions ADD COLUMN impersonating_user_id TEXT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE sessions ADD COLUMN impersonation_expires_at DATETIME;

-- +goose Down
SELECT 1;
