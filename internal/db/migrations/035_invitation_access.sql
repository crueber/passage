-- +goose Up
-- +goose StatementBegin

-- Access staged on an invitation (docs/plans/002-invited-user-apps.md). An
-- invite exists before any users row, so grants cannot target user_id yet.
-- These three tables hold the same intent keyed by invitation_id; accepting
-- copies them into user_app_access, user_app_groups and user_app_roles. Every
-- edge cascades, so revoking, expiring or re-inviting removes the staged
-- intent (and so does deleting an app, group or role) instead of leaving a
-- dangling id that would fail at accept time. Additive only — an upgrade adds
-- empty tables and changes nothing else.

-- App access staged against an invitation: the row without roles or groups.
CREATE TABLE IF NOT EXISTS invitation_app_access (
    invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    role          TEXT NOT NULL DEFAULT 'member',
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (invitation_id, app_id)
);

-- Direct group staged against an invitation and app.
CREATE TABLE IF NOT EXISTS invitation_app_groups (
    invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    group_id      TEXT NOT NULL REFERENCES app_groups(id) ON DELETE CASCADE,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (invitation_id, app_id, group_id)
);

-- Direct role staged against an invitation and app.
CREATE TABLE IF NOT EXISTS invitation_app_roles (
    invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    role_id       TEXT NOT NULL REFERENCES app_roles(id) ON DELETE CASCADE,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (invitation_id, app_id, role_id)
);

CREATE INDEX IF NOT EXISTS invitation_app_groups_group_id ON invitation_app_groups (group_id);
CREATE INDEX IF NOT EXISTS invitation_app_roles_role_id   ON invitation_app_roles (role_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS invitation_app_roles_role_id;
DROP INDEX IF EXISTS invitation_app_groups_group_id;
DROP TABLE IF EXISTS invitation_app_roles;
DROP TABLE IF EXISTS invitation_app_groups;
DROP TABLE IF EXISTS invitation_app_access;
-- +goose StatementEnd
