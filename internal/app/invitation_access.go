package app

import (
	"context"
	"fmt"
	"time"
)

// ApplyInvitationAccess copies the access an administrator staged against an
// invitation onto a user that has just been created from it.
//
// The staging rows in invitation_app_access, invitation_app_groups and
// invitation_app_roles are the source of truth: the invitation itself is not
// read. A missing or already-consumed invitation simply has no staged rows and
// the call is a no-op, which makes a retried accept safe.
func (s *Service) ApplyInvitationAccess(ctx context.Context, invitationID, userID string) error {
	if err := s.store.ApplyInvitationAccess(ctx, invitationID, userID); err != nil {
		return fmt.Errorf("app service apply invitation access: %w", err)
	}
	return nil
}

// ApplyInvitationAccess copies staged invitation grants into the live grant
// tables in one transaction, then clears the staging rows. Any failure rolls
// the whole thing back, leaving the staging intact for a retry.
//
// Every app staged in any of the three tables gets a user_app_access row, so a
// staged group or role can never land without the underlying grant. The staged
// role is preserved when present; an app staged only through a group or role
// defaults to 'member'. Group and role rows are copied through a join on the
// app, matching assignments.go, so a pair that does not belong to the staged
// app inserts nothing.
func (s *SQLiteStore) ApplyInvitationAccess(ctx context.Context, invitationID, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("apply invitation access: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()

	// One access row per app staged anywhere, carrying the staged role when
	// there is one and 'member' otherwise.
	const accessQuery = `
		INSERT OR IGNORE INTO user_app_access (user_id, app_id, role, created_at)
		SELECT ?, u.app_id, COALESCE(a.role, 'member'), ?
		FROM (
			SELECT app_id FROM invitation_app_access WHERE invitation_id = ?
			UNION
			SELECT app_id FROM invitation_app_groups WHERE invitation_id = ?
			UNION
			SELECT app_id FROM invitation_app_roles WHERE invitation_id = ?
		) AS u
		LEFT JOIN invitation_app_access a
			ON a.invitation_id = ? AND a.app_id = u.app_id`
	if _, err := tx.ExecContext(ctx, accessQuery,
		userID, now, invitationID, invitationID, invitationID, invitationID); err != nil {
		return fmt.Errorf("apply invitation access: insert access: %w", err)
	}

	const groupQuery = `
		INSERT OR IGNORE INTO user_app_groups (user_id, app_id, group_id, created_at)
		SELECT ?, g.app_id, g.id, ?
		FROM invitation_app_groups sg
		JOIN app_groups g ON g.id = sg.group_id AND g.app_id = sg.app_id
		WHERE sg.invitation_id = ?`
	if _, err := tx.ExecContext(ctx, groupQuery, userID, now, invitationID); err != nil {
		return fmt.Errorf("apply invitation access: insert groups: %w", err)
	}

	const roleQuery = `
		INSERT OR IGNORE INTO user_app_roles (user_id, app_id, role_id, created_at)
		SELECT ?, r.app_id, r.id, ?
		FROM invitation_app_roles sr
		JOIN app_roles r ON r.id = sr.role_id AND r.app_id = sr.app_id
		WHERE sr.invitation_id = ?`
	if _, err := tx.ExecContext(ctx, roleQuery, userID, now, invitationID); err != nil {
		return fmt.Errorf("apply invitation access: insert roles: %w", err)
	}

	for _, q := range []string{
		`DELETE FROM invitation_app_access WHERE invitation_id = ?`,
		`DELETE FROM invitation_app_groups WHERE invitation_id = ?`,
		`DELETE FROM invitation_app_roles WHERE invitation_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, invitationID); err != nil {
			return fmt.Errorf("apply invitation access: clear staging: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("apply invitation access: commit: %w", err)
	}
	return nil
}
