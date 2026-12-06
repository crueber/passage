package db

import (
	"context"
	"database/sql"
	"io/fs"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"
)

// Fixture identifiers for the migration 035 tests. The rows are written at
// version 034 by the same SQL an older deployment would hold, then the upgrade
// must leave them untouched.
const (
	inv035UserID    = "user-1"
	inv035SessionID = "sess-1"
	inv035AppID     = "app-1"
	inv035App2ID    = "app-2"
	inv035GroupID   = "group-1"
	inv035Group2ID  = "group-2"
	inv035Group3ID  = "group-3"
	inv035RoleID    = "role-1"
	inv035Role2ID   = "role-2"
	inv035Role3ID   = "role-3"
	inv035InvID     = "inv-1"
	inv035Inv2ID    = "inv-2"
)

// openDBAtVersion opens path with a goose provider stopped just before the
// migration under test, leaving the caller to populate and close it.
func openDBAtVersion(t *testing.T, ctx context.Context, path string, version int64) *sql.DB {
	t.Helper()

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	raw.SetMaxOpenConns(1)

	migrationsFS, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatalf("create migrations sub-fs: %v", err)
	}
	provider, err := goose.NewProvider(
		goose.DialectSQLite3,
		raw,
		migrationsFS,
		goose.WithSlog(slog.New(slog.DiscardHandler)),
	)
	if err != nil {
		t.Fatalf("create migration provider: %v", err)
	}
	if _, err := provider.UpTo(ctx, version); err != nil {
		t.Fatalf("migrate to version %d: %v", version, err)
	}

	return raw
}

// seedPre035Fixtures writes the rows a pre-035 deployment would already have:
// one user with a session, two apps with their groups and roles, and two
// pending invitations.
func seedPre035Fixtures(t *testing.T, ctx context.Context, raw *sql.DB) {
	t.Helper()

	statements := []struct {
		query string
		args  []any
	}{
		{
			query: `INSERT INTO users (id, username, email, password_hash, is_admin, is_active)
			        VALUES (?, ?, ?, ?, 1, 1)`,
			args: []any{inv035UserID, "existing", "existing@example.com", "hash"},
		},
		{
			query: `INSERT INTO apps (id, slug, name) VALUES (?, ?, ?)`,
			args:  []any{inv035AppID, "demo", "Demo"},
		},
		{
			query: `INSERT INTO apps (id, slug, name) VALUES (?, ?, ?)`,
			args:  []any{inv035App2ID, "other", "Other"},
		},
		{
			query: `INSERT INTO app_groups (id, app_id, name) VALUES (?, ?, ?)`,
			args:  []any{inv035GroupID, inv035AppID, "Team A"},
		},
		{
			query: `INSERT INTO app_groups (id, app_id, name) VALUES (?, ?, ?)`,
			args:  []any{inv035Group2ID, inv035AppID, "Team B"},
		},
		{
			query: `INSERT INTO app_groups (id, app_id, name) VALUES (?, ?, ?)`,
			args:  []any{inv035Group3ID, inv035App2ID, "Foreign"},
		},
		{
			query: `INSERT INTO app_roles (id, app_id, name) VALUES (?, ?, ?)`,
			args:  []any{inv035RoleID, inv035AppID, "Admin"},
		},
		{
			query: `INSERT INTO app_roles (id, app_id, name) VALUES (?, ?, ?)`,
			args:  []any{inv035Role2ID, inv035AppID, "Editor"},
		},
		{
			query: `INSERT INTO app_roles (id, app_id, name) VALUES (?, ?, ?)`,
			args:  []any{inv035Role3ID, inv035App2ID, "Foreign"},
		},
		{
			query: `INSERT INTO sessions (id, user_id, expires_at)
			        VALUES (?, ?, datetime('now', '+1 day'))`,
			args: []any{inv035SessionID, inv035UserID},
		},
		{
			query: `INSERT INTO invitations (id, token, email, name, invited_by, expires_at)
			        VALUES (?, ?, ?, ?, 'admin', datetime('now', '+7 days'))`,
			args: []any{inv035InvID, "token-1", "invitee@example.com", "Invitee"},
		},
		{
			query: `INSERT INTO invitations (id, token, email, name, invited_by, expires_at)
			        VALUES (?, ?, ?, ?, 'admin', datetime('now', '+7 days'))`,
			args: []any{inv035Inv2ID, "token-2", "second@example.com", ""},
		},
	}

	for _, stmt := range statements {
		if _, err := raw.ExecContext(ctx, stmt.query, stmt.args...); err != nil {
			t.Fatalf("seed pre-035 fixture: %v", err)
		}
	}
}

// newUpgradedDB builds a populated database at version 034 and upgrades it to
// the current schema with db.Open, as a real deployment start would.
func newUpgradedDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "passage.db")

	raw := openDBAtVersion(t, ctx, path, 34)
	seedPre035Fixtures(t, ctx, raw)
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	database, err := Open(ctx, path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("db.Open after populated pre-035 database: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	return database
}

// stageInvitationAccess stages two apps, three groups and three roles for one
// invitation, matching what the admin access page will write.
func stageInvitationAccess(t *testing.T, ctx context.Context, database *sql.DB, invitationID string) {
	t.Helper()

	statements := []struct {
		query string
		args  []any
	}{
		{
			query: `INSERT INTO invitation_app_access (invitation_id, app_id) VALUES (?, ?)`,
			args:  []any{invitationID, inv035AppID},
		},
		{
			query: `INSERT INTO invitation_app_access (invitation_id, app_id) VALUES (?, ?)`,
			args:  []any{invitationID, inv035App2ID},
		},
		{
			query: `INSERT INTO invitation_app_groups (invitation_id, app_id, group_id) VALUES (?, ?, ?)`,
			args:  []any{invitationID, inv035AppID, inv035GroupID},
		},
		{
			query: `INSERT INTO invitation_app_groups (invitation_id, app_id, group_id) VALUES (?, ?, ?)`,
			args:  []any{invitationID, inv035AppID, inv035Group2ID},
		},
		{
			query: `INSERT INTO invitation_app_groups (invitation_id, app_id, group_id) VALUES (?, ?, ?)`,
			args:  []any{invitationID, inv035App2ID, inv035Group3ID},
		},
		{
			query: `INSERT INTO invitation_app_roles (invitation_id, app_id, role_id) VALUES (?, ?, ?)`,
			args:  []any{invitationID, inv035AppID, inv035RoleID},
		},
		{
			query: `INSERT INTO invitation_app_roles (invitation_id, app_id, role_id) VALUES (?, ?, ?)`,
			args:  []any{invitationID, inv035AppID, inv035Role2ID},
		},
		{
			query: `INSERT INTO invitation_app_roles (invitation_id, app_id, role_id) VALUES (?, ?, ?)`,
			args:  []any{invitationID, inv035App2ID, inv035Role3ID},
		},
	}

	for _, stmt := range statements {
		if _, err := database.ExecContext(ctx, stmt.query, stmt.args...); err != nil {
			t.Fatalf("stage invitation access: %v", err)
		}
	}
}

func countRows(t *testing.T, ctx context.Context, database *sql.DB, query string, args ...any) int {
	t.Helper()

	var count int
	if err := database.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return count
}

// TestMigration035_InvitationAccess proves the invitation staging tables are
// safe on a populated database, reject duplicates, and cascade only along the
// edge that was deleted.
func TestMigration035_InvitationAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("upgrade from 034 keeps users, sessions and invitations", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "passage.db")
		raw := openDBAtVersion(t, ctx, path, 34)
		seedPre035Fixtures(t, ctx, raw)

		for _, table := range []string{
			"invitation_app_access",
			"invitation_app_groups",
			"invitation_app_roles",
		} {
			if got := countRows(t, ctx, raw,
				`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table,
			); got != 0 {
				t.Fatalf("%s exists before migration 035", table)
			}
		}

		if err := raw.Close(); err != nil {
			t.Fatalf("close raw db: %v", err)
		}

		database, err := Open(ctx, path, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("db.Open after populated pre-035 database: %v", err)
		}
		defer database.Close()

		var username, passwordHash string
		if err := database.QueryRowContext(ctx,
			`SELECT username, password_hash FROM users WHERE id = ?`, inv035UserID,
		).Scan(&username, &passwordHash); err != nil {
			t.Fatalf("read existing user: %v", err)
		}
		if username != "existing" || passwordHash != "hash" {
			t.Errorf("existing user = %q/%q, want unchanged username and hash", username, passwordHash)
		}

		var sessionUser string
		if err := database.QueryRowContext(ctx,
			`SELECT user_id FROM sessions WHERE id = ?`, inv035SessionID,
		).Scan(&sessionUser); err != nil {
			t.Fatalf("read existing session: %v", err)
		}
		if sessionUser != inv035UserID {
			t.Errorf("session user_id = %q, want %q", sessionUser, inv035UserID)
		}

		var email string
		var isPending int
		if err := database.QueryRowContext(ctx,
			`SELECT email, accepted_at IS NULL FROM invitations WHERE id = ?`, inv035InvID,
		).Scan(&email, &isPending); err != nil {
			t.Fatalf("read pending invitation: %v", err)
		}
		if email != "invitee@example.com" || isPending != 1 {
			t.Errorf("invitation = %q pending=%d, want unchanged pending invite", email, isPending)
		}

		for _, table := range []string{
			"invitation_app_access",
			"invitation_app_groups",
			"invitation_app_roles",
		} {
			if got := countRows(t, ctx, database,
				`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table,
			); got != 1 {
				t.Errorf("%s not created by migration 035", table)
			}
		}
		for _, index := range []string{
			"invitation_app_groups_group_id",
			"invitation_app_roles_role_id",
		} {
			if got := countRows(t, ctx, database,
				`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index,
			); got != 1 {
				t.Errorf("%s not created by migration 035", index)
			}
		}
	})

	t.Run("staging rows and composite primary key", func(t *testing.T) {
		database := newUpgradedDB(t)
		stageInvitationAccess(t, ctx, database, inv035InvID)

		cases := []struct {
			name  string
			table string
			want  int
		}{
			{"app access", "invitation_app_access", 2},
			{"groups", "invitation_app_groups", 3},
			{"roles", "invitation_app_roles", 3},
		}
		for _, tc := range cases {
			if got := countRows(t, ctx, database,
				`SELECT COUNT(*) FROM `+tc.table+` WHERE invitation_id = ?`, inv035InvID,
			); got != tc.want {
				t.Errorf("%s rows = %d, want %d", tc.name, got, tc.want)
			}
		}

		// An app ticked with no roles or groups keeps the vestigial column's
		// default so the row matches user_app_access exactly.
		var role string
		if err := database.QueryRowContext(ctx,
			`SELECT role FROM invitation_app_access WHERE invitation_id = ? AND app_id = ?`,
			inv035InvID, inv035AppID,
		).Scan(&role); err != nil {
			t.Fatalf("read staged access role: %v", err)
		}
		if role != "member" {
			t.Errorf("staged access role = %q, want member", role)
		}

		duplicates := []struct {
			name  string
			query string
			args  []any
		}{
			{
				name:  "app access",
				query: `INSERT INTO invitation_app_access (invitation_id, app_id) VALUES (?, ?)`,
				args:  []any{inv035InvID, inv035AppID},
			},
			{
				name:  "group",
				query: `INSERT INTO invitation_app_groups (invitation_id, app_id, group_id) VALUES (?, ?, ?)`,
				args:  []any{inv035InvID, inv035AppID, inv035GroupID},
			},
			{
				name:  "role",
				query: `INSERT INTO invitation_app_roles (invitation_id, app_id, role_id) VALUES (?, ?, ?)`,
				args:  []any{inv035InvID, inv035AppID, inv035RoleID},
			},
		}
		for _, tc := range duplicates {
			if _, err := database.ExecContext(ctx, tc.query, tc.args...); err == nil {
				t.Errorf("duplicate %s staging row was accepted; want a primary-key error", tc.name)
			}
		}
	})

	t.Run("deleting the invitation removes its staging rows", func(t *testing.T) {
		database := newUpgradedDB(t)
		stageInvitationAccess(t, ctx, database, inv035InvID)
		stageInvitationAccess(t, ctx, database, inv035Inv2ID)

		if _, err := database.ExecContext(ctx,
			`DELETE FROM invitations WHERE id = ?`, inv035InvID,
		); err != nil {
			t.Fatalf("delete invitation: %v", err)
		}

		for _, table := range []string{
			"invitation_app_access",
			"invitation_app_groups",
			"invitation_app_roles",
		} {
			if got := countRows(t, ctx, database,
				`SELECT COUNT(*) FROM `+table+` WHERE invitation_id = ?`, inv035InvID,
			); got != 0 {
				t.Errorf("%s rows for deleted invitation = %d, want 0", table, got)
			}
		}

		// The other invitation still holds all of its staged intent.
		wants := map[string]int{
			"invitation_app_access": 2,
			"invitation_app_groups": 3,
			"invitation_app_roles":  3,
		}
		for table, want := range wants {
			if got := countRows(t, ctx, database,
				`SELECT COUNT(*) FROM `+table+` WHERE invitation_id = ?`, inv035Inv2ID,
			); got != want {
				t.Errorf("%s rows for other invitation = %d, want %d", table, got, want)
			}
		}
	})

	t.Run("deleting the app removes only its staged rows", func(t *testing.T) {
		database := newUpgradedDB(t)
		stageInvitationAccess(t, ctx, database, inv035InvID)

		if _, err := database.ExecContext(ctx,
			`DELETE FROM apps WHERE id = ?`, inv035AppID,
		); err != nil {
			t.Fatalf("delete app: %v", err)
		}

		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_access WHERE invitation_id = ? AND app_id = ?`,
			inv035InvID, inv035AppID,
		); got != 0 {
			t.Errorf("staged access for deleted app = %d, want 0", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_groups WHERE invitation_id = ? AND app_id = ?`,
			inv035InvID, inv035AppID,
		); got != 0 {
			t.Errorf("staged groups for deleted app = %d, want 0", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_roles WHERE invitation_id = ? AND app_id = ?`,
			inv035InvID, inv035AppID,
		); got != 0 {
			t.Errorf("staged roles for deleted app = %d, want 0", got)
		}

		// The other app's staging, written through the same invitation, stays.
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_access WHERE invitation_id = ? AND app_id = ?`,
			inv035InvID, inv035App2ID,
		); got != 1 {
			t.Errorf("staged access for surviving app = %d, want 1", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_groups WHERE invitation_id = ?`,
			inv035InvID,
		); got != 1 {
			t.Errorf("staged groups after app delete = %d, want 1", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_roles WHERE invitation_id = ?`,
			inv035InvID,
		); got != 1 {
			t.Errorf("staged roles after app delete = %d, want 1", got)
		}
	})

	t.Run("deleting a group removes only its staged rows", func(t *testing.T) {
		database := newUpgradedDB(t)
		stageInvitationAccess(t, ctx, database, inv035InvID)

		if _, err := database.ExecContext(ctx,
			`DELETE FROM app_groups WHERE id = ?`, inv035GroupID,
		); err != nil {
			t.Fatalf("delete group: %v", err)
		}

		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_groups WHERE group_id = ?`, inv035GroupID,
		); got != 0 {
			t.Errorf("staged rows for deleted group = %d, want 0", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_groups WHERE invitation_id = ? AND group_id = ?`,
			inv035InvID, inv035Group2ID,
		); got != 1 {
			t.Errorf("staged rows for surviving group = %d, want 1", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_access WHERE invitation_id = ?`, inv035InvID,
		); got != 2 {
			t.Errorf("staged access after group delete = %d, want 2", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_roles WHERE invitation_id = ?`, inv035InvID,
		); got != 3 {
			t.Errorf("staged roles after group delete = %d, want 3", got)
		}
	})

	t.Run("deleting a role removes only its staged rows", func(t *testing.T) {
		database := newUpgradedDB(t)
		stageInvitationAccess(t, ctx, database, inv035InvID)

		if _, err := database.ExecContext(ctx,
			`DELETE FROM app_roles WHERE id = ?`, inv035RoleID,
		); err != nil {
			t.Fatalf("delete role: %v", err)
		}

		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_roles WHERE role_id = ?`, inv035RoleID,
		); got != 0 {
			t.Errorf("staged rows for deleted role = %d, want 0", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_roles WHERE invitation_id = ? AND role_id = ?`,
			inv035InvID, inv035Role2ID,
		); got != 1 {
			t.Errorf("staged rows for surviving role = %d, want 1", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_access WHERE invitation_id = ?`, inv035InvID,
		); got != 2 {
			t.Errorf("staged access after role delete = %d, want 2", got)
		}
		if got := countRows(t, ctx, database,
			`SELECT COUNT(*) FROM invitation_app_groups WHERE invitation_id = ?`, inv035InvID,
		); got != 3 {
			t.Errorf("staged groups after role delete = %d, want 3", got)
		}
	})

	t.Run("reopening an already-migrated database is harmless", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "passage.db")
		raw := openDBAtVersion(t, ctx, path, 34)
		seedPre035Fixtures(t, ctx, raw)
		if err := raw.Close(); err != nil {
			t.Fatalf("close raw db: %v", err)
		}

		first, err := Open(ctx, path, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("first db.Open: %v", err)
		}
		stageInvitationAccess(t, ctx, first, inv035InvID)
		if err := first.Close(); err != nil {
			t.Fatalf("close first db: %v", err)
		}

		// Goose records 035 as applied, so the next start re-runs nothing and
		// the staged intent survives.
		second, err := Open(ctx, path, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("second db.Open: %v", err)
		}
		defer second.Close()

		wants := map[string]int{
			"invitation_app_access": 2,
			"invitation_app_groups": 3,
			"invitation_app_roles":  3,
		}
		for table, want := range wants {
			if got := countRows(t, ctx, second,
				`SELECT COUNT(*) FROM `+table+` WHERE invitation_id = ?`, inv035InvID,
			); got != want {
				t.Errorf("%s rows after reopen = %d, want %d", table, got, want)
			}
		}
	})
}
