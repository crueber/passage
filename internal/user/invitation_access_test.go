package user

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/crueber/passage/internal/config"
	"github.com/crueber/passage/internal/testutil"
)

// accessFixture is one test database with a store and a service over it.
type accessFixture struct {
	db    *sql.DB
	store *SQLiteStore
	svc   *Service
}

// newAccessFixture builds an isolated in-memory database. The service only
// needs a config for paths these tests do not touch, so a bare one is enough.
func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	store := NewStore(db)
	cfg := &config.Config{
		Auth: config.AuthConfig{BcryptCost: 10},
	}
	return &accessFixture{db: db, store: store, svc: NewService(store, store, nil, cfg)}
}

// seedApp inserts an app, which staging references through its foreign keys.
func seedApp(t *testing.T, db *sql.DB, id, slug string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO apps (id, slug, name) VALUES (?, ?, ?)`, id, slug, slug); err != nil {
		t.Fatalf("seed app %q: %v", id, err)
	}
}

// seedGroup inserts a group belonging to one app.
func seedGroup(t *testing.T, db *sql.DB, id, appID, name string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO app_groups (id, app_id, name) VALUES (?, ?, ?)`, id, appID, name); err != nil {
		t.Fatalf("seed group %q: %v", id, err)
	}
}

// seedRole inserts a role belonging to one app.
func seedRole(t *testing.T, db *sql.DB, id, appID, name string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO app_roles (id, app_id, name) VALUES (?, ?, ?)`, id, appID, name); err != nil {
		t.Fatalf("seed role %q: %v", id, err)
	}
}

// newInvitation writes a pending invitation straight through the token store so
// the tests do not depend on SMTP being configured.
func (f *accessFixture) newInvitation(t *testing.T, emailAddr string, ttl time.Duration) *Invitation {
	t.Helper()
	inv, err := f.store.CreateInvitation(context.Background(), emailAddr, "", "admin", ttl)
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	return inv
}

// assertAccess compares staged access exactly, including ordering.
func assertAccess(t *testing.T, got, want []InvitationAccess) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("staged access = %#v, want %#v", got, want)
	}
}

// countRows counts the staging rows for one invitation in one table.
func (f *accessFixture) countRows(t *testing.T, table, invitationID string) int {
	t.Helper()
	var n int
	q := `SELECT COUNT(*) FROM ` + table + ` WHERE invitation_id = ?`
	if err := f.db.QueryRowContext(context.Background(), q, invitationID).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestInvitationAccess_SetThenGet covers the round trip across an app with
// groups and roles and an access-only app.
func TestInvitationAccess_SetThenGet(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	seedApp(t, f.db, "app-a", "alpha")
	seedApp(t, f.db, "app-b", "beta")
	seedGroup(t, f.db, "grp-a1", "app-a", "one")
	seedGroup(t, f.db, "grp-a2", "app-a", "two")
	seedRole(t, f.db, "role-a1", "app-a", "admin")
	inv := f.newInvitation(t, "invitee@example.com", time.Hour)

	want := []InvitationAccess{
		{AppID: "app-a", GroupIDs: []string{"grp-a1", "grp-a2"}, RoleIDs: []string{"role-a1"}},
		{AppID: "app-b"},
	}
	if err := f.svc.SetInvitationAccess(ctx, inv.ID, want); err != nil {
		t.Fatalf("SetInvitationAccess: %v", err)
	}

	got, err := f.svc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess: %v", err)
	}
	assertAccess(t, got, want)
}

// TestInvitationAccess_ReplaceAll proves a second save is a replace, not a
// merge: rows dropped from the input are deleted.
func TestInvitationAccess_ReplaceAll(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	seedApp(t, f.db, "app-a", "alpha")
	seedApp(t, f.db, "app-b", "beta")
	seedGroup(t, f.db, "grp-a1", "app-a", "one")
	seedRole(t, f.db, "role-b1", "app-b", "member")
	inv := f.newInvitation(t, "replace@example.com", time.Hour)

	first := []InvitationAccess{
		{AppID: "app-a", GroupIDs: []string{"grp-a1"}},
		{AppID: "app-b"},
	}
	if err := f.svc.SetInvitationAccess(ctx, inv.ID, first); err != nil {
		t.Fatalf("first SetInvitationAccess: %v", err)
	}

	second := []InvitationAccess{
		{AppID: "app-b", RoleIDs: []string{"role-b1"}},
	}
	if err := f.svc.SetInvitationAccess(ctx, inv.ID, second); err != nil {
		t.Fatalf("second SetInvitationAccess: %v", err)
	}

	got, err := f.svc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess: %v", err)
	}
	assertAccess(t, got, second)
	if n := f.countRows(t, "invitation_app_groups", inv.ID); n != 0 {
		t.Errorf("staged groups after replace = %d, want 0", n)
	}
}

// TestInvitationAccess_EmptyClears proves an empty slice removes every staged
// row for the invitation.
func TestInvitationAccess_EmptyClears(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	seedApp(t, f.db, "app-a", "alpha")
	seedGroup(t, f.db, "grp-a1", "app-a", "one")
	seedRole(t, f.db, "role-a1", "app-a", "admin")
	inv := f.newInvitation(t, "clear@example.com", time.Hour)

	if err := f.svc.SetInvitationAccess(ctx, inv.ID, []InvitationAccess{
		{AppID: "app-a", GroupIDs: []string{"grp-a1"}, RoleIDs: []string{"role-a1"}},
	}); err != nil {
		t.Fatalf("SetInvitationAccess: %v", err)
	}
	if err := f.svc.SetInvitationAccess(ctx, inv.ID, nil); err != nil {
		t.Fatalf("clearing SetInvitationAccess: %v", err)
	}

	got, err := f.svc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("staged access after clear = %#v, want empty", got)
	}
	for _, table := range []string{"invitation_app_access", "invitation_app_groups", "invitation_app_roles"} {
		if n := f.countRows(t, table, inv.ID); n != 0 {
			t.Errorf("%s rows after clear = %d, want 0", table, n)
		}
	}
}

// TestInvitationAccess_CrossAppRejected proves a group or role that belongs to
// another app is refused and the transaction rolls back to the previous
// staging.
func TestInvitationAccess_CrossAppRejected(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		bad  InvitationAccess
	}{
		{
			name: "foreign group",
			bad:  InvitationAccess{AppID: "app-b", GroupIDs: []string{"grp-a1"}},
		},
		{
			name: "foreign role",
			bad:  InvitationAccess{AppID: "app-b", RoleIDs: []string{"role-a1"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAccessFixture(t)
			ctx := context.Background()
			seedApp(t, f.db, "app-a", "alpha")
			seedApp(t, f.db, "app-b", "beta")
			seedGroup(t, f.db, "grp-a1", "app-a", "one")
			seedRole(t, f.db, "role-a1", "app-a", "admin")
			inv := f.newInvitation(t, "cross@example.com", time.Hour)

			previous := []InvitationAccess{
				{AppID: "app-a", GroupIDs: []string{"grp-a1"}, RoleIDs: []string{"role-a1"}},
			}
			if err := f.svc.SetInvitationAccess(ctx, inv.ID, previous); err != nil {
				t.Fatalf("initial SetInvitationAccess: %v", err)
			}

			if err := f.svc.SetInvitationAccess(ctx, inv.ID, []InvitationAccess{tc.bad}); err == nil {
				t.Fatal("SetInvitationAccess with a foreign id: got nil, want an error")
			}

			got, err := f.svc.GetInvitationAccess(ctx, inv.ID)
			if err != nil {
				t.Fatalf("GetInvitationAccess after rejection: %v", err)
			}
			assertAccess(t, got, previous)
		})
	}
}

// TestInvitationAccess_DuplicateIDsCollapse proves repeated ids from the form
// are stored once and read back once.
func TestInvitationAccess_DuplicateIDsCollapse(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	seedApp(t, f.db, "app-a", "alpha")
	seedGroup(t, f.db, "grp-a1", "app-a", "one")
	seedRole(t, f.db, "role-a1", "app-a", "admin")
	inv := f.newInvitation(t, "dupes@example.com", time.Hour)

	err := f.svc.SetInvitationAccess(ctx, inv.ID, []InvitationAccess{
		{AppID: "app-a", GroupIDs: []string{"grp-a1", "grp-a1"}, RoleIDs: []string{"role-a1", "role-a1"}},
		{AppID: "app-a", GroupIDs: []string{"grp-a1"}, RoleIDs: []string{"role-a1"}},
	})
	if err != nil {
		t.Fatalf("SetInvitationAccess: %v", err)
	}

	got, err := f.svc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess: %v", err)
	}
	want := []InvitationAccess{
		{AppID: "app-a", GroupIDs: []string{"grp-a1"}, RoleIDs: []string{"role-a1"}},
	}
	assertAccess(t, got, want)
	if n := f.countRows(t, "invitation_app_access", inv.ID); n != 1 {
		t.Errorf("access rows = %d, want 1", n)
	}
	if n := f.countRows(t, "invitation_app_groups", inv.ID); n != 1 {
		t.Errorf("group rows = %d, want 1", n)
	}
	if n := f.countRows(t, "invitation_app_roles", inv.ID); n != 1 {
		t.Errorf("role rows = %d, want 1", n)
	}
}

// TestSetInvitationAccess_StateChecks proves only a pending invitation can be
// staged.
func TestSetInvitationAccess_StateChecks(t *testing.T) {
	t.Parallel()

	t.Run("expired invitation is refused", func(t *testing.T) {
		t.Parallel()
		f := newAccessFixture(t)
		ctx := context.Background()
		inv := f.newInvitation(t, "expired@example.com", time.Hour)
		if _, err := f.db.ExecContext(ctx,
			`UPDATE invitations SET expires_at = ? WHERE id = ?`,
			time.Now().UTC().Add(-time.Minute), inv.ID); err != nil {
			t.Fatalf("expire invitation: %v", err)
		}

		err := f.svc.SetInvitationAccess(ctx, inv.ID, nil)
		if !errors.Is(err, ErrInvitationExpired) {
			t.Errorf("got %v, want ErrInvitationExpired", err)
		}
	})

	t.Run("accepted invitation is refused", func(t *testing.T) {
		t.Parallel()
		f := newAccessFixture(t)
		ctx := context.Background()
		inv := f.newInvitation(t, "accepted@example.com", time.Hour)
		if err := f.store.MarkInvitationAccepted(ctx, inv.Token); err != nil {
			t.Fatalf("MarkInvitationAccepted: %v", err)
		}

		err := f.svc.SetInvitationAccess(ctx, inv.ID, nil)
		if !errors.Is(err, ErrInvitationAccepted) {
			t.Errorf("got %v, want ErrInvitationAccepted", err)
		}
	})

	t.Run("pending invitation is accepted", func(t *testing.T) {
		t.Parallel()
		f := newAccessFixture(t)
		ctx := context.Background()
		seedApp(t, f.db, "app-a", "alpha")
		inv := f.newInvitation(t, "pending@example.com", time.Hour)

		if err := f.svc.SetInvitationAccess(ctx, inv.ID, []InvitationAccess{{AppID: "app-a"}}); err != nil {
			t.Fatalf("SetInvitationAccess: %v", err)
		}
	})
}

// TestGetInvitationByID_NotFound proves an unknown id maps to the invitation
// sentinel error rather than a raw sql.ErrNoRows.
func TestGetInvitationByID_NotFound(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	_, err := f.svc.GetInvitationByID(context.Background(), "no-such-id")
	if !errors.Is(err, ErrInvitationNotFound) {
		t.Errorf("got %v, want ErrInvitationNotFound", err)
	}
}

// TestInvitationAccess_CascadeOnRevoke proves revoking the invitation removes
// its staged rows through the ON DELETE CASCADE, not by extra cleanup code.
func TestInvitationAccess_CascadeOnRevoke(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	seedApp(t, f.db, "app-a", "alpha")
	seedGroup(t, f.db, "grp-a1", "app-a", "one")
	seedRole(t, f.db, "role-a1", "app-a", "admin")
	inv := f.newInvitation(t, "revoked@example.com", time.Hour)

	if err := f.svc.SetInvitationAccess(ctx, inv.ID, []InvitationAccess{
		{AppID: "app-a", GroupIDs: []string{"grp-a1"}, RoleIDs: []string{"role-a1"}},
	}); err != nil {
		t.Fatalf("SetInvitationAccess: %v", err)
	}
	if err := f.svc.RevokeInvitation(ctx, inv.ID); err != nil {
		t.Fatalf("RevokeInvitation: %v", err)
	}

	got, err := f.svc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess after revoke: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("staged access after revoke = %#v, want empty", got)
	}
	for _, table := range []string{"invitation_app_access", "invitation_app_groups", "invitation_app_roles"} {
		if n := f.countRows(t, table, inv.ID); n != 0 {
			t.Errorf("%s rows after revoke = %d, want 0", table, n)
		}
	}
}
