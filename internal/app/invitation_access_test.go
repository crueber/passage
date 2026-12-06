package app_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/testutil"
	"github.com/crueber/passage/internal/user"
)

// accessFixture bundles the stores and service shared by the invitation-access
// tests. Everything is backed by one in-memory database with migrations run.
type accessFixture struct {
	db        *sql.DB
	store     *app.SQLiteStore
	svc       *app.Service
	userStore *user.SQLiteStore
}

// newAccessFixture builds a fixture on its own in-memory database.
func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	store := app.NewStore(db)
	return &accessFixture{
		db:        db,
		store:     store,
		svc:       app.NewService(store, store, discardLogger(t)),
		userStore: user.NewStore(db),
	}
}

// createUser inserts a real user row, the FK target for the live grant tables.
func (f *accessFixture) createUser(t *testing.T, username string) *user.User {
	t.Helper()
	u := &user.User{
		Username: username,
		Email:    username + "@example.com",
		IsActive: true,
		Roles:    "[]",
	}
	if err := f.userStore.Create(context.Background(), u); err != nil {
		t.Fatalf("create user %q: %v", username, err)
	}
	return u
}

// createInvitation inserts an invitations row directly; only its id matters to
// the applier, the staging rows are the source of truth.
func (f *accessFixture) createInvitation(t *testing.T, id string) {
	t.Helper()
	now := time.Now().UTC()
	const query = `
		INSERT INTO invitations (id, token, email, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?)`
	if _, err := f.db.ExecContext(context.Background(), query,
		id, "token-"+id, id+"@example.com", now.Add(time.Hour), now); err != nil {
		t.Fatalf("create invitation %q: %v", id, err)
	}
}

// stageAccess stages an app access row with the given role.
func (f *accessFixture) stageAccess(t *testing.T, invitationID, appID, role string) {
	t.Helper()
	const query = `
		INSERT INTO invitation_app_access (invitation_id, app_id, role)
		VALUES (?, ?, ?)`
	if _, err := f.db.ExecContext(context.Background(), query, invitationID, appID, role); err != nil {
		t.Fatalf("stage access %q/%q: %v", invitationID, appID, err)
	}
}

// stageGroup stages a direct group for an app.
func (f *accessFixture) stageGroup(t *testing.T, invitationID, appID, groupID string) {
	t.Helper()
	const query = `
		INSERT INTO invitation_app_groups (invitation_id, app_id, group_id)
		VALUES (?, ?, ?)`
	if _, err := f.db.ExecContext(context.Background(), query, invitationID, appID, groupID); err != nil {
		t.Fatalf("stage group %q/%q: %v", invitationID, appID, err)
	}
}

// stageRole stages a direct role for an app.
func (f *accessFixture) stageRole(t *testing.T, invitationID, appID, roleID string) {
	t.Helper()
	const query = `
		INSERT INTO invitation_app_roles (invitation_id, app_id, role_id)
		VALUES (?, ?, ?)`
	if _, err := f.db.ExecContext(context.Background(), query, invitationID, appID, roleID); err != nil {
		t.Fatalf("stage role %q/%q: %v", invitationID, appID, err)
	}
}

// countStaging returns the staged row counts for one invitation.
func (f *accessFixture) countStaging(t *testing.T, invitationID string) (access, groups, roles int) {
	t.Helper()
	for _, pair := range []struct {
		table string
		dst   *int
	}{
		{"invitation_app_access", &access},
		{"invitation_app_groups", &groups},
		{"invitation_app_roles", &roles},
	} {
		query := "SELECT COUNT(*) FROM " + pair.table + " WHERE invitation_id = ?"
		if err := f.db.QueryRowContext(context.Background(), query, invitationID).Scan(pair.dst); err != nil {
			t.Fatalf("count %s: %v", pair.table, err)
		}
	}
	return access, groups, roles
}

func TestApplyInvitationAccess(t *testing.T) {
	t.Parallel()

	t.Run("applies role and group plus access-only app", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newAccessFixture(t)
		u := f.createUser(t, "role-and-group")
		f.createInvitation(t, "inv-full")

		a1 := createTestApp(t, f.store, "invite-app-role-group")
		a2 := createTestApp(t, f.store, "invite-app-access-only")

		gDirect := &app.Group{AppID: a1.ID, Name: "direct"}
		gInherited := &app.Group{AppID: a1.ID, Name: "inherited"}
		ro := &app.Role{AppID: a1.ID, Name: "operator"}
		for _, g := range []*app.Group{gDirect, gInherited} {
			if err := f.store.CreateGroup(ctx, g); err != nil {
				t.Fatalf("create group %q: %v", g.Name, err)
			}
		}
		if err := f.store.CreateRole(ctx, ro); err != nil {
			t.Fatalf("create role: %v", err)
		}
		if err := f.svc.AssignGroupToRole(ctx, ro.ID, gInherited.ID); err != nil {
			t.Fatalf("assign group to role: %v", err)
		}

		f.stageAccess(t, "inv-full", a1.ID, "member")
		f.stageGroup(t, "inv-full", a1.ID, gDirect.ID)
		f.stageRole(t, "inv-full", a1.ID, ro.ID)
		f.stageAccess(t, "inv-full", a2.ID, "viewer")

		if err := f.svc.ApplyInvitationAccess(ctx, "inv-full", u.ID); err != nil {
			t.Fatalf("apply invitation access: %v", err)
		}

		for _, a := range []*app.App{a1, a2} {
			ok, err := f.svc.HasAccess(ctx, u.ID, a.ID)
			if err != nil {
				t.Fatalf("has access %q: %v", a.Slug, err)
			}
			if !ok {
				t.Errorf("user has no access to %q after apply", a.Slug)
			}
		}

		assignments, err := f.svc.ListUserAssignments(ctx, u.ID)
		if err != nil {
			t.Fatalf("list user assignments: %v", err)
		}
		if !assignments.DirectGroups[a1.ID][gDirect.ID] {
			t.Errorf("direct group not copied for %q", a1.Slug)
		}
		if !assignments.Roles[a1.ID][ro.ID] {
			t.Errorf("role not copied for %q", a1.Slug)
		}
		if !assignments.InheritedGroups[a1.ID][gInherited.ID] {
			t.Errorf("role-inherited group not visible for %q", a1.Slug)
		}
		for kind, m := range map[string]map[string]map[string]bool{
			"direct groups":    assignments.DirectGroups,
			"inherited groups": assignments.InheritedGroups,
			"roles":            assignments.Roles,
		} {
			if len(m[a2.ID]) != 0 {
				t.Errorf("access-only app has %s: %v", kind, m[a2.ID])
			}
		}

		effective, err := f.store.EffectiveGroupNames(ctx, u.ID, a1.ID)
		if err != nil {
			t.Fatalf("effective group names: %v", err)
		}
		if len(effective) != 2 || effective[0] != "direct" || effective[1] != "inherited" {
			t.Errorf("effective groups = %v, want [direct inherited]", effective)
		}

		// The staged role is preserved; the access-only app stays 'viewer'.
		accesses, err := f.svc.ListUsersWithAccess(ctx, a2.ID)
		if err != nil {
			t.Fatalf("list users with access: %v", err)
		}
		if len(accesses) != 1 || accesses[0].UserID != u.ID || accesses[0].Role != "viewer" {
			t.Errorf("access-only grant = %+v, want user %q role viewer", accesses, u.ID)
		}
	})

	t.Run("group without access row still grants access", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newAccessFixture(t)
		u := f.createUser(t, "group-only")
		f.createInvitation(t, "inv-group-only")
		a := createTestApp(t, f.store, "invite-app-group-only")
		g := &app.Group{AppID: a.ID, Name: "only-group"}
		if err := f.store.CreateGroup(ctx, g); err != nil {
			t.Fatalf("create group: %v", err)
		}

		f.stageGroup(t, "inv-group-only", a.ID, g.ID)

		if err := f.svc.ApplyInvitationAccess(ctx, "inv-group-only", u.ID); err != nil {
			t.Fatalf("apply invitation access: %v", err)
		}
		ok, err := f.svc.HasAccess(ctx, u.ID, a.ID)
		if err != nil {
			t.Fatalf("has access: %v", err)
		}
		if !ok {
			t.Error("group-only staging did not create a user_app_access row")
		}
		direct, err := f.svc.ListUserDirectGroups(ctx, u.ID, a.ID)
		if err != nil {
			t.Fatalf("list direct groups: %v", err)
		}
		if len(direct) != 1 || direct[0].ID != g.ID {
			t.Errorf("direct groups = %v, want [%s]", direct, g.Name)
		}
	})

	t.Run("second apply is a no-op", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newAccessFixture(t)
		u := f.createUser(t, "twice")
		f.createInvitation(t, "inv-twice")
		a := createTestApp(t, f.store, "invite-app-twice")
		g := &app.Group{AppID: a.ID, Name: "twice-group"}
		if err := f.store.CreateGroup(ctx, g); err != nil {
			t.Fatalf("create group: %v", err)
		}
		f.stageAccess(t, "inv-twice", a.ID, "member")
		f.stageGroup(t, "inv-twice", a.ID, g.ID)

		if err := f.svc.ApplyInvitationAccess(ctx, "inv-twice", u.ID); err != nil {
			t.Fatalf("first apply: %v", err)
		}
		if err := f.svc.ApplyInvitationAccess(ctx, "inv-twice", u.ID); err != nil {
			t.Fatalf("second apply: %v", err)
		}

		direct, err := f.svc.ListUserDirectGroups(ctx, u.ID, a.ID)
		if err != nil {
			t.Fatalf("list direct groups: %v", err)
		}
		if len(direct) != 1 {
			t.Errorf("direct groups after two applies = %d, want 1", len(direct))
		}
		accesses, err := f.svc.ListUsersWithAccess(ctx, a.ID)
		if err != nil {
			t.Fatalf("list users with access: %v", err)
		}
		if len(accesses) != 1 {
			t.Errorf("access rows after two applies = %d, want 1", len(accesses))
		}
	})

	t.Run("empty staging is a no-op", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newAccessFixture(t)
		u := f.createUser(t, "no-staging")
		f.createInvitation(t, "inv-empty")
		a := createTestApp(t, f.store, "invite-app-empty")

		for _, invitationID := range []string{"inv-empty", "inv-does-not-exist"} {
			if err := f.svc.ApplyInvitationAccess(ctx, invitationID, u.ID); err != nil {
				t.Errorf("apply %q with nothing staged: %v", invitationID, err)
			}
		}

		ok, err := f.svc.HasAccess(ctx, u.ID, a.ID)
		if err != nil {
			t.Fatalf("has access: %v", err)
		}
		if ok {
			t.Error("empty staging granted access")
		}
		apps, err := f.svc.ListAppsForUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("list apps for user: %v", err)
		}
		if len(apps) != 0 {
			t.Errorf("apps after empty apply = %d, want 0", len(apps))
		}
	})

	t.Run("clears only its own staging", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newAccessFixture(t)
		u := f.createUser(t, "two-invites")
		f.createInvitation(t, "inv-one")
		f.createInvitation(t, "inv-two")
		a := createTestApp(t, f.store, "invite-app-two-invites")
		g := &app.Group{AppID: a.ID, Name: "two-invites-group"}
		ro := &app.Role{AppID: a.ID, Name: "two-invites-role"}
		if err := f.store.CreateGroup(ctx, g); err != nil {
			t.Fatalf("create group: %v", err)
		}
		if err := f.store.CreateRole(ctx, ro); err != nil {
			t.Fatalf("create role: %v", err)
		}
		for _, invitationID := range []string{"inv-one", "inv-two"} {
			f.stageAccess(t, invitationID, a.ID, "member")
			f.stageGroup(t, invitationID, a.ID, g.ID)
			f.stageRole(t, invitationID, a.ID, ro.ID)
		}

		if err := f.svc.ApplyInvitationAccess(ctx, "inv-one", u.ID); err != nil {
			t.Fatalf("apply invitation access: %v", err)
		}

		if access, groups, roles := f.countStaging(t, "inv-one"); access != 0 || groups != 0 || roles != 0 {
			t.Errorf("staging for applied invitation = (%d, %d, %d), want all zero", access, groups, roles)
		}
		if access, groups, roles := f.countStaging(t, "inv-two"); access != 1 || groups != 1 || roles != 1 {
			t.Errorf("staging for other invitation = (%d, %d, %d), want (1, 1, 1)", access, groups, roles)
		}
	})

	t.Run("grants cascade when the user is deleted", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newAccessFixture(t)
		u := f.createUser(t, "deleted-user")
		f.createInvitation(t, "inv-delete-user")
		a := createTestApp(t, f.store, "invite-app-delete-user")
		g := &app.Group{AppID: a.ID, Name: "doomed-group"}
		ro := &app.Role{AppID: a.ID, Name: "doomed-role"}
		if err := f.store.CreateGroup(ctx, g); err != nil {
			t.Fatalf("create group: %v", err)
		}
		if err := f.store.CreateRole(ctx, ro); err != nil {
			t.Fatalf("create role: %v", err)
		}
		f.stageAccess(t, "inv-delete-user", a.ID, "member")
		f.stageGroup(t, "inv-delete-user", a.ID, g.ID)
		f.stageRole(t, "inv-delete-user", a.ID, ro.ID)

		if err := f.svc.ApplyInvitationAccess(ctx, "inv-delete-user", u.ID); err != nil {
			t.Fatalf("apply invitation access: %v", err)
		}
		if err := f.userStore.Delete(ctx, u.ID); err != nil {
			t.Fatalf("delete user: %v", err)
		}

		ok, err := f.svc.HasAccess(ctx, u.ID, a.ID)
		if err != nil {
			t.Fatalf("has access after delete: %v", err)
		}
		if ok {
			t.Error("access grant survived user deletion")
		}
		assignments, err := f.svc.ListUserAssignments(ctx, u.ID)
		if err != nil {
			t.Fatalf("list user assignments after delete: %v", err)
		}
		if len(assignments.DirectGroups[a.ID]) != 0 || len(assignments.Roles[a.ID]) != 0 ||
			len(assignments.InheritedGroups[a.ID]) != 0 {
			t.Errorf("assignments survived user deletion: %+v", assignments)
		}
	})
}
