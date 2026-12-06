package admin_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/user"
)

// invitationAccessFixture seeds one app with a group and a role, plus the admin
// session and router needed to drive the invitation access page.
type invitationAccessFixture struct {
	appID   string
	groupID string
	roleID  string
	token   string
	router  http.Handler
}

func createInvitationAccessFixtures(t *testing.T, f *fixture, slug string) invitationAccessFixture {
	t.Helper()
	adminUser := createAdminUser(t, f, "admin", "admin@example.com")
	token := createSession(t, f, adminUser.ID)
	router := buildAdminRouter(f)
	ctx := context.Background()

	a := &app.App{Slug: slug, Name: "App " + slug, HostPattern: slug + ".example.com", IsActive: true}
	if err := f.appSvc.Create(ctx, a); err != nil {
		t.Fatalf("create app: %v", err)
	}
	g := &app.Group{AppID: a.ID, Name: slug + "-group", Description: "Group for " + slug}
	if err := f.appSvc.CreateGroup(ctx, g); err != nil {
		t.Fatalf("create group: %v", err)
	}
	ro := &app.Role{AppID: a.ID, Name: slug + "-role", Description: "Role for " + slug}
	if err := f.appSvc.CreateRole(ctx, ro); err != nil {
		t.Fatalf("create role: %v", err)
	}

	return invitationAccessFixture{
		appID: a.ID, groupID: g.ID, roleID: ro.ID, token: token, router: router,
	}
}

// newTestInvitation creates a pending invitation. A non-positive ttl is
// clamped to the default week, so a nanosecond ttl is used to make one that is
// already expired by the time it is read.
func newTestInvitation(t *testing.T, f *fixture, emailAddr string, ttl time.Duration) *user.Invitation {
	t.Helper()
	inv, err := f.userSvc.CreateInvitation(context.Background(), emailAddr, "Invitee", "admin", ttl)
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	return inv
}

// TestGetInvitationAccess_RendersStagedAccess proves the page renders every app
// and marks the staged app, group and role checkboxes as checked.
func TestGetInvitationAccess_RendersStagedAccess(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	enableSMTP(t, f)
	fx := createInvitationAccessFixtures(t, f, "invite-access")
	inv := newTestInvitation(t, f, "grantee@example.com", time.Hour)
	ctx := context.Background()

	if err := f.userSvc.SetInvitationAccess(ctx, inv.ID, []user.InvitationAccess{
		{AppID: fx.appID, GroupIDs: []string{fx.groupID}, RoleIDs: []string{fx.roleID}},
	}); err != nil {
		t.Fatalf("SetInvitationAccess: %v", err)
	}

	rec := adminRequest(t, fx.router, http.MethodGet,
		"/admin/users/invitations/"+inv.ID+"/access", fx.token, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body:\n%s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	for _, want := range []string{
		"grantee@example.com",
		`name="app_id" value="` + fx.appID + `" checked`,
		`name="groups.` + fx.appID + `" value="` + fx.groupID + `" checked`,
		`name="roles.` + fx.appID + `" value="` + fx.roleID + `" checked`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

// TestGetInvitationAccess_NotEditable proves an accepted, expired or missing
// invitation redirects to the invite page with an error flash instead of
// rendering the form.
func TestGetInvitationAccess_NotEditable(t *testing.T) {
	t.Parallel()

	t.Run("accepted", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		enableSMTP(t, f)
		fx := createInvitationAccessFixtures(t, f, "invite-accepted")
		inv := newTestInvitation(t, f, "accepted@example.com", time.Hour)
		if _, err := f.userSvc.AcceptInvitation(context.Background(), inv.Token, "accepteduser", "", "password123"); err != nil {
			t.Fatalf("AcceptInvitation: %v", err)
		}

		rec := adminRequest(t, fx.router, http.MethodGet,
			"/admin/users/invitations/"+inv.ID+"/access", fx.token, f.cfg.Session.CookieName, nil, "")
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/admin/users/invite?flash=invite-locked" {
			t.Errorf("Location = %q, want the invite page with an error flash", loc)
		}
	})

	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		enableSMTP(t, f)
		fx := createInvitationAccessFixtures(t, f, "invite-expired")
		inv := newTestInvitation(t, f, "expired@example.com", time.Nanosecond)

		rec := adminRequest(t, fx.router, http.MethodGet,
			"/admin/users/invitations/"+inv.ID+"/access", fx.token, f.cfg.Session.CookieName, nil, "")
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/admin/users/invite?flash=invite-locked" {
			t.Errorf("Location = %q, want the invite page with an error flash", loc)
		}
	})

	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		enableSMTP(t, f)
		fx := createInvitationAccessFixtures(t, f, "invite-missing")

		rec := adminRequest(t, fx.router, http.MethodGet,
			"/admin/users/invitations/does-not-exist/access", fx.token, f.cfg.Session.CookieName, nil, "")
		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/admin/users/invite?flash=invite-not-found" {
			t.Errorf("Location = %q, want the invite page with a not-found flash", loc)
		}
	})
}

// TestPostInvitationAccess_StagesAccess proves a save stages exactly the ticked
// apps with their group and role selections, ignoring values for unticked apps.
func TestPostInvitationAccess_StagesAccess(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	enableSMTP(t, f)
	fx := createInvitationAccessFixtures(t, f, "invite-save")
	ctx := context.Background()

	// A second app whose group is submitted without its app checkbox.
	other := &app.App{Slug: "invite-save-other", Name: "Other", HostPattern: "other.example.com", IsActive: true}
	if err := f.appSvc.Create(ctx, other); err != nil {
		t.Fatalf("create other app: %v", err)
	}
	otherGroup := &app.Group{AppID: other.ID, Name: "other-group"}
	if err := f.appSvc.CreateGroup(ctx, otherGroup); err != nil {
		t.Fatalf("create other group: %v", err)
	}

	inv := newTestInvitation(t, f, "saver@example.com", time.Hour)
	path := "/admin/users/invitations/" + inv.ID + "/access"

	values := url.Values{}
	values.Add("app_id", fx.appID)
	values.Add("groups."+fx.appID, fx.groupID)
	values.Add("roles."+fx.appID, fx.roleID)
	// The other app is not ticked: its submitted values must be ignored.
	values.Add("groups."+other.ID, otherGroup.ID)
	values.Add("roles."+other.ID, "ignored-role")

	res := postForm(t, fx.router, path, fx.token, values)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("save access: got %d, want 302", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != path+"?flash=invite-access-saved" {
		t.Errorf("Location = %q, want the access page with a success flash", loc)
	}

	got, err := f.userSvc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess: %v", err)
	}
	if len(got) != 1 || got[0].AppID != fx.appID {
		t.Fatalf("staged access = %+v, want only the ticked app", got)
	}
	if len(got[0].GroupIDs) != 1 || got[0].GroupIDs[0] != fx.groupID {
		t.Errorf("staged groups = %v, want [%s]", got[0].GroupIDs, fx.groupID)
	}
	if len(got[0].RoleIDs) != 1 || got[0].RoleIDs[0] != fx.roleID {
		t.Errorf("staged roles = %v, want [%s]", got[0].RoleIDs, fx.roleID)
	}

	last := f.audit.events[len(f.audit.events)-1]
	if last.Action != "user.invite_access" {
		t.Errorf("last audit action = %q, want user.invite_access", last.Action)
	}
	if last.TargetID != inv.ID || !strings.Contains(last.Detail, "1 apps") {
		t.Errorf("audit event = %+v, want the invitation id and the app count", last)
	}
}

// TestPostInvitationAccess_RejectsForeignGroup proves a group belonging to a
// different app is refused and the previously staged access survives.
func TestPostInvitationAccess_RejectsForeignGroup(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	enableSMTP(t, f)
	ctx := context.Background()

	fx := createInvitationAccessFixtures(t, f, "invite-reject-a")
	other := &app.App{Slug: "invite-reject-b", Name: "Other", HostPattern: "reject-b.example.com", IsActive: true}
	if err := f.appSvc.Create(ctx, other); err != nil {
		t.Fatalf("create other app: %v", err)
	}
	otherGroup := &app.Group{AppID: other.ID, Name: "other-group"}
	if err := f.appSvc.CreateGroup(ctx, otherGroup); err != nil {
		t.Fatalf("create other group: %v", err)
	}

	inv := newTestInvitation(t, f, "rejected@example.com", time.Hour)
	previous := []user.InvitationAccess{{AppID: fx.appID, GroupIDs: []string{fx.groupID}}}
	if err := f.userSvc.SetInvitationAccess(ctx, inv.ID, previous); err != nil {
		t.Fatalf("seed SetInvitationAccess: %v", err)
	}

	path := "/admin/users/invitations/" + inv.ID + "/access"
	values := url.Values{}
	values.Add("app_id", other.ID)
	values.Add("groups."+other.ID, fx.groupID) // belongs to the other app
	res := postForm(t, fx.router, path, fx.token, values)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("save access: got %d, want 302", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != path+"?flash=invite-access-invalid" {
		t.Errorf("Location = %q, want the access page with an error flash", loc)
	}

	got, err := f.userSvc.GetInvitationAccess(ctx, inv.ID)
	if err != nil {
		t.Fatalf("GetInvitationAccess: %v", err)
	}
	if len(got) != 1 || got[0].AppID != fx.appID ||
		len(got[0].GroupIDs) != 1 || got[0].GroupIDs[0] != fx.groupID {
		t.Errorf("staged access after rejection = %+v, want the previous staging", got)
	}

	// The error flash explains that nothing was saved.
	reload := adminRequest(t, fx.router, http.MethodGet, res.Header.Get("Location"), fx.token, f.cfg.Session.CookieName, nil, "")
	if reload.Code != http.StatusOK {
		t.Fatalf("error flash page: got %d, want 200", reload.Code)
	}
	if !strings.Contains(reload.Body.String(), "Nothing was saved") {
		t.Error("error flash page: missing the not-saved message")
	}
}

// TestInvitePage_RendersSetAccessLink proves the pending invitation list links
// to the access page.
func TestInvitePage_RendersSetAccessLink(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	enableSMTP(t, f)
	adminUser := createAdminUser(t, f, "linkadmin", "linkadmin@example.com")
	token := createSession(t, f, adminUser.ID)
	router := buildAdminRouter(f)
	inv := newTestInvitation(t, f, "linked@example.com", time.Hour)

	rec := adminRequest(t, router, http.MethodGet, "/admin/users/invite", token, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `href="/admin/users/invitations/`+inv.ID+`/access"`) {
		t.Error("pending invitation row: missing the Set access link")
	}
	if !strings.Contains(body, "Set access") {
		t.Error("pending invitation row: missing the Set access label")
	}
}

// TestInvitePage_ShowsStagedAccessCount proves the pending list summarises how
// much access each invitation stages, and says so when nothing is staged.
func TestInvitePage_ShowsStagedAccessCount(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	enableSMTP(t, f)
	adminUser := createAdminUser(t, f, "countadmin", "countadmin@example.com")
	token := createSession(t, f, adminUser.ID)
	router := buildAdminRouter(f)
	ctx := context.Background()

	staged := newTestInvitation(t, f, "staged@example.com", time.Hour)
	newTestInvitation(t, f, "empty@example.com", time.Hour)

	access := make([]user.InvitationAccess, 0, 2)
	for _, slug := range []string{"count-a", "count-b"} {
		a := &app.App{Slug: slug, Name: "App " + slug, HostPattern: slug + ".example.com", IsActive: true}
		if err := f.appSvc.Create(ctx, a); err != nil {
			t.Fatalf("create app %q: %v", slug, err)
		}
		access = append(access, user.InvitationAccess{AppID: a.ID})
	}
	if err := f.userSvc.SetInvitationAccess(ctx, staged.ID, access); err != nil {
		t.Fatalf("SetInvitationAccess: %v", err)
	}

	rec := adminRequest(t, router, http.MethodGet, "/admin/users/invite", token, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"staged@example.com", "empty@example.com", "2 apps"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	if got := strings.Count(body, "No access"); got != 1 {
		t.Errorf(`"No access" appears %d times, want exactly 1 (the invitation with no staged access)`, got)
	}
}
