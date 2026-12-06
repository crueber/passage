package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/crueber/passage/internal/admin"
	"github.com/crueber/passage/internal/adminapi"
	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/testutil"
	"github.com/crueber/passage/internal/user"
)

// TestAuditAPIAdapter verifies the wiring-layer mapping from the admin audit
// service to the REST API's record shape. The two packages deliberately do not
// import each other, so this adapter is the only place the fields are copied.
func TestAuditAPIAdapter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	database := testutil.NewTestDB(t)
	logger := slog.New(slog.DiscardHandler)

	// audit_log.actor_id is a foreign key, and db.Open enables foreign keys.
	if _, err := database.ExecContext(ctx,
		`INSERT INTO users (id, username, email) VALUES ('user-1', 'alice', 'alice@example.com')`); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	store := admin.NewSQLiteAuditStore(database)
	svc := admin.NewAuditService(store, logger)

	for _, action := range []string{"user.create", "app.create", "settings.update"} {
		svc.Log(ctx, &admin.AuditEvent{
			ActorID:    "user-1",
			ActorName:  "alice",
			Action:     action,
			TargetType: "thing",
			TargetID:   "thing-1",
			TargetName: "Thing",
			Detail:     "detail",
			IPAddress:  "192.0.2.5",
		})
	}

	adapter := &auditAPIAdapter{svc: svc}

	records, err := adapter.ListAudit(ctx, adminapi.AuditFilter{Limit: 10, Offset: 0})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("records = %d, want 3", len(records))
	}
	got := records[0]
	if got.ActorID != "user-1" || got.ActorName != "alice" {
		t.Errorf("actor = (%q, %q), want (user-1, alice)", got.ActorID, got.ActorName)
	}
	if got.TargetType != "thing" || got.TargetID != "thing-1" || got.TargetName != "Thing" {
		t.Errorf("target = %+v", got)
	}
	if got.Detail != "detail" || got.IPAddress != "192.0.2.5" {
		t.Errorf("detail/ip = (%q, %q)", got.Detail, got.IPAddress)
	}
	if got.CreatedAt.IsZero() {
		t.Error("created_at was not carried through the adapter")
	}

	// offset and limit are passed straight through to the audit store.
	page, err := adapter.ListAudit(ctx, adminapi.AuditFilter{Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("ListAudit page: %v", err)
	}
	if len(page) != 1 {
		t.Fatalf("page size = %d, want 1", len(page))
	}
	if page[0].ID == got.ID {
		t.Error("offset did not advance the page")
	}

	// action and since filters are forwarded to the audit store.
	filtered, err := adapter.ListAudit(ctx, adminapi.AuditFilter{
		Action: "app.create",
		Since:  time.Now().UTC().Add(-time.Hour),
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("ListAudit filtered: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Action != "app.create" {
		t.Errorf("filtered = %+v, want 1 app.create record", filtered)
	}
}

func TestAppAccessAPIAdapter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	database := testutil.NewTestDB(t)
	logger := slog.New(slog.DiscardHandler)

	userStore := user.NewStore(database)
	appStore := app.NewStore(database)
	appSvc := app.NewService(appStore, appStore, logger)

	u := &user.User{Username: "alice", Email: "alice@example.com", Name: "Alice", IsActive: true}
	if err := userStore.Create(ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	a := &app.App{Slug: "grafana", Name: "Grafana", HostPattern: "grafana.example.com", IsActive: true}
	if err := appSvc.Create(ctx, a); err != nil {
		t.Fatalf("create app: %v", err)
	}
	if err := appSvc.GrantAccess(ctx, u.ID, a.ID); err != nil {
		t.Fatalf("grant access: %v", err)
	}
	g := &app.Group{AppID: a.ID, Name: "ops"}
	if err := appSvc.CreateGroup(ctx, g); err != nil {
		t.Fatalf("create group: %v", err)
	}
	ro := &app.Role{AppID: a.ID, Name: "editor"}
	if err := appSvc.CreateRole(ctx, ro); err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := appSvc.AssignUserGroup(ctx, u.ID, a.ID, g.ID); err != nil {
		t.Fatalf("assign group: %v", err)
	}
	if err := appSvc.AssignUserRole(ctx, u.ID, a.ID, ro.ID); err != nil {
		t.Fatalf("assign role: %v", err)
	}

	adapter := &appAccessAPIAdapter{appSvc: appSvc, userStore: userStore}

	appUsers, err := adapter.ListAppUsers(ctx, a.ID)
	if err != nil {
		t.Fatalf("ListAppUsers: %v", err)
	}
	if len(appUsers) != 1 || appUsers[0].User == nil || appUsers[0].User.ID != u.ID {
		t.Fatalf("ListAppUsers = %+v, want user %q", appUsers, u.ID)
	}
	if !slices.Equal(appUsers[0].Roles, []string{"editor"}) || !slices.Equal(appUsers[0].Groups, []string{"ops"}) {
		t.Errorf("ListAppUsers roles/groups = %v/%v, want [editor]/[ops]", appUsers[0].Roles, appUsers[0].Groups)
	}

	userApps, err := adapter.ListUserApps(ctx, u.ID)
	if err != nil {
		t.Fatalf("ListUserApps: %v", err)
	}
	if len(userApps) != 1 || userApps[0].App == nil || userApps[0].App.ID != a.ID {
		t.Fatalf("ListUserApps = %+v, want app %q", userApps, a.ID)
	}
	if !slices.Equal(userApps[0].Roles, []string{"editor"}) || !slices.Equal(userApps[0].Groups, []string{"ops"}) {
		t.Errorf("ListUserApps roles/groups = %v/%v, want [editor]/[ops]", userApps[0].Roles, userApps[0].Groups)
	}
}

func TestImpersonationHelpers(t *testing.T) {
	t.Parallel()
	targetID := "target-1"
	exp := time.Now().UTC().Add(20 * time.Minute).Truncate(time.Second)
	actor := &user.User{ID: "admin-1", Username: "admin"}
	target := &user.User{ID: targetID, Username: "alice", Name: "Alice Example"}

	if got := impersonationInfoFromContext(context.Background()); got.Active {
		t.Errorf("empty context impersonation = %+v, want inactive", got)
	}
	if got := impersonationCSRFScope(context.Background()); got != "" {
		t.Errorf("empty context scope = %q, want empty", got)
	}

	sess := &session.Session{
		ID:                     "sess-1",
		UserID:                 actor.ID,
		ImpersonatingUserID:    &targetID,
		ImpersonationExpiresAt: exp,
		ImpersonatedBy:         actor,
	}
	ctx := session.WithSession(session.WithUser(context.Background(), target), sess)

	info := impersonationInfoFromContext(ctx)
	if !info.Active || info.TargetUsername != "alice" || info.TargetName != "Alice Example" || info.ActorUsername != "admin" || !info.ExpiresAt.Equal(exp) {
		t.Errorf("impersonationInfoFromContext = %+v", info)
	}
	if scope := impersonationCSRFScope(ctx); scope != "imp:target-1" {
		t.Errorf("impersonationCSRFScope = %q, want imp:target-1", scope)
	}

	mw := forbidImpersonationExceptGET("/passkeys")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed GET during impersonation.
	req := httptest.NewRequest(http.MethodGet, "/passkeys", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("GET /passkeys during impersonation = %d, want 200", rec.Code)
	}

	// Blocked GET/POST mutation routes during impersonation.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/passkeys/register/begin"},
		{http.MethodPost, "/passkeys/register/finish"},
		{http.MethodPost, "/passkeys/delete/123"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s during impersonation = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
}
