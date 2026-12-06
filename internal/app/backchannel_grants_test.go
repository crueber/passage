package app_test

import (
	"context"
	"slices"
	"testing"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/user"
)

func TestValidateBackchannelLogoutURI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		uri     string
		wantErr bool
	}{
		{name: "empty", uri: "", wantErr: false},
		{name: "whitespace only", uri: "   ", wantErr: false},
		{name: "https endpoint", uri: "https://rp.example.com/oauth/backchannel-logout", wantErr: false},
		{name: "http localhost with port", uri: "http://localhost:8080/logout", wantErr: false},
		{name: "https with query", uri: "https://rp.example.com/logout?client=a", wantErr: false},
		{name: "relative path", uri: "/oauth/logout", wantErr: true},
		{name: "missing host", uri: "https:///logout", wantErr: true},
		{name: "ftp scheme", uri: "ftp://rp.example.com/logout", wantErr: true},
		{name: "javascript scheme", uri: "javascript:alert(1)", wantErr: true},
		{name: "malformed url", uri: "http://[::1", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := app.ValidateBackchannelLogoutURI(tc.uri)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateBackchannelLogoutURI(%q) error = %v, wantErr %v", tc.uri, err, tc.wantErr)
			}
		})
	}
}

func TestService_BackchannelLogoutPersistenceAndValidation(t *testing.T) {
	t.Parallel()
	svc, store := newService(t)
	ctx := context.Background()

	// Invalid URI on Create is rejected.
	bad := &app.App{
		Slug:                 "bad-bcl",
		Name:                 "Bad BCL",
		HostPattern:          "bad-bcl.example.com",
		IsActive:             true,
		BackchannelLogoutURI: "ftp://bad.example.com/logout",
	}
	if err := svc.Create(ctx, bad); err == nil {
		t.Fatal("Create accepted invalid backchannel_logout_uri")
	}

	// Valid URI + session required flag persist across Create, Get*, List* and Update.
	a := &app.App{
		Slug:                             "good-bcl",
		Name:                             "Good BCL",
		HostPattern:                      "good-bcl.example.com",
		IsActive:                         true,
		ClientID:                         "good-bcl-client",
		OAuthEnabled:                     true,
		BackchannelLogoutURI:             "  https://rp.example.com/bcl  ",
		BackchannelLogoutSessionRequired: true,
	}
	if err := svc.Create(ctx, a); err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := svc.GetByClientID(ctx, "good-bcl-client")
	if err != nil {
		t.Fatalf("GetByClientID: %v", err)
	}
	if got.BackchannelLogoutURI != "https://rp.example.com/bcl" {
		t.Errorf("BackchannelLogoutURI = %q, want trimmed URL", got.BackchannelLogoutURI)
	}
	if !got.BackchannelLogoutSessionRequired {
		t.Error("BackchannelLogoutSessionRequired = false, want true")
	}

	// Update rejects invalid URI.
	got.BackchannelLogoutURI = "/relative/logout"
	if err := svc.Update(ctx, got); err == nil {
		t.Fatal("Update accepted invalid backchannel_logout_uri")
	}

	// Update clears URI and session flag.
	got.BackchannelLogoutURI = ""
	got.BackchannelLogoutSessionRequired = false
	if err := svc.Update(ctx, got); err != nil {
		t.Fatalf("Update clear: %v", err)
	}
	reloaded, err := store.GetByID(ctx, a.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if reloaded.BackchannelLogoutURI != "" || reloaded.BackchannelLogoutSessionRequired {
		t.Errorf("after clear: uri=%q req=%v, want empty/false",
			reloaded.BackchannelLogoutURI, reloaded.BackchannelLogoutSessionRequired)
	}
}

func TestStore_ListAppGrantsForUser_And_ListUserGrantsForApp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, userStore := newTestStores(t)
	svc := app.NewService(store, store, discardLogger(t))

	a1 := createTestApp(t, store, "grants-app-1")
	a2 := createTestApp(t, store, "grants-app-2")
	u1 := createTestUserForApp(t, userStore, a1)
	u2 := &user.User{Username: "bob", Email: "bob@example.com", Name: "Bob", IsActive: true}
	if err := userStore.Create(ctx, u2); err != nil {
		t.Fatalf("create u2: %v", err)
	}
	if err := svc.GrantAccess(ctx, u2.ID, a1.ID); err != nil {
		t.Fatalf("GrantAccess u2->a1: %v", err)
	}

	if err := svc.GrantAccess(ctx, u1.ID, a1.ID); err != nil {
		t.Fatalf("GrantAccess u1->a1: %v", err)
	}
	if err := svc.GrantAccess(ctx, u1.ID, a2.ID); err != nil {
		t.Fatalf("GrantAccess u1->a2: %v", err)
	}

	gDirect, ro := createTestGroupAndRole(t, store, a1, "devs", "editor")
	gInherited := &app.Group{AppID: a1.ID, Name: "ops"}
	if err := svc.CreateGroup(ctx, gInherited); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := svc.AssignGroupToRole(ctx, ro.ID, gInherited.ID); err != nil {
		t.Fatalf("AssignGroupToRole: %v", err)
	}
	if err := svc.AssignUserGroup(ctx, u1.ID, a1.ID, gDirect.ID); err != nil {
		t.Fatalf("AssignUserGroup: %v", err)
	}
	if err := svc.AssignUserRole(ctx, u1.ID, a1.ID, ro.ID); err != nil {
		t.Fatalf("AssignUserRole: %v", err)
	}

	// ListAppGrantsForUser returns both a1 (with role+effective groups) and a2 (empty slices).
	appGrants, err := svc.ListAppGrantsForUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("ListAppGrantsForUser: %v", err)
	}
	if len(appGrants) != 2 {
		t.Fatalf("len(appGrants) = %d, want 2", len(appGrants))
	}
	if appGrants[0].App.ID != a1.ID {
		t.Fatalf("first app = %q, want %q", appGrants[0].App.ID, a1.ID)
	}
	if !slices.Equal(appGrants[0].Roles, []string{"editor"}) {
		t.Errorf("a1 roles = %v, want [editor]", appGrants[0].Roles)
	}
	if !slices.Equal(appGrants[0].Groups, []string{"devs", "ops"}) {
		t.Errorf("a1 groups = %v, want [devs ops]", appGrants[0].Groups)
	}
	if appGrants[1].App.ID != a2.ID {
		t.Fatalf("second app = %q, want %q", appGrants[1].App.ID, a2.ID)
	}
	if appGrants[1].Roles == nil || len(appGrants[1].Roles) != 0 {
		t.Errorf("a2 roles = %#v, want non-nil empty slice", appGrants[1].Roles)
	}
	if appGrants[1].Groups == nil || len(appGrants[1].Groups) != 0 {
		t.Errorf("a2 groups = %#v, want non-nil empty slice", appGrants[1].Groups)
	}

	// ListUserGrantsForApp returns both u1 (with role+effective groups) and u2 (empty slices).
	userGrants, err := svc.ListUserGrantsForApp(ctx, a1.ID)
	if err != nil {
		t.Fatalf("ListUserGrantsForApp: %v", err)
	}
	if len(userGrants) != 2 {
		t.Fatalf("len(userGrants) = %d, want 2", len(userGrants))
	}
	byUser := map[string]*app.AppUserGrant{}
	for _, ug := range userGrants {
		byUser[ug.UserID] = ug
	}
	if !slices.Equal(byUser[u1.ID].Roles, []string{"editor"}) {
		t.Errorf("u1 roles = %v, want [editor]", byUser[u1.ID].Roles)
	}
	if !slices.Equal(byUser[u1.ID].Groups, []string{"devs", "ops"}) {
		t.Errorf("u1 groups = %v, want [devs ops]", byUser[u1.ID].Groups)
	}
	if byUser[u2.ID].Roles == nil || len(byUser[u2.ID].Roles) != 0 {
		t.Errorf("u2 roles = %#v, want non-nil empty slice", byUser[u2.ID].Roles)
	}
	if byUser[u2.ID].Groups == nil || len(byUser[u2.ID].Groups) != 0 {
		t.Errorf("u2 groups = %#v, want non-nil empty slice", byUser[u2.ID].Groups)
	}
}
