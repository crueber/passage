package admin_test

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/app"
)

func assertSplitMenuCSP(t *testing.T, page, body string) {
	t.Helper()
	scriptRe := regexp.MustCompile(`(?i)<script\b[^>]*>`)
	for _, tag := range scriptRe.FindAllString(body, -1) {
		if !strings.Contains(strings.ToLower(tag), "src=") {
			t.Errorf("%s: inline script violates CSP: %s", page, tag)
		}
	}
	if m := regexp.MustCompile(`(?i)\son[a-z]+\s*=`).FindString(body); m != "" {
		t.Errorf("%s: inline event handler violates CSP: %q", page, m)
	}
	if m := regexp.MustCompile(`(?i)\sstyle\s*=`).FindString(body); m != "" {
		t.Errorf("%s: inline style violates CSP: %q", page, m)
	}
}

func TestAdminUsers_SplitButtonActions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	adminUser := createAdminUser(t, f, "admin", "admin@example.com")
	token := createSession(t, f, adminUser.ID)

	ctx := context.Background()
	if _, err := f.userSvc.Register(ctx, "alice", "alice@example.com", "password123"); err != nil {
		t.Fatalf("register alice: %v", err)
	}
	alice, err := f.userStore.GetByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("get alice: %v", err)
	}
	enableMFAFor(t, f, alice.ID, "alice")

	// Lock alice so the conditional Unlock menu item renders.
	if err := f.throttleStore.Lock(ctx, "alice", time.Now().Add(15*time.Minute)); err != nil {
		t.Fatalf("lock alice: %v", err)
	}

	router := buildAdminRouter(f)
	rec := adminRequest(t, router, http.MethodGet, "/admin/users", token, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/users status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	for _, want := range []string{
		`<script src="/static/app.js" defer></script>`,
		`<th scope="col" class="text-right sm:w-px sm:whitespace-nowrap">Actions</th>`,
		`<td class="sm:w-px sm:whitespace-nowrap" data-label="">`,
		`class="split-btn" data-split-menu`,
		`data-split-toggle aria-haspopup="menu" aria-expanded="false"`,
		`aria-label="More actions for alice"`,
		`<div class="action-menu" role="menu" data-split-panel hidden>`,
		`<a class="btn btn-outline btn-sm split-btn-main" href="/admin/users/` + alice.ID + `/apps">`,
		`action="/admin/users/` + alice.ID + `/unlock"`,
		`action="/admin/users/` + alice.ID + `/reset-password"`,
		`action="/admin/users/` + alice.ID + `/reset-mfa"`,
		`action="/admin/users/` + alice.ID + `/impersonate"`,
		`<div class="action-menu-sep" role="separator"></div>`,
		`action="/admin/users/` + alice.ID + `/delete"`,
		`data-confirm="Delete user alice? This cannot be undone."`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /admin/users missing %q", want)
		}
	}
	assertSplitMenuCSP(t, "/admin/users", body)
}

func TestAdminApps_SplitButtonActions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	adminUser := createAdminUser(t, f, "admin", "admin@example.com")
	token := createSession(t, f, adminUser.ID)

	a := &app.App{
		Slug:        "wiki",
		Name:        "Team Wiki",
		HostPattern: "wiki.example.com",
		DefaultURL:  "https://wiki.example.com",
		IsActive:    true,
		CreatedAt:   time.Now(),
	}
	if err := f.appSvc.Create(context.Background(), a); err != nil {
		t.Fatalf("create app: %v", err)
	}

	router := buildAdminRouter(f)
	rec := adminRequest(t, router, http.MethodGet, "/admin/apps", token, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/apps status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	for _, want := range []string{
		`<script src="/static/app.js" defer></script>`,
		`<th scope="col" class="text-right sm:w-px sm:whitespace-nowrap">Actions</th>`,
		`<td class="sm:w-px sm:whitespace-nowrap" data-label="">`,
		`class="split-btn" data-split-menu`,
		`data-split-toggle aria-haspopup="menu" aria-expanded="false"`,
		`aria-label="More actions for Team Wiki"`,
		`<div class="action-menu" role="menu" data-split-panel hidden>`,
		`<a class="btn btn-outline btn-sm split-btn-main" href="/admin/apps/` + a.ID + `/access">`,
		`action="/admin/apps/` + a.ID + `/delete"`,
		`class="action-menu-item action-menu-item-danger"`,
		`data-confirm="Delete app Team Wiki? This cannot be undone."`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /admin/apps missing %q", want)
		}
	}
	assertSplitMenuCSP(t, "/admin/apps", body)
}
