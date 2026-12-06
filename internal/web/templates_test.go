package web_test

import (
	"bytes"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/theme"
	"github.com/crueber/passage/internal/web"
)

// themeFunc stands in for the "theme" template function that cmd/passage wires
// to the server default and the page's account override.
func themeFunc(any) string { return theme.Default() }

// TestTemplates_ThemeWiring guards the two things every full page must carry:
// the data-theme hook on <html> and the theme stylesheet in <head>. Adding a new
// page without them fails here rather than shipping an unthemed page. Themes are
// rendered server-side, so no client script is required.
func TestTemplates_ThemeWiring(t *testing.T) {
	t.Parallel()

	var pages int
	err := filepath.Walk("templates", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".html") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		body := string(src)
		if !strings.Contains(body, "<html") {
			return nil // partial — no document element
		}
		pages++

		checks := []struct {
			name   string
			needle string
		}{
			{"data-theme hook", `<html lang="en" data-theme="{{theme .}}">`},
			{"themes stylesheet", `<link rel="stylesheet" href="/static/themes.css">`},
			{"svg favicon", `<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">`},
			{"ico favicon", `<link rel="icon" href="/favicon.ico" sizes="32x32">`},
		}
		for _, c := range checks {
			if !strings.Contains(body, c.needle) {
				t.Errorf("%s: missing %s (%q)", path, c.name, c.needle)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk templates: %v", err)
	}
	if pages == 0 {
		t.Fatal("no full-page templates found")
	}
}

// TestRender_ThemeAttributes executes the login and admin settings pages with
// the same FuncMap production uses, proving the theme func and the picker data
// are wired end to end (template errors only surface at execution time).
func TestRender_ThemeAttributes(t *testing.T) {
	t.Parallel()

	tmpl, err := web.Parse(web.TemplateFS, template.FuncMap{
		"csrfField": func(_ string) template.HTML { return "" },
		"theme":     themeFunc,
	})
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	login := struct {
		Flash             any
		CSRFToken         string
		Username          string
		RedirectTo        string
		AllowPassword     bool
		AllowPasskey      bool
		AllowMagicLink    bool
		AllowProviders    []struct{ Name, Label string }
		AllowRegistration bool
		Tagline           string
		Wordmark          string
	}{
		AllowPassword: true,
		Tagline:       "Self-hosted authentication for your home lab",
		Wordmark:      "passage",
	}

	type testOption struct{ Value, Label string }
	type testField struct {
		Kind, Key, Key2, Label, Label2, Help, Value, Value2 string
		Min, Max, MaxLen                                    int
		Placeholder                                         string
		Options                                             []testOption
	}
	type testSection struct {
		ID, Title, Sub string
		Fields         []testField
	}
	settings := struct {
		ActiveNav string
		UserName  string
		Flash     any
		CSRFToken string
		Tabs      []struct {
			ID, Title string
			Active    bool
		}
		Active testSection
	}{
		UserName: "Admin User",
		Tabs: []struct {
			ID, Title string
			Active    bool
		}{{ID: "general", Title: "General", Active: true}},
		Active: testSection{
			ID: "general", Title: "General", Sub: "Registration and sessions.",
			Fields: []testField{
				{Kind: "bool", Key: "allow_registration", Label: "Allow public registration", Value: "true"},
				{Kind: "number", Key: "session_duration_hours", Label: "Session duration (hours)", Value: "24", Min: 1, Max: 8760},
				{Kind: "number_pair", Key: "rate_limit_login_requests", Key2: "rate_limit_login_window_minutes", Label: "Sign-in", Label2: "Window (minutes)", Value: "10", Value2: "15", Max: 100000},
				{Kind: "select", Key: "ui_theme", Label: "Server default theme", Value: "cool-slate", Options: []testOption{{Value: "cool-slate", Label: "Cool Slate"}}},
				{Kind: "radio", Key: "login_header_style", Label: "Header style", Value: "for", Options: []testOption{{Value: "for", Label: "Keep the name first"}, {Value: "plain", Label: "Drop it"}}},
				{Kind: "password", Key: "metrics_token", Label: "Metrics bearer token", MaxLen: 200},
			},
		},
	}

	mfa := struct {
		Flash            any
		CSRFToken        string
		Username         string
		PasskeyAvailable bool
		Tagline          string
		Wordmark         string
	}{
		Tagline:  "Self-hosted authentication for your home lab",
		Wordmark: "passage for the Rueber lab",
	}

	tests := []struct {
		template string
		data     any
		needles  []string
	}{
		{
			template: "login.html",
			data:     login,
			needles: []string{
				`data-theme="` + theme.Default() + `"`,
				`/static/themes.css`,
			},
		},
		{
			template: "login_mfa.html",
			data:     mfa,
			needles: []string{
				`data-theme="` + theme.Default() + `"`,
				`/static/themes.css`,
				`<span class="break-words">passage for the Rueber lab</span>`,
				`Self-hosted authentication for your home lab`,
			},
		},
		{
			template: "admin-settings",
			data:     settings,
			needles: []string{
				`data-theme="` + theme.Default() + `"`,
				`/static/themes.css`,
				`<title>General — Passage Admin</title>`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.template, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tmpl.ExecuteTemplate(&buf, tt.template, tt.data); err != nil {
				t.Fatalf("execute %s: %v", tt.template, err)
			}
			out := buf.String()
			for _, want := range tt.needles {
				if !strings.Contains(out, want) {
					t.Errorf("%s output missing %q", tt.template, want)
				}
			}
		})
	}
}

func TestRender_ImpersonationBanner(t *testing.T) {
	t.Parallel()

	tmpl, err := web.Parse(web.TemplateFS, template.FuncMap{
		"csrfField": func(token string) template.HTML {
			return template.HTML(`<input type="hidden" name="_csrf" value="` + template.HTMLEscapeString(token) + `">`)
		},
		"theme": themeFunc,
	})
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	type testUser struct {
		Username      string
		Name          string
		Email         string
		EmailVerified bool
		IsAdmin       bool
		AppView       string
	}

	baseUser := &testUser{
		Username:      "alice",
		Name:          "Alice Example",
		Email:         "alice@example.com",
		EmailVerified: true,
	}

	activeImp := web.ImpersonationInfo{
		Active:         true,
		TargetUsername: "alice",
		TargetName:     "Alice Example",
		ActorUsername:  "admin",
		ExpiresAt:      time.Now().Add(30 * time.Minute),
	}

	pages := []struct {
		name string
		data func(imp web.ImpersonationInfo) any
	}{
		{
			name: "topnav-apps",
			data: func(imp web.ImpersonationInfo) any {
				return struct {
					User          *testUser
					CSRFToken     string
					Impersonation web.ImpersonationInfo
				}{User: baseUser, CSRFToken: "tok", Impersonation: imp}
			},
		},
		{
			name: "profile.html",
			data: func(imp web.ImpersonationInfo) any {
				return struct {
					web.Themed
					User          *testUser
					Themes        []theme.Theme
					Flash         any
					CSRFToken     string
					Impersonation web.ImpersonationInfo
				}{Themed: web.NewThemed(""), User: baseUser, Themes: theme.All, CSRFToken: "tok", Impersonation: imp}
			},
		},
		{
			name: "passkeys.html",
			data: func(imp web.ImpersonationInfo) any {
				return struct {
					web.Themed
					User              *testUser
					Credentials       []any
					Flash             any
					CSRFToken         string
					Impersonation     web.ImpersonationInfo
					ActiveTab         string
					PasswordEnabled   bool
					HasPassword       bool
					MFAEnabled        bool
					MFAEnabledAt      time.Time
					MFARemainingCodes int
				}{Themed: web.NewThemed(""), User: baseUser, CSRFToken: "tok", Impersonation: imp, ActiveTab: "passkeys"}
			},
		},
		{
			name: "sessions.html",
			data: func(imp web.ImpersonationInfo) any {
				return struct {
					web.Themed
					User          *testUser
					Sessions      []any
					Flash         any
					CSRFToken     string
					Impersonation web.ImpersonationInfo
				}{Themed: web.NewThemed(""), User: baseUser, CSRFToken: "tok", Impersonation: imp}
			},
		},
		{
			name: "mfa_setup.html",
			data: func(imp web.ImpersonationInfo) any {
				return struct {
					web.Themed
					User          *testUser
					Flash         any
					CSRFToken     string
					Impersonation web.ImpersonationInfo
					Display       string
					URI           string
					Required      bool
				}{Themed: web.NewThemed(""), User: baseUser, CSRFToken: "tok", Impersonation: imp, Display: "ABCD EFGH", URI: "otpauth://totp/test"}
			},
		},
		{
			name: "mfa_recovery_codes.html",
			data: func(imp web.ImpersonationInfo) any {
				return struct {
					web.Themed
					User          *testUser
					Flash         any
					CSRFToken     string
					Impersonation web.ImpersonationInfo
					Codes         []string
					Regenerated   bool
				}{Themed: web.NewThemed(""), User: baseUser, CSRFToken: "tok", Impersonation: imp, Codes: []string{"1111-2222"}}
			},
		},
	}

	for _, p := range pages {
		t.Run(p.name+"/active", func(t *testing.T) {
			var buf bytes.Buffer
			if err := tmpl.ExecuteTemplate(&buf, p.name, p.data(activeImp)); err != nil {
				t.Fatalf("execute %s: %v", p.name, err)
			}
			out := buf.String()
			for _, want := range []string{
				"Viewing as <strong>alice</strong> (impersonated by <strong>admin</strong>)",
				`action="/impersonate/stop"`,
				"Stop impersonating",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("%s active output missing %q", p.name, want)
				}
			}
		})

		t.Run(p.name+"/inactive", func(t *testing.T) {
			var buf bytes.Buffer
			if err := tmpl.ExecuteTemplate(&buf, p.name, p.data(web.ImpersonationInfo{})); err != nil {
				t.Fatalf("execute %s: %v", p.name, err)
			}
			out := buf.String()
			if strings.Contains(out, "/impersonate/stop") {
				t.Errorf("%s inactive output unexpectedly contains impersonation banner", p.name)
			}
		})
	}
}

type testAdminUsersData struct {
	web.Themed
	ActiveNav    string
	UserName     string
	ActingUserID string
	Flash        any
	CSRFToken    string
	Users        []struct {
		ID       string
		Username string
		Email    string
		Name     string
		IsAdmin  bool
		IsActive bool
	}
	Pager struct {
		Total      int
		Page       int
		TotalPages int
		PrevURL    string
		NextURL    string
		Sizes      []struct {
			Size   int
			URL    string
			Active bool
		}
	}
}

func (testAdminUsersData) IsLocked(username string) bool { return username == "alice" }
func (testAdminUsersData) MFAEnabled(userID string) bool { return userID == "u-alice" }

func TestRender_AdminSplitButtonActions(t *testing.T) {
	t.Parallel()

	tmpl, err := web.Parse(web.TemplateFS, template.FuncMap{
		"csrfField": func(token string) template.HTML {
			return template.HTML(`<input type="hidden" name="_csrf" value="` + template.HTMLEscapeString(token) + `">`)
		},
		"theme": themeFunc,
	})
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	usersData := testAdminUsersData{
		Themed:       web.NewThemed(""),
		ActiveNav:    "users",
		UserName:     "Admin",
		ActingUserID: "u-admin",
		CSRFToken:    "tok",
		Users: []struct {
			ID       string
			Username string
			Email    string
			Name     string
			IsAdmin  bool
			IsActive bool
		}{
			{ID: "u-alice", Username: "alice", Email: "alice@example.com", Name: "Alice", IsAdmin: false, IsActive: true},
		},
	}

	appsData := struct {
		web.Themed
		ActiveNav string
		UserName  string
		Flash     any
		CSRFToken string
		Apps      []struct {
			ID          string
			Name        string
			Slug        string
			HostPattern string
			DefaultURL  string
			IsActive    bool
		}
		Pager struct {
			Total      int
			Page       int
			TotalPages int
			PrevURL    string
			NextURL    string
			Sizes      []struct {
				Size   int
				URL    string
				Active bool
			}
		}
	}{
		Themed:    web.NewThemed(""),
		ActiveNav: "apps",
		UserName:  "Admin",
		CSRFToken: "tok",
		Apps: []struct {
			ID          string
			Name        string
			Slug        string
			HostPattern string
			DefaultURL  string
			IsActive    bool
		}{
			{ID: "a-1", Name: "Nextcloud", Slug: "nextcloud", HostPattern: "cloud.example.com", DefaultURL: "https://cloud.example.com", IsActive: true},
		},
	}

	scriptRe := regexp.MustCompile(`(?i)<script\b[^>]*>`)
	inlineEventRe := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	inlineStyleRe := regexp.MustCompile(`(?i)\sstyle\s*=`)

	checkCSP := func(t *testing.T, name, out string) {
		t.Helper()
		for _, tag := range scriptRe.FindAllString(out, -1) {
			if !strings.Contains(strings.ToLower(tag), "src=") {
				t.Errorf("%s: inline script tag violates CSP: %s", name, tag)
			}
		}
		if match := inlineEventRe.FindString(out); match != "" {
			t.Errorf("%s: inline event handler violates CSP: %q", name, match)
		}
		if match := inlineStyleRe.FindString(out); match != "" {
			t.Errorf("%s: inline style attribute violates CSP: %q", name, match)
		}
	}

	t.Run("admin-users", func(t *testing.T) {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, "admin-users", usersData); err != nil {
			t.Fatalf("execute admin-users: %v", err)
		}
		out := buf.String()
		for _, want := range []string{
			`<script src="/static/app.js" defer></script>`,
			`<th scope="col" class="text-right sm:w-px sm:whitespace-nowrap">Actions</th>`,
			`<td class="sm:w-px sm:whitespace-nowrap" data-label="">`,
			`<div class="split-btn" data-split-menu>`,
			`<a class="btn btn-outline btn-sm split-btn-main" href="/admin/users/u-alice/apps">`,
			`data-split-toggle`,
			`aria-haspopup="menu"`,
			`aria-expanded="false"`,
			`aria-label="More actions for alice"`,
			`<div class="action-menu" role="menu" data-split-panel hidden>`,
			`action="/admin/users/u-alice/unlock"`,
			`action="/admin/users/u-alice/reset-password"`,
			`action="/admin/users/u-alice/reset-mfa"`,
			`action="/admin/users/u-alice/impersonate"`,
			`<div class="action-menu-sep" role="separator"></div>`,
			`action="/admin/users/u-alice/delete"`,
			`class="action-menu-item action-menu-item-danger"`,
			`data-confirm="Delete user alice? This cannot be undone."`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("admin-users missing %q", want)
			}
		}
		checkCSP(t, "admin-users", out)
	})

	t.Run("admin-apps", func(t *testing.T) {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, "admin-apps", appsData); err != nil {
			t.Fatalf("execute admin-apps: %v", err)
		}
		out := buf.String()
		for _, want := range []string{
			`<script src="/static/app.js" defer></script>`,
			`<th scope="col" class="text-right sm:w-px sm:whitespace-nowrap">Actions</th>`,
			`<td class="sm:w-px sm:whitespace-nowrap" data-label="">`,
			`<div class="split-btn" data-split-menu>`,
			`<a class="btn btn-outline btn-sm split-btn-main" href="/admin/apps/a-1/access">`,
			`data-split-toggle`,
			`aria-haspopup="menu"`,
			`aria-expanded="false"`,
			`aria-label="More actions for Nextcloud"`,
			`<div class="action-menu" role="menu" data-split-panel hidden>`,
			`action="/admin/apps/a-1/delete"`,
			`class="action-menu-item action-menu-item-danger"`,
			`data-confirm="Delete app Nextcloud? This cannot be undone."`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("admin-apps missing %q", want)
			}
		}
		checkCSP(t, "admin-apps", out)
	})
}
