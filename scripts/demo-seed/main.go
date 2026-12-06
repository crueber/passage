// Command demo-seed builds the sanitized SQLite database behind the README
// demo and the website gallery.
//
// It is demo tooling, not part of Passage. It creates fictional accounts and
// an app inventory under *.example.com, with RFC 5737 documentation addresses
// in the recorded authentication history. It never contains real hostnames,
// private addresses, personal names, or a description of a real lab.
//
// The database is disposable: -force deletes the target file and its sibling
// encryption key before seeding. Never point it at a production database.
//
// Usage:
//
//	go run ./scripts/demo-seed -db /tmp/passage-demo.db -base-url http://127.0.0.1:8099 -force
//
// Then start Passage against it:
//
//	PASSAGE_DATABASE_PATH=/tmp/passage-demo.db \
//	PASSAGE_SERVER_BASE_URL=http://127.0.0.1:8099 \
//	PASSAGE_SERVER_PORT=8099 \
//	PASSAGE_SESSION_COOKIE_SECURE=false \
//	go run ./cmd/passage
//
// The seeded sign-in is alex / DemoPassage!2026 (override with -password).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/crueber/passage/internal/admin"
	"github.com/crueber/passage/internal/adminapi"
	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
	"github.com/crueber/passage/internal/db"
	"github.com/crueber/passage/internal/idp"
	"github.com/crueber/passage/internal/mfa"
	"github.com/crueber/passage/internal/oauth"
	"github.com/crueber/passage/internal/settings"
	"github.com/crueber/passage/internal/user"
)

const (
	demoUsername = "alex"
	oauthSecret  = "demo-oauth-client-secret"
)

func main() {
	dbPath := flag.String("db", "passage.db", "path of the SQLite database to create")
	baseURL := flag.String("base-url", "http://127.0.0.1:8080", "public base URL baked into the demo instance")
	password := flag.String("password", "DemoPassage!2026", "password for every seeded account")
	force := flag.Bool("force", false, "delete an existing database and its .key file before seeding")
	flag.Parse()

	if err := run(*dbPath, *baseURL, *password, *force); err != nil {
		fmt.Fprintln(os.Stderr, "demo-seed:", err)
		os.Exit(1)
	}
}

func run(dbPath, baseURL, password string, force bool) error {
	if password == "" {
		return fmt.Errorf("-password must not be empty")
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return fmt.Errorf("resolve database path: %w", err)
	}
	keyPath := absPath + ".key"

	if !force {
		if _, err := os.Stat(absPath); err == nil {
			return fmt.Errorf("database %s already exists; pass -force to replace it", absPath)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect %s: %w", absPath, err)
		}
		if _, err := os.Stat(keyPath); err == nil {
			return fmt.Errorf("encryption key %s already exists; pass -force to replace it", keyPath)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect %s: %w", keyPath, err)
		}
	}

	if force {
		for _, suffix := range []string{"", "-wal", "-shm", ".key"} {
			if err := os.Remove(absPath + suffix); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove stale %s: %w", absPath+suffix, err)
			}
		}
	}
	if dir := filepath.Dir(absPath); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create database directory: %w", err)
		}
	}

	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	database, err := db.Open(ctx, absPath, logger)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer database.Close()

	userStore := user.NewStore(database)
	appStore := app.NewStore(database)
	authStore := authlog.NewStore(database)
	settingsStore := admin.NewSQLiteSettingsStore(database)

	// ─── Users ──────────────────────────────────────────────────────────────
	type seedUser struct {
		username, email, name string
		admin                 bool
		theme, appView        string
	}
	seeds := []seedUser{
		{demoUsername, "alex@example.com", "Alex Rivera", true, "cool-slate", "iconized"},
		{"loom", "loom@example.com", "Loom Service", false, "", ""},
		{"scriobh", "scriobh@example.com", "Scríobh", false, "", ""},
		{"guest", "guest@example.com", "Guest", false, "", ""},
	}
	users := make(map[string]*user.User, len(seeds))
	for _, s := range seeds {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
		if err != nil {
			return fmt.Errorf("hash password for %s: %w", s.username, err)
		}
		u := &user.User{
			Username:      s.username,
			Email:         s.email,
			Name:          s.name,
			PasswordHash:  string(hash),
			IsAdmin:       s.admin,
			IsActive:      true,
			Roles:         "[]",
			EmailVerified: true,
			Theme:         s.theme,
			AppView:       s.appView,
		}
		if err := userStore.Create(ctx, u); err != nil {
			return fmt.Errorf("create user %s: %w", s.username, err)
		}
		users[s.username] = u
		fmt.Printf("user %-8s %s\n", s.username, u.ID)
	}

	// ─── Apps ───────────────────────────────────────────────────────────────
	type seedApp struct {
		slug, name, host, description string
	}
	appSeeds := []seedApp{
		{"nextcloud", "Nextcloud", "cloud.example.com", "File sync and sharing"},
		{"immich", "Immich", "photos.example.com", "Photo and video library"},
		{"jellyfin", "Jellyfin", "media.example.com", "Media server"},
		{"navidrome", "Navidrome", "music.example.com", "Music streaming"},
		{"home-assistant", "Home Assistant", "home.example.com", "Home automation"},
		{"paperless", "Paperless", "docs.example.com", "Document archive"},
		{"grafana", "Grafana", "grafana.example.com", "Dashboards and metrics"},
		{"uptime-kuma", "Uptime Kuma", "status.example.com", "Service uptime monitoring"},
		{"mealie", "Mealie", "recipes.example.com", "Recipes and meal planning"},
		{"actual-budget", "Actual Budget", "budget.example.com", "Personal budgeting"},
		{"linkding", "Linkding", "links.example.com", "Bookmark manager"},
		{"portainer", "Portainer", "docker.example.com", "Container management"},
		{"grist", "Grist", "sheets.example.com", "Spreadsheet database"},
		{"forgejo", "Forgejo", "git.example.com", "Git hosting"},
		{"audiobookshelf", "Audiobookshelf", "books.example.com", "Audiobook and podcast library"},
		{"loom", "Loom", "loom.example.com", "Team workspace"},
		{"weave", "Weave", "weave.example.com", "Kanban board for projects"},
		{"scriobh", "Scríobh", "write.example.com", "Self-hosted writing app"},
	}
	apps := make(map[string]*app.App, len(appSeeds))
	for _, s := range appSeeds {
		a := &app.App{
			Slug:        s.slug,
			Name:        s.name,
			Description: s.description,
			HostPattern: s.host,
			DefaultURL:  "https://" + s.host,
			IsActive:    true,
		}
		if err := appStore.Create(ctx, a); err != nil {
			return fmt.Errorf("create app %s: %w", s.slug, err)
		}
		apps[s.slug] = a
		fmt.Printf("app  %-15s %s\n", s.slug, a.ID)
	}

	// OAuth clients on three apps.
	secretHash, err := bcrypt.GenerateFromPassword([]byte(oauthSecret), 10)
	if err != nil {
		return fmt.Errorf("hash oauth secret: %w", err)
	}
	oauthApps := map[string]struct {
		clientID string
		redirect []string
	}{
		"grafana":   {"grafana", []string{"https://grafana.example.com/login/generic_oauth"}},
		"forgejo":   {"forgejo", []string{"https://git.example.com/user/oauth2/passage/callback"}},
		"nextcloud": {"nextcloud", []string{"https://cloud.example.com/apps/user_oidc/callback"}},
	}
	for slug, oc := range oauthApps {
		a := apps[slug]
		a.ClientID = oc.clientID
		a.ClientSecretHash = string(secretHash)
		a.RedirectURIs = oc.redirect
		a.OAuthEnabled = true
		if err := appStore.Update(ctx, a); err != nil {
			return fmt.Errorf("enable oauth on %s: %w", slug, err)
		}
	}

	// Grafana access policy: demonstrates every rule kind.
	grafana := apps["grafana"]
	grafana.RequiredGroup = "platform"
	grafana.RequiredRole = "ops"
	grafana.AllowedCIDRs = "198.51.100.0/24, 2001:db8::/32"
	grafana.AllowedHours = "09:00-17:00"
	grafana.AllowedDays = "1-5"
	if err := appStore.Update(ctx, grafana); err != nil {
		return fmt.Errorf("set grafana policy: %w", err)
	}

	// ─── Groups and roles ───────────────────────────────────────────────────
	platform := &app.Group{AppID: grafana.ID, Name: "platform", Description: "Platform team"}
	if err := appStore.CreateGroup(ctx, platform); err != nil {
		return fmt.Errorf("create platform group: %w", err)
	}
	ops := &app.Role{AppID: grafana.ID, Name: "ops", Description: "Operations"}
	if err := appStore.CreateRole(ctx, ops); err != nil {
		return fmt.Errorf("create ops role: %w", err)
	}
	family := &app.Group{AppID: apps["jellyfin"].ID, Name: "family", Description: "Household members"}
	if err := appStore.CreateGroup(ctx, family); err != nil {
		return fmt.Errorf("create family group: %w", err)
	}

	alex := users[demoUsername]
	if err := appStore.AssignUserGroup(ctx, alex.ID, grafana.ID, platform.ID); err != nil {
		return fmt.Errorf("assign alex to platform: %w", err)
	}
	if err := appStore.AssignUserRole(ctx, alex.ID, grafana.ID, ops.ID); err != nil {
		return fmt.Errorf("assign alex to ops: %w", err)
	}

	// ─── Access grants and favourites ───────────────────────────────────────
	for _, a := range apps {
		if err := appStore.GrantAccess(ctx, alex.ID, a.ID); err != nil {
			return fmt.Errorf("grant alex %s: %w", a.Slug, err)
		}
	}
	for _, slug := range []string{"grafana", "linkding"} {
		if err := appStore.GrantAccess(ctx, users["loom"].ID, apps[slug].ID); err != nil {
			return fmt.Errorf("grant loom %s: %w", slug, err)
		}
	}
	if err := appStore.GrantAccess(ctx, users["scriobh"].ID, apps["scriobh"].ID); err != nil {
		return fmt.Errorf("grant scriobh app: %w", err)
	}
	for _, slug := range []string{"loom", "weave", "scriobh"} {
		if _, _, err := appStore.ToggleFavorite(ctx, alex.ID, apps[slug].ID); err != nil {
			return fmt.Errorf("favorite %s: %w", slug, err)
		}
	}

	// ─── Authentication history (16 events over ~8 hours) ──────────────────
	const safariUA = "Mozilla/5.0 (Macintosh) Safari/605.1"
	now := time.Now().UTC()
	type seedEvent struct {
		event, outcome, username, ip, ua, detail string
		minutesAgo                               int
	}
	events := []seedEvent{
		{authlog.EventLoginSuccess, authlog.OutcomeSuccess, "alex", "198.51.100.24", safariUA, "", 3},
		{authlog.EventPasskeyLogin, authlog.OutcomeSuccess, "alex", "198.51.100.24", safariUA, "", 22},
		{authlog.EventIDPLogin, authlog.OutcomeSuccess, "alex", "198.51.100.24", safariUA, "authentik", 41},
		{authlog.EventAccessDenied, authlog.OutcomeFailure, "guest", "198.51.100.77", "curl/8.5.0", "app=grafana reason=group", 58},
		{authlog.EventLoginSuccess, authlog.OutcomeSuccess, "loom", "203.0.113.42", "Mozilla/5.0 (Windows NT 10.0)", "", 96},
		{authlog.EventMFAChallenge, authlog.OutcomeSuccess, "alex", "198.51.100.24", safariUA, "totp", 113},
		{authlog.EventOAuthToken, authlog.OutcomeSuccess, "loom", "203.0.113.42", "loom/1.4", "authorization_code", 131},
		{authlog.EventPasswordChanged, authlog.OutcomeSuccess, "alex", "198.51.100.24", safariUA, "", 158},
		{authlog.EventRegisterSuccess, authlog.OutcomeSuccess, "scriobh", "198.51.100.31", "Mozilla/5.0 (X11; Linux x86_64)", "invitation", 187},
		{authlog.EventLoginFailure, authlog.OutcomeFailure, "admin", "203.0.113.8", "curl/8.5.0", "invalid password", 214},
		// Page 2.
		{authlog.EventOAuthAuthorize, authlog.OutcomeSuccess, "loom", "203.0.113.42", "loom/1.4", "app=loom scope=openid profile email", 252},
		{authlog.EventOAuthTokenFailed, authlog.OutcomeFailure, "loom", "203.0.113.42", "loom/1.4", "invalid_client", 276},
		{authlog.EventLogout, authlog.OutcomeSuccess, "alex", "198.51.100.24", safariUA, "", 301},
		{authlog.EventPasskeyLogin, authlog.OutcomeSuccess, "scriobh", "198.51.100.31", safariUA, "", 337},
		{authlog.EventLoginSuccess, authlog.OutcomeSuccess, "scriobh", "198.51.100.31", safariUA, "", 389},
		{authlog.EventMagicLinkLogin, authlog.OutcomeSuccess, "guest", "203.0.113.55", safariUA, "", 462},
	}
	for _, e := range events {
		ev := &authlog.Event{
			Event:     e.event,
			Outcome:   e.outcome,
			Username:  e.username,
			IP:        e.ip,
			UserAgent: e.ua,
			Detail:    e.detail,
			CreatedAt: now.Add(-time.Duration(e.minutesAgo) * time.Minute),
		}
		if u := users[e.username]; u != nil {
			ev.UserID = u.ID
		}
		if err := authStore.Append(ctx, ev); err != nil {
			return fmt.Errorf("append auth event %s: %w", e.event, err)
		}
	}

	// ─── Admin audit log ────────────────────────────────────────────────────
	auditStore := admin.NewSQLiteAuditStore(database)
	type seedAudit struct {
		action, targetType, targetID, targetName, detail string
		hoursAgo                                         int
	}
	audits := []seedAudit{
		{admin.AuditActionAppCreate, "app", apps["nextcloud"].ID, "Nextcloud", "host cloud.example.com", 52},
		{admin.AuditActionAppCreate, "app", apps["grafana"].ID, "Grafana", "host grafana.example.com", 49},
		{admin.AuditActionAppGroupCreate, "app_group", platform.ID, "platform", "app=grafana", 44},
		{admin.AuditActionAppRoleCreate, "app_role", ops.ID, "ops", "app=grafana", 43},
		{admin.AuditActionOAuthKeyRotate, "signing_key", "", "", "previous key retained active", 27},
		{admin.AuditActionAppGrantAccess, "user", users["loom"].ID, "Loom Service", "app=grafana", 20},
	}
	for _, a := range audits {
		ev := &admin.AuditEvent{
			ActorID:    alex.ID,
			ActorName:  alex.Username,
			Action:     a.action,
			TargetType: a.targetType,
			TargetID:   a.targetID,
			TargetName: a.targetName,
			Detail:     a.detail,
			IPAddress:  "198.51.100.24",
		}
		if err := auditStore.Create(ctx, ev); err != nil {
			return fmt.Errorf("create audit event %s: %w", a.action, err)
		}
		// Create intentionally omits created_at so the database default applies;
		// backdate it for a realistic log spread.
		if _, err := database.ExecContext(ctx,
			`UPDATE audit_log SET created_at = ? WHERE id = ?`,
			now.Add(-time.Duration(a.hoursAgo)*time.Hour).Format("2006-01-02 15:04:05"), ev.ID,
		); err != nil {
			return fmt.Errorf("backdate audit event %s: %w", a.action, err)
		}
	}

	// ─── OIDC signing keys: current + active + retired ─────────────────────
	oauthSvc, err := oauth.NewService(ctx, oauth.NewStore(database), nil, nil, baseURL, logger)
	if err != nil {
		return fmt.Errorf("oauth service: %w", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := oauthSvc.RotateSigningKey(ctx); err != nil {
			return fmt.Errorf("rotate signing key %d: %w", i+1, err)
		}
	}
	keys, err := oauthSvc.ListSigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("list signing keys: %w", err)
	}
	if len(keys) < 3 {
		return fmt.Errorf("expected 3 signing keys, got %d", len(keys))
	}
	if err := oauthSvc.RetireSigningKey(ctx, keys[len(keys)-1].KID); err != nil {
		return fmt.Errorf("retire oldest signing key: %w", err)
	}
	// Spread the key history over time so the page reads like a real rotation
	// history instead of three keys created in the same second.
	for i, age := range []time.Duration{45 * time.Minute, 8 * 24 * time.Hour, 30 * 24 * time.Hour} {
		if i >= len(keys) {
			break
		}
		if _, err := database.ExecContext(ctx,
			`UPDATE oauth_signing_keys SET created_at = ? WHERE kid = ?`,
			now.Add(-age), keys[i].KID,
		); err != nil {
			return fmt.Errorf("backdate signing key %d: %w", i, err)
		}
	}

	// ─── API tokens: one live, one revoked ──────────────────────────────────
	apiSvc := adminapi.NewService(adminapi.NewStore(database), logger)
	if _, _, err := apiSvc.Create(ctx, "Home Assistant"); err != nil {
		return fmt.Errorf("create api token: %w", err)
	}
	_, revoked, err := apiSvc.Create(ctx, "backup exporter")
	if err != nil {
		return fmt.Errorf("create second api token: %w", err)
	}
	if _, err := apiSvc.Revoke(ctx, revoked.ID); err != nil {
		return fmt.Errorf("revoke second api token: %w", err)
	}

	// ─── Upstream identity providers ────────────────────────────────────────
	key, err := mfa.ResolveKey("", absPath)
	if err != nil {
		return fmt.Errorf("resolve encryption key: %w", err)
	}
	cipher, err := mfa.NewCipher(key)
	if err != nil {
		return fmt.Errorf("build cipher: %w", err)
	}
	providerStore := idp.NewProviderStore(database, cipher)
	providers := []*idp.Provider{
		{
			Name:         "authentik",
			Label:        "Authentik",
			Issuer:       "https://auth.example.com/application/o/passage/",
			ClientID:     "passage",
			ClientSecret: "demo-secret",
			Scopes:       []string{"openid", "profile", "email"},
			AutoCreate:   true,
		},
		{
			Name:         "keycloak",
			Label:        "Keycloak",
			Issuer:       "https://keycloak.example.com/realms/home",
			ClientID:     "passage",
			ClientSecret: "demo-secret",
			Scopes:       []string{"openid", "profile", "email"},
			AutoCreate:   false,
		},
	}
	for _, p := range providers {
		if err := providerStore.Create(ctx, p); err != nil {
			return fmt.Errorf("create provider %s: %w", p.Name, err)
		}
	}

	// ─── Settings ───────────────────────────────────────────────────────────
	overrides := map[string]string{
		settings.MagicLinkEnabled:     "true",
		settings.Theme:                "cool-slate",
		settings.AllowRegistration:    "true",
		settings.Tagline:              "Self-hosted authentication for your home lab",
		settings.SessionDurationHours: "24",
	}
	for k, v := range overrides {
		if err := settingsStore.Set(ctx, k, v); err != nil {
			return fmt.Errorf("set %s: %w", k, err)
		}
	}

	fmt.Println()
	fmt.Printf("seeded %d apps and %d users at %s\n", len(apps), len(users), absPath)
	fmt.Printf("login: %s / %s\n", demoUsername, password)
	fmt.Printf("grafana app id: %s (policy: /admin/apps/%s/policies)\n", grafana.ID, grafana.ID)
	return nil
}
