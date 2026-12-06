package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/crueber/passage/internal/admin"
	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
	"github.com/crueber/passage/internal/oauth"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/user"
	"github.com/crueber/passage/internal/webhook"
)

type webhookServiceAdapter struct {
	*webhook.SQLiteStore
	*webhook.Dispatcher
}

type bclRequest struct {
	LogoutToken string
}

func withLifecycleServices(t *testing.T, f *fixture) (*webhook.SQLiteStore, *webhook.Dispatcher, *oauth.SQLiteStore) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	whStore := webhook.NewStore(f.db, nil)
	whDisp := webhook.NewDispatcher(whStore, logger)
	f.handler.SetOAuthLifecycle(f.oauthSvc)
	f.handler.SetLifecycleWebhooks(webhookServiceAdapter{
		SQLiteStore: whStore,
		Dispatcher:  whDisp,
	})
	f.sessionSvc.SetRevokeHooks(f.oauthSvc.NotifyBackchannelLogoutSession, func(ctx context.Context, userID string) {
		userApps, err := f.appSvc.ListAppsForUser(ctx, userID)
		if err != nil {
			userApps = nil
		}
		f.oauthSvc.NotifyBackchannelLogoutUser(ctx, userID, userApps)
	})
	return whStore, whDisp, oauth.NewStore(f.db)
}

func createRegularUser(t *testing.T, f *fixture, username, email string) *user.User {
	t.Helper()
	if _, err := f.userSvc.Register(context.Background(), username, email, "password123"); err != nil {
		t.Fatalf("register user %q: %v", username, err)
	}
	u, err := f.userStore.GetByUsername(context.Background(), username)
	if err != nil {
		t.Fatalf("get user %q: %v", username, err)
	}
	return u
}

func TestAuditStore_SinceFilter_AndNewActions(t *testing.T) {
	t.Parallel()

	wantActions := []string{
		admin.AuditActionUserImpersonateStart,
		admin.AuditActionUserImpersonateStop,
		admin.AuditActionWebhookCreate,
		admin.AuditActionWebhookUpdate,
		admin.AuditActionWebhookDelete,
	}
	actions := admin.AuditActions()
	for _, want := range wantActions {
		if !slices.Contains(actions, want) {
			t.Errorf("AuditActions() missing %q", want)
		}
	}

	f := newFixture(t)
	ctx := context.Background()
	adminUser := createAdminUser(t, f, "auditadmin", "auditadmin@example.com")
	store := admin.NewSQLiteAuditStore(f.db)

	oldEvt := &admin.AuditEvent{
		ActorID:    adminUser.ID,
		ActorName:  adminUser.Username,
		Action:     admin.AuditActionWebhookCreate,
		TargetType: "webhook",
		TargetID:   "w1",
		IPAddress:  "127.0.0.1",
	}
	recentEvt := &admin.AuditEvent{
		ActorID:    adminUser.ID,
		ActorName:  adminUser.Username,
		Action:     admin.AuditActionWebhookCreate,
		TargetType: "webhook",
		TargetID:   "w2",
		IPAddress:  "127.0.0.1",
	}
	if err := store.Create(ctx, oldEvt); err != nil {
		t.Fatalf("create old event: %v", err)
	}
	if err := store.Create(ctx, recentEvt); err != nil {
		t.Fatalf("create recent event: %v", err)
	}

	if _, err := f.db.ExecContext(ctx, `UPDATE audit_log SET created_at = '2020-01-01 00:00:00' WHERE id = ?`, oldEvt.ID); err != nil {
		t.Fatalf("backdate old event: %v", err)
	}

	since := time.Now().UTC().Add(-1 * time.Hour)
	filter := admin.AuditFilter{
		Action: admin.AuditActionWebhookCreate,
		Since:  since,
	}
	got, err := store.List(ctx, filter)
	if err != nil {
		t.Fatalf("List with Since: %v", err)
	}
	if len(got) != 1 || got[0].ID != recentEvt.ID {
		t.Fatalf("List with Since = %+v, want only %q", got, recentEvt.ID)
	}
	count, err := store.Count(ctx, filter)
	if err != nil {
		t.Fatalf("Count with Since: %v", err)
	}
	if count != 1 {
		t.Errorf("Count with Since = %d, want 1", count)
	}
}

func TestImpersonation_StartStop_AndMiddlewareRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t)
	adminUser := createAdminUser(t, f, "admin1", "admin1@example.com")
	otherAdmin := createAdminUser(t, f, "admin2", "admin2@example.com")
	target := createRegularUser(t, f, "alice", "alice@example.com")
	inactive := createRegularUser(t, f, "bob", "bob@example.com")
	inactive.IsActive = false
	if err := f.userStore.Update(ctx, inactive); err != nil {
		t.Fatalf("deactivate bob: %v", err)
	}

	adminToken := createSession(t, f, adminUser.ID)
	router := chi.NewRouter()
	router.Route("/admin", func(r chi.Router) {
		r.Use(admin.RequireAdmin(f.sessionSvc, f.cfg))
		f.handler.Routes(r)
	})
	router.With(session.RequireSession(f.sessionSvc, f.cfg)).Post("/impersonate/stop", f.handler.PostStopImpersonation)

	// Users list shows "Become user" only for active non-admin user (alice).
	usersBody := adminRequest(t, router, http.MethodGet, "/admin/users", adminToken, f.cfg.Session.CookieName, nil, "").Body.String()
	if !strings.Contains(usersBody, "/admin/users/"+target.ID+"/impersonate") {
		t.Error("users list missing impersonate action for active non-admin")
	}
	for _, hiddenID := range []string{adminUser.ID, otherAdmin.ID, inactive.ID} {
		if strings.Contains(usersBody, "/admin/users/"+hiddenID+"/impersonate") {
			t.Errorf("users list unexpectedly rendered impersonate action for %s", hiddenID)
		}
	}

	// Edit page also renders "Become user" for active non-admin and hides for admin.
	aliceEdit := adminRequest(t, router, http.MethodGet, "/admin/users/"+target.ID, adminToken, f.cfg.Session.CookieName, nil, "").Body.String()
	if !strings.Contains(aliceEdit, "/admin/users/"+target.ID+"/impersonate") {
		t.Error("user form missing impersonate action for active non-admin")
	}
	adminEdit := adminRequest(t, router, http.MethodGet, "/admin/users/"+otherAdmin.ID, adminToken, f.cfg.Session.CookieName, nil, "").Body.String()
	if strings.Contains(adminEdit, "/admin/users/"+otherAdmin.ID+"/impersonate") {
		t.Error("user form unexpectedly rendered impersonate action for admin")
	}

	// Self, admin, and inactive targets return mapped flash redirects.
	for _, tc := range []struct {
		id        string
		wantFlash string
	}{
		{adminUser.ID, "flash=impersonate-self"},
		{otherAdmin.ID, "flash=impersonate-admin"},
		{inactive.ID, "flash=impersonate-inactive"},
	} {
		rec := adminRequest(t, router, http.MethodPost, "/admin/users/"+tc.id+"/impersonate", adminToken, f.cfg.Session.CookieName, nil, "")
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("impersonate %s: status = %d, want 303", tc.id, rec.Code)
		}
		if loc := rec.Header().Get("Location"); !strings.Contains(loc, tc.wantFlash) {
			t.Errorf("impersonate %s: Location = %q, want %q", tc.id, loc, tc.wantFlash)
		}
	}

	// Start impersonation of alice.
	rec := adminRequest(t, router, http.MethodPost, "/admin/users/"+target.ID+"/impersonate", adminToken, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("start impersonation: status=%d loc=%q, want 303 -> /", rec.Code, rec.Header().Get("Location"))
	}

	// Verify session validates as alice with ImpersonatedBy = adminUser.
	sess, resolvedUser, err := f.sessionSvc.ValidateSession(ctx, adminToken)
	if err != nil {
		t.Fatalf("ValidateSession during impersonation: %v", err)
	}
	if !sess.IsImpersonating() || resolvedUser.ID != target.ID || sess.ImpersonatedBy == nil || sess.ImpersonatedBy.ID != adminUser.ID {
		t.Fatalf("unexpected validated impersonation state: sess=%+v user=%+v", sess, resolvedUser)
	}

	// Second admin viewing /admin/sessions sees the amber impersonating badge.
	otherToken := createSession(t, f, otherAdmin.ID)
	sessionsBody := adminRequest(t, router, http.MethodGet, "/admin/sessions", otherToken, f.cfg.Session.CookieName, nil, "").Body.String()
	if !strings.Contains(sessionsBody, "badge-amber") || !strings.Contains(sessionsBody, "Impersonating "+target.Username) {
		t.Errorf("sessions list missing amber impersonating badge: %s", sessionsBody)
	}

	// RequireAdmin rejects impersonated session: normal -> 303 /, htmx -> 403 + HX-Redirect: /.
	admRec := adminRequest(t, router, http.MethodGet, "/admin/users", adminToken, f.cfg.Session.CookieName, nil, "")
	if admRec.Code != http.StatusSeeOther || admRec.Header().Get("Location") != "/" {
		t.Errorf("RequireAdmin while impersonating: status=%d loc=%q, want 303 -> /", admRec.Code, admRec.Header().Get("Location"))
	}
	hxReq := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	hxReq.AddCookie(&http.Cookie{Name: f.cfg.Session.CookieName, Value: adminToken})
	hxReq.Header.Set("HX-Request", "true")
	hxRec := httptest.NewRecorder()
	router.ServeHTTP(hxRec, hxReq)
	if hxRec.Code != http.StatusForbidden || hxRec.Header().Get("HX-Redirect") != "/" {
		t.Errorf("RequireAdmin htmx while impersonating: status=%d HX-Redirect=%q, want 403 -> /", hxRec.Code, hxRec.Header().Get("HX-Redirect"))
	}

	// Stop impersonation.
	stopRec := adminRequest(t, router, http.MethodPost, "/impersonate/stop", adminToken, f.cfg.Session.CookieName, nil, "")
	if stopRec.Code != http.StatusSeeOther || stopRec.Header().Get("Location") != "/admin/users/"+target.ID+"?flash=impersonate-stopped" {
		t.Fatalf("stop impersonation: status=%d loc=%q", stopRec.Code, stopRec.Header().Get("Location"))
	}

	// Session is back to adminUser.
	sessAfter, userAfter, err := f.sessionSvc.ValidateSession(ctx, adminToken)
	if err != nil {
		t.Fatalf("ValidateSession after stop: %v", err)
	}
	if sessAfter.IsImpersonating() || userAfter.ID != adminUser.ID {
		t.Fatalf("expected normal admin session after stop, got sess=%+v user=%+v", sessAfter, userAfter)
	}

	// Stop impersonation when not impersonating redirects 303 to /.
	stopAgain := adminRequest(t, router, http.MethodPost, "/impersonate/stop", adminToken, f.cfg.Session.CookieName, nil, "")
	if stopAgain.Code != http.StatusSeeOther || stopAgain.Header().Get("Location") != "/" {
		t.Errorf("stop when not impersonating: status=%d loc=%q, want 303 -> /", stopAgain.Code, stopAgain.Header().Get("Location"))
	}

	// Verify audit and authlog entries for both start and stop.
	var sawStartAudit, sawStopAudit bool
	for _, ae := range f.audit.events {
		if ae.Action == admin.AuditActionUserImpersonateStart && ae.ActorID == adminUser.ID && ae.TargetID == target.ID {
			sawStartAudit = true
		}
		if ae.Action == admin.AuditActionUserImpersonateStop && ae.ActorID == adminUser.ID && ae.TargetID == target.ID {
			sawStopAudit = true
		}
	}
	if !sawStartAudit || !sawStopAudit {
		t.Errorf("audit events missing start (%v) or stop (%v): %+v", sawStartAudit, sawStopAudit, f.audit.events)
	}

	authEvts, err := f.authStore.List(ctx, authlog.Filter{})
	if err != nil {
		t.Fatalf("list auth events: %v", err)
	}
	var sawStartAuth, sawStopAuth bool
	for _, ev := range authEvts {
		if ev.Event == authlog.EventImpersonateStart && ev.UserID == target.ID && ev.Detail == "actor="+adminUser.Username {
			sawStartAuth = true
		}
		if ev.Event == authlog.EventImpersonateStop && ev.UserID == target.ID && ev.Detail == "actor="+adminUser.Username {
			sawStopAuth = true
		}
	}
	if !sawStartAuth || !sawStopAuth {
		t.Errorf("auth events missing start (%v) or stop (%v)", sawStartAuth, sawStopAuth)
	}
}

func TestImpersonation_StopNotifiesBackchannelLogout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t)
	_, _, oauthStore := withLifecycleServices(t, f)

	var mu sync.Mutex
	var bclTokens []string
	bclSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		bclTokens = append(bclTokens, r.FormValue("logout_token"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer bclSrv.Close()

	adminUser := createAdminUser(t, f, "bcladmin", "bcladmin@example.com")
	target := createRegularUser(t, f, "bcltarget", "bcltarget@example.com")
	testApp := &app.App{
		Slug:                             "imp-rp",
		Name:                             "Imp RP",
		HostPattern:                      "imp-rp.example.com",
		IsActive:                         true,
		OAuthEnabled:                     true,
		ClientID:                         "imp-rp",
		ClientSecretHash:                 "hash",
		RedirectURIs:                     []string{"https://imp-rp.example.com/cb"},
		BackchannelLogoutURI:             bclSrv.URL,
		BackchannelLogoutSessionRequired: true,
	}
	if err := f.appSvc.Create(ctx, testApp); err != nil {
		t.Fatalf("create app: %v", err)
	}
	if err := f.appSvc.GrantAccess(ctx, target.ID, testApp.ID); err != nil {
		t.Fatalf("grant access: %v", err)
	}

	adminToken := createSession(t, f, adminUser.ID)
	router := chi.NewRouter()
	router.Route("/admin", func(r chi.Router) {
		r.Use(admin.RequireAdmin(f.sessionSvc, f.cfg))
		f.handler.Routes(r)
	})
	router.With(session.RequireSession(f.sessionSvc, f.cfg)).Post("/impersonate/stop", f.handler.PostStopImpersonation)

	rec := adminRequest(t, router, http.MethodPost, "/admin/users/"+target.ID+"/impersonate", adminToken, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("start impersonation status=%d, want 303", rec.Code)
	}

	sess, _, err := f.sessionSvc.ValidateSession(ctx, adminToken)
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if err := oauthStore.UpsertBackchannelSession(ctx, sess.PublicID, target.ID, testApp.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("UpsertBackchannelSession: %v", err)
	}

	stopRec := adminRequest(t, router, http.MethodPost, "/impersonate/stop", adminToken, f.cfg.Session.CookieName, nil, "")
	if stopRec.Code != http.StatusSeeOther {
		t.Fatalf("stop impersonation status=%d, want 303", stopRec.Code)
	}
	f.oauthSvc.Close()

	mu.Lock()
	gotTokens := len(bclTokens)
	mu.Unlock()
	if gotTokens != 1 {
		t.Fatalf("expected 1 BCL delivery on /impersonate/stop, got %d", gotTokens)
	}
	tracked, err := oauthStore.ListBackchannelSessionsBySession(ctx, sess.PublicID, target.ID)
	if err != nil || len(tracked) != 0 {
		t.Errorf("tracked BCL sessions after /impersonate/stop = %d (%v), want 0", len(tracked), err)
	}
}

func TestAppOAuth_BackchannelLogoutFields(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t)
	adminUser := createAdminUser(t, f, "admin", "admin@example.com")
	token := createSession(t, f, adminUser.ID)
	router := buildAdminRouter(f)

	created := createCoreApp(t, f, router, token, "bcl-app", "BCL App")

	// GET oauth tab renders both inputs.
	body := adminRequest(t, router, http.MethodGet, "/admin/apps/"+created.ID+"/oauth", token, f.cfg.Session.CookieName, nil, "").Body.String()
	for _, want := range []string{`name="backchannel_logout_uri"`, `name="backchannel_logout_session_required"`} {
		if !strings.Contains(body, want) {
			t.Errorf("app oauth tab missing %s", want)
		}
	}

	// Invalid URI is rejected and re-rendered with preserved value.
	bad := url.Values{
		"backchannel_logout_uri":              {"ftp://bad.example.com/logout"},
		"backchannel_logout_session_required": {"on"},
	}
	rec := adminRequest(t, router, http.MethodPost, "/admin/apps/"+created.ID+"/oauth-settings", token, f.cfg.Session.CookieName,
		strings.NewReader(bad.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusOK {
		t.Fatalf("invalid bcl uri: status=%d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "must use http or https") || !strings.Contains(rec.Body.String(), `value="ftp://bad.example.com/logout"`) {
		t.Errorf("invalid bcl uri re-render missing error or preserved value")
	}

	// Valid URI + session required saves cleanly.
	good := url.Values{
		"backchannel_logout_uri":              {"https://bcl.example.com/logout"},
		"backchannel_logout_session_required": {"on"},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/apps/"+created.ID+"/oauth-settings", token, f.cfg.Session.CookieName,
		strings.NewReader(good.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("valid bcl uri: status=%d (%s)", rec.Code, rec.Body.String())
	}

	stored, err := f.appStore.GetByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("get app: %v", err)
	}
	if stored.BackchannelLogoutURI != "https://bcl.example.com/logout" || !stored.BackchannelLogoutSessionRequired {
		t.Errorf("stored bcl fields = (%q, %v)", stored.BackchannelLogoutURI, stored.BackchannelLogoutSessionRequired)
	}
}

func TestLifecycleHooks_DeactivateReactivateDeleteRevoke(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t)
	whStore, _, oauthStore := withLifecycleServices(t, f)

	var mu sync.Mutex
	var bclCalls []bclRequest
	bclSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		bclCalls = append(bclCalls, bclRequest{LogoutToken: r.FormValue("logout_token")})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer bclSrv.Close()

	adminUser := createAdminUser(t, f, "admin", "admin@example.com")
	adminToken := createSession(t, f, adminUser.ID)
	router := buildAdminRouter(f)

	// Seed an OAuth app with BCL configured and a global webhook.
	testApp := &app.App{
		Slug:                             "notes",
		Name:                             "Notes",
		HostPattern:                      "notes.example.com",
		IsActive:                         true,
		OAuthEnabled:                     true,
		ClientID:                         "notes",
		ClientSecretHash:                 "hash",
		RedirectURIs:                     []string{"https://notes.example.com/cb"},
		BackchannelLogoutURI:             bclSrv.URL,
		BackchannelLogoutSessionRequired: false,
	}
	if err := f.appSvc.Create(ctx, testApp); err != nil {
		t.Fatalf("create app: %v", err)
	}

	globalWH := &webhook.Webhook{
		URL:     "https://hooks.example.com/lifecycle",
		Enabled: true,
	}
	if err := whStore.Create(ctx, globalWH); err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	alice := createRegularUser(t, f, "alice", "alice@example.com")

	// 1. Grant access via /admin/apps/{id}/access -> webhook + authlog.
	grantForm := url.Values{"user_id": {alice.ID}}
	rec := adminRequest(t, router, http.MethodPost, "/admin/apps/"+testApp.ID+"/access", adminToken, f.cfg.Session.CookieName,
		strings.NewReader(grantForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("grant access: status=%d", rec.Code)
	}

	// Seed OAuth opaque token, refresh token, and user session for alice.
	if err := oauthStore.CreateToken(ctx, &oauth.Token{
		Token: "tok-1", AppID: testApp.ID, UserID: alice.ID, Scopes: "openid", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	if err := oauthStore.CreateRefreshToken(ctx, &oauth.RefreshToken{
		Token: "rt-1", FamilyID: "fam-1", AppID: testApp.ID, UserID: alice.ID, Scopes: "openid", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}
	aliceSessionTok := createSession(t, f, alice.ID)
	aliceSess, _, err := f.sessionSvc.ValidateSession(ctx, aliceSessionTok)
	if err != nil {
		t.Fatalf("validate alice session: %v", err)
	}
	if err := oauthStore.UpsertBackchannelSession(ctx, aliceSess.PublicID, alice.ID, testApp.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed bcl session: %v", err)
	}

	// 2. Revoke single session via /admin/sessions/{publicID}/revoke -> BCL dispatched.
	rec = adminRequest(t, router, http.MethodPost, "/admin/sessions/"+aliceSess.PublicID+"/revoke", adminToken, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusFound {
		t.Fatalf("revoke session: status=%d", rec.Code)
	}
	f.oauthSvc.Close()

	// 3. Revoke app access -> revokes OAuth tokens, triggers BCL, dispatches webhook + authlog.
	rec = adminRequest(t, router, http.MethodPost, "/admin/apps/"+testApp.ID+"/access/"+alice.ID+"/revoke", adminToken, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusFound {
		t.Fatalf("revoke access: status=%d", rec.Code)
	}
	if _, err := oauthStore.GetToken(ctx, "tok-1"); !errors.Is(err, oauth.ErrTokenNotFound) {
		t.Errorf("expected OAuth token revoked on access revoke, got err=%v", err)
	}
	if _, err := oauthStore.GetRefreshToken(ctx, "rt-1"); !errors.Is(err, oauth.ErrRefreshNotFound) {
		t.Errorf("expected refresh token revoked on access revoke, got err=%v", err)
	}

	// Re-grant via bulk user_apps, re-seed token, then deactivate alice.
	bulkGrant := url.Values{"app_id": {testApp.ID}}
	rec = adminRequest(t, router, http.MethodPost, "/admin/users/"+alice.ID+"/apps", adminToken, f.cfg.Session.CookieName,
		strings.NewReader(bulkGrant.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("bulk grant: status=%d", rec.Code)
	}
	if err := oauthStore.CreateToken(ctx, &oauth.Token{
		Token: "tok-2", AppID: testApp.ID, UserID: alice.ID, Scopes: "openid", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed tok-2: %v", err)
	}

	// 4. Deactivate alice.
	deactForm := url.Values{
		"username": {alice.Username},
		"email":    {alice.Email},
		"name":     {alice.Name},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/users/"+alice.ID, adminToken, f.cfg.Session.CookieName,
		strings.NewReader(deactForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("deactivate user: status=%d", rec.Code)
	}
	if _, err := oauthStore.GetToken(ctx, "tok-2"); !errors.Is(err, oauth.ErrTokenNotFound) {
		t.Errorf("expected OAuth token revoked on deactivation, got err=%v", err)
	}

	// 5. Reactivate alice.
	reactForm := url.Values{
		"username":  {alice.Username},
		"email":     {alice.Email},
		"name":      {alice.Name},
		"is_active": {"on"},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/users/"+alice.ID, adminToken, f.cfg.Session.CookieName,
		strings.NewReader(reactForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("reactivate user: status=%d", rec.Code)
	}

	// 6. Delete alice -> pre-delete app snapshot included in user.deleted webhook + BCL + authlog.
	rec = adminRequest(t, router, http.MethodPost, "/admin/users/"+alice.ID+"/delete", adminToken, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusFound {
		t.Fatalf("delete user: status=%d", rec.Code)
	}
	f.oauthSvc.Close()

	mu.Lock()
	gotBCLCount := len(bclCalls)
	mu.Unlock()
	if gotBCLCount != 4 {
		t.Errorf("expected exactly 4 BCL deliveries (session revoke, access revoke, deactivate, delete), got %d", gotBCLCount)
	}

	// 7. RevokeAllUserSessions triggers single-fire BCL via sessionSvc hook.
	bob := createRegularUser(t, f, "bob-bcl", "bob-bcl@example.com")
	if err := f.appSvc.GrantAccess(ctx, bob.ID, testApp.ID); err != nil {
		t.Fatalf("grant access bob: %v", err)
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/users/"+bob.ID+"/sessions/revoke-all", adminToken, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusFound {
		t.Fatalf("revoke all user sessions: status=%d", rec.Code)
	}
	f.oauthSvc.Close()

	mu.Lock()
	gotAfterRevokeAll := len(bclCalls)
	mu.Unlock()
	if gotAfterRevokeAll != 5 {
		t.Errorf("expected 1 additional BCL delivery (total 5) after revoke-all, got %d", gotAfterRevokeAll)
	}

	// Verify webhook deliveries contain expected event types and user.deleted carries app snapshot.
	deliveries, _, err := whStore.ListDeliveries(ctx, 50, 0)
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	seenWebhookEvents := make(map[string]bool)
	var deletedHasApps bool
	for _, d := range deliveries {
		seenWebhookEvents[d.EventType] = true
		if d.EventType == webhook.EventUserDeleted {
			var payload struct {
				Apps []webhook.AppSnapshot `json:"apps"`
			}
			if err := json.Unmarshal([]byte(d.Payload), &payload); err == nil && len(payload.Apps) == 1 && payload.Apps[0].ID == testApp.ID {
				deletedHasApps = true
			}
		}
	}
	for _, wantType := range []string{
		webhook.EventAppAccessGranted,
		webhook.EventAppAccessRevoked,
		webhook.EventUserDeactivated,
		webhook.EventUserReactivated,
		webhook.EventUserDeleted,
	} {
		if !seenWebhookEvents[wantType] {
			t.Errorf("missing webhook delivery for %q", wantType)
		}
	}
	if !deletedHasApps {
		t.Error("user.deleted webhook payload missing pre-delete apps snapshot")
	}

	// Verify authlog events recorded.
	authEvts, err := f.authStore.List(ctx, authlog.Filter{})
	if err != nil {
		t.Fatalf("list auth events: %v", err)
	}
	seenAuth := make(map[string]bool)
	for _, ev := range authEvts {
		seenAuth[ev.Event] = true
	}
	for _, wantAuth := range []string{
		authlog.EventAppAccessGranted,
		authlog.EventAppAccessRevoked,
		authlog.EventUserDeactivated,
		authlog.EventUserReactivated,
		authlog.EventUserDeleted,
	} {
		if !seenAuth[wantAuth] {
			t.Errorf("missing authlog event %q", wantAuth)
		}
	}
}

func TestAdminWebhooks_CRUD_Test_And_DeliveryLogs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t)
	whStore, _, _ := withLifecycleServices(t, f)
	adminUser := createAdminUser(t, f, "admin", "admin@example.com")
	token := createSession(t, f, adminUser.ID)
	router := buildAdminRouter(f)

	appA := createCoreApp(t, f, router, token, "app-a", "App A")
	appB := createCoreApp(t, f, router, token, "app-b", "App B")

	// Global webhooks empty state.
	body := adminRequest(t, router, http.MethodGet, "/admin/webhooks", token, f.cfg.Session.CookieName, nil, "").Body.String()
	if !strings.Contains(body, "No lifecycle webhooks yet") {
		t.Error("global webhooks empty state missing")
	}

	// Validation failure re-renders form with error.
	badForm := url.Values{"url": {"not-a-url"}, "timeout_seconds": {"10"}, "enabled": {"on"}}
	rec := adminRequest(t, router, http.MethodPost, "/admin/webhooks", token, f.cfg.Session.CookieName,
		strings.NewReader(badForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "valid http or https URL") {
		t.Fatalf("invalid webhook create: status=%d", rec.Code)
	}

	// Create global webhook.
	createForm := url.Values{
		"url":             {"https://hooks.example.com/global"},
		"secret":          {"s3cret"},
		"timeout_seconds": {"15"},
		"events":          {webhook.EventUserDeactivated, webhook.EventUserDeleted},
		"enabled":         {"on"},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/webhooks", token, f.cfg.Session.CookieName,
		strings.NewReader(createForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "flash=webhook-created") {
		t.Fatalf("create global webhook: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	list, err := whStore.ListGlobal(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListGlobal = %v, err=%v", list, err)
	}
	wh := list[0]
	if !wh.HasSecret || wh.Secret != "s3cret" || wh.TimeoutSeconds != 15 || len(wh.Events) != 2 {
		t.Fatalf("created webhook unexpected: %+v", wh)
	}

	// Edit page never echoes secret.
	editBody := adminRequest(t, router, http.MethodGet, "/admin/webhooks?edit="+wh.ID, token, f.cfg.Session.CookieName, nil, "").Body.String()
	if strings.Contains(editBody, `value="s3cret"`) {
		t.Error("webhook edit form echoed secret")
	}

	// Update keeping secret.
	updateForm := url.Values{
		"url":             {"https://hooks.example.com/global-v2"},
		"timeout_seconds": {"20"},
		"events":          {webhook.EventUserDeleted},
		"enabled":         {"on"},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/webhooks/"+wh.ID+"/update", token, f.cfg.Session.CookieName,
		strings.NewReader(updateForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("update webhook: status=%d", rec.Code)
	}
	after, err := whStore.GetByID(ctx, wh.ID)
	if err != nil {
		t.Fatalf("get updated webhook: %v", err)
	}
	if after.URL != "https://hooks.example.com/global-v2" || after.Secret != "s3cret" || !after.HasSecret {
		t.Errorf("updated webhook unexpected: %+v", after)
	}

	// Update clearing secret.
	clearForm := url.Values{
		"url":             {"https://hooks.example.com/global-v2"},
		"timeout_seconds": {"20"},
		"clear_secret":    {"on"},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/webhooks/"+wh.ID+"/update", token, f.cfg.Session.CookieName,
		strings.NewReader(clearForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("clear secret webhook: status=%d", rec.Code)
	}
	afterClear, _ := whStore.GetByID(ctx, wh.ID)
	if afterClear.HasSecret || afterClear.Secret != "" {
		t.Errorf("expected secret cleared, got %+v", afterClear)
	}

	// Send test delivery.
	rec = adminRequest(t, router, http.MethodPost, "/admin/webhooks/"+wh.ID+"/test", token, f.cfg.Session.CookieName, nil, "")
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "flash=webhook-tested") {
		t.Fatalf("test webhook: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// App-scoped webhook CRUD + cross-app isolation.
	appWHForm := url.Values{
		"url":             {"https://app-a.example.com/hook"},
		"timeout_seconds": {"10"},
		"enabled":         {"on"},
	}
	rec = adminRequest(t, router, http.MethodPost, "/admin/apps/"+appA.ID+"/webhooks", token, f.cfg.Session.CookieName,
		strings.NewReader(appWHForm.Encode()), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusFound {
		t.Fatalf("create app webhook: status=%d", rec.Code)
	}
	appList, err := whStore.ListByApp(ctx, appA.ID)
	if err != nil || len(appList) != 1 {
		t.Fatalf("ListByApp = %v, err=%v", appList, err)
	}
	appWH := appList[0]

	appBody := adminRequest(t, router, http.MethodGet, "/admin/apps/"+appA.ID+"/webhooks", token, f.cfg.Session.CookieName, nil, "").Body.String()
	if !strings.Contains(appBody, "https://app-a.example.com/hook") {
		t.Error("app webhooks tab missing created webhook")
	}

	// Cross-app delete from app B must 404.
	crossRec := adminRequest(t, router, http.MethodPost, "/admin/apps/"+appB.ID+"/webhooks/"+appWH.ID+"/delete", token, f.cfg.Session.CookieName, nil, "")
	if crossRec.Code != http.StatusNotFound {
		t.Errorf("cross-app delete status = %d, want 404", crossRec.Code)
	}

	// Seed a failed delivery and verify logs?tab=webhooks + Retry.
	failedDel := &webhook.Delivery{
		WebhookID:      wh.ID,
		EventID:        "evt-fail-1",
		EventType:      webhook.EventUserDeleted,
		Payload:        `{"event":"user.deleted"}`,
		Status:         webhook.StatusFailed,
		Attempts:       5,
		LastStatusCode: 502,
		LastError:      "HTTP 502",
	}
	if err := whStore.Enqueue(ctx, failedDel); err != nil {
		t.Fatalf("enqueue failed delivery: %v", err)
	}

	logsBody := adminRequest(t, router, http.MethodGet, "/admin/logs?tab=webhooks", token, f.cfg.Session.CookieName, nil, "").Body.String()
	for _, want := range []string{"Webhook deliveries", "https://hooks.example.com/global-v2", "badge-red", "HTTP 502", "/admin/logs/webhooks/" + failedDel.ID + "/retry"} {
		if !strings.Contains(logsBody, want) {
			t.Errorf("webhook delivery logs missing %q", want)
		}
	}

	// Retry failed delivery resets to pending.
	retryRec := adminRequest(t, router, http.MethodPost, "/admin/logs/webhooks/"+failedDel.ID+"/retry", token, f.cfg.Session.CookieName, nil, "")
	if retryRec.Code != http.StatusFound || !strings.Contains(retryRec.Header().Get("Location"), "flash=webhook-retried") {
		t.Fatalf("retry delivery: status=%d loc=%q", retryRec.Code, retryRec.Header().Get("Location"))
	}
	deliveries, _, err := whStore.ListDeliveries(ctx, 20, 0)
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	var retried *webhook.DeliveryView
	for _, d := range deliveries {
		if d.ID == failedDel.ID {
			retried = d
			break
		}
	}
	if retried == nil || retried.Status != webhook.StatusPending || retried.Attempts != 0 {
		t.Errorf("expected delivery reset to pending with 0 attempts, got %+v", retried)
	}

	// Delete global webhook + app webhook.
	delRec := adminRequest(t, router, http.MethodPost, "/admin/webhooks/"+wh.ID+"/delete", token, f.cfg.Session.CookieName, nil, "")
	if delRec.Code != http.StatusFound {
		t.Fatalf("delete global webhook: status=%d", delRec.Code)
	}
	delAppRec := adminRequest(t, router, http.MethodPost, "/admin/apps/"+appA.ID+"/webhooks/"+appWH.ID+"/delete", token, f.cfg.Session.CookieName, nil, "")
	if delAppRec.Code != http.StatusFound {
		t.Fatalf("delete app webhook: status=%d", delAppRec.Code)
	}
	remaining, _ := whStore.ListAll(ctx)
	if len(remaining) != 0 {
		t.Errorf("expected 0 remaining webhooks, got %d", len(remaining))
	}
	if !auditContains(f, admin.AuditActionWebhookCreate) || !auditContains(f, admin.AuditActionWebhookUpdate) || !auditContains(f, admin.AuditActionWebhookDelete) {
		t.Errorf("missing webhook audit actions in %+v", f.audit.events)
	}
}
