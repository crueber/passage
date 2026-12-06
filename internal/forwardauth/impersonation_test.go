package forwardauth_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
	"github.com/crueber/passage/internal/forwardauth"
	"github.com/crueber/passage/internal/user"
)

func setupImpersonationSession(t *testing.T, deps *testDeps, adminName, targetName string) (*user.User, *user.User, string) {
	t.Helper()
	ctx := context.Background()

	adminUser, err := deps.userSvc.CreateAdmin(ctx, adminName, adminName+"@example.com", "password123")
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	targetUser, err := deps.userSvc.Register(ctx, targetName, targetName+"@example.com", "password123")
	if err != nil {
		t.Fatalf("Register target: %v", err)
	}
	token, _, err := deps.sessionSvc.CreateSession(ctx, adminUser.ID, nil, "127.0.0.1", "TestAgent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, _, err := deps.sessionSvc.StartImpersonation(ctx, token, adminUser, targetUser.ID, 30*time.Minute); err != nil {
		t.Fatalf("StartImpersonation: %v", err)
	}
	return adminUser, targetUser, token
}

func TestCheckAuth_ImpersonationHeadersAndMFABypass(t *testing.T) {
	t.Parallel()
	deps := setupDeps(t)
	ctx := context.Background()

	adminUser, targetUser, token := setupImpersonationSession(t, deps, "fa_admin", "fa_target")
	a := createApp(t, deps, "impapp", "impapp.home.example.com")
	if err := deps.appSvc.GrantAccess(ctx, targetUser.ID, a.ID); err != nil {
		t.Fatalf("GrantAccess: %v", err)
	}

	// Wire a blocking MFA gate: impersonation must bypass it, while a normal
	// session for the same target user is still blocked.
	h := forwardauth.NewHandler(deps.sessionSvc, deps.appSvc, stubMFAGate{blocked: true}, deps.authEvents, deps.cfg, slog.Default())
	router := newRouter(h)

	r := httptest.NewRequest(http.MethodGet, "/auth/nginx", nil)
	r.Header.Set("X-Original-URL", "https://impapp.home.example.com/")
	r.AddCookie(&http.Cookie{Name: deps.cfg.Session.CookieName, Value: token})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("impersonating checkAuth status = %d, want 200", w.Code)
	}
	checkHeader(t, w, "X-Passage-Username", targetUser.Username)
	checkHeader(t, w, "X-Passage-User-ID", targetUser.ID)
	checkHeader(t, w, "X-Passage-Impersonated-By", adminUser.Username)

	// Normal session for target user is still blocked by MFAGate and must not
	// carry X-Passage-Impersonated-By.
	normalToken, _, err := deps.sessionSvc.CreateSession(ctx, targetUser.ID, nil, "127.0.0.1", "TestAgent")
	if err != nil {
		t.Fatalf("CreateSession normal: %v", err)
	}
	r2 := httptest.NewRequest(http.MethodGet, "/auth/nginx", nil)
	r2.Header.Set("X-Original-URL", "https://impapp.home.example.com/")
	r2.AddCookie(&http.Cookie{Name: deps.cfg.Session.CookieName, Value: normalToken})
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, r2)

	if w2.Code != http.StatusForbidden {
		t.Fatalf("non-impersonating checkAuth under MFA gate status = %d, want 403", w2.Code)
	}
	checkHeader(t, w2, "X-Passage-Impersonated-By", "")
}

func TestCheckAuth_ImpersonationPolicyDenialAuditDetail(t *testing.T) {
	t.Parallel()
	deps := setupDeps(t)
	ctx := context.Background()

	adminUser, targetUser, token := setupImpersonationSession(t, deps, "deny_admin", "deny_target")
	a := &app.App{
		Slug:          "opsapp",
		Name:          "opsapp",
		HostPattern:   "opsapp.home.example.com",
		IsActive:      true,
		RequiredGroup: "platform",
	}
	if err := deps.appSvc.Create(ctx, a); err != nil {
		t.Fatalf("Create app: %v", err)
	}
	if err := deps.appSvc.GrantAccess(ctx, targetUser.ID, a.ID); err != nil {
		t.Fatalf("GrantAccess: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/auth/nginx", nil)
	r.Header.Set("X-Original-URL", "https://opsapp.home.example.com/")
	r.AddCookie(&http.Cookie{Name: deps.cfg.Session.CookieName, Value: token})
	w := httptest.NewRecorder()
	newRouter(deps.handler).ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	checkHeader(t, w, "X-Passage-Impersonated-By", "")

	ev := deps.authEvents.last()
	if ev.Event != authlog.EventAccessDenied {
		t.Fatalf("event = %q, want %q", ev.Event, authlog.EventAccessDenied)
	}
	if !strings.Contains(ev.Detail, "impersonated_by="+adminUser.Username) {
		t.Errorf("detail = %q, want impersonated_by=%s", ev.Detail, adminUser.Username)
	}
}

func TestSignOut_ImpersonationAndLogoutNotifier(t *testing.T) {
	t.Parallel()
	deps := setupDeps(t)
	ctx := context.Background()

	var calls int
	var notifiedPublicID, notifiedUserID string
	deps.sessionSvc.SetRevokeHooks(func(_ context.Context, sessionPublicID, userID string) {
		calls++
		notifiedPublicID = sessionPublicID
		notifiedUserID = userID
	}, nil)

	adminUser, _, impToken := setupImpersonationSession(t, deps, "so_admin", "so_target")
	router := newRouter(deps.handler)

	// SignOut while impersonating stops impersonation and keeps the admin session alive.
	r := httptest.NewRequest(http.MethodPost, "/auth/sign_out", nil)
	r.AddCookie(&http.Cookie{Name: deps.cfg.Session.CookieName, Value: impToken})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("impersonating SignOut status = %d, want 200", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == deps.cfg.Session.CookieName && c.MaxAge < 0 {
			t.Error("admin session cookie must not be cleared when stopping impersonation via SignOut")
		}
	}
	if calls != 0 || notifiedPublicID != "" || notifiedUserID != "" {
		t.Errorf("onRevoke must not fire during impersonation SignOut, got calls=%d (%q, %q)", calls, notifiedPublicID, notifiedUserID)
	}

	sess, u, err := deps.sessionSvc.ValidateSession(ctx, impToken)
	if err != nil {
		t.Fatalf("admin session should remain valid after SignOut: %v", err)
	}
	if sess.IsImpersonating() || u.ID != adminUser.ID {
		t.Errorf("expected non-impersonating admin session, got impersonating=%v user=%q", sess.IsImpersonating(), u.ID)
	}

	// Normal SignOut revokes the session and fires the session revoke hook once.
	normUser, normToken := createUserAndSession(t, deps, "so_normal")
	normSess, _, err := deps.sessionSvc.ValidateSession(ctx, normToken)
	if err != nil {
		t.Fatalf("ValidateSession normal: %v", err)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/auth/sign_out", nil)
	r2.AddCookie(&http.Cookie{Name: deps.cfg.Session.CookieName, Value: normToken})
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, r2)

	if w2.Code != http.StatusOK {
		t.Fatalf("normal SignOut status = %d, want 200", w2.Code)
	}
	if calls != 1 || notifiedPublicID != normSess.PublicID || notifiedUserID != normUser.ID {
		t.Errorf("onRevoke calls=%d (%q, %q), want 1 (%q, %q)", calls, notifiedPublicID, notifiedUserID, normSess.PublicID, normUser.ID)
	}
	if _, _, err := deps.sessionSvc.ValidateSession(ctx, normToken); err == nil {
		t.Error("normal session should be revoked after SignOut")
	}
}
