package user_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/config"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/user"
	"github.com/crueber/passage/internal/web"
)

func wireImpersonationReader(f *handlerFixture) {
	f.handler.SetImpersonationReader(func(ctx context.Context) web.ImpersonationInfo {
		sess, ok := session.SessionFromContext(ctx)
		if !ok || !sess.IsImpersonating() || sess.ImpersonatedBy == nil {
			return web.ImpersonationInfo{}
		}
		targetUsername := ""
		targetName := ""
		if u, ok := session.UserFromContext(ctx); ok && u != nil {
			targetUsername = u.Username
			targetName = u.Name
		}
		return web.ImpersonationInfo{
			Active:         true,
			TargetUsername: targetUsername,
			TargetName:     targetName,
			ActorUsername:  sess.ImpersonatedBy.Username,
			ExpiresAt:      sess.ImpersonationExpiresAt,
		}
	})
}

func wireSessionInspector(f *handlerFixture) {
	f.handler.SetSessionInspector(func(ctx context.Context, token string) (user.SessionInfo, error) {
		sess, u, err := f.sessionSvc.ValidateSession(ctx, token)
		if err != nil {
			return user.SessionInfo{}, err
		}
		return user.SessionInfo{
			PublicID:        sess.PublicID,
			UserID:          u.ID,
			IsImpersonating: sess.IsImpersonating(),
		}, nil
	})
}

func startTestImpersonation(t *testing.T, f *handlerFixture, adminName, targetName string) (*user.User, *user.User, string) {
	t.Helper()
	ctx := context.Background()

	adminUser, err := f.userSvc.CreateAdmin(ctx, adminName, adminName+"@example.com", "password123")
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	targetUser, err := f.userSvc.Register(ctx, targetName, targetName+"@example.com", "password123")
	if err != nil {
		t.Fatalf("Register target: %v", err)
	}
	token, _, err := f.sessionSvc.CreateSession(ctx, adminUser.ID, nil, "192.0.2.1", "TestAgent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, _, err := f.sessionSvc.StartImpersonation(ctx, token, adminUser, targetUser.ID, 30*time.Minute); err != nil {
		t.Fatalf("StartImpersonation: %v", err)
	}
	return adminUser, targetUser, token
}

func TestImpersonation_UserPagesRenderBanner(t *testing.T) {
	t.Parallel()
	f := newFullHandlerFixture(t, true)
	wireImpersonationReader(f)

	adminUser, targetUser, token := startTestImpersonation(t, f, "banneradmin", "bannertarget")
	sess, u, err := f.sessionSvc.ValidateSession(context.Background(), token)
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}

	ctx := session.WithSession(session.WithUser(context.Background(), u), sess)

	t.Run("dashboard", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		f.handler.GetDashboard(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "Viewing as <strong>"+targetUser.Username+"</strong> (impersonated by <strong>"+adminUser.Username+"</strong>)") {
			t.Errorf("dashboard missing impersonation banner")
		}
		if !strings.Contains(body, `action="/impersonate/stop"`) {
			t.Errorf("dashboard missing stop form")
		}
	})

	t.Run("profile", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/profile", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		f.handler.GetProfile(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"Viewing as <strong>" + targetUser.Username + "</strong> (impersonated by <strong>" + adminUser.Username + "</strong>)",
			"Profile changes are disabled while impersonating a user.",
			"disabled>Save changes</button>",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("profile missing %q", want)
			}
		}
	})

	t.Run("mfa_setup", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mfa/setup", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		f.handler.GetMFASetup(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"Viewing as <strong>" + targetUser.Username + "</strong> (impersonated by <strong>" + adminUser.Username + "</strong>)",
			"Two-factor authentication changes are disabled while impersonating a user.",
			"disabled>Enable two-factor</button>",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("mfa_setup missing %q", want)
			}
		}
	})
}

func TestRequireMFA_SkipsWhenImpersonating(t *testing.T) {
	t.Parallel()
	f := newFullHandlerFixtureWith(t, true, func(c *config.Config) {
		c.Auth.RequireMFA = true
	}, noopSender{})
	wireImpersonationReader(f)

	_, _, token := startTestImpersonation(t, f, "mfaadmin", "mfatarget")
	router := buildGatedRouter(f)

	rec := getWithSession(router, f, "/", token)
	if rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("impersonating user under RequireMFA got status %d (Location %q), want 200",
			rec.Result().StatusCode, rec.Result().Header.Get("Location"))
	}
}

func TestGetLogout_ImpersonatingStopsImpersonationWithoutRevokingAdmin(t *testing.T) {
	t.Parallel()
	f := newFullHandlerFixture(t, true)
	wireSessionInspector(f)

	var logoutNotified bool
	f.sessionSvc.SetRevokeHooks(func(_ context.Context, _, _ string) {
		logoutNotified = true
	}, nil)

	adminUser, _, token := startTestImpersonation(t, f, "logoutadmin", "logouttarget")

	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: f.cfg.Session.CookieName, Value: token})
	rec := httptest.NewRecorder()
	f.handler.GetLogout(rec, req)

	res := rec.Result()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("GetLogout while impersonating status = %d, want 303", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/admin/users" {
		t.Errorf("Location = %q, want /admin/users", loc)
	}
	for _, c := range res.Cookies() {
		if c.Name == f.cfg.Session.EffectiveCookieName() && c.MaxAge < 0 {
			t.Error("admin session cookie must not be cleared when stopping impersonation via /logout")
		}
	}
	if logoutNotified {
		t.Error("session revoke hook must not fire when stopping impersonation")
	}

	sess, u, err := f.sessionSvc.ValidateSession(context.Background(), token)
	if err != nil {
		t.Fatalf("admin session should remain valid: %v", err)
	}
	if sess.IsImpersonating() {
		t.Error("session should no longer be impersonating")
	}
	if u.ID != adminUser.ID {
		t.Errorf("validated user = %q, want admin %q", u.ID, adminUser.ID)
	}
}

func TestGetLogout_NormalTriggersSessionRevokeHook(t *testing.T) {
	t.Parallel()
	f := newFullHandlerFixture(t, true)
	wireSessionInspector(f)

	ctx := context.Background()
	u, err := f.userSvc.Register(ctx, "normallogout", "normallogout@example.com", "password123")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	sess, err := f.sessionSvc.NewSession(ctx, u.ID, nil, "192.0.2.1", "TestAgent")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	var calls int
	var gotPublicID, gotUserID string
	f.sessionSvc.SetRevokeHooks(func(_ context.Context, sessionPublicID, userID string) {
		calls++
		gotPublicID = sessionPublicID
		gotUserID = userID
	}, nil)

	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: f.cfg.Session.CookieName, Value: sess.ID})
	rec := httptest.NewRecorder()
	f.handler.GetLogout(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if calls != 1 || gotPublicID != sess.PublicID || gotUserID != u.ID {
		t.Errorf("onRevoke calls=%d (%q, %q), want 1 (%q, %q)", calls, gotPublicID, gotUserID, sess.PublicID, u.ID)
	}
	if _, _, err := f.sessionSvc.ValidateSession(ctx, sess.ID); err == nil {
		t.Error("normal session should be revoked on logout")
	}
}

func TestService_PasswordChangeTriggersSessionRevokeAllHook(t *testing.T) {
	t.Parallel()
	f := newFullHandlerFixture(t, true)
	ctx := context.Background()

	u, err := f.userSvc.Register(ctx, "hookuser", "hookuser@example.com", "password123")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	var calls []string
	f.sessionSvc.SetRevokeHooks(nil, func(_ context.Context, userID string) {
		calls = append(calls, userID)
	})

	if err := f.userSvc.ChangePassword(ctx, u.ID, "newpassword456"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if len(calls) != 1 || calls[0] != u.ID {
		t.Fatalf("after ChangePassword, hook calls = %v, want [%s]", calls, u.ID)
	}

	resetTok, err := f.userSvc.GeneratePasswordReset(ctx, u.Email)
	if err != nil {
		t.Fatalf("GeneratePasswordReset: %v", err)
	}
	if err := f.userSvc.ResetPassword(ctx, resetTok, "anotherpassword789"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if len(calls) != 2 || calls[1] != u.ID {
		t.Fatalf("after ResetPassword, hook calls = %v, want [%s %s]", calls, u.ID, u.ID)
	}
}
