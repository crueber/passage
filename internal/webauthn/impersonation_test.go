package webauthn_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/web"
)

func TestGetPasskeys_ImpersonationBannerAndNotice(t *testing.T) {
	t.Parallel()
	f := newHandlerFixture(t)
	ctx := context.Background()

	f.handler.SetImpersonationReader(func(ctx context.Context) web.ImpersonationInfo {
		sess, ok := session.SessionFromContext(ctx)
		if !ok || !sess.IsImpersonating() || sess.ImpersonatedBy == nil {
			return web.ImpersonationInfo{}
		}
		targetUsername := ""
		if u, ok := session.UserFromContext(ctx); ok && u != nil {
			targetUsername = u.Username
		}
		return web.ImpersonationInfo{
			Active:         true,
			TargetUsername: targetUsername,
			ActorUsername:  sess.ImpersonatedBy.Username,
			ExpiresAt:      sess.ImpersonationExpiresAt,
		}
	})

	adminUser, err := f.userSvc.CreateAdmin(ctx, "wa_admin", "wa_admin@example.com", "password123")
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	targetUser, err := f.userSvc.Register(ctx, "wa_target", "wa_target@example.com", "password123")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	token, _, err := f.sessionSvc.CreateSession(ctx, adminUser.ID, nil, "192.0.2.1", "TestAgent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, _, err := f.sessionSvc.StartImpersonation(ctx, token, adminUser, targetUser.ID, 30*time.Minute); err != nil {
		t.Fatalf("StartImpersonation: %v", err)
	}
	sess, u, err := f.sessionSvc.ValidateSession(ctx, token)
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}

	reqCtx := session.WithSession(session.WithUser(ctx, u), sess)

	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "/passkeys", want: `id="register-passkey-btn" class="btn btn-primary mt-6" disabled>`},
		{path: "/passkeys?tab=password", want: "disabled>Change password</button>"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil).WithContext(reqCtx)
		rec := httptest.NewRecorder()
		f.handler.GetPasskeys(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", tc.path, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"Viewing as <strong>wa_target</strong> (impersonated by <strong>wa_admin</strong>)",
			`action="/impersonate/stop"`,
			"Credential, MFA, and password changes are disabled while impersonating a user.",
			tc.want,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", tc.path, want)
			}
		}
	}
}
