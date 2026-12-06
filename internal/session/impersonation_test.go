package session_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/testutil"
	"github.com/crueber/passage/internal/user"
)

type impersonationFixture struct {
	db        *sql.DB
	userStore *user.SQLiteStore
	userSvc   *user.Service
	store     *session.SQLiteStore
	svc       *session.Service
	admin     *user.User
	target    *user.User
}

func newImpersonationFixture(t *testing.T) *impersonationFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	userStore := user.NewStore(db)
	cfg := testConfig()
	userSvc := user.NewService(userStore, userStore, nil, cfg)
	store := session.NewStore(db)
	svc := session.NewService(store, userStore, nil, nil, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx := context.Background()
	admin, err := userSvc.Register(ctx, "imp_admin", "imp_admin@example.com", "password123")
	if err != nil {
		t.Fatalf("Register admin: %v", err)
	}
	admin.IsAdmin = true
	if err := userStore.Update(ctx, admin); err != nil {
		t.Fatalf("Update admin: %v", err)
	}

	target, err := userSvc.Register(ctx, "imp_target", "imp_target@example.com", "password123")
	if err != nil {
		t.Fatalf("Register target: %v", err)
	}

	return &impersonationFixture{
		db:        db,
		userStore: userStore,
		userSvc:   userSvc,
		store:     store,
		svc:       svc,
		admin:     admin,
		target:    target,
	}
}

func TestSession_IsImpersonating(t *testing.T) {
	t.Parallel()
	nonEmpty := "user-123"
	empty := ""

	tests := []struct {
		name string
		sess *session.Session
		want bool
	}{
		{name: "nil session", sess: nil, want: false},
		{name: "nil target id", sess: &session.Session{}, want: false},
		{name: "empty target id", sess: &session.Session{ImpersonatingUserID: &empty}, want: false},
		{name: "non-empty target id", sess: &session.Session{ImpersonatingUserID: &nonEmpty}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.sess.IsImpersonating(); got != tc.want {
				t.Errorf("IsImpersonating() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSQLiteStore_Impersonation(t *testing.T) {
	t.Parallel()
	f := newImpersonationFixture(t)
	ctx := context.Background()

	sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "TestAgent/1.0")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	exp := time.Now().UTC().Add(15 * time.Minute).Truncate(time.Second)
	if err := f.store.SetImpersonation(ctx, sess.ID, f.target.ID, exp); err != nil {
		t.Fatalf("SetImpersonation: %v", err)
	}

	for _, lookup := range []struct {
		name string
		fn   func() (*session.Session, error)
	}{
		{name: "GetByID", fn: func() (*session.Session, error) { return f.store.GetByID(ctx, sess.ID) }},
		{name: "GetByPublicID", fn: func() (*session.Session, error) { return f.store.GetByPublicID(ctx, sess.PublicID) }},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			got, err := lookup.fn()
			if err != nil {
				t.Fatalf("%s: %v", lookup.name, err)
			}
			if !got.IsImpersonating() || *got.ImpersonatingUserID != f.target.ID {
				t.Fatalf("ImpersonatingUserID = %v, want %q", got.ImpersonatingUserID, f.target.ID)
			}
			if !got.ImpersonationExpiresAt.UTC().Equal(exp) {
				t.Errorf("ImpersonationExpiresAt = %v, want %v", got.ImpersonationExpiresAt.UTC(), exp)
			}
		})
	}

	if err := f.store.SetImpersonation(ctx, "nonexistent-session", f.target.ID, exp); !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("SetImpersonation missing session: got %v, want ErrSessionNotFound", err)
	}

	if err := f.store.ClearImpersonation(ctx, sess.ID); err != nil {
		t.Fatalf("ClearImpersonation: %v", err)
	}
	cleared, err := f.store.GetByID(ctx, sess.ID)
	if err != nil {
		t.Fatalf("GetByID after clear: %v", err)
	}
	if cleared.IsImpersonating() || cleared.ImpersonatingUserID != nil || !cleared.ImpersonationExpiresAt.IsZero() {
		t.Errorf("expected cleared impersonation state, got %+v", cleared)
	}

	if err := f.store.ClearImpersonation(ctx, "nonexistent-session"); err != nil {
		t.Errorf("ClearImpersonation missing session: unexpected error %v", err)
	}
}

func TestService_StartImpersonation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := []struct {
		name      string
		setupCase func(t *testing.T, f *impersonationFixture) (sessID string, actor *user.User, targetID string, dur time.Duration, checkExpiry func(t *testing.T, sess *session.Session, exp time.Time))
		wantErr   error
	}{
		{
			name: "default duration when non-positive",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				return sess.ID, f.admin, f.target.ID, 0, func(t *testing.T, s *session.Session, exp time.Time) {
					diff := time.Until(exp)
					if diff < 29*time.Minute || diff > 31*time.Minute {
						t.Errorf("expected ~30m expiry, got %v", diff)
					}
				}
			},
		},
		{
			name: "explicit duration shorter than session expiry",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				return sess.ID, f.admin, f.target.ID, 10 * time.Minute, func(t *testing.T, s *session.Session, exp time.Time) {
					diff := time.Until(exp)
					if diff < 9*time.Minute || diff > 11*time.Minute {
						t.Errorf("expected ~10m expiry, got %v", diff)
					}
				}
			},
		},
		{
			name: "duration clamped to session expiry",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				return sess.ID, f.admin, f.target.ID, 72 * time.Hour, func(t *testing.T, s *session.Session, exp time.Time) {
					if !exp.Equal(s.ExpiresAt) {
						t.Errorf("expected clamped expiry %v, got %v", s.ExpiresAt, exp)
					}
				}
			},
		},
		{
			name: "nil actor",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				return "any", nil, f.target.ID, 0, nil
			},
			wantErr: session.ErrNotAdmin,
		},
		{
			name: "inactive admin actor",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				inactiveAdmin := *f.admin
				inactiveAdmin.IsActive = false
				return "any", &inactiveAdmin, f.target.ID, 0, nil
			},
			wantErr: session.ErrNotAdmin,
		},
		{
			name: "non-admin actor",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				return "any", f.target, f.admin.ID, 0, nil
			},
			wantErr: session.ErrNotAdmin,
		},
		{
			name: "self impersonation",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				return "any", f.admin, f.admin.ID, 0, nil
			},
			wantErr: session.ErrImpersonateSelf,
		},
		{
			name: "missing session",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				return "does-not-exist", f.admin, f.target.ID, 0, nil
			},
			wantErr: session.ErrSessionNotFound,
		},
		{
			name: "session owned by another user",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.target.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				return sess.ID, f.admin, f.target.ID, 0, nil
			},
			wantErr: session.ErrNotAdmin,
		},
		{
			name: "expired session",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				now := time.Now().UTC()
				sess := &session.Session{
					ID:         "expired-imp-sess",
					PublicID:   "pub-expired-imp-sess",
					UserID:     f.admin.ID,
					ExpiresAt:  now.Add(-time.Minute),
					CreatedAt:  now.Add(-2 * time.Hour),
					LastUsedAt: now.Add(-time.Hour),
				}
				if err := f.store.Create(ctx, sess); err != nil {
					t.Fatalf("store.Create: %v", err)
				}
				return sess.ID, f.admin, f.target.ID, 0, nil
			},
			wantErr: session.ErrSessionExpired,
		},
		{
			name: "missing target user",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				return sess.ID, f.admin, "missing-user-id", 0, nil
			},
			wantErr: user.ErrNotFound,
		},
		{
			name: "inactive target user",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				u, err := f.userSvc.Register(ctx, "inactive_target", "inactive_target@example.com", "password123")
				if err != nil {
					t.Fatalf("Register: %v", err)
				}
				u.IsActive = false
				if err := f.userStore.Update(ctx, u); err != nil {
					t.Fatalf("Update: %v", err)
				}
				return sess.ID, f.admin, u.ID, 0, nil
			},
			wantErr: session.ErrImpersonateInactive,
		},
		{
			name: "admin target user",
			setupCase: func(t *testing.T, f *impersonationFixture) (string, *user.User, string, time.Duration, func(*testing.T, *session.Session, time.Time)) {
				sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
				if err != nil {
					t.Fatalf("NewSession: %v", err)
				}
				otherAdmin, err := f.userSvc.Register(ctx, "other_admin", "other_admin@example.com", "password123")
				if err != nil {
					t.Fatalf("Register: %v", err)
				}
				otherAdmin.IsAdmin = true
				if err := f.userStore.Update(ctx, otherAdmin); err != nil {
					t.Fatalf("Update: %v", err)
				}
				return sess.ID, f.admin, otherAdmin.ID, 0, nil
			},
			wantErr: session.ErrImpersonateAdmin,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newImpersonationFixture(t)
			sessID, actor, targetID, dur, check := tc.setupCase(t, f)

			gotTarget, exp, err := f.svc.StartImpersonation(ctx, sessID, actor, targetID, dur)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("StartImpersonation err = %v, want errors.Is(_, %v)", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("StartImpersonation unexpected error: %v", err)
			}
			if gotTarget == nil || gotTarget.ID != targetID {
				t.Fatalf("got target %+v, want ID %q", gotTarget, targetID)
			}
			sess, err := f.store.GetByID(ctx, sessID)
			if err != nil {
				t.Fatalf("store.GetByID: %v", err)
			}
			if check != nil {
				check(t, sess, exp)
			}
		})
	}
}

func TestService_ValidateSession_Impersonation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := []struct {
		name               string
		mutate             func(t *testing.T, f *impersonationFixture, sessID string)
		wantErr            error
		wantUserIsTarget   bool
		wantImpersonating  bool
		wantClearedInStore bool
	}{
		{
			name:              "active impersonation returns target and actor",
			mutate:            func(t *testing.T, f *impersonationFixture, sessID string) {},
			wantUserIsTarget:  true,
			wantImpersonating: true,
		},
		{
			name: "expired impersonation reverts to admin",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				if err := f.store.SetImpersonation(ctx, sessID, f.target.ID, time.Now().UTC().Add(-time.Second)); err != nil {
					t.Fatalf("SetImpersonation: %v", err)
				}
			},
			wantUserIsTarget:   false,
			wantImpersonating:  false,
			wantClearedInStore: true,
		},
		{
			name: "zero impersonation expiry reverts to admin",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				if _, err := f.db.ExecContext(ctx, `UPDATE sessions SET impersonation_expires_at = NULL WHERE id = ?`, sessID); err != nil {
					t.Fatalf("clear expiry: %v", err)
				}
			},
			wantUserIsTarget:   false,
			wantImpersonating:  false,
			wantClearedInStore: true,
		},
		{
			name: "target deactivated reverts to admin",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				f.target.IsActive = false
				if err := f.userStore.Update(ctx, f.target); err != nil {
					t.Fatalf("Update target: %v", err)
				}
			},
			wantUserIsTarget:   false,
			wantImpersonating:  false,
			wantClearedInStore: true,
		},
		{
			name: "target promoted to admin reverts to admin",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				f.target.IsAdmin = true
				if err := f.userStore.Update(ctx, f.target); err != nil {
					t.Fatalf("Update target: %v", err)
				}
			},
			wantUserIsTarget:   false,
			wantImpersonating:  false,
			wantClearedInStore: true,
		},
		{
			name: "target deleted reverts to admin",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				if err := f.userStore.Delete(ctx, f.target.ID); err != nil {
					t.Fatalf("Delete target: %v", err)
				}
			},
			wantUserIsTarget:   false,
			wantImpersonating:  false,
			wantClearedInStore: true,
		},
		{
			name: "actor demoted from admin reverts to actor",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				f.admin.IsAdmin = false
				if err := f.userStore.Update(ctx, f.admin); err != nil {
					t.Fatalf("Update admin: %v", err)
				}
			},
			wantUserIsTarget:   false,
			wantImpersonating:  false,
			wantClearedInStore: true,
		},
		{
			name: "actor deactivated rejects session",
			mutate: func(t *testing.T, f *impersonationFixture, sessID string) {
				f.admin.IsActive = false
				if err := f.userStore.Update(ctx, f.admin); err != nil {
					t.Fatalf("Update admin: %v", err)
				}
			},
			wantErr: user.ErrUserInactive,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newImpersonationFixture(t)
			sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, _, err := f.svc.StartImpersonation(ctx, sess.ID, f.admin, f.target.ID, 15*time.Minute); err != nil {
				t.Fatalf("StartImpersonation: %v", err)
			}

			tc.mutate(t, f, sess.ID)

			gotSess, gotUser, err := f.svc.ValidateSession(ctx, sess.ID)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateSession err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateSession unexpected error: %v", err)
			}

			wantUserID := f.admin.ID
			if tc.wantUserIsTarget {
				wantUserID = f.target.ID
			}
			if gotUser.ID != wantUserID {
				t.Errorf("ValidateSession user = %q, want %q", gotUser.ID, wantUserID)
			}
			if gotSess.IsImpersonating() != tc.wantImpersonating {
				t.Errorf("IsImpersonating = %v, want %v", gotSess.IsImpersonating(), tc.wantImpersonating)
			}
			if tc.wantImpersonating {
				if gotSess.ImpersonatedBy == nil || gotSess.ImpersonatedBy.ID != f.admin.ID {
					t.Errorf("ImpersonatedBy = %+v, want admin %q", gotSess.ImpersonatedBy, f.admin.ID)
				}
			} else if gotSess.ImpersonatedBy != nil {
				t.Errorf("expected nil ImpersonatedBy, got %+v", gotSess.ImpersonatedBy)
			}

			if tc.wantClearedInStore {
				stored, err := f.store.GetByID(ctx, sess.ID)
				if err != nil {
					t.Fatalf("store.GetByID: %v", err)
				}
				if stored.IsImpersonating() || !stored.ImpersonationExpiresAt.IsZero() {
					t.Errorf("expected impersonation cleared in store, got %+v", stored)
				}
			}
		})
	}
}

func TestService_StopImpersonation(t *testing.T) {
	t.Parallel()
	f := newImpersonationFixture(t)
	ctx := context.Background()

	sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if _, _, err := f.svc.StartImpersonation(ctx, sess.ID, f.admin, f.target.ID, 15*time.Minute); err != nil {
		t.Fatalf("StartImpersonation: %v", err)
	}

	_, u, err := f.svc.ValidateSession(ctx, sess.ID)
	if err != nil || u.ID != f.target.ID {
		t.Fatalf("expected target user while impersonating, got u=%v err=%v", u, err)
	}

	if err := f.svc.StopImpersonation(ctx, sess.ID); err != nil {
		t.Fatalf("StopImpersonation: %v", err)
	}

	gotSess, gotUser, err := f.svc.ValidateSession(ctx, sess.ID)
	if err != nil {
		t.Fatalf("ValidateSession after stop: %v", err)
	}
	if gotUser.ID != f.admin.ID {
		t.Errorf("got user %q, want admin %q", gotUser.ID, f.admin.ID)
	}
	if gotSess.IsImpersonating() || gotSess.ImpersonatedBy != nil {
		t.Errorf("expected impersonation stopped, got %+v", gotSess)
	}
}

func TestService_RevokeHooks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("RevokeSession skips hook when impersonating and fires when normal", func(t *testing.T) {
		t.Parallel()
		f := newImpersonationFixture(t)

		type revokeCall struct {
			publicID string
			userID   string
		}
		var calls []revokeCall
		f.svc.SetRevokeHooks(
			func(_ context.Context, publicID, userID string) {
				calls = append(calls, revokeCall{publicID: publicID, userID: userID})
			},
			nil,
		)

		normalSess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
		if err != nil {
			t.Fatalf("NewSession normal: %v", err)
		}
		impSess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
		if err != nil {
			t.Fatalf("NewSession imp: %v", err)
		}
		if _, _, err := f.svc.StartImpersonation(ctx, impSess.ID, f.admin, f.target.ID, 15*time.Minute); err != nil {
			t.Fatalf("StartImpersonation: %v", err)
		}

		if err := f.svc.RevokeSession(ctx, impSess.ID); err != nil {
			t.Fatalf("RevokeSession imp: %v", err)
		}
		if len(calls) != 0 {
			t.Fatalf("expected 0 hook calls for impersonating session, got %v", calls)
		}

		if err := f.svc.RevokeSession(ctx, normalSess.ID); err != nil {
			t.Fatalf("RevokeSession normal: %v", err)
		}
		if len(calls) != 1 || calls[0].publicID != normalSess.PublicID || calls[0].userID != f.admin.ID {
			t.Fatalf("got calls %+v, want [{%q %q}]", calls, normalSess.PublicID, f.admin.ID)
		}

		if err := f.svc.RevokeSession(ctx, "missing"); !errors.Is(err, session.ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound, got %v", err)
		}
		if len(calls) != 1 {
			t.Fatalf("expected no extra hook calls on failed revoke, got %d", len(calls))
		}
	})

	t.Run("RevokeSessionByPublicID and RevokeAllByUser hooks", func(t *testing.T) {
		t.Parallel()
		f := newImpersonationFixture(t)

		var revokePubs []string
		var revokeAllUsers []string
		f.svc.SetRevokeHooks(
			func(_ context.Context, publicID, _ string) {
				revokePubs = append(revokePubs, publicID)
			},
			func(_ context.Context, userID string) {
				revokeAllUsers = append(revokeAllUsers, userID)
			},
		)

		normalSess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
		if err != nil {
			t.Fatalf("NewSession normal: %v", err)
		}
		impSess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
		if err != nil {
			t.Fatalf("NewSession imp: %v", err)
		}
		if _, _, err := f.svc.StartImpersonation(ctx, impSess.ID, f.admin, f.target.ID, 15*time.Minute); err != nil {
			t.Fatalf("StartImpersonation: %v", err)
		}

		if err := f.svc.RevokeSessionByPublicID(ctx, impSess.PublicID); err != nil {
			t.Fatalf("RevokeSessionByPublicID imp: %v", err)
		}
		if len(revokePubs) != 0 {
			t.Fatalf("expected 0 hook calls for impersonating session, got %v", revokePubs)
		}

		if err := f.svc.RevokeSessionByPublicID(ctx, normalSess.PublicID); err != nil {
			t.Fatalf("RevokeSessionByPublicID normal: %v", err)
		}
		if len(revokePubs) != 1 || revokePubs[0] != normalSess.PublicID {
			t.Fatalf("got revokePubs %v, want [%q]", revokePubs, normalSess.PublicID)
		}

		if err := f.svc.RevokeAllByUser(ctx, f.admin.ID); err != nil {
			t.Fatalf("RevokeAllByUser: %v", err)
		}
		if len(revokeAllUsers) != 1 || revokeAllUsers[0] != f.admin.ID {
			t.Fatalf("got revokeAllUsers %v, want [%q]", revokeAllUsers, f.admin.ID)
		}
	})
}

func TestMiddleware_Impersonation(t *testing.T) {
	t.Parallel()
	targetID := "target-id"
	actor := &user.User{ID: "admin-id", Username: "admin", IsAdmin: true, IsActive: true}

	t.Run("context helpers", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name        string
			ctx         context.Context
			wantImp     bool
			wantActorOK bool
		}{
			{
				name:        "empty context",
				ctx:         context.Background(),
				wantImp:     false,
				wantActorOK: false,
			},
			{
				name:        "regular session",
				ctx:         session.WithSession(context.Background(), &session.Session{ID: "s1"}),
				wantImp:     false,
				wantActorOK: false,
			},
			{
				name: "impersonating session without ImpersonatedBy",
				ctx: session.WithSession(context.Background(), &session.Session{
					ID:                  "s2",
					ImpersonatingUserID: &targetID,
				}),
				wantImp:     true,
				wantActorOK: false,
			},
			{
				name: "active impersonation session",
				ctx: session.WithSession(context.Background(), &session.Session{
					ID:                  "s3",
					ImpersonatingUserID: &targetID,
					ImpersonatedBy:      actor,
				}),
				wantImp:     true,
				wantActorOK: true,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := session.IsImpersonating(tc.ctx); got != tc.wantImp {
					t.Errorf("IsImpersonating = %v, want %v", got, tc.wantImp)
				}
				gotActor, ok := session.ImpersonatorFromContext(tc.ctx)
				if ok != tc.wantActorOK {
					t.Errorf("ImpersonatorFromContext ok = %v, want %v", ok, tc.wantActorOK)
				}
				if tc.wantActorOK && (gotActor == nil || gotActor.ID != actor.ID) {
					t.Errorf("ImpersonatorFromContext actor = %+v, want %q", gotActor, actor.ID)
				}
			})
		}
	})

	t.Run("RequireSession populates impersonation context", func(t *testing.T) {
		t.Parallel()
		f := newImpersonationFixture(t)
		cfg := testConfig()
		ctx := context.Background()

		sess, err := f.svc.NewSession(ctx, f.admin.ID, nil, "127.0.0.1", "Agent")
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		if _, _, err := f.svc.StartImpersonation(ctx, sess.ID, f.admin, f.target.ID, 15*time.Minute); err != nil {
			t.Fatalf("StartImpersonation: %v", err)
		}

		var gotTargetID, gotActorID string
		var gotImp bool
		h := session.RequireSession(f.svc, cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, _ := session.UserFromContext(r.Context())
			imp, _ := session.ImpersonatorFromContext(r.Context())
			gotImp = session.IsImpersonating(r.Context())
			if u != nil {
				gotTargetID = u.ID
			}
			if imp != nil {
				gotActorID = imp.ID
			}
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: cfg.Session.EffectiveCookieName(), Value: sess.ID})
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		if !gotImp || gotTargetID != f.target.ID || gotActorID != f.admin.ID {
			t.Errorf("got imp=%v target=%q actor=%q, want true %q %q", gotImp, gotTargetID, gotActorID, f.target.ID, f.admin.ID)
		}
	})

	t.Run("ForbidImpersonation", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name          string
			impersonating bool
			path          string
			accept        string
			wantCode      int
			wantJSON      bool
		}{
			{
				name:          "allows normal session",
				impersonating: false,
				path:          "/password",
				wantCode:      http.StatusOK,
			},
			{
				name:          "blocks HTML request with plain 403",
				impersonating: true,
				path:          "/password",
				accept:        "text/html",
				wantCode:      http.StatusForbidden,
				wantJSON:      false,
			},
			{
				name:          "blocks JSON accept request with JSON 403",
				impersonating: true,
				path:          "/api/something",
				accept:        "application/json",
				wantCode:      http.StatusForbidden,
				wantJSON:      true,
			},
			{
				name:          "blocks passkey register path with JSON 403",
				impersonating: true,
				path:          "/passkeys/register/begin",
				wantCode:      http.StatusForbidden,
				wantJSON:      true,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				innerCalled := false
				h := session.ForbidImpersonation(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					innerCalled = true
					w.WriteHeader(http.StatusOK)
				}))

				req := httptest.NewRequest(http.MethodPost, tc.path, nil)
				if tc.accept != "" {
					req.Header.Set("Accept", tc.accept)
				}
				if tc.impersonating {
					req = req.WithContext(session.WithSession(req.Context(), &session.Session{
						ID:                  "s1",
						ImpersonatingUserID: &targetID,
						ImpersonatedBy:      actor,
					}))
				}

				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)

				if rr.Code != tc.wantCode {
					t.Fatalf("status = %d, want %d", rr.Code, tc.wantCode)
				}
				if tc.impersonating && innerCalled {
					t.Error("expected inner handler not to be called while impersonating")
				}
				if !tc.impersonating && !innerCalled {
					t.Error("expected inner handler to be called when not impersonating")
				}
				if tc.impersonating {
					if tc.wantJSON {
						if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
							t.Errorf("Content-Type = %q, want application/json", ct)
						}
						var payload map[string]string
						if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
							t.Fatalf("invalid JSON body %q: %v", rr.Body.String(), err)
						}
						if payload["error"] != "Action disabled while impersonating a user" {
							t.Errorf("JSON error = %q", payload["error"])
						}
					} else if !strings.Contains(rr.Body.String(), "Action disabled while impersonating a user") {
						t.Errorf("body = %q, expected error message", rr.Body.String())
					}
				}
			})
		}
	})
}
