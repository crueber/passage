package admin

import (
	"context"
	"net/http"

	"github.com/crueber/passage/internal/config"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/user"
)

// sessionValidator is the minimal interface needed to validate a session token
// and retrieve the associated user. Defined at the consumer boundary.
type sessionValidator interface {
	ValidateSession(ctx context.Context, token string) (*session.Session, *user.User, error)
}

// RequireAdmin returns a chi middleware that requires a valid admin session.
// If the session is missing or invalid, or the user is not an admin, the
// request is redirected to /login. We redirect (rather than 403) to avoid
// leaking the existence of the admin interface to unauthenticated requests.
func RequireAdmin(sessionSvc sessionValidator, cfg *config.Config) func(http.Handler) http.Handler {
	redirectToLogin := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("HX-Request") == "true" {
			// Ask htmx to perform a full-page navigation rather than swapping
			// the /login HTML into a table row.
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie(cfg.Session.EffectiveCookieName())
			if err != nil {
				redirectToLogin(w, r)
				return
			}

			sess, u, err := sessionSvc.ValidateSession(r.Context(), cookie.Value)
			if err != nil {
				redirectToLogin(w, r)
				return
			}

			if sess.IsImpersonating() {
				if r.Header.Get("HX-Request") == "true" {
					w.Header().Set("HX-Redirect", "/")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}

			if !u.IsAdmin {
				redirectToLogin(w, r)
				return
			}

			// Store the admin user and session in the context using the same
			// keys as session.RequireSession so downstream handlers can
			// retrieve them.
			ctx := session.WithSession(session.WithUser(r.Context(), u), sess)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
