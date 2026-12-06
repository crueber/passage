package forwardauth

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
	"github.com/crueber/passage/internal/config"
	"github.com/crueber/passage/internal/policy"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/user"
	"github.com/crueber/passage/internal/web"
)

// sessionValidator is the interface the Handler uses for session operations.
// Defined here at the consumer boundary to avoid circular dependencies.
type sessionValidator interface {
	ValidateSession(ctx context.Context, token string) (*session.Session, *user.User, error)
	RevokeSession(ctx context.Context, token string) error
	StopImpersonation(ctx context.Context, sessionID string) error
}

// mfaGate reports whether the global MFA policy blocks a user who has not
// enrolled. Defined at the consumer boundary; backed by user.Handler.MFABlocked
// in run.go so forward-auth and the app routes share one policy.
type mfaGate interface {
	MFABlocked(ctx context.Context, userID string) bool
}

// appResolver is the interface the Handler uses for app resolution and access checks.
// Defined here at the consumer boundary.
type appResolver interface {
	ResolveFromHost(ctx context.Context, host string) (*app.App, error)
	HasAccess(ctx context.Context, userID, appID string) (bool, error)
	// EvaluateAccess applies the app's access policy to the user. An error means
	// the policy could not be evaluated and must be treated as a denial.
	EvaluateAccess(ctx context.Context, a *app.App, userID string, isAdmin bool, clientIP string, now time.Time) (policy.Decision, error)
}

// authEventRecorder records authentication events for the admin security log.
// Defined at the consumer boundary; backed by *authlog.Recorder in run.go.
// Recording is best-effort: the Recorder never returns an error.
type authEventRecorder interface {
	Record(ctx context.Context, e authlog.Event)
}

// Handler handles forward-auth requests for Nginx and Traefik.
type Handler struct {
	sessions   sessionValidator
	apps       appResolver
	mfa        mfaGate
	authEvents authEventRecorder
	cfg        *config.Config
	logger     *slog.Logger
}

// NewHandler creates a new Handler with the given dependencies. authEvents may
// be nil (unit tests); it is used to record policy denials.
func NewHandler(sessions sessionValidator, apps appResolver, mfaGate mfaGate, authEvents authEventRecorder, cfg *config.Config, logger *slog.Logger) *Handler {
	return &Handler{
		sessions:   sessions,
		apps:       apps,
		mfa:        mfaGate,
		authEvents: authEvents,
		cfg:        cfg,
		logger:     logger,
	}
}

// record emits an authentication event for r, filling in the client address
// and user agent. It is a no-op when no recorder is wired (unit tests).
func (h *Handler) record(r *http.Request, e authlog.Event) {
	if h.authEvents == nil {
		return
	}
	e.IP = authlog.ClientIP(r)
	e.UserAgent = r.UserAgent()
	h.authEvents.Record(r.Context(), e)
}

// Routes registers the forward-auth routes on the given router.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/auth/nginx", h.NginxAuth)
	r.Get("/auth/traefik", h.TraefikAuth)
	r.Get("/auth/start", h.AuthStart)
	r.Post("/auth/sign_out", h.SignOut)
}

// NginxAuth handles the Nginx auth_request forward-auth check.
// It reads the original request context from the X-Original-URL header.
func (h *Handler) NginxAuth(w http.ResponseWriter, r *http.Request) {
	originalURL := r.Header.Get("X-Original-URL")
	if originalURL == "" {
		h.logger.Warn("nginx auth: missing X-Original-URL header")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	parsed, err := url.Parse(originalURL)
	if err != nil {
		h.logger.Warn("nginx auth: malformed X-Original-URL", "url", originalURL, "error", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	host := parsed.Hostname()
	if host == "" {
		h.logger.Warn("nginx auth: X-Original-URL missing host", "url", originalURL)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h.checkAuth(w, r, host)
}

// TraefikAuth handles the Traefik forwardAuth forward-auth check.
// It reads the original host from the X-Forwarded-Host header.
func (h *Handler) TraefikAuth(w http.ResponseWriter, r *http.Request) {
	forwardedHost := r.Header.Get("X-Forwarded-Host")
	if forwardedHost == "" {
		h.logger.Warn("traefik auth: missing X-Forwarded-Host header")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	// Behind chained proxies X-Forwarded-Host may contain comma-separated hosts;
	// take the first (client-facing) one.
	if first, _, ok := strings.Cut(forwardedHost, ","); ok {
		forwardedHost = strings.TrimSpace(first)
	}
	host := stripPort(forwardedHost)
	if host == "" {
		h.logger.Warn("traefik auth: empty host in X-Forwarded-Host")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h.checkAuth(w, r, host)
}

// checkAuth contains the shared authentication logic used by both NginxAuth
// and TraefikAuth. It validates the session, resolves the app from the host,
// and checks the user's access.
func (h *Handler) checkAuth(w http.ResponseWriter, r *http.Request, host string) {
	ctx := r.Context()

	// Read session cookie.
	cookie, err := r.Cookie(h.cfg.Session.EffectiveCookieName())
	if err != nil {
		// No cookie present — not authenticated.
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// Validate session.
	sess, u, err := h.sessions.ValidateSession(ctx, cookie.Value)
	if err != nil {
		h.logger.Debug("forward auth: session validation failed", "error", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// The "require MFA" policy applies to upstream apps too, otherwise
	// forward-auth would be the way around it. Deny with 403 rather than a
	// redirect: nginx's auth_request treats anything but 2xx/401/403 as an
	// error, so a 302 here would surface as a 500. The browser can reach
	// /mfa/setup directly to satisfy the policy. Active impersonation skips
	// the gate so an admin viewing an un-enrolled user is not blocked.
	if !sess.IsImpersonating() && h.mfa != nil && h.mfa.MFABlocked(ctx, u.ID) {
		h.logger.Debug("forward auth: mfa enrollment required", "user_id", u.ID, "host", host)
		http.Error(w, "Two-factor authentication enrollment required", http.StatusForbidden)
		return
	}

	// Resolve the app from the host header.
	a, err := h.apps.ResolveFromHost(ctx, host)
	if err != nil {
		if errors.Is(err, app.ErrNoAppForHost) || errors.Is(err, app.ErrNotFound) {
			h.logger.Debug("forward auth: no app for host", "host", host, "error", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.logger.Error("forward auth: resolve app failed", "host", host, "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Check user access to the app.
	hasAccess, err := h.apps.HasAccess(ctx, u.ID, a.ID)
	if err != nil {
		h.logger.Error("forward auth: access check failed", "user_id", u.ID, "app_id", a.ID, "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if !hasAccess {
		h.logger.Debug("forward auth: user has no access to app", "user_id", u.ID, "app_id", a.ID)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	// Per-app access policy (group/role/CIDR/admin-only/hours/days). This runs
	// after the MFA gate so a policy denial cannot be used to probe the app
	// without enrolling, and before the identity headers are set so nothing is
	// leaked to the upstream on a denial. The reason goes to the log and the
	// auth event; the response body stays generic.
	decision, err := h.apps.EvaluateAccess(ctx, a, u.ID, u.IsAdmin, authlog.ClientIP(r), time.Now())
	if err != nil {
		h.logger.Error("forward auth: access policy could not be evaluated",
			"user_id", u.ID, "app_id", a.ID, "error", err)
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}
	if !decision.Allowed {
		h.logger.Info("forward auth: access policy denied",
			"user_id", u.ID, "username", u.Username, "app_id", a.ID, "app_slug", a.Slug,
			"reason", decision.Reason, "client_ip", authlog.ClientIP(r))
		detail := "app=" + a.Slug + " reason=" + decision.Reason
		if sess.IsImpersonating() && sess.ImpersonatedBy != nil {
			detail += " impersonated_by=" + sess.ImpersonatedBy.Username
		}
		h.record(r, authlog.Event{
			Event:    authlog.EventAccessDenied,
			Outcome:  authlog.OutcomeFailure,
			UserID:   u.ID,
			Username: u.Username,
			Detail:   detail,
		})
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	// Success — set identity headers and return 200.
	isAdmin := "false"
	if u.IsAdmin {
		isAdmin = "true"
	}
	w.Header().Set("X-Passage-Username", u.Username)
	w.Header().Set("X-Passage-Email", u.Email)
	w.Header().Set("X-Passage-Name", u.Name)
	w.Header().Set("X-Passage-User-ID", u.ID)
	w.Header().Set("X-Passage-Is-Admin", isAdmin)
	if sess.IsImpersonating() && sess.ImpersonatedBy != nil {
		w.Header().Set("X-Passage-Impersonated-By", sess.ImpersonatedBy.Username)
	}
	w.WriteHeader(http.StatusOK)
}

// AuthStart saves the rd (return URL) in a short-lived cookie and redirects
// to the login page.
func (h *Handler) AuthStart(w http.ResponseWriter, r *http.Request) {
	rd := r.URL.Query().Get("rd")

	if web.SafeReturnPath(rd) {
		web.SetReturnCookie(w, rd, h.cfg.Session.CookieSecure)
	}
	// Always redirect to /login regardless of whether rd was valid.
	http.Redirect(w, r, "/login", http.StatusFound)
}

// SignOut revokes the current session cookie and returns 200. When the current
// session is actively impersonating another user, it stops impersonation
// instead of revoking or clearing the admin's session cookie.
func (h *Handler) SignOut(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cookie, err := r.Cookie(h.cfg.Session.EffectiveCookieName())
	if err == nil && cookie.Value != "" {
		sess, _, valErr := h.sessions.ValidateSession(ctx, cookie.Value)
		if valErr == nil && sess != nil && sess.IsImpersonating() {
			if stopErr := h.sessions.StopImpersonation(ctx, cookie.Value); stopErr != nil {
				h.logger.Warn("sign out: stop impersonation", "error", stopErr)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		// Ignore "not found" errors — session may already be expired/deleted.
		if err := h.sessions.RevokeSession(ctx, cookie.Value); err != nil {
			h.logger.Debug("sign out: revoke session", "error", err)
		} else {
			h.record(r, authlog.Event{
				Event:   authlog.EventLogout,
				Outcome: authlog.OutcomeSuccess,
			})
		}
	}
	session.ClearCookie(w, h.cfg)
	w.WriteHeader(http.StatusOK)
}

// stripPort removes the port suffix from a host string (including bracketed
// IPv6 literals like "[::1]:443" → "::1" and bare "[::1]" → "::1").
func stripPort(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}
