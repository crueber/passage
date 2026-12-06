package main

import (
	"context"
	"fmt"
	"time"

	"github.com/crueber/passage/internal/admin"
	"github.com/crueber/passage/internal/adminapi"
	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/config"
	"github.com/crueber/passage/internal/idp"
	"github.com/crueber/passage/internal/ratelimit"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/settings"
	"github.com/crueber/passage/internal/user"
	"github.com/crueber/passage/internal/web"
	"github.com/crueber/passage/internal/webhook"
)

// magicLinkThrottleConfig maps the admin "Magic link" rate limit onto the
// failed-guess throttle: N failed guesses per the configured window, then a
// magicLinkLockout block. A zero request count disables both.
func magicLinkThrottleConfig(ctx context.Context, store settings.Store, cfg *config.Config) ratelimit.MagicLinkConfig {
	return ratelimit.MagicLinkConfig{
		MaxFailures: settings.Int(ctx, store, settings.RateLimitMagicLinkRequests, cfg.RateLimit.MagicLinkRequests, 0, 100000),
		Window:      time.Duration(settings.Int(ctx, store, settings.RateLimitMagicLinkWindowMinutes, cfg.RateLimit.MagicLinkWindowMinutes, 1, 100000)) * time.Minute,
		Lockout:     magicLinkLockout,
	}
}

// idpButtons adapts the provider store to the login page's button source. It
// lives in the wiring layer because idp imports user, so user cannot import idp.
// Uses ListButtons so rendering GET /login never decrypts provider client secrets.
type idpButtons struct {
	store *idp.ProviderStore
}

func (b idpButtons) ProviderButtons(ctx context.Context) ([]user.ProviderButton, error) {
	buttons, err := b.store.ListButtons(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]user.ProviderButton, len(buttons))
	for i, p := range buttons {
		out[i] = user.ProviderButton{Name: p.Name, Label: p.Label}
	}
	return out, nil
}

// auditAPIAdapter adapts the admin audit service to adminapi.auditSource. The
// admin UI package and the REST API package deliberately do not import each
// other, so the mapping lives here at the wiring layer.
type auditAPIAdapter struct {
	svc *admin.AuditService
}

func (a *auditAPIAdapter) ListAudit(ctx context.Context, f adminapi.AuditFilter) ([]adminapi.AuditRecord, error) {
	events, err := a.svc.List(ctx, admin.AuditFilter{
		Action: f.Action,
		Since:  f.Since,
		Limit:  f.Limit,
		Offset: f.Offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list audit events for api: %w", err)
	}
	records := make([]adminapi.AuditRecord, len(events))
	for i, e := range events {
		records[i] = adminapi.AuditRecord{
			ID:         e.ID,
			ActorID:    e.ActorID,
			ActorName:  e.ActorName,
			Action:     e.Action,
			TargetType: e.TargetType,
			TargetID:   e.TargetID,
			TargetName: e.TargetName,
			Detail:     e.Detail,
			IPAddress:  e.IPAddress,
			CreatedAt:  e.CreatedAt,
		}
	}
	return records, nil
}

// appAccessAPIAdapter adapts app.Service and user.SQLiteStore to
// adminapi.accessSource at the wiring layer.
type appAccessAPIAdapter struct {
	appSvc    *app.Service
	userStore *user.SQLiteStore
}

func (a *appAccessAPIAdapter) ListAppUsers(ctx context.Context, appID string) ([]adminapi.AppUserAccess, error) {
	grants, err := a.appSvc.ListUserGrantsForApp(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("list user grants for app: %w", err)
	}
	if len(grants) == 0 {
		return nil, nil
	}
	users, err := a.userStore.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users for app access: %w", err)
	}
	byID := make(map[string]*user.User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	out := make([]adminapi.AppUserAccess, 0, len(grants))
	for _, g := range grants {
		u := byID[g.UserID]
		if u == nil {
			continue
		}
		out = append(out, adminapi.AppUserAccess{
			User:   u,
			Roles:  g.Roles,
			Groups: g.Groups,
		})
	}
	return out, nil
}

func (a *appAccessAPIAdapter) ListUserApps(ctx context.Context, userID string) ([]adminapi.UserAppAccess, error) {
	grants, err := a.appSvc.ListAppGrantsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list app grants for user: %w", err)
	}
	out := make([]adminapi.UserAppAccess, 0, len(grants))
	for _, g := range grants {
		if g.App == nil {
			continue
		}
		out = append(out, adminapi.UserAppAccess{
			App:    g.App,
			Roles:  g.Roles,
			Groups: g.Groups,
		})
	}
	return out, nil
}

// impersonationInfoFromContext extracts active impersonation metadata from the
// request context for user-facing templates.
func impersonationInfoFromContext(ctx context.Context) web.ImpersonationInfo {
	sess, ok := session.SessionFromContext(ctx)
	if !ok || !sess.IsImpersonating() || sess.ImpersonatedBy == nil {
		return web.ImpersonationInfo{}
	}
	u, _ := session.UserFromContext(ctx)
	var targetUsername, targetName string
	if u != nil {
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
}

// sessionInspectorAdapter adapts session.Service.ValidateSession to the
// user.SessionInfo shape without importing session from user.
func sessionInspectorAdapter(svc *session.Service) func(ctx context.Context, token string) (user.SessionInfo, error) {
	return func(ctx context.Context, token string) (user.SessionInfo, error) {
		sess, u, err := svc.ValidateSession(ctx, token)
		if err != nil {
			return user.SessionInfo{}, err
		}
		userID := sess.UserID
		if u != nil {
			userID = u.ID
		}
		return user.SessionInfo{
			PublicID:        sess.PublicID,
			UserID:          userID,
			IsImpersonating: sess.IsImpersonating(),
		}, nil
	}
}

// lifecycleWebhookAdapter combines *webhook.SQLiteStore and *webhook.Dispatcher
// to satisfy admin.lifecycleWebhookOps.
type lifecycleWebhookAdapter struct {
	*webhook.SQLiteStore
	*webhook.Dispatcher
}

// appDurationAdapter adapts the app store to session.appDurationReader.
// It is unexported and lives at the wiring layer to avoid cross-package coupling.
type appDurationAdapter struct {
	store interface {
		GetByID(ctx context.Context, id string) (*app.App, error)
	}
}

func (a *appDurationAdapter) GetSessionDurationHours(ctx context.Context, appID string) (int, error) {
	ap, err := a.store.GetByID(ctx, appID)
	if err != nil {
		return 0, err
	}
	return ap.SessionDurationHours, nil
}
