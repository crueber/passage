package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
	"github.com/crueber/passage/internal/user"
	"github.com/crueber/passage/internal/webhook"
)

// ─── Lifecycle event helpers ──────────────────────────────────────────────────

func userSnapshot(u *user.User) webhook.UserSnapshot {
	if u == nil {
		return webhook.UserSnapshot{}
	}
	return webhook.UserSnapshot{
		ID:       u.ID,
		Username: u.Username,
		Email:    u.Email,
		Name:     u.Name,
		IsActive: u.IsActive,
	}
}

func appSnapshot(a *app.App) *webhook.AppSnapshot {
	if a == nil {
		return nil
	}
	return &webhook.AppSnapshot{
		ID:   a.ID,
		Slug: a.Slug,
		Name: a.Name,
	}
}

func appSnapshots(apps []*app.App) []webhook.AppSnapshot {
	if len(apps) == 0 {
		return nil
	}
	out := make([]webhook.AppSnapshot, 0, len(apps))
	for _, a := range apps {
		if a != nil {
			out = append(out, webhook.AppSnapshot{
				ID:   a.ID,
				Slug: a.Slug,
				Name: a.Name,
			})
		}
	}
	return out
}

func (h *Handler) notifyUserLifecycle(ctx context.Context, r *http.Request, eventType string, u *user.User, userApps []*app.App) {
	if u == nil {
		return
	}
	if h.webhooks != nil {
		if err := h.webhooks.Dispatch(ctx, webhook.Event{
			Type: eventType,
			User: userSnapshot(u),
			Apps: appSnapshots(userApps),
		}); err != nil {
			h.logger.Warn("admin: dispatch user lifecycle webhook", "event", eventType, "user_id", u.ID, "error", err)
		}
	}
	if h.authRecorder != nil {
		var authEvent string
		switch eventType {
		case webhook.EventUserDeactivated:
			authEvent = authlog.EventUserDeactivated
		case webhook.EventUserReactivated:
			authEvent = authlog.EventUserReactivated
		case webhook.EventUserDeleted:
			authEvent = authlog.EventUserDeleted
		}
		if authEvent != "" {
			h.authRecorder.Record(ctx, authlog.Event{
				Event:     authEvent,
				Outcome:   authlog.OutcomeSuccess,
				UserID:    u.ID,
				Username:  u.Username,
				IP:        authlog.ClientIP(r),
				UserAgent: r.UserAgent(),
			})
		}
	}
}

func (h *Handler) notifyAccessGranted(ctx context.Context, r *http.Request, userID, appID string, u *user.User, a *app.App) {
	if u == nil && h.userStore != nil {
		if fetched, err := h.userStore.GetByID(ctx, userID); err == nil {
			u = fetched
		}
	}
	if a == nil && h.apps != nil {
		if fetched, err := h.apps.GetByID(ctx, appID); err == nil {
			a = fetched
		}
	}

	if h.webhooks != nil && u != nil && a != nil {
		if err := h.webhooks.Dispatch(ctx, webhook.Event{
			Type: webhook.EventAppAccessGranted,
			User: userSnapshot(u),
			App:  appSnapshot(a),
		}); err != nil {
			h.logger.Warn("admin: dispatch app.access_granted webhook", "user_id", userID, "app_id", appID, "error", err)
		}
	}

	if h.authRecorder != nil {
		username := userID
		if u != nil {
			username = u.Username
		}
		detail := "app=" + appID
		if a != nil {
			detail = "app=" + a.Slug
		}
		h.authRecorder.Record(ctx, authlog.Event{
			Event:     authlog.EventAppAccessGranted,
			Outcome:   authlog.OutcomeSuccess,
			UserID:    userID,
			Username:  username,
			IP:        authlog.ClientIP(r),
			UserAgent: r.UserAgent(),
			Detail:    detail,
		})
	}
}

func (h *Handler) notifyAccessRevoked(ctx context.Context, r *http.Request, userID, appID string, u *user.User, a *app.App) {
	if u == nil && h.userStore != nil {
		if fetched, err := h.userStore.GetByID(ctx, userID); err == nil {
			u = fetched
		}
	}
	if a == nil && h.apps != nil {
		if fetched, err := h.apps.GetByID(ctx, appID); err == nil {
			a = fetched
		}
	}

	if h.oauthLifecycle != nil {
		if err := h.oauthLifecycle.RevokeAllByUserAndApp(ctx, userID, appID); err != nil {
			h.logger.Warn("admin: revoke oauth tokens for app access", "user_id", userID, "app_id", appID, "error", err)
		}
		if a != nil {
			h.oauthLifecycle.NotifyBackchannelLogoutUserApp(ctx, userID, a)
		}
	}

	if h.webhooks != nil && u != nil && a != nil {
		if err := h.webhooks.Dispatch(ctx, webhook.Event{
			Type: webhook.EventAppAccessRevoked,
			User: userSnapshot(u),
			App:  appSnapshot(a),
		}); err != nil {
			h.logger.Warn("admin: dispatch app.access_revoked webhook", "user_id", userID, "app_id", appID, "error", err)
		}
	}

	if h.authRecorder != nil {
		username := userID
		if u != nil {
			username = u.Username
		}
		detail := "app=" + appID
		if a != nil {
			detail = "app=" + a.Slug
		}
		h.authRecorder.Record(ctx, authlog.Event{
			Event:     authlog.EventAppAccessRevoked,
			Outcome:   authlog.OutcomeSuccess,
			UserID:    userID,
			Username:  username,
			IP:        authlog.ClientIP(r),
			UserAgent: r.UserAgent(),
			Detail:    detail,
		})
	}
}

// ─── Template data and form helpers ───────────────────────────────────────────

type webhookRow struct {
	Webhook *webhook.Webhook
	Scope   string
}

type webhooksPageData struct {
	basePage
	Webhooks      []webhookRow
	AllApps       []*app.App
	AllEvents     []string
	IsEdit        bool
	EditWebhook   *webhook.Webhook
	DraftWebhook  *webhook.Webhook
	CheckedEvents map[string]bool
	SelectedAppID string
}

type appWebhooksPageData struct {
	basePage
	appTabs
	Webhooks      []*webhook.Webhook
	AllEvents     []string
	IsEdit        bool
	EditWebhook   *webhook.Webhook
	DraftWebhook  *webhook.Webhook
	CheckedEvents map[string]bool
}

func defaultDraftWebhook() *webhook.Webhook {
	return &webhook.Webhook{
		Enabled:        true,
		TimeoutSeconds: 10,
	}
}

func checkedEventsMap(events []string) map[string]bool {
	m := make(map[string]bool, len(events))
	for _, ev := range events {
		m[ev] = true
	}
	return m
}

func (h *Handler) parseWebhookForm(r *http.Request, fixedAppID *string, appsByID map[string]*app.App) (w *webhook.Webhook, clearSecret bool, selectedAppID string, errMsg string) {
	urlStr := strings.TrimSpace(r.FormValue("url"))

	timeout := 10
	rawTimeout := strings.TrimSpace(r.FormValue("timeout_seconds"))
	if rawTimeout != "" {
		n, err := strconv.Atoi(rawTimeout)
		if err != nil || n < 1 || n > 60 {
			errMsg = "Timeout must be a whole number between 1 and 60 seconds."
		} else {
			timeout = n
		}
	}

	var events []string
	for _, ev := range r.Form["events"] {
		ev = strings.TrimSpace(ev)
		if webhook.IsKnownEvent(ev) && !slices.Contains(events, ev) {
			events = append(events, ev)
		}
	}

	var appPtr *string
	if fixedAppID != nil {
		id := *fixedAppID
		appPtr = &id
		selectedAppID = id
	} else {
		selectedAppID = strings.TrimSpace(r.FormValue("app_id"))
		if selectedAppID != "" {
			if _, ok := appsByID[selectedAppID]; !ok {
				if errMsg == "" {
					errMsg = "Selected application was not found."
				}
			} else {
				id := selectedAppID
				appPtr = &id
			}
		}
	}

	if errMsg == "" {
		if err := webhook.ValidateURL(urlStr); err != nil {
			errMsg = "Webhook URL must be a valid http or https URL with a host."
		}
	}

	w = &webhook.Webhook{
		AppID:          appPtr,
		URL:            urlStr,
		Secret:         r.FormValue("secret"),
		Events:         events,
		Enabled:        r.FormValue("enabled") == "on",
		TimeoutSeconds: timeout,
	}
	clearSecret = r.FormValue("clear_secret") == "on"
	return w, clearSecret, selectedAppID, errMsg
}

func (h *Handler) loadAppsIndex(ctx context.Context) ([]*app.App, map[string]*app.App, error) {
	if h.apps == nil {
		return nil, map[string]*app.App{}, nil
	}
	allApps, err := h.apps.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]*app.App, len(allApps))
	for _, a := range allApps {
		byID[a.ID] = a
	}
	return allApps, byID, nil
}

// ─── Global webhooks handlers ─────────────────────────────────────────────────

func (h *Handler) renderGlobalWebhooks(w http.ResponseWriter, r *http.Request, bp basePage, editID string, draft *webhook.Webhook, editWebhook *webhook.Webhook, selectedAppID string) {
	ctx := r.Context()
	list, err := h.webhooks.ListAll(ctx)
	if err != nil {
		h.logger.Error("admin: list lifecycle webhooks", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	allApps, appsByID, err := h.loadAppsIndex(ctx)
	if err != nil {
		h.logger.Error("admin: list apps for webhooks", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	rows := make([]webhookRow, len(list))
	for i, wh := range list {
		wh.Secret = ""
		scope := "Global"
		if wh.AppID != nil {
			if a, ok := appsByID[*wh.AppID]; ok {
				scope = a.Name
			} else {
				scope = *wh.AppID
			}
		}
		rows[i] = webhookRow{Webhook: wh, Scope: scope}
	}

	isEdit := false
	if editWebhook != nil {
		isEdit = true
		editWebhook.Secret = ""
	} else if editID != "" {
		found, err := h.webhooks.GetByID(ctx, editID)
		if err != nil {
			if errors.Is(err, webhook.ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			h.logger.Error("admin: load webhook for edit", "id", editID, "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		found.Secret = ""
		isEdit = true
		editWebhook = found
		if draft == nil {
			draft = found
		}
		if found.AppID != nil {
			selectedAppID = *found.AppID
		}
	}

	if draft == nil {
		draft = defaultDraftWebhook()
	}

	h.render(w, r, "admin-webhooks", webhooksPageData{
		basePage:      bp,
		Webhooks:      rows,
		AllApps:       allApps,
		AllEvents:     webhook.AllEvents(),
		IsEdit:        isEdit,
		EditWebhook:   editWebhook,
		DraftWebhook:  draft,
		CheckedEvents: checkedEventsMap(draft.Events),
		SelectedAppID: selectedAppID,
	})
}

// GetWebhooks renders the global lifecycle webhooks management page.
func (h *Handler) GetWebhooks(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	h.renderGlobalWebhooks(w, r, h.baseQueryFlash(r, "webhooks"), r.URL.Query().Get("edit"), nil, nil, "")
}

// PostCreateWebhook creates a new lifecycle webhook (global or app-scoped).
func (h *Handler) PostCreateWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/webhooks?flash=error", http.StatusFound)
		return
	}
	ctx := r.Context()
	_, appsByID, err := h.loadAppsIndex(ctx)
	if err != nil {
		h.logger.Error("admin: list apps for create webhook", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	wh, _, selectedAppID, errMsg := h.parseWebhookForm(r, nil, appsByID)
	if errMsg != "" {
		wh.Secret = ""
		h.renderGlobalWebhooks(w, r, h.baseFlash(r, "webhooks", &Flash{Type: "error", Message: errMsg}), "", wh, nil, selectedAppID)
		return
	}

	if err := h.webhooks.Create(ctx, wh); err != nil {
		h.logger.Error("admin: create lifecycle webhook", "error", err)
		wh.Secret = ""
		h.renderGlobalWebhooks(w, r, h.baseFlash(r, "webhooks", &Flash{Type: "error", Message: "Failed to save webhook."}), "", wh, nil, selectedAppID)
		return
	}

	h.logAudit(r, AuditActionWebhookCreate, "webhook", wh.ID, wh.URL)
	http.Redirect(w, r, "/admin/webhooks?flash=webhook-created", http.StatusFound)
}

// PostUpdateWebhook updates an existing lifecycle webhook.
func (h *Handler) PostUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/webhooks?flash=error", http.StatusFound)
		return
	}
	ctx := r.Context()
	webhookID := chi.URLParam(r, "webhookId")

	existing, err := h.webhooks.GetByID(ctx, webhookID)
	if err != nil {
		if errors.Is(err, webhook.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("admin: load webhook for update", "id", webhookID, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	existing.Secret = ""

	_, appsByID, err := h.loadAppsIndex(ctx)
	if err != nil {
		h.logger.Error("admin: list apps for update webhook", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	wh, clearSecret, selectedAppID, errMsg := h.parseWebhookForm(r, nil, appsByID)
	wh.ID = existing.ID
	wh.HasSecret = existing.HasSecret
	if errMsg != "" {
		wh.Secret = ""
		h.renderGlobalWebhooks(w, r, h.baseFlash(r, "webhooks", &Flash{Type: "error", Message: errMsg}), webhookID, wh, existing, selectedAppID)
		return
	}

	if err := h.webhooks.Update(ctx, wh, clearSecret); err != nil {
		h.logger.Error("admin: update lifecycle webhook", "id", webhookID, "error", err)
		wh.Secret = ""
		h.renderGlobalWebhooks(w, r, h.baseFlash(r, "webhooks", &Flash{Type: "error", Message: "Failed to save webhook."}), webhookID, wh, existing, selectedAppID)
		return
	}

	h.logAudit(r, AuditActionWebhookUpdate, "webhook", wh.ID, wh.URL)
	http.Redirect(w, r, "/admin/webhooks?flash=webhook-updated", http.StatusFound)
}

// PostDeleteWebhook deletes a lifecycle webhook.
func (h *Handler) PostDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	ctx := r.Context()
	webhookID := chi.URLParam(r, "webhookId")

	existing, err := h.webhooks.GetByID(ctx, webhookID)
	if err != nil {
		if errors.Is(err, webhook.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("admin: load webhook for delete", "id", webhookID, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.webhooks.Delete(ctx, webhookID); err != nil {
		h.logger.Error("admin: delete lifecycle webhook", "id", webhookID, "error", err)
		http.Redirect(w, r, "/admin/webhooks?flash=error", http.StatusFound)
		return
	}

	h.logAudit(r, AuditActionWebhookDelete, "webhook", webhookID, existing.URL)
	http.Redirect(w, r, "/admin/webhooks?flash=webhook-deleted", http.StatusFound)
}

// PostTestWebhook queues a synthetic webhook.test delivery for a webhook.
func (h *Handler) PostTestWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	ctx := r.Context()
	webhookID := chi.URLParam(r, "webhookId")

	if err := h.webhooks.SendTest(ctx, webhookID); err != nil {
		if errors.Is(err, webhook.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("admin: send test webhook", "id", webhookID, "error", err)
		http.Redirect(w, r, "/admin/webhooks?flash=error", http.StatusFound)
		return
	}

	http.Redirect(w, r, "/admin/webhooks?flash=webhook-tested", http.StatusFound)
}

// ─── App-scoped webhooks handlers ─────────────────────────────────────────────

func (h *Handler) renderAppWebhooks(w http.ResponseWriter, r *http.Request, a *app.App, bp basePage, editID string, draft *webhook.Webhook, editWebhook *webhook.Webhook) {
	ctx := r.Context()
	list, err := h.webhooks.ListByApp(ctx, a.ID)
	if err != nil {
		h.logger.Error("admin: list app webhooks", "app_id", a.ID, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	for _, wh := range list {
		wh.Secret = ""
	}

	isEdit := false
	if editWebhook != nil {
		isEdit = true
		editWebhook.Secret = ""
	} else if editID != "" {
		found, err := h.webhooks.GetByID(ctx, editID)
		if err != nil {
			if errors.Is(err, webhook.ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			h.logger.Error("admin: load app webhook for edit", "app_id", a.ID, "id", editID, "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if found.AppID == nil || *found.AppID != a.ID {
			http.NotFound(w, r)
			return
		}
		found.Secret = ""
		isEdit = true
		editWebhook = found
		if draft == nil {
			draft = found
		}
	}

	if draft == nil {
		draft = defaultDraftWebhook()
	}

	h.render(w, r, "admin-app-webhooks", appWebhooksPageData{
		basePage:      bp,
		appTabs:       appTabs{App: a, ActiveTab: "webhooks"},
		Webhooks:      list,
		AllEvents:     webhook.AllEvents(),
		IsEdit:        isEdit,
		EditWebhook:   editWebhook,
		DraftWebhook:  draft,
		CheckedEvents: checkedEventsMap(draft.Events),
	})
}

// GetAppWebhooks renders the webhooks tab for a single application.
func (h *Handler) GetAppWebhooks(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	a, ok := h.getAppForAdmin(w, r, "webhooks tab")
	if !ok {
		return
	}
	h.renderAppWebhooks(w, r, a, h.baseQueryFlash(r, "apps"), r.URL.Query().Get("edit"), nil, nil)
}

// PostCreateAppWebhook creates a webhook scoped to a single application.
func (h *Handler) PostCreateAppWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	a, ok := h.getAppForAdmin(w, r, "create app webhook")
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=error", a.ID), http.StatusFound)
		return
	}
	ctx := r.Context()

	wh, _, _, errMsg := h.parseWebhookForm(r, &a.ID, nil)
	if errMsg != "" {
		wh.Secret = ""
		h.renderAppWebhooks(w, r, a, h.baseFlash(r, "apps", &Flash{Type: "error", Message: errMsg}), "", wh, nil)
		return
	}

	if err := h.webhooks.Create(ctx, wh); err != nil {
		h.logger.Error("admin: create app webhook", "app_id", a.ID, "error", err)
		wh.Secret = ""
		h.renderAppWebhooks(w, r, a, h.baseFlash(r, "apps", &Flash{Type: "error", Message: "Failed to save webhook."}), "", wh, nil)
		return
	}

	h.logAudit(r, AuditActionWebhookCreate, "webhook", wh.ID, wh.URL)
	http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=webhook-created", a.ID), http.StatusFound)
}

// PostUpdateAppWebhook updates a webhook belonging to an application.
func (h *Handler) PostUpdateAppWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	a, ok := h.getAppForAdmin(w, r, "update app webhook")
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=error", a.ID), http.StatusFound)
		return
	}
	ctx := r.Context()
	webhookID := chi.URLParam(r, "webhookId")

	existing, err := h.webhooks.GetByID(ctx, webhookID)
	if err != nil {
		if errors.Is(err, webhook.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("admin: load app webhook for update", "app_id", a.ID, "id", webhookID, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if existing.AppID == nil || *existing.AppID != a.ID {
		http.NotFound(w, r)
		return
	}
	existing.Secret = ""

	wh, clearSecret, _, errMsg := h.parseWebhookForm(r, &a.ID, nil)
	wh.ID = existing.ID
	wh.HasSecret = existing.HasSecret
	if errMsg != "" {
		wh.Secret = ""
		h.renderAppWebhooks(w, r, a, h.baseFlash(r, "apps", &Flash{Type: "error", Message: errMsg}), webhookID, wh, existing)
		return
	}

	if err := h.webhooks.Update(ctx, wh, clearSecret); err != nil {
		h.logger.Error("admin: update app webhook", "app_id", a.ID, "id", webhookID, "error", err)
		wh.Secret = ""
		h.renderAppWebhooks(w, r, a, h.baseFlash(r, "apps", &Flash{Type: "error", Message: "Failed to save webhook."}), webhookID, wh, existing)
		return
	}

	h.logAudit(r, AuditActionWebhookUpdate, "webhook", wh.ID, wh.URL)
	http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=webhook-updated", a.ID), http.StatusFound)
}

// PostDeleteAppWebhook deletes a webhook belonging to an application.
func (h *Handler) PostDeleteAppWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	a, ok := h.getAppForAdmin(w, r, "delete app webhook")
	if !ok {
		return
	}
	ctx := r.Context()
	webhookID := chi.URLParam(r, "webhookId")

	existing, err := h.webhooks.GetByID(ctx, webhookID)
	if err != nil {
		if errors.Is(err, webhook.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("admin: load app webhook for delete", "app_id", a.ID, "id", webhookID, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if existing.AppID == nil || *existing.AppID != a.ID {
		http.NotFound(w, r)
		return
	}

	if err := h.webhooks.Delete(ctx, webhookID); err != nil {
		h.logger.Error("admin: delete app webhook", "app_id", a.ID, "id", webhookID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=error", a.ID), http.StatusFound)
		return
	}

	h.logAudit(r, AuditActionWebhookDelete, "webhook", webhookID, existing.URL)
	http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=webhook-deleted", a.ID), http.StatusFound)
}

// PostTestAppWebhook queues a synthetic webhook.test delivery for an app webhook.
func (h *Handler) PostTestAppWebhook(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	a, ok := h.getAppForAdmin(w, r, "test app webhook")
	if !ok {
		return
	}
	ctx := r.Context()
	webhookID := chi.URLParam(r, "webhookId")

	existing, err := h.webhooks.GetByID(ctx, webhookID)
	if err != nil {
		if errors.Is(err, webhook.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("admin: load app webhook for test", "app_id", a.ID, "id", webhookID, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if existing.AppID == nil || *existing.AppID != a.ID {
		http.NotFound(w, r)
		return
	}

	if err := h.webhooks.SendTest(ctx, webhookID); err != nil {
		h.logger.Error("admin: send test app webhook", "app_id", a.ID, "id", webhookID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=error", a.ID), http.StatusFound)
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/admin/apps/%s/webhooks?flash=webhook-tested", a.ID), http.StatusFound)
}

// ─── Delivery retry handler ───────────────────────────────────────────────────

// PostRetryWebhookDelivery resets a webhook delivery to pending so the
// dispatcher retries it immediately.
func (h *Handler) PostRetryWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	if h.webhooks == nil {
		http.Error(w, "Lifecycle webhooks are not available.", http.StatusInternalServerError)
		return
	}
	deliveryID := chi.URLParam(r, "deliveryId")
	if err := h.webhooks.RetryDelivery(r.Context(), deliveryID); err != nil {
		if !errors.Is(err, webhook.ErrNotFound) {
			h.logger.Error("admin: retry webhook delivery", "delivery_id", deliveryID, "error", err)
		}
		http.Redirect(w, r, "/admin/logs?tab=webhooks&flash=error", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/admin/logs?tab=webhooks&flash=webhook-retried", http.StatusFound)
}
