package oauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
)

const (
	backchannelLogoutTokenTTL = 2 * time.Minute
	backchannelLogoutEventURI = "http://schemas.openid.net/event/backchannel-logout"
)

// buildLogoutToken constructs and signs an OIDC Back-Channel Logout 1.0
// logout_token JWT. A logout token always carries typ "logout+jwt", jti, and the
// backchannel-logout events claim, and never carries a nonce.
func (s *Service) buildLogoutToken(clientID, userID, sid string) (string, error) {
	jti, err := generateToken()
	if err != nil {
		return "", fmt.Errorf("oauth build logout token: %w", err)
	}

	now := time.Now().UTC()
	claims := jwtlib.MapClaims{
		"iss": s.baseURL,
		"sub": userID,
		"aud": jwtlib.ClaimStrings{clientID},
		"iat": now.Unix(),
		"exp": now.Add(backchannelLogoutTokenTTL).Unix(),
		"jti": jti,
		"events": map[string]any{
			backchannelLogoutEventURI: map[string]any{},
		},
	}
	if sid != "" {
		claims["sid"] = sid
	}

	key, err := s.CurrentSigningKey()
	if err != nil {
		return "", fmt.Errorf("oauth build logout token: %w", err)
	}
	token := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, claims)
	token.Header["typ"] = "logout+jwt"
	token.Header["kid"] = key.KID
	signed, err := token.SignedString(key.privateKey)
	if err != nil {
		return "", fmt.Errorf("oauth sign logout token: %w", err)
	}
	return signed, nil
}

// NotifyBackchannelLogoutSession dispatches back-channel logout tokens to
// every OAuth client associated with the given browser session and removes the
// tracked session mappings. Delivery runs asynchronously and is drained by Close.
func (s *Service) NotifyBackchannelLogoutSession(ctx context.Context, sessionID, userID string) {
	if sessionID == "" || userID == "" {
		return
	}

	sessions, err := s.store.ListBackchannelSessionsBySession(ctx, sessionID, userID)
	if err != nil {
		s.logger.Warn("oauth backchannel logout: list sessions failed", "user_id", userID, "error", err)
		return
	}
	if len(sessions) == 0 {
		return
	}

	if err := s.store.DeleteBackchannelSessionsBySession(ctx, sessionID, userID); err != nil {
		s.logger.Warn("oauth backchannel logout: delete sessions failed", "user_id", userID, "error", err)
	}

	for _, bs := range sessions {
		a, err := s.apps.GetByID(ctx, bs.AppID)
		if err != nil || a == nil || !a.OAuthEnabled || a.BackchannelLogoutURI == "" {
			continue
		}
		s.dispatchBackchannelLogout(ctx, a, userID, bs.SessionID)
	}
}

// NotifyBackchannelLogoutUser dispatches back-channel logout tokens across all
// apps for userID (used when a user is deactivated, deleted, or all their
// sessions are revoked) and removes their tracked back-channel sessions.
func (s *Service) NotifyBackchannelLogoutUser(ctx context.Context, userID string, apps []*app.App) {
	if userID == "" {
		return
	}

	sessions, err := s.store.ListBackchannelSessionsByUser(ctx, userID)
	if err != nil {
		s.logger.Warn("oauth backchannel logout: list user sessions failed", "user_id", userID, "error", err)
		sessions = nil
	}
	if err := s.store.DeleteBackchannelSessionsByUser(ctx, userID); err != nil {
		s.logger.Warn("oauth backchannel logout: delete user sessions failed", "user_id", userID, "error", err)
	}

	sidsByApp := make(map[string][]string)
	for _, bs := range sessions {
		sidsByApp[bs.AppID] = append(sidsByApp[bs.AppID], bs.SessionID)
	}

	seen := make(map[string]bool, len(apps))
	ordered := make([]*app.App, 0, len(apps)+len(sidsByApp))
	for _, a := range apps {
		if a == nil || seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		ordered = append(ordered, a)
	}
	for appID := range sidsByApp {
		if seen[appID] {
			continue
		}
		seen[appID] = true
		a, err := s.apps.GetByID(ctx, appID)
		if err != nil || a == nil {
			continue
		}
		ordered = append(ordered, a)
	}

	for _, a := range ordered {
		s.notifyAppSessions(ctx, a, userID, sidsByApp[a.ID])
	}
}

// NotifyBackchannelLogoutUserApp dispatches back-channel logout tokens for a
// single user and app (used when access to that app is revoked) and removes
// matching tracked back-channel sessions.
func (s *Service) NotifyBackchannelLogoutUserApp(ctx context.Context, userID string, a *app.App) {
	if userID == "" || a == nil || !a.OAuthEnabled || a.BackchannelLogoutURI == "" {
		return
	}

	sessions, err := s.store.ListBackchannelSessionsByUserAndApp(ctx, userID, a.ID)
	if err != nil {
		s.logger.Warn("oauth backchannel logout: list user app sessions failed", "user_id", userID, "app_id", a.ID, "error", err)
		sessions = nil
	}
	if err := s.store.DeleteBackchannelSessionsByUserAndApp(ctx, userID, a.ID); err != nil {
		s.logger.Warn("oauth backchannel logout: delete user app sessions failed", "user_id", userID, "app_id", a.ID, "error", err)
	}

	sids := make([]string, 0, len(sessions))
	for _, bs := range sessions {
		sids = append(sids, bs.SessionID)
	}
	s.notifyAppSessions(ctx, a, userID, sids)
}

func (s *Service) notifyAppSessions(ctx context.Context, a *app.App, userID string, sids []string) {
	if a == nil || !a.OAuthEnabled || a.BackchannelLogoutURI == "" {
		return
	}
	if len(sids) > 0 {
		for _, sid := range sids {
			s.dispatchBackchannelLogout(ctx, a, userID, sid)
		}
		return
	}
	if !a.BackchannelLogoutSessionRequired {
		s.dispatchBackchannelLogout(ctx, a, userID, "")
	}
}

func (s *Service) dispatchBackchannelLogout(ctx context.Context, a *app.App, userID, sid string) {
	logoutToken, err := s.buildLogoutToken(a.ClientID, userID, sid)
	if err != nil {
		s.logger.Warn("oauth backchannel logout: build token failed", "app_slug", a.Slug, "user_id", userID, "error", err)
		s.recordBackchannelEvent(context.WithoutCancel(ctx), userID, authlog.OutcomeFailure, fmt.Sprintf("app=%s error=build_token", a.Slug))
		return
	}

	bgCtx := context.WithoutCancel(ctx)
	s.bclWG.Add(1)
	go func() {
		defer s.bclWG.Done()
		postCtx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		s.sendBackchannelLogout(postCtx, a, userID, logoutToken)
	}()
}

func (s *Service) sendBackchannelLogout(ctx context.Context, a *app.App, userID, logoutToken string) {
	form := url.Values{"logout_token": {logoutToken}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.BackchannelLogoutURI, strings.NewReader(form.Encode()))
	if err != nil {
		s.logger.Warn("oauth backchannel logout: build request failed", "app_slug", a.Slug, "user_id", userID, "error", err)
		s.recordBackchannelEvent(ctx, userID, authlog.OutcomeFailure, fmt.Sprintf("app=%s error=invalid_request", a.Slug))
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.bclClient.Do(req)
	if err != nil {
		s.logger.Warn("oauth backchannel logout: delivery failed", "app_slug", a.Slug, "user_id", userID, "error", err)
		s.recordBackchannelEvent(ctx, userID, authlog.OutcomeFailure, fmt.Sprintf("app=%s error=%v", a.Slug, err))
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	detail := fmt.Sprintf("app=%s status=%d", a.Slug, resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.logger.Warn("oauth backchannel logout: unexpected status", "app_slug", a.Slug, "user_id", userID, "status", resp.StatusCode)
		s.recordBackchannelEvent(ctx, userID, authlog.OutcomeFailure, detail)
		return
	}

	s.logger.Info("oauth backchannel logout: delivered", "app_slug", a.Slug, "user_id", userID, "status", resp.StatusCode)
	s.recordBackchannelEvent(ctx, userID, authlog.OutcomeSuccess, detail)
}

func (s *Service) recordBackchannelEvent(ctx context.Context, userID, outcome, detail string) {
	if s.authEvents == nil {
		return
	}
	s.authEvents.Record(ctx, authlog.Event{
		Event:   authlog.EventBackchannelLogout,
		Outcome: outcome,
		UserID:  userID,
		Detail:  detail,
	})
}
