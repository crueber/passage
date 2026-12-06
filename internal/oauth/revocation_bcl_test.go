package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"

	"github.com/crueber/passage/internal/app"
	"github.com/crueber/passage/internal/authlog"
	"github.com/crueber/passage/internal/oauth"
	"github.com/crueber/passage/internal/session"
	"github.com/crueber/passage/internal/settings"
	"github.com/crueber/passage/internal/testutil"
	"github.com/crueber/passage/internal/user"
)

type stubSettingsReader struct {
	values map[string]string
	err    error
}

func (s *stubSettingsReader) Get(_ context.Context, key string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	v, ok := s.values[key]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

type recordingAuthEvents struct {
	mu     sync.Mutex
	events []authlog.Event
}

func (r *recordingAuthEvents) Record(_ context.Context, e authlog.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recordingAuthEvents) list() []authlog.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]authlog.Event, len(r.events))
	copy(out, r.events)
	return out
}

func TestStore_BulkDeleteAndBackchannelSessions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	store := oauth.NewStore(db)

	app1ID, user1ID := seedAppAndUser(t, db)
	app2ID, user2ID := seedAppAndUser(t, db)

	now := time.Now().UTC()
	c1 := &oauth.Code{
		AppID: app1ID, UserID: user1ID, RedirectURI: "https://a1/cb", Scopes: "openid",
		SessionID: "sess-pub-1", ImpersonatedBy: "admin-1", ExpiresAt: now.Add(time.Minute * 10),
	}
	c2 := &oauth.Code{
		AppID: app2ID, UserID: user1ID, RedirectURI: "https://a2/cb", Scopes: "openid",
		ExpiresAt: now.Add(time.Minute * 10),
	}
	c3 := &oauth.Code{
		AppID: app1ID, UserID: user2ID, RedirectURI: "https://a1/cb", Scopes: "openid",
		ExpiresAt: now.Add(time.Minute * 10),
	}
	for _, c := range []*oauth.Code{c1, c2, c3} {
		if err := store.CreateCode(ctx, c); err != nil {
			t.Fatalf("CreateCode: %v", err)
		}
	}

	gotC1, err := store.GetCode(ctx, c1.Code)
	if err != nil {
		t.Fatalf("GetCode: %v", err)
	}
	if gotC1.SessionID != "sess-pub-1" || gotC1.ImpersonatedBy != "admin-1" {
		t.Errorf("GetCode session/impersonated = (%q, %q), want (sess-pub-1, admin-1)", gotC1.SessionID, gotC1.ImpersonatedBy)
	}

	t1 := &oauth.Token{AppID: app1ID, UserID: user1ID, Scopes: "openid", ExpiresAt: now.Add(time.Hour)}
	t2 := &oauth.Token{AppID: app2ID, UserID: user1ID, Scopes: "openid", ExpiresAt: now.Add(time.Hour)}
	t3 := &oauth.Token{AppID: app1ID, UserID: user2ID, Scopes: "openid", ExpiresAt: now.Add(time.Hour)}
	for _, tok := range []*oauth.Token{t1, t2, t3} {
		if err := store.CreateToken(ctx, tok); err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
	}

	rt1 := &oauth.RefreshToken{AppID: app1ID, UserID: user1ID, Scopes: "openid", ExpiresAt: now.Add(time.Hour)}
	rt2 := &oauth.RefreshToken{AppID: app2ID, UserID: user1ID, Scopes: "openid", ExpiresAt: now.Add(time.Hour)}
	rt3 := &oauth.RefreshToken{AppID: app1ID, UserID: user2ID, Scopes: "openid", ExpiresAt: now.Add(time.Hour)}
	for _, rt := range []*oauth.RefreshToken{rt1, rt2, rt3} {
		if err := store.CreateRefreshToken(ctx, rt); err != nil {
			t.Fatalf("CreateRefreshToken: %v", err)
		}
	}

	// DeleteCodesByUserAndApp / Tokens / RefreshTokens only affect (user1, app1).
	if err := store.DeleteCodesByUserAndApp(ctx, user1ID, app1ID); err != nil {
		t.Fatalf("DeleteCodesByUserAndApp: %v", err)
	}
	if err := store.DeleteTokensByUserAndApp(ctx, user1ID, app1ID); err != nil {
		t.Fatalf("DeleteTokensByUserAndApp: %v", err)
	}
	if err := store.DeleteRefreshTokensByUserAndApp(ctx, user1ID, app1ID); err != nil {
		t.Fatalf("DeleteRefreshTokensByUserAndApp: %v", err)
	}

	if _, err := store.GetCode(ctx, c1.Code); !errors.Is(err, oauth.ErrCodeNotFound) {
		t.Errorf("c1 after DeleteCodesByUserAndApp = %v, want ErrCodeNotFound", err)
	}
	if _, err := store.GetCode(ctx, c2.Code); err != nil {
		t.Errorf("c2 should remain: %v", err)
	}
	if _, err := store.GetToken(ctx, t1.Token); !errors.Is(err, oauth.ErrTokenNotFound) {
		t.Errorf("t1 after DeleteTokensByUserAndApp = %v, want ErrTokenNotFound", err)
	}
	if _, err := store.GetToken(ctx, t2.Token); err != nil {
		t.Errorf("t2 should remain: %v", err)
	}
	if _, err := store.GetRefreshToken(ctx, rt1.Token); !errors.Is(err, oauth.ErrRefreshNotFound) {
		t.Errorf("rt1 after DeleteRefreshTokensByUserAndApp = %v, want ErrRefreshNotFound", err)
	}
	if _, err := store.GetRefreshToken(ctx, rt2.Token); err != nil {
		t.Errorf("rt2 should remain: %v", err)
	}

	// Delete*ByUser removes user1's remaining artifacts without touching user2.
	if err := store.DeleteCodesByUser(ctx, user1ID); err != nil {
		t.Fatalf("DeleteCodesByUser: %v", err)
	}
	if err := store.DeleteTokensByUser(ctx, user1ID); err != nil {
		t.Fatalf("DeleteTokensByUser: %v", err)
	}
	if err := store.DeleteRefreshTokensByUser(ctx, user1ID); err != nil {
		t.Fatalf("DeleteRefreshTokensByUser: %v", err)
	}
	if _, err := store.GetCode(ctx, c2.Code); !errors.Is(err, oauth.ErrCodeNotFound) {
		t.Errorf("c2 after DeleteCodesByUser = %v, want ErrCodeNotFound", err)
	}
	if _, err := store.GetCode(ctx, c3.Code); err != nil {
		t.Errorf("c3 (other user) should remain: %v", err)
	}
	if _, err := store.GetToken(ctx, t3.Token); err != nil {
		t.Errorf("t3 (other user) should remain: %v", err)
	}
	if _, err := store.GetRefreshToken(ctx, rt3.Token); err != nil {
		t.Errorf("rt3 (other user) should remain: %v", err)
	}

	// Backchannel session store lifecycle + upsert + DeleteExpired.
	if err := store.UpsertBackchannelSession(ctx, "sid-1", user1ID, app1ID, now.Add(time.Hour)); err != nil {
		t.Fatalf("UpsertBackchannelSession: %v", err)
	}
	if err := store.UpsertBackchannelSession(ctx, "sid-1", user1ID, app1ID, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("UpsertBackchannelSession update: %v", err)
	}
	if err := store.UpsertBackchannelSession(ctx, "sid-1", user1ID, app2ID, now.Add(time.Hour)); err != nil {
		t.Fatalf("UpsertBackchannelSession app2: %v", err)
	}
	if err := store.UpsertBackchannelSession(ctx, "sid-expired", user1ID, app1ID, now.Add(-time.Minute)); err != nil {
		t.Fatalf("UpsertBackchannelSession expired: %v", err)
	}

	bySess, err := store.ListBackchannelSessionsBySession(ctx, "sid-1", user1ID)
	if err != nil || len(bySess) != 2 {
		t.Fatalf("ListBackchannelSessionsBySession = %d (%v), want 2", len(bySess), err)
	}
	byUser, err := store.ListBackchannelSessionsByUser(ctx, user1ID)
	if err != nil || len(byUser) != 2 {
		t.Fatalf("ListBackchannelSessionsByUser = %d (%v), want 2 (expired excluded)", len(byUser), err)
	}
	byUserApp, err := store.ListBackchannelSessionsByUserAndApp(ctx, user1ID, app1ID)
	if err != nil || len(byUserApp) != 1 {
		t.Fatalf("ListBackchannelSessionsByUserAndApp = %d (%v), want 1", len(byUserApp), err)
	}

	if err := store.DeleteExpired(ctx); err != nil {
		t.Fatalf("DeleteExpired: %v", err)
	}
	var expiredCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM oauth_backchannel_sessions WHERE session_id = 'sid-expired'`).Scan(&expiredCount); err != nil {
		t.Fatalf("count expired: %v", err)
	}
	if expiredCount != 0 {
		t.Errorf("expired row survived DeleteExpired: %d", expiredCount)
	}

	if err := store.DeleteBackchannelSessionsByUserAndApp(ctx, user1ID, app1ID); err != nil {
		t.Fatalf("DeleteBackchannelSessionsByUserAndApp: %v", err)
	}
	if byUser, err = store.ListBackchannelSessionsByUser(ctx, user1ID); err != nil || len(byUser) != 1 {
		t.Errorf("remaining user sessions = %d (%v), want 1", len(byUser), err)
	}
	if err := store.DeleteBackchannelSessionsBySession(ctx, "sid-1", user1ID); err != nil {
		t.Fatalf("DeleteBackchannelSessionsBySession: %v", err)
	}
	if byUser, err = store.ListBackchannelSessionsByUser(ctx, user1ID); err != nil || len(byUser) != 0 {
		t.Errorf("sessions after DeleteBySession = %d (%v), want 0", len(byUser), err)
	}
}

func TestService_AccessRevocationAndInactiveApp_ValidateAndIntrospect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const (
		clientID    = "revoke-check-client"
		plainSecret = "revoke-check-secret"
		redirectURI = "https://rp.example.com/cb"
	)

	db := testutil.NewTestDB(t)
	testApp := buildTestApp(t, clientID, plainSecret, []string{redirectURI})
	testUser := &user.User{Username: "alice", Email: "alice@example.com", Name: "Alice"}
	sc := newTestServiceWithDB(t, db, testApp, testUser)

	code, err := sc.svc.Authorize(ctx, clientID, redirectURI, "openid", "", "", "", "", "", time.Now(), sc.userID, "127.0.0.1", "sid-1", "")
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	tokResp, err := sc.svc.ExchangeCode(ctx, code.Code, clientID, plainSecret, redirectURI, "", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	// Seed an opaque token as well to test the legacy opaque path.
	opaque := &oauth.Token{AppID: sc.appID, UserID: sc.userID, Scopes: "openid", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := sc.store.CreateToken(ctx, opaque); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// Baseline: all active when access is granted and app is active.
	if _, _, err := sc.svc.ValidateAccessToken(ctx, tokResp.AccessToken); err != nil {
		t.Fatalf("ValidateAccessToken(jwt) baseline: %v", err)
	}
	if _, _, err := sc.svc.ValidateAccessToken(ctx, opaque.Token); err != nil {
		t.Fatalf("ValidateAccessToken(opaque) baseline: %v", err)
	}
	for _, pair := range [][2]string{
		{tokResp.AccessToken, "access_token"},
		{opaque.Token, "access_token"},
		{tokResp.RefreshToken, "refresh_token"},
	} {
		info, err := sc.svc.IntrospectToken(ctx, pair[0], pair[1], clientID, plainSecret)
		if err != nil || info == nil || !info.Active {
			t.Fatalf("IntrospectToken(%s) baseline = (%+v, %v), want active", pair[1], info, err)
		}
	}

	// Revoke user's app access -> ValidateAccessToken returns ErrAccessRevoked, Introspect returns nil.
	sc.apps.access = false
	if _, _, err := sc.svc.ValidateAccessToken(ctx, tokResp.AccessToken); !errors.Is(err, oauth.ErrAccessRevoked) {
		t.Errorf("ValidateAccessToken(jwt, no access) = %v, want ErrAccessRevoked", err)
	}
	if _, _, err := sc.svc.ValidateAccessToken(ctx, opaque.Token); !errors.Is(err, oauth.ErrAccessRevoked) {
		t.Errorf("ValidateAccessToken(opaque, no access) = %v, want ErrAccessRevoked", err)
	}
	for _, pair := range [][2]string{
		{tokResp.AccessToken, "access_token"},
		{opaque.Token, "access_token"},
		{tokResp.RefreshToken, "refresh_token"},
	} {
		info, err := sc.svc.IntrospectToken(ctx, pair[0], pair[1], clientID, plainSecret)
		if err != nil || info != nil {
			t.Errorf("IntrospectToken(%s, no access) = (%+v, %v), want nil", pair[1], info, err)
		}
	}

	// Restore access, deactivate app -> ValidateAccessToken returns ErrAccessRevoked, Introspect returns nil.
	sc.apps.access = true
	testApp.IsActive = false
	if _, _, err := sc.svc.ValidateAccessToken(ctx, tokResp.AccessToken); !errors.Is(err, oauth.ErrAccessRevoked) {
		t.Errorf("ValidateAccessToken(jwt, inactive app) = %v, want ErrAccessRevoked", err)
	}
	if _, _, err := sc.svc.ValidateAccessToken(ctx, opaque.Token); !errors.Is(err, oauth.ErrAccessRevoked) {
		t.Errorf("ValidateAccessToken(opaque, inactive app) = %v, want ErrAccessRevoked", err)
	}
	for _, pair := range [][2]string{
		{tokResp.AccessToken, "access_token"},
		{opaque.Token, "access_token"},
		{tokResp.RefreshToken, "refresh_token"},
	} {
		info, err := sc.svc.IntrospectToken(ctx, pair[0], pair[1], clientID, plainSecret)
		if err != nil || info != nil {
			t.Errorf("IntrospectToken(%s, inactive app) = (%+v, %v), want nil", pair[1], info, err)
		}
	}
}

func TestService_ConfigurableAccessTokenTTL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const (
		clientID    = "ttl-client"
		plainSecret = "ttl-secret"
		redirectURI = "https://rp.example.com/cb"
	)

	tests := []struct {
		name        string
		settingVal  string
		wantSeconds int
	}{
		{name: "custom 10m", settingVal: "10", wantSeconds: 600},
		{name: "clamped min 1m", settingVal: "0", wantSeconds: 60},
		{name: "clamped negative 1m", settingVal: "-5", wantSeconds: 60},
		{name: "clamped max 1440m", settingVal: "5000", wantSeconds: 86400},
		{name: "malformed falls back 60m", settingVal: "abc", wantSeconds: 3600},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			testApp := buildTestApp(t, clientID, plainSecret, []string{redirectURI})
			testUser := &user.User{Username: "ttluser", Email: "ttl@example.com", Name: "TTL User"}
			sc := newTestServiceWithDB(t, db, testApp, testUser)
			sc.svc.SetSettings(&stubSettingsReader{values: map[string]string{
				settings.OAuthAccessTokenTTLMinutes: tc.settingVal,
			}})

			code, err := sc.svc.Authorize(ctx, clientID, redirectURI, "openid", "", "", "", "", "", time.Now(), sc.userID, "127.0.0.1", "", "")
			if err != nil {
				t.Fatalf("Authorize: %v", err)
			}
			resp, err := sc.svc.ExchangeCode(ctx, code.Code, clientID, plainSecret, redirectURI, "", "", "127.0.0.1")
			if err != nil {
				t.Fatalf("ExchangeCode: %v", err)
			}
			if resp.ExpiresIn != tc.wantSeconds {
				t.Errorf("ExchangeCode ExpiresIn = %d, want %d", resp.ExpiresIn, tc.wantSeconds)
			}

			refreshed, err := sc.svc.RefreshTokens(ctx, resp.RefreshToken, clientID, plainSecret, "", "", "127.0.0.1")
			if err != nil {
				t.Fatalf("RefreshTokens: %v", err)
			}
			if refreshed.ExpiresIn != tc.wantSeconds {
				t.Errorf("RefreshTokens ExpiresIn = %d, want %d", refreshed.ExpiresIn, tc.wantSeconds)
			}
		})
	}
}

func TestService_ImpersonationSafeguardsAndSID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const (
		clientID    = "imp-client"
		plainSecret = "imp-secret"
		redirectURI = "https://rp.example.com/cb"
	)

	db := testutil.NewTestDB(t)
	testApp := buildTestApp(t, clientID, plainSecret, []string{redirectURI})
	testUser := &user.User{Username: "target", Email: "target@example.com", Name: "Target"}
	sc := newTestServiceWithDB(t, db, testApp, testUser)
	// Configured TTL is 60m, which must be capped to 15m for impersonated tokens.
	sc.svc.SetSettings(&stubSettingsReader{values: map[string]string{
		settings.OAuthAccessTokenTTLMinutes: "60",
	}})

	code, err := sc.svc.Authorize(ctx, clientID, redirectURI, "openid", "", "", "", "", "", time.Now(), sc.userID, "127.0.0.1", "pub-sess-123", "admin-user-99")
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	resp, err := sc.svc.ExchangeCode(ctx, code.Code, clientID, plainSecret, redirectURI, "", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	if resp.RefreshToken != "" {
		t.Errorf("RefreshToken = %q, want empty when impersonated", resp.RefreshToken)
	}
	var rtCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM oauth_refresh_tokens WHERE user_id = ?`, sc.userID).Scan(&rtCount); err != nil {
		t.Fatalf("count refresh tokens: %v", err)
	}
	if rtCount != 0 {
		t.Errorf("oauth_refresh_tokens rows = %d, want 0 when impersonated", rtCount)
	}
	if resp.ExpiresIn != 15*60 {
		t.Errorf("ExpiresIn = %d, want 900 (15m cap)", resp.ExpiresIn)
	}

	// Verify both id_token and access_token carry act={"sub":"admin-user-99"} and id_token carries sid.
	key, err := sc.svc.CurrentSigningKey()
	if err != nil {
		t.Fatalf("CurrentSigningKey: %v", err)
	}
	parseClaims := func(raw string) jwtlib.MapClaims {
		claims := jwtlib.MapClaims{}
		if _, err := jwtlib.ParseWithClaims(raw, claims, func(*jwtlib.Token) (any, error) {
			return key.PublicKey(), nil
		}); err != nil {
			t.Fatalf("parse JWT: %v", err)
		}
		return claims
	}

	idClaims := parseClaims(resp.IDToken)
	if idClaims["sid"] != "pub-sess-123" {
		t.Errorf("id_token sid = %v, want pub-sess-123", idClaims["sid"])
	}
	idAct, _ := idClaims["act"].(map[string]any)
	if idAct["sub"] != "admin-user-99" {
		t.Errorf("id_token act = %v, want {sub: admin-user-99}", idClaims["act"])
	}

	atClaims := parseClaims(resp.AccessToken)
	atAct, _ := atClaims["act"].(map[string]any)
	if atAct["sub"] != "admin-user-99" {
		t.Errorf("access_token act = %v, want {sub: admin-user-99}", atClaims["act"])
	}
}

func TestService_BackchannelLogout_EndToEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var (
		mu       sync.Mutex
		received []string
		headers  []string
		status   = http.StatusOK
	)
	rpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		headers = append(headers, r.Header.Get("Content-Type"))
		received = append(received, r.PostFormValue("logout_token"))
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer rpServer.Close()

	const (
		clientID    = "bcl-client"
		plainSecret = "bcl-secret"
		redirectURI = "https://rp.example.com/cb"
	)
	testApp := buildTestApp(t, clientID, plainSecret, []string{redirectURI})
	testApp.Slug = "bcl-app"
	testApp.BackchannelLogoutURI = rpServer.URL + "/bcl"
	testApp.BackchannelLogoutSessionRequired = true
	testUser := &user.User{Username: "bcluser", Email: "bcl@example.com", Name: "BCL User"}

	sv := &fakeSessionValidator{}
	stack := buildHandlerTestStack(t, sv, testApp, testUser)
	sv.sess = &session.Session{ID: "raw-sess-tok", PublicID: "public-sid-1", UserID: testUser.ID}
	sv.u = testUser
	sv.onRevoke = stack.svc.NotifyBackchannelLogoutSession

	events := &recordingAuthEvents{}
	stack.svc.SetAuthRecorder(events)

	// 1. Discovery exposes backchannel_logout_supported + backchannel_logout_session_supported.
	r := newTestRouter(stack.handler)
	discRec := httptest.NewRecorder()
	r.ServeHTTP(discRec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var doc map[string]any
	if err := json.NewDecoder(discRec.Body).Decode(&doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if doc["backchannel_logout_supported"] != true || doc["backchannel_logout_session_supported"] != true {
		t.Errorf("discovery flags = (%v, %v), want (true, true)",
			doc["backchannel_logout_supported"], doc["backchannel_logout_session_supported"])
	}

	// 2. Authorize & ExchangeCode tracks oauth_backchannel_sessions when sessionID and BackchannelLogoutURI are set.
	code, err := stack.svc.Authorize(ctx, clientID, redirectURI, "openid", "", "", "", "", "", time.Now(), testUser.ID, "127.0.0.1", "public-sid-1", "")
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if _, err := stack.svc.ExchangeCode(ctx, code.Code, clientID, plainSecret, redirectURI, "", "", "127.0.0.1"); err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	tracked, err := stack.store.ListBackchannelSessionsBySession(ctx, "public-sid-1", testUser.ID)
	if err != nil || len(tracked) != 1 {
		t.Fatalf("tracked sessions = %d (%v), want 1", len(tracked), err)
	}

	// 3. Handler.Logout triggers NotifyBackchannelLogoutSession before revoking the session.
	logoutReq := httptest.NewRequest(http.MethodGet, "/oauth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: testConfig().Session.EffectiveCookieName(), Value: "raw-sess-tok"})
	logoutRec := httptest.NewRecorder()
	r.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusFound {
		t.Fatalf("Logout status = %d, want 302", logoutRec.Code)
	}
	stack.svc.Close()

	mu.Lock()
	if len(received) != 1 {
		mu.Unlock()
		t.Fatalf("received %d logout tokens, want 1", len(received))
	}
	rawLogoutToken := received[0]
	ct := headers[0]
	mu.Unlock()

	if !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", ct)
	}

	// Verify logout_token header, claims, and cross-token rejection.
	key, err := stack.svc.CurrentSigningKey()
	if err != nil {
		t.Fatalf("CurrentSigningKey: %v", err)
	}
	claims := jwtlib.MapClaims{}
	parsed, err := jwtlib.ParseWithClaims(rawLogoutToken, claims, func(*jwtlib.Token) (any, error) {
		return key.PublicKey(), nil
	}, jwtlib.WithValidMethods([]string{"RS256"}))
	if err != nil {
		t.Fatalf("parse logout_token: %v", err)
	}
	if parsed.Header["typ"] != "logout+jwt" {
		t.Errorf("typ header = %v, want logout+jwt", parsed.Header["typ"])
	}
	if claims["iss"] != "https://auth.example.com" || claims["sub"] != testUser.ID || claims["sid"] != "public-sid-1" {
		t.Errorf("logout_token claims mismatch: iss=%v sub=%v sid=%v", claims["iss"], claims["sub"], claims["sid"])
	}
	if _, hasNonce := claims["nonce"]; hasNonce {
		t.Error("logout_token must not carry nonce")
	}
	evClaim, _ := claims["events"].(map[string]any)
	if _, ok := evClaim["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		t.Errorf("logout_token missing backchannel-logout event: %v", claims["events"])
	}
	if _, err := stack.svc.ClientForIDTokenHint(ctx, rawLogoutToken); !errors.Is(err, oauth.ErrInvalidIDTokenHint) {
		t.Errorf("ClientForIDTokenHint accepted logout_token: %v", err)
	}
	if _, _, err := stack.svc.ValidateAccessToken(ctx, rawLogoutToken); err == nil {
		t.Error("ValidateAccessToken accepted logout_token")
	}

	// Verify tracked session was removed and success event was recorded.
	if tracked, err = stack.store.ListBackchannelSessionsBySession(ctx, "public-sid-1", testUser.ID); err != nil || len(tracked) != 0 {
		t.Errorf("tracked sessions after logout = %d (%v), want 0", len(tracked), err)
	}
	evList := events.list()
	if len(evList) != 1 || evList[0].Event != authlog.EventBackchannelLogout || evList[0].Outcome != authlog.OutcomeSuccess {
		t.Errorf("recorded events = %+v, want 1 success %s", evList, authlog.EventBackchannelLogout)
	}

	// 4. NotifyBackchannelLogoutUserApp: when BackchannelLogoutSessionRequired is false and no tracked sessions exist,
	// it sends a user-wide logout token (without sid). On 500 response, it records OutcomeFailure.
	testApp.BackchannelLogoutSessionRequired = false
	mu.Lock()
	status = http.StatusInternalServerError
	mu.Unlock()

	stack.svc.NotifyBackchannelLogoutUserApp(ctx, testUser.ID, testApp)
	stack.svc.Close()

	mu.Lock()
	if len(received) != 2 {
		mu.Unlock()
		t.Fatalf("received %d logout tokens after NotifyUserApp, want 2", len(received))
	}
	userWideToken := received[1]
	mu.Unlock()

	wideClaims := jwtlib.MapClaims{}
	if _, err := jwtlib.ParseWithClaims(userWideToken, wideClaims, func(*jwtlib.Token) (any, error) {
		return key.PublicKey(), nil
	}); err != nil {
		t.Fatalf("parse user-wide logout_token: %v", err)
	}
	if _, hasSID := wideClaims["sid"]; hasSID {
		t.Errorf("user-wide logout_token should omit sid when none tracked, got %v", wideClaims["sid"])
	}
	evList = events.list()
	if len(evList) != 2 || evList[1].Outcome != authlog.OutcomeFailure {
		t.Errorf("second event = %+v, want failure", evList)
	}
}

func TestService_BackchannelLogout_NoRedirectFollowed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	redirectTargetHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	rpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer rpSrv.Close()

	db := testutil.NewTestDB(t)
	testApp := buildTestApp(t, "bcl-redir-client", "secret", []string{"https://rp.example.com/cb"})
	testApp.Slug = "bcl-redir"
	testApp.BackchannelLogoutURI = rpSrv.URL
	testUser := &user.User{Username: "redir", Email: "redir@example.com", Name: "Redir"}
	sc := newTestServiceWithDB(t, db, testApp, testUser)
	events := &recordingAuthEvents{}
	sc.svc.SetAuthRecorder(events)

	sc.svc.NotifyBackchannelLogoutUser(ctx, sc.userID, []*app.App{testApp})
	sc.svc.Close()

	if redirectTargetHit {
		t.Fatal("back-channel logout followed HTTP redirect")
	}
	evList := events.list()
	if len(evList) != 1 || evList[0].Outcome != authlog.OutcomeFailure {
		t.Errorf("redirect response event = %+v, want failure", evList)
	}
}

func TestService_RevokeAllByUserAndApp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	testApp := buildTestApp(t, "rev-svc-client", "rev-svc-secret", []string{"https://rp.example.com/cb"})
	testUser := &user.User{Username: "revsvc", Email: "revsvc@example.com", Name: "RevSvc"}
	sc := newTestServiceWithDB(t, db, testApp, testUser)

	code, err := sc.svc.Authorize(ctx, "rev-svc-client", "https://rp.example.com/cb", "openid", "", "", "", "", "", time.Now(), sc.userID, "127.0.0.1", "", "")
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	resp, err := sc.svc.ExchangeCode(ctx, code.Code, "rev-svc-client", "rev-svc-secret", "https://rp.example.com/cb", "", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	if err := sc.svc.RevokeAllByUserAndApp(ctx, sc.userID, sc.appID); err != nil {
		t.Fatalf("RevokeAllByUserAndApp: %v", err)
	}
	if _, err := sc.store.GetRefreshToken(ctx, resp.RefreshToken); !errors.Is(err, oauth.ErrRefreshNotFound) {
		t.Errorf("refresh token after RevokeAllByUserAndApp = %v, want ErrRefreshNotFound", err)
	}

	// Issue another token and revoke via RevokeAllByUser.
	code2, err := sc.svc.Authorize(ctx, "rev-svc-client", "https://rp.example.com/cb", "openid", "", "", "", "", "", time.Now(), sc.userID, "127.0.0.1", "", "")
	if err != nil {
		t.Fatalf("Authorize 2: %v", err)
	}
	resp2, err := sc.svc.ExchangeCode(ctx, code2.Code, "rev-svc-client", "rev-svc-secret", "https://rp.example.com/cb", "", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("ExchangeCode 2: %v", err)
	}
	if err := sc.svc.RevokeAllByUser(ctx, sc.userID); err != nil {
		t.Fatalf("RevokeAllByUser: %v", err)
	}
	if _, err := sc.store.GetRefreshToken(ctx, resp2.RefreshToken); !errors.Is(err, oauth.ErrRefreshNotFound) {
		t.Errorf("refresh token after RevokeAllByUser = %v, want ErrRefreshNotFound", err)
	}
}
