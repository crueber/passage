package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crueber/passage/internal/mfa"
	"github.com/crueber/passage/internal/testutil"
)

func newTestCipher(t *testing.T) *mfa.Cipher {
	t.Helper()
	key := make([]byte, mfa.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := mfa.NewCipher(key)
	if err != nil {
		t.Fatalf("mfa.NewCipher: %v", err)
	}
	return c
}

func insertTestApp(t *testing.T, db *sql.DB, id, slug, name string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO apps (id, slug, name) VALUES (?, ?, ?)`, id, slug, name); err != nil {
		t.Fatalf("insert test app %q: %v", id, err)
	}
}

func strPtr(s string) *string {
	return &s
}

func TestValidateURL(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "https public", url: "https://hooks.example.com/passage", wantErr: false},
		{name: "http localhost", url: "http://localhost:8080/webhook", wantErr: false},
		{name: "http loopback ipv4", url: "http://127.0.0.1:9000/hook", wantErr: false},
		{name: "http rfc1918 10.x", url: "http://10.0.0.5:3000/api/hooks", wantErr: false},
		{name: "http rfc1918 172.16.x", url: "http://172.16.0.12/hook", wantErr: false},
		{name: "http rfc1918 192.168.x", url: "http://192.168.1.50:8080/hook", wantErr: false},
		{name: "http docker service", url: "http://sonarr:8989/api/v3/webhook", wantErr: false},
		{name: "http ipv6 loopback", url: "http://[::1]:8080/hook", wantErr: false},
		{name: "empty", url: "", wantErr: true},
		{name: "whitespace", url: "   ", wantErr: true},
		{name: "relative path", url: "/hooks/passage", wantErr: true},
		{name: "ftp scheme", url: "ftp://example.com/hook", wantErr: true},
		{name: "javascript scheme", url: "javascript:alert(1)", wantErr: true},
		{name: "missing host", url: "http:///hook", wantErr: true},
		{name: "port without hostname", url: "http://:8080/hook", wantErr: true},
		{name: "malformed", url: "not a url", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateURL(tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateURL(%q) error = %v, wantErr = %v", tc.url, err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrInvalidURL) {
				t.Errorf("ValidateURL(%q) error = %v, want ErrInvalidURL", tc.url, err)
			}
		})
	}
}

func TestEventsRegistry(t *testing.T) {
	all := AllEvents()
	if len(all) != 5 {
		t.Fatalf("AllEvents() len = %d, want 5", len(all))
	}
	for _, ev := range all {
		if !IsKnownEvent(ev) {
			t.Errorf("IsKnownEvent(%q) = false, want true", ev)
		}
	}
	if IsKnownEvent(EventWebhookTest) {
		t.Errorf("IsKnownEvent(%q) = true, want false", EventWebhookTest)
	}
	if IsKnownEvent("unknown.event") {
		t.Errorf("IsKnownEvent(%q) = true, want false", "unknown.event")
	}

	// Mutating the returned slice must not affect subsequent calls.
	all[0] = "tampered"
	if AllEvents()[0] != EventUserDeactivated {
		t.Errorf("AllEvents() returned shared slice backing array")
	}
}

func TestStoreCRUDAndEncryption(t *testing.T) {
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	cipher := newTestCipher(t)
	store := NewStore(db, cipher)

	insertTestApp(t, db, "app-1", "immich", "Immich")
	insertTestApp(t, db, "app-2", "jellyfin", "Jellyfin")

	t.Run("create defaults, filtering, and encryption at rest", func(t *testing.T) {
		w := &Webhook{
			URL:            "https://hooks.example.com/global",
			Secret:         "super-secret-value",
			Events:         []string{EventUserDeactivated, "invalid.event", EventWebhookTest, EventUserDeactivated, EventUserDeleted},
			Enabled:        true,
			TimeoutSeconds: 999,
		}
		if err := store.Create(ctx, w); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if len(w.ID) != 32 {
			t.Errorf("generated ID = %q (len %d), want 32-char hex", w.ID, len(w.ID))
		}
		if w.TimeoutSeconds != 60 {
			t.Errorf("TimeoutSeconds = %d, want 60 (clamped)", w.TimeoutSeconds)
		}
		if len(w.Events) != 2 || w.Events[0] != EventUserDeactivated || w.Events[1] != EventUserDeleted {
			t.Errorf("Events = %v, want [%s %s]", w.Events, EventUserDeactivated, EventUserDeleted)
		}
		if !w.HasSecret {
			t.Errorf("HasSecret = false, want true")
		}

		// Verify secret is sealed in SQLite with mfa.Cipher format, not plaintext.
		var rawSecret string
		if err := db.QueryRowContext(ctx, `SELECT secret FROM lifecycle_webhooks WHERE id = ?`, w.ID).Scan(&rawSecret); err != nil {
			t.Fatalf("select raw secret: %v", err)
		}
		if rawSecret == "super-secret-value" || !mfa.IsEncrypted(rawSecret) {
			t.Fatalf("raw stored secret = %q, want encrypted v1: ciphertext", rawSecret)
		}

		// Verify Secret is never serialized to JSON.
		encoded, err := json.Marshal(w)
		if err != nil {
			t.Fatalf("json.Marshal(Webhook): %v", err)
		}
		if strings.Contains(string(encoded), "super-secret-value") {
			t.Errorf("json.Marshal(Webhook) leaked secret: %s", string(encoded))
		}

		// Verify GetByID decrypts secret cleanly.
		got, err := store.GetByID(ctx, w.ID)
		if err != nil {
			t.Fatalf("GetByID: %v", err)
		}
		if got.Secret != "super-secret-value" || !got.HasSecret {
			t.Errorf("GetByID secret=%q hasSecret=%v, want super-secret-value / true", got.Secret, got.HasSecret)
		}

		// Moving ciphertext to another webhook row must fail AAD verification.
		other := &Webhook{
			URL:            "https://hooks.example.com/other",
			Enabled:        true,
			TimeoutSeconds: 0,
		}
		if err := store.Create(ctx, other); err != nil {
			t.Fatalf("Create other: %v", err)
		}
		if other.TimeoutSeconds != 10 {
			t.Errorf("default TimeoutSeconds = %d, want 10", other.TimeoutSeconds)
		}
		if _, err := db.ExecContext(ctx, `UPDATE lifecycle_webhooks SET secret = ? WHERE id = ?`, rawSecret, other.ID); err != nil {
			t.Fatalf("tamper secret: %v", err)
		}
		if _, err := store.GetByID(ctx, other.ID); err == nil {
			t.Fatalf("GetByID with transplanted ciphertext succeeded, want AAD decryption failure")
		}
		_ = store.Delete(ctx, other.ID)
	})

	t.Run("update preserves, replaces, or clears secret", func(t *testing.T) {
		w := &Webhook{
			AppID:          strPtr("app-1"),
			URL:            "http://192.168.1.50:8080/hook",
			Secret:         "initial-secret",
			Events:         []string{EventAppAccessRevoked},
			Enabled:        true,
			TimeoutSeconds: 5,
		}
		if err := store.Create(ctx, w); err != nil {
			t.Fatalf("Create: %v", err)
		}

		// 1. Update with empty Secret and clearSecret=false keeps existing secret.
		upd := &Webhook{
			ID:             w.ID,
			AppID:          strPtr("app-1"),
			URL:            "http://192.168.1.50:8080/hook-v2",
			Secret:         "",
			Events:         []string{EventAppAccessRevoked, EventAppAccessGranted},
			Enabled:        false,
			TimeoutSeconds: 15,
		}
		if err := store.Update(ctx, upd, false); err != nil {
			t.Fatalf("Update keep secret: %v", err)
		}
		if !upd.HasSecret {
			t.Errorf("upd.HasSecret = false, want true")
		}
		got, err := store.GetByID(ctx, w.ID)
		if err != nil {
			t.Fatalf("GetByID after keep update: %v", err)
		}
		if got.Secret != "initial-secret" || !got.HasSecret {
			t.Errorf("got secret=%q hasSecret=%v, want initial-secret / true", got.Secret, got.HasSecret)
		}
		if got.Enabled || got.TimeoutSeconds != 15 || got.URL != "http://192.168.1.50:8080/hook-v2" {
			t.Errorf("unexpected fields after update: %+v", got)
		}

		// 2. Update with new Secret replaces it.
		upd.Secret = "rotated-secret"
		if err := store.Update(ctx, upd, false); err != nil {
			t.Fatalf("Update replace secret: %v", err)
		}
		got, err = store.GetByID(ctx, w.ID)
		if err != nil {
			t.Fatalf("GetByID after replace update: %v", err)
		}
		if got.Secret != "rotated-secret" || !got.HasSecret {
			t.Errorf("got secret=%q hasSecret=%v, want rotated-secret / true", got.Secret, got.HasSecret)
		}

		// 3. Update with clearSecret=true removes it.
		upd.Secret = "ignored-when-clearing"
		if err := store.Update(ctx, upd, true); err != nil {
			t.Fatalf("Update clear secret: %v", err)
		}
		got, err = store.GetByID(ctx, w.ID)
		if err != nil {
			t.Fatalf("GetByID after clear update: %v", err)
		}
		if got.Secret != "" || got.HasSecret {
			t.Errorf("got secret=%q hasSecret=%v, want empty / false", got.Secret, got.HasSecret)
		}

		// 4. Update missing ID returns ErrNotFound.
		missing := &Webhook{ID: "does-not-exist", URL: "https://example.com/hook"}
		if err := store.Update(ctx, missing, false); !errors.Is(err, ErrNotFound) {
			t.Errorf("Update missing = %v, want ErrNotFound", err)
		}
	})

	t.Run("listing, FindMatching, and delete cascade", func(t *testing.T) {
		// Clean slate DB for deterministic listing/matching assertions.
		db2 := testutil.NewTestDB(t)
		s2 := NewStore(db2, cipher)
		insertTestApp(t, db2, "app-a", "app-a", "App A")
		insertTestApp(t, db2, "app-b", "app-b", "App B")

		gAll := &Webhook{URL: "https://example.com/g-all", Enabled: true}
		gDeact := &Webhook{URL: "https://example.com/g-deact", Events: []string{EventUserDeactivated}, Enabled: true}
		gDisabled := &Webhook{URL: "https://example.com/g-off", Enabled: false}
		appA := &Webhook{AppID: strPtr("app-a"), URL: "https://example.com/a", Events: []string{EventAppAccessRevoked, EventUserDeactivated}, Enabled: true}
		appB := &Webhook{AppID: strPtr("app-b"), URL: "https://example.com/b", Enabled: true}

		for _, w := range []*Webhook{gAll, gDeact, gDisabled, appA, appB} {
			if err := s2.Create(ctx, w); err != nil {
				t.Fatalf("Create %s: %v", w.URL, err)
			}
		}

		globals, err := s2.ListGlobal(ctx)
		if err != nil || len(globals) != 3 {
			t.Fatalf("ListGlobal = (%d, %v), want 3", len(globals), err)
		}
		byAppA, err := s2.ListByApp(ctx, "app-a")
		if err != nil || len(byAppA) != 1 || byAppA[0].ID != appA.ID {
			t.Fatalf("ListByApp(app-a) = (%v, %v), want [appA]", byAppA, err)
		}
		all, err := s2.ListAll(ctx)
		if err != nil || len(all) != 5 {
			t.Fatalf("ListAll = (%d, %v), want 5", len(all), err)
		}

		// Match user.deactivated with appIDs=["app-a"] -> gAll, gDeact, appA (not gDisabled, not appB).
		m1, err := s2.FindMatching(ctx, EventUserDeactivated, []string{"app-a"})
		if err != nil {
			t.Fatalf("FindMatching m1: %v", err)
		}
		if len(m1) != 3 {
			t.Fatalf("FindMatching m1 len = %d, want 3", len(m1))
		}

		// Match app.access_granted with empty appIDs -> only gAll (gDeact doesn't subscribe, appA/appB not in appIDs).
		m2, err := s2.FindMatching(ctx, EventAppAccessGranted, nil)
		if err != nil {
			t.Fatalf("FindMatching m2: %v", err)
		}
		if len(m2) != 1 || m2[0].ID != gAll.ID {
			t.Fatalf("FindMatching m2 = %v, want [%s]", m2, gAll.ID)
		}

		// Deleting app-b cascades to appB webhook.
		if _, err := db2.ExecContext(ctx, `DELETE FROM apps WHERE id = ?`, "app-b"); err != nil {
			t.Fatalf("delete app-b: %v", err)
		}
		if _, err := s2.GetByID(ctx, appB.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetByID after app delete = %v, want ErrNotFound", err)
		}

		// Delete gDisabled and verify ErrNotFound on second delete.
		if err := s2.Delete(ctx, gDisabled.ID); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if err := s2.Delete(ctx, gDisabled.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("Delete missing = %v, want ErrNotFound", err)
		}
	})
}

func TestOutboxStoreOperations(t *testing.T) {
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	store := NewStore(db, newTestCipher(t))

	insertTestApp(t, db, "app-1", "immich", "Immich")
	w := &Webhook{AppID: strPtr("app-1"), URL: "https://example.com/hook", Enabled: true}
	if err := store.Create(ctx, w); err != nil {
		t.Fatalf("Create webhook: %v", err)
	}

	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	d1 := &Delivery{
		WebhookID:     w.ID,
		EventID:       "evt-1",
		EventType:     EventUserDeactivated,
		Payload:       `{"event":"user.deactivated"}`,
		Status:        StatusPending,
		NextAttemptAt: base,
		CreatedAt:     base,
	}
	d2 := &Delivery{
		WebhookID:     w.ID,
		EventID:       "evt-2",
		EventType:     EventUserReactivated,
		Payload:       `{"event":"user.reactivated"}`,
		Status:        StatusPending,
		NextAttemptAt: base.Add(30 * time.Second),
		CreatedAt:     base.Add(1 * time.Second),
	}
	d3 := &Delivery{
		WebhookID:     w.ID,
		EventID:       "evt-3",
		EventType:     EventUserDeleted,
		Payload:       `{"event":"user.deleted"}`,
		Status:        StatusPending,
		NextAttemptAt: base.Add(2 * time.Minute),
		CreatedAt:     base.Add(2 * time.Second),
	}

	for _, d := range []*Delivery{d1, d2, d3} {
		if err := store.Enqueue(ctx, d); err != nil {
			t.Fatalf("Enqueue %s: %v", d.EventID, err)
		}
	}

	// Only d1 is due at base.
	due, err := store.ListDue(ctx, base, 10)
	if err != nil {
		t.Fatalf("ListDue: %v", err)
	}
	if len(due) != 1 || due[0].ID != d1.ID {
		t.Fatalf("ListDue at base = %v, want [%s]", due, d1.ID)
	}

	// Mark d1 delivered, d2 retry, d3 failed.
	if err := store.MarkDelivered(ctx, d1.ID, http.StatusNoContent, base.Add(5*time.Second)); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}
	if err := store.MarkRetry(ctx, d2.ID, 1, http.StatusBadGateway, "HTTP 502", base.Add(1*time.Minute)); err != nil {
		t.Fatalf("MarkRetry: %v", err)
	}
	if err := store.MarkFailed(ctx, d3.ID, 5, http.StatusInternalServerError, "HTTP 500", base.Add(3*time.Minute)); err != nil {
		t.Fatalf("MarkFailed: %v", err)
	}

	// ListDeliveries newest first with pagination.
	page1, total, err := store.ListDeliveries(ctx, 2, 0)
	if err != nil {
		t.Fatalf("ListDeliveries page1: %v", err)
	}
	if total != 3 || len(page1) != 2 {
		t.Fatalf("ListDeliveries page1 = (len %d, total %d), want (2, 3)", len(page1), total)
	}
	if page1[0].ID != d3.ID || page1[1].ID != d2.ID {
		t.Errorf("page1 order = [%s, %s], want [%s, %s]", page1[0].ID, page1[1].ID, d3.ID, d2.ID)
	}
	if page1[0].WebhookURL != w.URL || page1[0].AppID == nil || *page1[0].AppID != "app-1" {
		t.Errorf("joined view fields = (url=%q, appID=%v), want (%q, app-1)", page1[0].WebhookURL, page1[0].AppID, w.URL)
	}
	if page1[0].CompletedAt == nil || page1[0].Attempts != 5 || page1[0].Status != StatusFailed {
		t.Errorf("d3 view = %+v, want failed with attempts=5 and completed_at", page1[0])
	}

	// ResetForRetry resets d3 back to pending.
	if err := store.ResetForRetry(ctx, d3.ID, base.Add(5*time.Minute)); err != nil {
		t.Fatalf("ResetForRetry: %v", err)
	}
	if err := store.ResetForRetry(ctx, "missing-id", base); !errors.Is(err, ErrNotFound) {
		t.Errorf("ResetForRetry missing = %v, want ErrNotFound", err)
	}

	// PurgeCompletedBefore removes d1 (delivered, created at base), keeps d2 (pending) and d3 (reset to pending).
	purged, err := store.PurgeCompletedBefore(ctx, base.Add(10*time.Second))
	if err != nil {
		t.Fatalf("PurgeCompletedBefore: %v", err)
	}
	if purged != 1 {
		t.Errorf("purged = %d, want 1", purged)
	}
}

func TestDispatcherDeliveryHeadersAndPayloads(t *testing.T) {
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	store := NewStore(db, newTestCipher(t))

	insertTestApp(t, db, "app-1", "immich", "Immich")
	insertTestApp(t, db, "app-2", "jellyfin", "Jellyfin")

	type capturedReq struct {
		headers http.Header
		body    []byte
	}
	var (
		mu       sync.Mutex
		captured = make(map[string][]capturedReq)
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured[r.URL.Path] = append(captured[r.URL.Path], capturedReq{
			headers: r.Header.Clone(),
			body:    body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	globalSecret := "top-secret-hmac-key"
	globalHook := &Webhook{
		URL:     srv.URL + "/global",
		Secret:  globalSecret,
		Enabled: true,
	}
	app1Hook := &Webhook{
		AppID:   strPtr("app-1"),
		URL:     srv.URL + "/app1",
		Enabled: true,
	}
	app2Hook := &Webhook{
		AppID:   strPtr("app-2"),
		URL:     srv.URL + "/app2",
		Enabled: true,
	}
	for _, w := range []*Webhook{globalHook, app1Hook, app2Hook} {
		if err := store.Create(ctx, w); err != nil {
			t.Fatalf("Create %s: %v", w.URL, err)
		}
	}

	disp := NewDispatcher(store, slog.Default())
	fixedNow := time.Date(2026, 12, 5, 22, 40, 0, 0, time.UTC)
	disp.now = func() time.Time { return fixedNow }

	// Dispatch user.deactivated affecting app-1 only (not app-2).
	err := disp.Dispatch(ctx, Event{
		Type: EventUserDeactivated,
		User: UserSnapshot{
			ID:       "user-1",
			Username: "alice",
			Email:    "alice@example.com",
			Name:     "Alice",
			IsActive: false,
		},
		Apps: []AppSnapshot{
			{ID: "app-1", Slug: "immich", Name: "Immich"},
		},
	})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	if err := disp.ProcessDueOnce(ctx); err != nil {
		t.Fatalf("ProcessDueOnce: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(captured["/global"]) != 1 {
		t.Fatalf("global deliveries = %d, want 1", len(captured["/global"]))
	}
	if len(captured["/app1"]) != 1 {
		t.Fatalf("app1 deliveries = %d, want 1", len(captured["/app1"]))
	}
	if len(captured["/app2"]) != 0 {
		t.Fatalf("app2 deliveries = %d, want 0", len(captured["/app2"]))
	}

	// Verify headers and HMAC signature on global webhook.
	gReq := captured["/global"][0]
	if got := gReq.headers.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := gReq.headers.Get("User-Agent"); got != webhookUserAgent {
		t.Errorf("User-Agent = %q, want %q", got, webhookUserAgent)
	}
	if got := gReq.headers.Get("X-Passage-Event"); got != EventUserDeactivated {
		t.Errorf("X-Passage-Event = %q, want %q", got, EventUserDeactivated)
	}
	if got := gReq.headers.Get("X-Passage-Delivery"); got == "" {
		t.Errorf("X-Passage-Delivery is empty")
	}
	ts := gReq.headers.Get("X-Passage-Timestamp")
	if ts != "1796510400" {
		t.Errorf("X-Passage-Timestamp = %q, want 1796510400", ts)
	}
	mac := hmac.New(sha256.New, []byte(globalSecret))
	mac.Write([]byte(ts + "."))
	mac.Write(gReq.body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := gReq.headers.Get("X-Passage-Signature"); got != wantSig {
		t.Errorf("X-Passage-Signature = %q, want %q", got, wantSig)
	}

	// Global payload includes user (is_active: false) and apps, omits app.
	var gPayload map[string]any
	if err := json.Unmarshal(gReq.body, &gPayload); err != nil {
		t.Fatalf("unmarshal global body: %v", err)
	}
	if gPayload["event"] != EventUserDeactivated {
		t.Errorf("global payload event = %v, want %s", gPayload["event"], EventUserDeactivated)
	}
	if _, hasApps := gPayload["apps"]; !hasApps {
		t.Errorf("global payload missing apps: %s", string(gReq.body))
	}
	if _, hasApp := gPayload["app"]; hasApp {
		t.Errorf("global payload unexpectedly has app: %s", string(gReq.body))
	}
	userObj, ok := gPayload["user"].(map[string]any)
	if !ok || userObj["is_active"] != false || userObj["username"] != "alice" {
		t.Errorf("global payload user = %#v, want alice with is_active=false", gPayload["user"])
	}

	// Per-app webhook has no X-Passage-Signature (no secret) and receives "app" without "apps".
	a1Req := captured["/app1"][0]
	if got := a1Req.headers.Get("X-Passage-Signature"); got != "" {
		t.Errorf("unsigned webhook sent X-Passage-Signature = %q", got)
	}
	var a1Payload map[string]any
	if err := json.Unmarshal(a1Req.body, &a1Payload); err != nil {
		t.Fatalf("unmarshal app1 body: %v", err)
	}
	if _, hasApps := a1Payload["apps"]; hasApps {
		t.Errorf("per-app payload unexpectedly includes apps: %s", string(a1Req.body))
	}
	appObj, ok := a1Payload["app"].(map[string]any)
	if !ok || appObj["id"] != "app-1" || appObj["slug"] != "immich" {
		t.Errorf("per-app payload app = %#v, want app-1", a1Payload["app"])
	}
}

func TestDispatcherRetriesRedirectsAndSendTest(t *testing.T) {
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	store := NewStore(db, newTestCipher(t))

	var mode atomic.Int32 // 0 = 500, 1 = 302 redirect, 2 = 200 OK
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusInternalServerError)
		case 1:
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	hook := &Webhook{
		URL:     srv.URL + "/hook",
		Enabled: true,
	}
	if err := store.Create(ctx, hook); err != nil {
		t.Fatalf("Create hook: %v", err)
	}

	disp := NewDispatcher(store, slog.Default())
	currentTime := time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC)
	disp.now = func() time.Time { return currentTime }

	if err := disp.Dispatch(ctx, Event{
		Type: EventAppAccessGranted,
		User: UserSnapshot{ID: "u1", Username: "bob", IsActive: true},
		App:  &AppSnapshot{ID: "a1", Slug: "grafana", Name: "Grafana"},
	}); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	// Attempt 1 (500) -> pending, backoff 10s
	// Attempt 2 (302 redirect, not followed!) -> pending, backoff 30s
	// Attempt 3 (500) -> pending, backoff 2m
	// Attempt 4 (500) -> pending, backoff 10m
	// Attempt 5 (500) -> failed
	expectedDelays := []time.Duration{
		10 * time.Second,
		30 * time.Second,
		2 * time.Minute,
		10 * time.Minute,
	}

	for attempt := 1; attempt <= 5; attempt++ {
		if attempt == 2 {
			mode.Store(1)
		} else {
			mode.Store(0)
		}
		if err := disp.ProcessDueOnce(ctx); err != nil {
			t.Fatalf("ProcessDueOnce attempt %d: %v", attempt, err)
		}

		views, total, err := store.ListDeliveries(ctx, 10, 0)
		if err != nil || total != 1 {
			t.Fatalf("ListDeliveries attempt %d: (%d, %v)", attempt, total, err)
		}
		d := views[0]
		if d.Attempts != attempt {
			t.Fatalf("attempt %d: recorded Attempts = %d", attempt, d.Attempts)
		}
		if attempt < 5 {
			if d.Status != StatusPending {
				t.Fatalf("attempt %d: status = %q, want pending", attempt, d.Status)
			}
			wantNext := currentTime.Add(expectedDelays[attempt-1])
			if !d.NextAttemptAt.Equal(wantNext) {
				t.Fatalf("attempt %d: NextAttemptAt = %v, want %v", attempt, d.NextAttemptAt, wantNext)
			}
			if attempt == 2 && d.LastStatusCode != http.StatusFound {
				t.Fatalf("attempt 2: LastStatusCode = %d, want 302 (no redirect following)", d.LastStatusCode)
			}
			// Advance clock to next_attempt_at.
			currentTime = wantNext
		} else {
			if d.Status != StatusFailed {
				t.Fatalf("attempt 5: status = %q, want failed", d.Status)
			}
			if d.CompletedAt == nil {
				t.Fatalf("attempt 5: CompletedAt is nil")
			}
		}
	}

	// Server recovers; RetryDelivery resets and succeeds on next ProcessDueOnce.
	mode.Store(2)
	views, _, _ := store.ListDeliveries(ctx, 10, 0)
	if err := disp.RetryDelivery(ctx, views[0].ID); err != nil {
		t.Fatalf("RetryDelivery: %v", err)
	}
	if err := disp.ProcessDueOnce(ctx); err != nil {
		t.Fatalf("ProcessDueOnce after retry: %v", err)
	}
	views, _, _ = store.ListDeliveries(ctx, 10, 0)
	if views[0].Status != StatusDelivered || views[0].LastStatusCode != http.StatusAccepted || views[0].Attempts != 1 {
		t.Fatalf("after manual retry = %+v, want delivered/202/attempts=1", views[0])
	}

	// SendTest works even when webhook is disabled.
	disabledHook := &Webhook{URL: srv.URL + "/disabled", Enabled: false}
	if err := store.Create(ctx, disabledHook); err != nil {
		t.Fatalf("Create disabledHook: %v", err)
	}
	if err := disp.SendTest(ctx, disabledHook.ID); err != nil {
		t.Fatalf("SendTest: %v", err)
	}
	if err := disp.ProcessDueOnce(ctx); err != nil {
		t.Fatalf("ProcessDueOnce test delivery: %v", err)
	}
	views, total, err := store.ListDeliveries(ctx, 10, 0)
	if err != nil || total != 2 {
		t.Fatalf("ListDeliveries after SendTest: (%d, %v)", total, err)
	}
	if views[0].EventType != EventWebhookTest || views[0].Status != StatusDelivered {
		t.Errorf("test delivery = %+v, want webhook.test delivered", views[0])
	}
}

func TestDispatcherRunBackgroundWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	db := testutil.NewTestDB(t)
	store := NewStore(db, nil)

	received := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Get("X-Passage-Event")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	hook := &Webhook{URL: srv.URL, Enabled: true}
	if err := store.Create(ctx, hook); err != nil {
		t.Fatalf("Create: %v", err)
	}

	disp := NewDispatcher(store, slog.Default())
	done := make(chan struct{})
	go func() {
		defer close(done)
		disp.Run(ctx)
	}()

	if err := disp.Dispatch(ctx, Event{
		Type: EventUserReactivated,
		User: UserSnapshot{ID: "u1", Username: "carol", IsActive: true},
	}); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	select {
	case ev := <-received:
		if ev != EventUserReactivated {
			t.Fatalf("received event = %q, want %q", ev, EventUserReactivated)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for background worker delivery")
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		views, _, err := store.ListDeliveries(ctx, 10, 0)
		if err != nil {
			t.Fatalf("ListDeliveries: %v", err)
		}
		if len(views) == 1 && views[0].Status == StatusDelivered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for delivery status=delivered, got %+v", views)
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Dispatcher.Run to exit")
	}
}
