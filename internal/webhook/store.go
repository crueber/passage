package webhook

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// timeLayout is how timestamps are persisted and compared in SQLite.
// A fixed-width UTC format keeps lexicographic ordering identical to
// chronological ordering.
const timeLayout = "2006-01-02 15:04:05.000000000"

const (
	defaultDueLimit      = 100
	defaultDeliveryLimit = 50
)

const webhookColumns = `id, app_id, url, secret, events, enabled, timeout_seconds, created_at, updated_at`

const deliveryColumns = `id, webhook_id, event_id, event_type, payload, status, attempts, next_attempt_at, last_status_code, last_error, created_at, completed_at`

// SQLiteStore persists lifecycle webhooks and their durable delivery outbox in SQLite.
type SQLiteStore struct {
	db     *sql.DB
	cipher SecretCipher
}

// NewStore creates a SQLiteStore backed by db and sealed by cipher.
// If cipher is nil, secrets are stored in plaintext (intended for tests).
func NewStore(db *sql.DB, cipher SecretCipher) *SQLiteStore {
	return &SQLiteStore{db: db, cipher: cipher}
}

// Create validates and inserts a new lifecycle webhook. If w.ID is empty, a
// 16-byte random hex identifier is generated.
func (s *SQLiteStore) Create(ctx context.Context, w *Webhook) error {
	if w == nil {
		return errors.New("webhook store create: nil webhook")
	}
	if err := ValidateURL(w.URL); err != nil {
		return fmt.Errorf("webhook store create: %w", err)
	}
	if w.ID == "" {
		id, err := newID()
		if err != nil {
			return fmt.Errorf("webhook store create: %w", err)
		}
		w.ID = id
	}
	if w.AppID != nil && *w.AppID == "" {
		w.AppID = nil
	}
	w.TimeoutSeconds = clampTimeout(w.TimeoutSeconds)
	w.Events = filterKnownEvents(w.Events)

	sealed, err := s.sealSecret(w.ID, w.Secret)
	if err != nil {
		return fmt.Errorf("webhook store create: %w", err)
	}
	w.HasSecret = w.Secret != ""

	now := time.Now().UTC()
	w.CreatedAt = now
	w.UpdatedAt = now

	const query = `
		INSERT INTO lifecycle_webhooks
			(id, app_id, url, secret, events, enabled, timeout_seconds, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if _, err := s.db.ExecContext(ctx, query,
		w.ID,
		nullableStringPtr(w.AppID),
		w.URL,
		sealed,
		strings.Join(w.Events, ","),
		boolToInt(w.Enabled),
		w.TimeoutSeconds,
		now.Format(timeLayout),
		now.Format(timeLayout),
	); err != nil {
		return fmt.Errorf("webhook store create: %w", err)
	}
	return nil
}

// Update modifies an existing webhook. If clearSecret is true, any stored secret
// is removed. Otherwise, if w.Secret is non-empty, it replaces the stored
// secret; if w.Secret is empty, the existing stored secret is left untouched.
func (s *SQLiteStore) Update(ctx context.Context, w *Webhook, clearSecret bool) error {
	if w == nil {
		return errors.New("webhook store update: nil webhook")
	}
	if w.ID == "" {
		return fmt.Errorf("webhook store update: %w", ErrNotFound)
	}
	if err := ValidateURL(w.URL); err != nil {
		return fmt.Errorf("webhook store update: %w", err)
	}
	if w.AppID != nil && *w.AppID == "" {
		w.AppID = nil
	}
	w.TimeoutSeconds = clampTimeout(w.TimeoutSeconds)
	w.Events = filterKnownEvents(w.Events)

	now := time.Now().UTC()
	w.UpdatedAt = now
	nowStr := now.Format(timeLayout)
	eventsStr := strings.Join(w.Events, ",")

	var res sql.Result
	var err error

	switch {
	case clearSecret:
		const query = `
			UPDATE lifecycle_webhooks
			SET app_id = ?, url = ?, secret = '', events = ?, enabled = ?, timeout_seconds = ?, updated_at = ?
			WHERE id = ?`
		res, err = s.db.ExecContext(ctx, query,
			nullableStringPtr(w.AppID), w.URL, eventsStr, boolToInt(w.Enabled), w.TimeoutSeconds, nowStr, w.ID)
		if err == nil {
			w.Secret = ""
			w.HasSecret = false
		}
	case w.Secret != "":
		var sealed string
		sealed, err = s.sealSecret(w.ID, w.Secret)
		if err != nil {
			return fmt.Errorf("webhook store update: %w", err)
		}
		const query = `
			UPDATE lifecycle_webhooks
			SET app_id = ?, url = ?, secret = ?, events = ?, enabled = ?, timeout_seconds = ?, updated_at = ?
			WHERE id = ?`
		res, err = s.db.ExecContext(ctx, query,
			nullableStringPtr(w.AppID), w.URL, sealed, eventsStr, boolToInt(w.Enabled), w.TimeoutSeconds, nowStr, w.ID)
		if err == nil {
			w.HasSecret = true
		}
	default:
		const query = `
			UPDATE lifecycle_webhooks
			SET app_id = ?, url = ?, events = ?, enabled = ?, timeout_seconds = ?, updated_at = ?
			WHERE id = ?`
		res, err = s.db.ExecContext(ctx, query,
			nullableStringPtr(w.AppID), w.URL, eventsStr, boolToInt(w.Enabled), w.TimeoutSeconds, nowStr, w.ID)
	}

	if err != nil {
		return fmt.Errorf("webhook store update: %w", err)
	}
	if err := requireRowsAffected(res, "webhook store update"); err != nil {
		return err
	}

	if !clearSecret && w.Secret == "" {
		var hasSecretInt int
		if err := s.db.QueryRowContext(ctx, `SELECT secret != '' FROM lifecycle_webhooks WHERE id = ?`, w.ID).Scan(&hasSecretInt); err != nil {
			return fmt.Errorf("webhook store update check secret: %w", err)
		}
		w.HasSecret = hasSecretInt != 0
	}
	return nil
}

// Delete removes a webhook by ID. Associated deliveries are deleted by cascade.
func (s *SQLiteStore) Delete(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM lifecycle_webhooks WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("webhook store delete: %w", err)
	}
	return requireRowsAffected(res, "webhook store delete")
}

// GetByID retrieves a single webhook by ID.
func (s *SQLiteStore) GetByID(ctx context.Context, id string) (*Webhook, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+webhookColumns+` FROM lifecycle_webhooks WHERE id = ?`, id)
	w, err := s.scanWebhook(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("webhook store get by id: %w", ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("webhook store get by id: %w", err)
	}
	return w, nil
}

// ListGlobal returns all global webhooks (those with a NULL app_id).
func (s *SQLiteStore) ListGlobal(ctx context.Context) ([]*Webhook, error) {
	return s.listWebhooks(ctx, `SELECT `+webhookColumns+` FROM lifecycle_webhooks WHERE app_id IS NULL ORDER BY created_at ASC, id ASC`)
}

// ListByApp returns all webhooks scoped to appID.
func (s *SQLiteStore) ListByApp(ctx context.Context, appID string) ([]*Webhook, error) {
	return s.listWebhooks(ctx, `SELECT `+webhookColumns+` FROM lifecycle_webhooks WHERE app_id = ? ORDER BY created_at ASC, id ASC`, appID)
}

// ListAll returns all webhooks, global first then app-scoped.
func (s *SQLiteStore) ListAll(ctx context.Context) ([]*Webhook, error) {
	return s.listWebhooks(ctx, `SELECT `+webhookColumns+` FROM lifecycle_webhooks ORDER BY app_id IS NOT NULL, created_at ASC, id ASC`)
}

// FindMatching returns enabled webhooks subscribed to eventType whose scope is
// global (app_id IS NULL) or matches one of appIDs.
func (s *SQLiteStore) FindMatching(ctx context.Context, eventType string, appIDs []string) ([]*Webhook, error) {
	cleanIDs := dedupeNonEmpty(appIDs)

	var query string
	var args []any
	if len(cleanIDs) == 0 {
		query = `SELECT ` + webhookColumns + ` FROM lifecycle_webhooks WHERE enabled = 1 AND app_id IS NULL ORDER BY created_at ASC, id ASC`
	} else {
		placeholders := strings.Repeat(",?", len(cleanIDs))[1:]
		query = `SELECT ` + webhookColumns + ` FROM lifecycle_webhooks WHERE enabled = 1 AND (app_id IS NULL OR app_id IN (` + placeholders + `)) ORDER BY app_id IS NOT NULL, created_at ASC, id ASC`
		args = make([]any, len(cleanIDs))
		for i, id := range cleanIDs {
			args[i] = id
		}
	}

	candidates, err := s.listWebhooks(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("webhook store find matching: %w", err)
	}

	var matched []*Webhook
	for _, w := range candidates {
		if w.SubscribesTo(eventType) {
			matched = append(matched, w)
		}
	}
	return matched, nil
}

// Enqueue inserts a delivery into the durable outbox.
func (s *SQLiteStore) Enqueue(ctx context.Context, d *Delivery) error {
	if d == nil {
		return errors.New("webhook store enqueue: nil delivery")
	}
	if d.ID == "" {
		id, err := newID()
		if err != nil {
			return fmt.Errorf("webhook store enqueue: %w", err)
		}
		d.ID = id
	}
	if d.Status == "" {
		d.Status = StatusPending
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if d.NextAttemptAt.IsZero() {
		d.NextAttemptAt = d.CreatedAt
	}

	var completedAt sql.NullString
	if d.CompletedAt != nil {
		completedAt = sql.NullString{
			String: d.CompletedAt.UTC().Format(timeLayout),
			Valid:  true,
		}
	}

	const query = `
		INSERT INTO webhook_deliveries
			(id, webhook_id, event_id, event_type, payload, status, attempts, next_attempt_at, last_status_code, last_error, created_at, completed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if _, err := s.db.ExecContext(ctx, query,
		d.ID,
		d.WebhookID,
		d.EventID,
		d.EventType,
		d.Payload,
		d.Status,
		d.Attempts,
		d.NextAttemptAt.UTC().Format(timeLayout),
		d.LastStatusCode,
		d.LastError,
		d.CreatedAt.UTC().Format(timeLayout),
		completedAt,
	); err != nil {
		return fmt.Errorf("webhook store enqueue: %w", err)
	}
	return nil
}

// ListDue returns up to limit pending deliveries whose next_attempt_at <= now,
// ordered oldest-due first.
func (s *SQLiteStore) ListDue(ctx context.Context, now time.Time, limit int) ([]*Delivery, error) {
	if limit <= 0 {
		limit = defaultDueLimit
	}
	const query = `
		SELECT ` + deliveryColumns + `
		FROM webhook_deliveries
		WHERE status = ? AND next_attempt_at <= ?
		ORDER BY next_attempt_at ASC, created_at ASC, id ASC
		LIMIT ?`

	rows, err := s.db.QueryContext(ctx, query, StatusPending, now.UTC().Format(timeLayout), limit)
	if err != nil {
		return nil, fmt.Errorf("webhook store list due: %w", err)
	}
	defer rows.Close()

	var out []*Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("webhook store list due: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("webhook store list due rows: %w", err)
	}
	return out, nil
}

// MarkDelivered transitions a delivery to delivered, recording the HTTP status
// code, incrementing attempts, clearing last_error, and setting completed_at.
func (s *SQLiteStore) MarkDelivered(ctx context.Context, id string, statusCode int, completedAt time.Time) error {
	const query = `
		UPDATE webhook_deliveries
		SET status = ?, attempts = attempts + 1, last_status_code = ?, last_error = '', completed_at = ?
		WHERE id = ?`

	res, err := s.db.ExecContext(ctx, query, StatusDelivered, statusCode, completedAt.UTC().Format(timeLayout), id)
	if err != nil {
		return fmt.Errorf("webhook store mark delivered: %w", err)
	}
	return requireRowsAffected(res, "webhook store mark delivered")
}

// MarkRetry keeps a delivery pending and schedules its next attempt.
func (s *SQLiteStore) MarkRetry(ctx context.Context, id string, attempts, statusCode int, errMsg string, nextAttemptAt time.Time) error {
	const query = `
		UPDATE webhook_deliveries
		SET status = ?, attempts = ?, last_status_code = ?, last_error = ?, next_attempt_at = ?
		WHERE id = ?`

	res, err := s.db.ExecContext(ctx, query, StatusPending, attempts, statusCode, errMsg, nextAttemptAt.UTC().Format(timeLayout), id)
	if err != nil {
		return fmt.Errorf("webhook store mark retry: %w", err)
	}
	return requireRowsAffected(res, "webhook store mark retry")
}

// MarkFailed marks a delivery permanently failed after exhausting retries.
func (s *SQLiteStore) MarkFailed(ctx context.Context, id string, attempts, statusCode int, errMsg string, completedAt time.Time) error {
	const query = `
		UPDATE webhook_deliveries
		SET status = ?, attempts = ?, last_status_code = ?, last_error = ?, completed_at = ?
		WHERE id = ?`

	res, err := s.db.ExecContext(ctx, query, StatusFailed, attempts, statusCode, errMsg, completedAt.UTC().Format(timeLayout), id)
	if err != nil {
		return fmt.Errorf("webhook store mark failed: %w", err)
	}
	return requireRowsAffected(res, "webhook store mark failed")
}

// ResetForRetry resets a delivery back to pending with attempts=0 so it is
// picked up on the next dispatch pass.
func (s *SQLiteStore) ResetForRetry(ctx context.Context, id string, now time.Time) error {
	const query = `
		UPDATE webhook_deliveries
		SET status = ?, attempts = 0, next_attempt_at = ?, last_error = '', completed_at = NULL
		WHERE id = ?`

	res, err := s.db.ExecContext(ctx, query, StatusPending, now.UTC().Format(timeLayout), id)
	if err != nil {
		return fmt.Errorf("webhook store reset for retry: %w", err)
	}
	return requireRowsAffected(res, "webhook store reset for retry")
}

// ListDeliveries returns a page of deliveries joined with their target webhook
// URL and app_id, newest first, along with the total number of deliveries.
func (s *SQLiteStore) ListDeliveries(ctx context.Context, limit, offset int) ([]*DeliveryView, int, error) {
	if limit <= 0 {
		limit = defaultDeliveryLimit
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM webhook_deliveries`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("webhook store count deliveries: %w", err)
	}

	const query = `
		SELECT d.id, d.webhook_id, d.event_id, d.event_type, d.payload, d.status,
		       d.attempts, d.next_attempt_at, d.last_status_code, d.last_error,
		       d.created_at, d.completed_at, w.url, w.app_id
		FROM webhook_deliveries d
		JOIN lifecycle_webhooks w ON w.id = d.webhook_id
		ORDER BY d.created_at DESC, d.id DESC
		LIMIT ? OFFSET ?`

	rows, err := s.db.QueryContext(ctx, query, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("webhook store list deliveries: %w", err)
	}
	defer rows.Close()

	var out []*DeliveryView
	for rows.Next() {
		v, err := scanDeliveryView(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("webhook store list deliveries: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("webhook store list deliveries rows: %w", err)
	}
	return out, total, nil
}

// PurgeCompletedBefore deletes delivered and failed deliveries created before
// cutoff and returns the number of deleted rows.
func (s *SQLiteStore) PurgeCompletedBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	const query = `
		DELETE FROM webhook_deliveries
		WHERE status IN (?, ?) AND created_at < ?`

	res, err := s.db.ExecContext(ctx, query, StatusDelivered, StatusFailed, cutoff.UTC().Format(timeLayout))
	if err != nil {
		return 0, fmt.Errorf("webhook store purge completed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("webhook store purge completed rows affected: %w", err)
	}
	return n, nil
}

func (s *SQLiteStore) listWebhooks(ctx context.Context, query string, args ...any) ([]*Webhook, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("webhook store list: %w", err)
	}
	defer rows.Close()

	var out []*Webhook
	for rows.Next() {
		w, err := s.scanWebhook(rows)
		if err != nil {
			return nil, fmt.Errorf("webhook store list: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("webhook store list rows: %w", err)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *SQLiteStore) scanWebhook(row rowScanner) (*Webhook, error) {
	var w Webhook
	var appID sql.NullString
	var sealed string
	var eventsRaw string
	var enabledInt int
	var createdAt, updatedAt time.Time

	if err := row.Scan(
		&w.ID,
		&appID,
		&w.URL,
		&sealed,
		&eventsRaw,
		&enabledInt,
		&w.TimeoutSeconds,
		&createdAt,
		&updatedAt,
	); err != nil {
		return nil, err
	}

	if appID.Valid {
		id := appID.String
		w.AppID = &id
	}
	w.Enabled = enabledInt != 0
	w.Events = splitEvents(eventsRaw)
	w.CreatedAt = createdAt.UTC()
	w.UpdatedAt = updatedAt.UTC()

	if sealed != "" {
		w.HasSecret = true
		plain, err := s.openSecret(w.ID, sealed)
		if err != nil {
			return nil, fmt.Errorf("decrypt secret for webhook %q: %w", w.ID, err)
		}
		w.Secret = plain
	}
	return &w, nil
}

func scanDelivery(row rowScanner) (*Delivery, error) {
	var d Delivery
	var nextAttemptAt, createdAt time.Time
	var completedAt sql.NullTime

	if err := row.Scan(
		&d.ID,
		&d.WebhookID,
		&d.EventID,
		&d.EventType,
		&d.Payload,
		&d.Status,
		&d.Attempts,
		&nextAttemptAt,
		&d.LastStatusCode,
		&d.LastError,
		&createdAt,
		&completedAt,
	); err != nil {
		return nil, err
	}

	d.NextAttemptAt = nextAttemptAt.UTC()
	d.CreatedAt = createdAt.UTC()
	if completedAt.Valid {
		t := completedAt.Time.UTC()
		d.CompletedAt = &t
	}
	return &d, nil
}

func scanDeliveryView(row rowScanner) (*DeliveryView, error) {
	var v DeliveryView
	var nextAttemptAt, createdAt time.Time
	var completedAt sql.NullTime
	var appID sql.NullString

	if err := row.Scan(
		&v.ID,
		&v.WebhookID,
		&v.EventID,
		&v.EventType,
		&v.Payload,
		&v.Status,
		&v.Attempts,
		&nextAttemptAt,
		&v.LastStatusCode,
		&v.LastError,
		&createdAt,
		&completedAt,
		&v.WebhookURL,
		&appID,
	); err != nil {
		return nil, err
	}

	v.NextAttemptAt = nextAttemptAt.UTC()
	v.CreatedAt = createdAt.UTC()
	if completedAt.Valid {
		t := completedAt.Time.UTC()
		v.CompletedAt = &t
	}
	if appID.Valid {
		id := appID.String
		v.AppID = &id
	}
	return &v, nil
}

func (s *SQLiteStore) sealSecret(webhookID, plaintext string) (string, error) {
	if plaintext == "" || s.cipher == nil {
		return plaintext, nil
	}
	return s.cipher.Encrypt(plaintext, secretAAD(webhookID))
}

func (s *SQLiteStore) openSecret(webhookID, stored string) (string, error) {
	if stored == "" || s.cipher == nil {
		return stored, nil
	}
	return s.cipher.Decrypt(stored, secretAAD(webhookID))
}

func secretAAD(webhookID string) string {
	return "lifecycle-webhook:" + webhookID
}

func requireRowsAffected(res sql.Result, op string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s rows affected: %w", op, err)
	}
	if n == 0 {
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	}
	return nil
}

func nullableStringPtr(s *string) sql.NullString {
	if s == nil || *s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: *s, Valid: true}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func splitEvents(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dedupeNonEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
