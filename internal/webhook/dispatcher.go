package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

const (
	webhookUserAgent = "passage-lifecycle-webhook/1"
	maxResponseBytes = 4 << 10
	maxErrorBytes    = 512
	pollInterval     = 10 * time.Second
	defaultMaxRetry  = 5
)

var defaultBackoff = []time.Duration{
	10 * time.Second,
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
}

type eventPayload struct {
	EventID   string        `json:"event_id"`
	Event     string        `json:"event"`
	Timestamp string        `json:"timestamp"`
	User      *UserSnapshot `json:"user,omitempty"`
	App       *AppSnapshot  `json:"app,omitempty"`
	Apps      []AppSnapshot `json:"apps,omitempty"`
}

// Dispatcher enqueues lifecycle event deliveries into the SQLite outbox and
// delivers them asynchronously with exponential backoff retries.
type Dispatcher struct {
	store       *SQLiteStore
	logger      *slog.Logger
	client      *http.Client
	wakeCh      chan struct{}
	backoff     []time.Duration
	maxAttempts int
	now         func() time.Time
}

// NewDispatcher constructs a Dispatcher backed by store.
func NewDispatcher(store *SQLiteStore, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{
		store:  store,
		logger: logger,
		client: &http.Client{
			// Do not follow redirects so signed payloads are never forwarded
			// to an unconfigured host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		wakeCh:      make(chan struct{}, 1),
		backoff:     defaultBackoff,
		maxAttempts: defaultMaxRetry,
		now:         func() time.Time { return time.Now().UTC() },
	}
}

// Dispatch resolves all enabled webhooks matching evt, enqueues a durable
// delivery for each target, and wakes the background worker.
func (d *Dispatcher) Dispatch(ctx context.Context, evt Event) error {
	var appIDs []string
	if evt.App != nil && evt.App.ID != "" {
		appIDs = append(appIDs, evt.App.ID)
	}
	for _, a := range evt.Apps {
		if a.ID != "" {
			appIDs = append(appIDs, a.ID)
		}
	}

	webhooks, err := d.store.FindMatching(ctx, evt.Type, appIDs)
	if err != nil {
		return fmt.Errorf("webhook dispatch find matching: %w", err)
	}
	if len(webhooks) == 0 {
		return nil
	}

	eventID, err := newID()
	if err != nil {
		return fmt.Errorf("webhook dispatch event id: %w", err)
	}
	now := d.now()

	for _, w := range webhooks {
		body, err := buildTargetPayload(eventID, now, evt, w)
		if err != nil {
			return fmt.Errorf("webhook dispatch encode payload for %q: %w", w.ID, err)
		}
		del := &Delivery{
			WebhookID:     w.ID,
			EventID:       eventID,
			EventType:     evt.Type,
			Payload:       string(body),
			Status:        StatusPending,
			Attempts:      0,
			NextAttemptAt: now,
			CreatedAt:     now,
		}
		if err := d.store.Enqueue(ctx, del); err != nil {
			return fmt.Errorf("webhook dispatch enqueue for %q: %w", w.ID, err)
		}
	}

	d.wake()
	return nil
}

// SendTest enqueues a synthetic webhook.test delivery for webhookID and wakes
// the delivery worker.
func (d *Dispatcher) SendTest(ctx context.Context, webhookID string) error {
	w, err := d.store.GetByID(ctx, webhookID)
	if err != nil {
		return fmt.Errorf("webhook send test: %w", err)
	}
	eventID, err := newID()
	if err != nil {
		return fmt.Errorf("webhook send test event id: %w", err)
	}
	now := d.now()

	body, err := json.Marshal(eventPayload{
		EventID:   eventID,
		Event:     EventWebhookTest,
		Timestamp: now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("webhook send test encode payload: %w", err)
	}

	del := &Delivery{
		WebhookID:     w.ID,
		EventID:       eventID,
		EventType:     EventWebhookTest,
		Payload:       string(body),
		Status:        StatusPending,
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
	}
	if err := d.store.Enqueue(ctx, del); err != nil {
		return fmt.Errorf("webhook send test enqueue: %w", err)
	}

	d.wake()
	return nil
}

// RetryDelivery resets deliveryID to pending and wakes the worker immediately.
func (d *Dispatcher) RetryDelivery(ctx context.Context, deliveryID string) error {
	if err := d.store.ResetForRetry(ctx, deliveryID, d.now()); err != nil {
		return fmt.Errorf("webhook retry delivery: %w", err)
	}
	d.wake()
	return nil
}

// Run processes due deliveries until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	d.processDue(ctx)

	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-d.wakeCh:
			d.processDue(ctx)
		case <-ticker.C:
			d.processDue(ctx)
		}
	}
}

// ProcessDueOnce delivers all currently due pending deliveries once.
func (d *Dispatcher) ProcessDueOnce(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		due, err := d.store.ListDue(ctx, d.now(), defaultDueLimit)
		if err != nil {
			return fmt.Errorf("webhook process due: %w", err)
		}
		if len(due) == 0 {
			return nil
		}
		for _, del := range due {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			d.deliverOne(ctx, del)
		}
		if len(due) < defaultDueLimit {
			return nil
		}
	}
}

func (d *Dispatcher) processDue(ctx context.Context) {
	if err := d.ProcessDueOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
		d.logger.Warn("lifecycle webhook: process due deliveries failed", "error", err)
	}
}

func (d *Dispatcher) deliverOne(ctx context.Context, del *Delivery) {
	w, err := d.store.GetByID(ctx, del.WebhookID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return
		}
		d.recordFailure(ctx, del, 0, truncateError(err.Error()))
		return
	}

	if !w.Enabled && del.EventType != EventWebhookTest {
		if err := d.store.MarkFailed(ctx, del.ID, del.Attempts, 0, "webhook disabled", d.now()); err != nil {
			d.logger.Warn("lifecycle webhook: mark disabled delivery failed",
				"delivery_id", del.ID, "webhook_id", w.ID, "error", err)
		}
		return
	}

	if err := ValidateURL(w.URL); err != nil {
		d.recordFailure(ctx, del, 0, truncateError(err.Error()))
		return
	}

	timeout := time.Duration(clampTimeout(w.TimeoutSeconds)) * time.Second
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body := []byte(del.Payload)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		d.recordFailure(ctx, del, 0, truncateError(err.Error()))
		return
	}

	ts := strconv.FormatInt(d.now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", webhookUserAgent)
	req.Header.Set("X-Passage-Event", del.EventType)
	req.Header.Set("X-Passage-Delivery", del.ID)
	req.Header.Set("X-Passage-Timestamp", ts)
	if w.Secret != "" {
		req.Header.Set("X-Passage-Signature", signPayload(w.Secret, ts, body))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		// Parent context cancellation means Passage is shutting down; leave the
		// delivery pending so it can be retried cleanly after restart.
		if ctx.Err() != nil {
			return
		}
		d.recordFailure(ctx, del, 0, truncateError(err.Error()))
		return
	}
	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		if err := d.store.MarkDelivered(ctx, del.ID, resp.StatusCode, d.now()); err != nil {
			d.logger.Warn("lifecycle webhook: mark delivered failed",
				"delivery_id", del.ID, "webhook_id", w.ID, "error", err)
		}
		return
	}

	d.recordFailure(ctx, del, resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode))
}

func (d *Dispatcher) recordFailure(ctx context.Context, del *Delivery, statusCode int, errMsg string) {
	attempt := del.Attempts + 1
	now := d.now()

	if attempt >= d.maxAttempts {
		if err := d.store.MarkFailed(ctx, del.ID, attempt, statusCode, errMsg, now); err != nil {
			d.logger.Warn("lifecycle webhook: mark failed error",
				"delivery_id", del.ID, "webhook_id", del.WebhookID, "error", err)
			return
		}
		d.logger.Warn("lifecycle webhook: delivery exhausted retries",
			"delivery_id", del.ID,
			"webhook_id", del.WebhookID,
			"event", del.EventType,
			"attempts", attempt,
			"status", statusCode,
			"error", errMsg,
		)
		return
	}

	nextAt := now.Add(d.backoffDelay(attempt))
	if err := d.store.MarkRetry(ctx, del.ID, attempt, statusCode, errMsg, nextAt); err != nil {
		d.logger.Warn("lifecycle webhook: mark retry error",
			"delivery_id", del.ID, "webhook_id", del.WebhookID, "error", err)
		return
	}
	d.logger.Warn("lifecycle webhook: delivery attempt failed, scheduled retry",
		"delivery_id", del.ID,
		"webhook_id", del.WebhookID,
		"event", del.EventType,
		"attempt", attempt,
		"next_attempt_at", nextAt.Format(time.RFC3339),
		"status", statusCode,
		"error", errMsg,
	)
}

func (d *Dispatcher) backoffDelay(attempt int) time.Duration {
	idx := attempt - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(d.backoff) {
		idx = len(d.backoff) - 1
	}
	return d.backoff[idx]
}

func (d *Dispatcher) wake() {
	select {
	case d.wakeCh <- struct{}{}:
	default:
	}
}

func buildTargetPayload(eventID string, now time.Time, evt Event, w *Webhook) ([]byte, error) {
	userCopy := evt.User
	p := eventPayload{
		EventID:   eventID,
		Event:     evt.Type,
		Timestamp: now.UTC().Format(time.RFC3339),
		User:      &userCopy,
	}

	if w.AppID == nil {
		if evt.App != nil {
			appCopy := *evt.App
			p.App = &appCopy
		}
		if len(evt.Apps) > 0 {
			p.Apps = evt.Apps
		}
	} else {
		if evt.App != nil && evt.App.ID == *w.AppID {
			appCopy := *evt.App
			p.App = &appCopy
		} else {
			for _, a := range evt.Apps {
				if a.ID == *w.AppID {
					appCopy := a
					p.App = &appCopy
					break
				}
			}
		}
	}

	return json.Marshal(p)
}

func signPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func truncateError(msg string) string {
	if len(msg) <= maxErrorBytes {
		return msg
	}
	return msg[:maxErrorBytes]
}
