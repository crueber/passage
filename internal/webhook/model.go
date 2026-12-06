package webhook

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Sentinel errors returned by the webhook store and dispatcher.
var (
	ErrNotFound   = errors.New("webhook: not found")
	ErrInvalidURL = errors.New("webhook: invalid url")
)

// Subscribable lifecycle event types emitted by Passage.
const (
	EventUserDeactivated  = "user.deactivated"
	EventUserReactivated  = "user.reactivated"
	EventUserDeleted      = "user.deleted"
	EventAppAccessRevoked = "app.access_revoked"
	EventAppAccessGranted = "app.access_granted"

	// EventWebhookTest is emitted only by SendTest and is excluded from the
	// subscribable lifecycle event list returned by AllEvents.
	EventWebhookTest = "webhook.test"
)

// Delivery status values stored in webhook_deliveries.status.
const (
	StatusPending   = "pending"
	StatusDelivered = "delivered"
	StatusFailed    = "failed"
)

const (
	defaultTimeoutSeconds = 10
	minTimeoutSeconds     = 1
	maxTimeoutSeconds     = 60
)

// AllEvents returns the five subscribable lifecycle event names in
// deterministic order. EventWebhookTest is excluded because test deliveries are
// triggered explicitly via SendTest rather than event subscriptions.
func AllEvents() []string {
	return []string{
		EventUserDeactivated,
		EventUserReactivated,
		EventUserDeleted,
		EventAppAccessRevoked,
		EventAppAccessGranted,
	}
}

// IsKnownEvent reports whether eventType is one of the five subscribable
// lifecycle events returned by AllEvents.
func IsKnownEvent(eventType string) bool {
	return slices.Contains(AllEvents(), eventType)
}

// SecretCipher seals and opens webhook HMAC signing secrets at rest.
// Implemented by *mfa.Cipher in production; tests may pass nil or a stub.
type SecretCipher interface {
	Encrypt(secret, aad string) (string, error)
	Decrypt(value, aad string) (string, error)
}

// Webhook represents a configured lifecycle webhook target, either global
// (AppID == nil) or scoped to a single app (AppID != nil).
type Webhook struct {
	ID             string    `json:"id"`
	AppID          *string   `json:"app_id,omitempty"`
	URL            string    `json:"url"`
	Secret         string    `json:"-"`
	HasSecret      bool      `json:"has_secret"`
	Events         []string  `json:"events"`
	Enabled        bool      `json:"enabled"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SubscribesTo reports whether the webhook should receive eventType.
// An empty Events slice subscribes to all lifecycle events.
func (w *Webhook) SubscribesTo(eventType string) bool {
	if len(w.Events) == 0 {
		return true
	}
	return slices.Contains(w.Events, eventType)
}

// LogValue redacts Secret if a *Webhook is passed to structured logging.
func (w *Webhook) LogValue() slog.Value {
	if w == nil {
		return slog.StringValue("<nil>")
	}
	appID := ""
	if w.AppID != nil {
		appID = *w.AppID
	}
	return slog.GroupValue(
		slog.String("id", w.ID),
		slog.String("app_id", appID),
		slog.String("url", w.URL),
		slog.Bool("has_secret", w.HasSecret),
		slog.Bool("enabled", w.Enabled),
	)
}

// Delivery represents one durable outbox entry in webhook_deliveries.
type Delivery struct {
	ID             string
	WebhookID      string
	EventID        string
	EventType      string
	Payload        string
	Status         string
	Attempts       int
	NextAttemptAt  time.Time
	LastStatusCode int
	LastError      string
	CreatedAt      time.Time
	CompletedAt    *time.Time
}

// DeliveryView joins a Delivery with its target webhook's URL and app scope for
// display in admin delivery logs.
type DeliveryView struct {
	Delivery
	WebhookURL string
	AppID      *string
}

// UserSnapshot captures the user fields included in lifecycle webhook payloads.
type UserSnapshot struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	IsActive bool   `json:"is_active"`
}

// AppSnapshot captures the app fields included in lifecycle webhook payloads.
type AppSnapshot struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// Event describes a lifecycle event to be dispatched to matching webhooks.
type Event struct {
	Type string
	User UserSnapshot
	App  *AppSnapshot
	Apps []AppSnapshot
}

// ValidateURL verifies that raw is an HTTP or HTTPS URL with a non-empty host.
// RFC 1918, loopback, and internal Docker/container hostnames are explicitly
// permitted for self-hosted home-lab deployments.
func ValidateURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%w: URL must not be empty", ErrInvalidURL)
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme must be http or https, got %q", ErrInvalidURL, u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: host must not be empty", ErrInvalidURL)
	}
	return nil
}

func clampTimeout(seconds int) int {
	if seconds <= 0 {
		return defaultTimeoutSeconds
	}
	if seconds < minTimeoutSeconds {
		return minTimeoutSeconds
	}
	if seconds > maxTimeoutSeconds {
		return maxTimeoutSeconds
	}
	return seconds
}

func filterKnownEvents(events []string) []string {
	if len(events) == 0 {
		return nil
	}
	var out []string
	for _, ev := range events {
		ev = strings.TrimSpace(ev)
		if IsKnownEvent(ev) && !slices.Contains(out, ev) {
			out = append(out, ev)
		}
	}
	return out
}
