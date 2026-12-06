package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/crueber/passage/internal/db"
)

// TestRun_SeedsDemoData keeps the seeder honest: it is the canonical source of
// the demo database, so schema or settings changes that would break it must
// fail here rather than at capture time.
func TestRun_SeedsDemoData(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "demo.db")

	if err := run(dbPath, "http://127.0.0.1:8099", "DemoPassage!2026", true); err != nil {
		t.Fatalf("run: %v", err)
	}

	ctx := context.Background()
	database, err := db.Open(ctx, dbPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("open seeded database: %v", err)
	}
	defer database.Close()

	counts := []struct {
		name  string
		query string
		want  int
	}{
		{"users", `SELECT COUNT(*) FROM users`, 4},
		{"apps", `SELECT COUNT(*) FROM apps`, 18},
		{"auth events", `SELECT COUNT(*) FROM auth_events`, 16},
		{"audit events", `SELECT COUNT(*) FROM audit_log`, 6},
		{"signing keys", `SELECT COUNT(*) FROM oauth_signing_keys`, 3},
		{"retired keys", `SELECT COUNT(*) FROM oauth_signing_keys WHERE retired_at IS NOT NULL`, 1},
		{"api tokens", `SELECT COUNT(*) FROM api_tokens`, 2},
		{"providers", `SELECT COUNT(*) FROM idp_providers`, 2},
		{"favourites", `SELECT COUNT(*) FROM user_app_access WHERE favorite = 1`, 3},
	}
	for _, tt := range counts {
		t.Run(tt.name, func(t *testing.T) {
			var got int
			if err := database.QueryRowContext(ctx, tt.query).Scan(&got); err != nil {
				t.Fatalf("count: %v", err)
			}
			if got != tt.want {
				t.Errorf("count = %d, want %d", got, tt.want)
			}
		})
	}

	t.Run("policy uses documentation addresses", func(t *testing.T) {
		var cidrs string
		if err := database.QueryRowContext(ctx,
			`SELECT allowed_cidrs FROM apps WHERE slug = 'grafana'`,
		).Scan(&cidrs); err != nil {
			t.Fatalf("query policy: %v", err)
		}
		if want := "198.51.100.0/24, 2001:db8::/32"; cidrs != want {
			t.Errorf("allowed_cidrs = %q, want %q", cidrs, want)
		}
	})

	t.Run("magic links enabled", func(t *testing.T) {
		var value string
		if err := database.QueryRowContext(ctx,
			`SELECT value FROM settings WHERE key = 'auth_magic_link_enabled'`,
		).Scan(&value); err != nil {
			t.Fatalf("query setting: %v", err)
		}
		if value != "true" {
			t.Errorf("auth_magic_link_enabled = %q, want true", value)
		}
	})
}

func TestRun_RefusesExistingDatabaseWithoutForce(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "demo.db")
	if err := run(dbPath, "http://127.0.0.1:8099", "DemoPassage!2026", true); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := run(dbPath, "http://127.0.0.1:8099", "DemoPassage!2026", false); err == nil {
		t.Fatal("second run without -force succeeded, want an error")
	}
}
