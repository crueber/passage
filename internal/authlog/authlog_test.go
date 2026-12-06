package authlog_test

import (
	"slices"
	"testing"

	"github.com/crueber/passage/internal/authlog"
)

func TestEvents_KnownAndUnique(t *testing.T) {
	t.Parallel()

	required := []struct {
		name  string
		event string
		want  string
	}{
		{"EventImpersonateStart", authlog.EventImpersonateStart, "impersonation.start"},
		{"EventImpersonateStop", authlog.EventImpersonateStop, "impersonation.stop"},
		{"EventUserDeactivated", authlog.EventUserDeactivated, "user.deactivated"},
		{"EventUserReactivated", authlog.EventUserReactivated, "user.reactivated"},
		{"EventUserDeleted", authlog.EventUserDeleted, "user.deleted"},
		{"EventAppAccessRevoked", authlog.EventAppAccessRevoked, "app.access_revoked"},
		{"EventAppAccessGranted", authlog.EventAppAccessGranted, "app.access_granted"},
		{"EventBackchannelLogout", authlog.EventBackchannelLogout, "oauth.backchannel_logout"},
	}

	names := authlog.Names()
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if seen[n] {
			t.Errorf("duplicate event name in Names(): %q", n)
		}
		seen[n] = true
		if !authlog.IsKnownEvent(n) {
			t.Errorf("IsKnownEvent(%q) = false, want true", n)
		}
	}

	for _, tc := range required {
		t.Run(tc.name, func(t *testing.T) {
			if tc.event != tc.want {
				t.Errorf("%s = %q, want %q", tc.name, tc.event, tc.want)
			}
			if !slices.Contains(names, tc.event) {
				t.Errorf("Names() missing %q", tc.event)
			}
			if !authlog.IsKnownEvent(tc.event) {
				t.Errorf("IsKnownEvent(%q) = false, want true", tc.event)
			}
		})
	}

	if authlog.IsKnownEvent("not.a.real.event") {
		t.Error("IsKnownEvent(\"not.a.real.event\") = true, want false")
	}
}
