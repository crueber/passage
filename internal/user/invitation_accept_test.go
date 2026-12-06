package user

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeInvitationAccessApplier records the arguments AcceptInvitation passes to
// the applier and can be told to fail.
type fakeInvitationAccessApplier struct {
	calls        int
	invitationID string
	userID       string
	err          error
}

func (f *fakeInvitationAccessApplier) ApplyInvitationAccess(_ context.Context, invitationID, userID string) error {
	f.calls++
	f.invitationID = invitationID
	f.userID = userID
	return f.err
}

// TestAcceptInvitation_AppliesInvitationAccess proves the applier is called
// exactly once with the invitation ID and the ID of the newly created user.
func TestAcceptInvitation_AppliesInvitationAccess(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	inv := f.newInvitation(t, "granted@example.com", time.Hour)

	applier := &fakeInvitationAccessApplier{}
	f.svc.SetInvitationAccessApplier(applier)

	u, err := f.svc.AcceptInvitation(ctx, inv.Token, "granted", "", "password123")
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if applier.calls != 1 {
		t.Errorf("applier calls = %d, want 1", applier.calls)
	}
	if applier.invitationID != inv.ID {
		t.Errorf("applier invitationID = %q, want %q", applier.invitationID, inv.ID)
	}
	if applier.userID != u.ID {
		t.Errorf("applier userID = %q, want the created user %q", applier.userID, u.ID)
	}
	if _, err := f.store.GetByID(ctx, u.ID); err != nil {
		t.Errorf("accepted user missing after apply: %v", err)
	}
}

// TestAcceptInvitation_NilApplierAccepts proves omitting the applier keeps the
// pre-existing behaviour: the account is created and the link is consumed.
func TestAcceptInvitation_NilApplierAccepts(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	inv := f.newInvitation(t, "plain@example.com", time.Hour)

	if _, err := f.svc.AcceptInvitation(ctx, inv.Token, "plain", "", "password123"); err != nil {
		t.Fatalf("AcceptInvitation without an applier: %v", err)
	}
	if _, err := f.store.GetByEmail(ctx, "plain@example.com"); err != nil {
		t.Errorf("GetByEmail after accept: %v", err)
	}
}

// TestAcceptInvitation_ApplierFailureRollsBack proves a failed apply leaves no
// account, leaves the invitation pending, and that a retry succeeds.
func TestAcceptInvitation_ApplierFailureRollsBack(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()
	inv := f.newInvitation(t, "retry@example.com", time.Hour)

	applier := &fakeInvitationAccessApplier{err: errors.New("grant write failed")}
	f.svc.SetInvitationAccessApplier(applier)

	if _, err := f.svc.AcceptInvitation(ctx, inv.Token, "retry", "", "password123"); err == nil {
		t.Fatal("AcceptInvitation with a failing applier: got nil, want an error")
	}
	if _, err := f.store.GetByEmail(ctx, "retry@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("user after failed apply: got %v, want ErrNotFound", err)
	}

	pending, err := f.svc.ListPendingInvitations(ctx)
	if err != nil {
		t.Fatalf("ListPendingInvitations: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != inv.ID {
		t.Fatalf("pending invitations after failed apply = %+v, want the invitation to still be pending", pending)
	}

	applier.err = nil
	u, err := f.svc.AcceptInvitation(ctx, inv.Token, "retry", "", "password123")
	if err != nil {
		t.Fatalf("AcceptInvitation retry: %v", err)
	}
	if applier.calls != 2 {
		t.Errorf("applier calls after retry = %d, want 2", applier.calls)
	}
	if applier.userID != u.ID {
		t.Errorf("applier userID after retry = %q, want %q", applier.userID, u.ID)
	}
}

// TestAcceptInvitation_ApplierNotCalledWhenCreateFails proves a username
// collision stops the flow before the applier runs.
func TestAcceptInvitation_ApplierNotCalledWhenCreateFails(t *testing.T) {
	t.Parallel()

	f := newAccessFixture(t)
	ctx := context.Background()

	if err := f.store.Create(ctx, &User{Username: "taken", Email: "taken@example.com", IsActive: true, Roles: "[]"}); err != nil {
		t.Fatalf("seed existing user: %v", err)
	}
	inv := f.newInvitation(t, "fresh@example.com", time.Hour)

	applier := &fakeInvitationAccessApplier{}
	f.svc.SetInvitationAccessApplier(applier)

	if _, err := f.svc.AcceptInvitation(ctx, inv.Token, "taken", "", "password123"); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("accept with a taken username: got %v, want ErrUsernameTaken", err)
	}
	if applier.calls != 0 {
		t.Errorf("applier calls = %d, want 0 when account creation fails", applier.calls)
	}
}
