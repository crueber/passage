# 002 — Apps for invited users

**Status:** implemented — Path B (staging tables) · **Scope:** migration 035, `internal/user`,
`internal/app`, `internal/admin`, the invite page

An invitation is a token plus an email address (`invitations`, migration 029). No
`users` row exists until the recipient accepts. Every access grant — `user_app_access`,
`user_app_groups`, `user_app_roles` — is keyed by `user_id` with
`REFERENCES users(id) ON DELETE CASCADE`. So there is currently no way to say
"when this person arrives, give them these apps with these roles and groups":
the admin has to wait for the account to exist, then go back and grant access.

The card asks for exactly that ability, and the whole design question reduces to one
sentence: *where does the grant intent live while the account does not?*

## Goals

- An administrator picks apps, and per app any subset of its roles and groups, at
  invite time.
- The grants exist the moment the account is created — not as a follow-up task.
- Revoking, expiring or re-inviting discards the pending intent without leaving
  orphans.
- No account-like rows in `users` before someone accepts.
- The invite form stays small; access picking is its own page.
- Everything works with `CGO_ENABLED=0` and additive migrations only.

## Options considered

### A — JSON payload on the invitation

`ALTER TABLE invitations ADD COLUMN assignments TEXT NOT NULL DEFAULT '{}'`, applied
on accept. Cheapest (~1 day), one additive column, no new tables.

Rejected as the primary path because it repeats the `users.roles TEXT DEFAULT '[]'`
mistake the schema already moved away from: no referential integrity, so an app,
group or role deleted while an invite is pending produces a half-failure at accept,
and "who is scheduled to get what?" is not a query. It also forces a consumer-side
interface in `internal/user` purely to reach the grant writer with a typed payload.

It remains the fallback if this needs to ship in a day.

### B — Staging tables keyed by the invitation — **chosen**

Three tables mirroring the real grant tables, with `invitation_id` where `user_id`
was, and `ON DELETE CASCADE` on every edge. Accepting copies them into the live
tables inside the existing accept flow.

Costs ~2 days and one migration. Buys SQLite-enforced integrity: a deleted app,
group or role removes its staged row, so accepting can never fail on a dangling id.
The pending-invite list can summarise the staged access from a real query. It is
also the codebase's native shape — `app_role_groups` and `user_app_groups` are
exactly this.

### C — Materialise the account at invite time

Create the `users` row immediately (`is_active=0`, `password_hash NULL`) and have
accept claim it. No new tables, and the existing grant code is reused wholesale.

Rejected despite the smaller schema diff:

- Magic links sign in existing accounts only, so the placeholder address becomes a
  magic-link target and the invitee can be signed in *without* accepting the
  invitation — the invitation is meant to be the authorisation.
- `CreateInvitation` refuses an existing email (`ErrEmailTaken`), so re-inviting and
  revoking both break.
- `username TEXT UNIQUE NOT NULL` needs a synthetic value.
- Every `FROM users` site (admin lists, admin API, metrics, dashboard, throttles)
  would need a "pending" filter that nobody will remember to add later.

The blast radius is behavioural, not structural, which is the worst kind.

## Chosen design

### Schema — migration 035

```sql
CREATE TABLE IF NOT EXISTS invitation_app_access (
    invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    role          TEXT NOT NULL DEFAULT 'member',
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (invitation_id, app_id)
);

CREATE TABLE IF NOT EXISTS invitation_app_groups (
    invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    group_id      TEXT NOT NULL REFERENCES app_groups(id) ON DELETE CASCADE,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (invitation_id, app_id, group_id)
);

CREATE TABLE IF NOT EXISTS invitation_app_roles (
    invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    role_id       TEXT NOT NULL REFERENCES app_roles(id) ON DELETE CASCADE,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (invitation_id, app_id, role_id)
);
```

Indexes on `group_id` and `role_id` mirror `013_app_assignments.sql`.

The cascade on `invitations` removes staging for free in three existing paths:
`DeleteInvitation`, `DeleteExpiredInvitations`, and the re-invite delete inside
`CreateInvitation`. No new cleanup code and no change to the hourly sweep.

### Ownership

```
internal/user   owns invitation_app_*  (model, store, service, admin page data)
internal/app    owns ApplyInvitationAccess  (grant semantics)
cmd/passage     wires app.Service into user.Service.SetInvitationAccess
```

The applier is declared at the consumer, primitive-only, so neither package imports
the other:

```go
// internal/user
type InvitationAccessApplier interface {
    ApplyInvitationAccess(ctx context.Context, invitationID, userID string) error
}
```

It is optional, wired like the existing `SetSettings` (`internal/user/service.go`), so
a nil applier leaves today's behaviour byte-identical for every existing test.

### Applying

`AcceptInvitation` calls the applier after `store.Create` and before
`MarkInvitationAccepted`:

```go
if err := s.store.Create(ctx, u); err != nil { ... }
if s.invitationAccess != nil {
    if err := s.invitationAccess.ApplyInvitationAccess(ctx, inv.ID, u.ID); err != nil {
        // roll back user; FK cascade removes any partially written grants
    }
}
if err := s.tokenStore.MarkInvitationAccepted(ctx, token); err != nil { ... }
```

`ApplyInvitationAccess` runs three `INSERT OR IGNORE … SELECT` from staging, then
deletes the staging rows. A failure part-way leaves staging intact and the existing
compensating `store.Delete` removes the half-written grants (the `user_id` FK
cascades). Retrying the link therefore re-applies cleanly.

### Invariant enforced in SQL

Never trust the form: staging a group or role is an `INSERT … SELECT` through a join
predicate, so a pair whose `app_id` does not match the group/role's own app inserts
zero rows and is reported as an error. Same defence as `assignments.go`.

```sql
INSERT INTO invitation_app_groups (invitation_id, app_id, group_id)
SELECT ?, g.app_id, g.id FROM app_groups g WHERE g.id = ? AND g.app_id = ?;
```

### Admin UI

The invite form keeps its four fields. Each **pending invocation row** gains a
"Set access" link to `/admin/users/invitations/{id}/access`, which reuses the
encoding already decoded by `PostUserApps`:

- `app_id` (repeated) — apps to grant
- `groups.<appID>` (repeated) — groups for that app
- `roles.<appID>` (repeated) — roles for that app

The page is a near-clone of `templates/admin/user_apps.html`, so the admin reviews
and edits the intent until the recipient accepts. The pending list gains an
"N apps" summary.

The invitation email deliberately does **not** name the apps: the link is sent when
the invitation is created, and access is staged afterwards, so at send time there is
nothing to name. If the copy should mention them, the acceptance page (`invite.html`)
is the right place — it is rendered after staging exists — and that is a follow-on.

## Implementation sequence

Each step leaves the tree green.

| # | Work | Files |
|---|---|---|
| 1 | Migration 035 + populated-DB upgrade test | `internal/db/migrations/035_invitation_access.sql`, `internal/db/migration035_test.go` |
| 2 | Model types, `SetInvitationAccess`, `GetInvitationAccess` | `internal/user/{model,store,service}.go` |
| 3 | `app.Service.ApplyInvitationAccess` | `internal/app/invitations.go` |
| 4 | Wire applier into accept + `run.go` | `internal/user/service.go`, `cmd/passage/run.go` |
| 5 | Admin access page, routes, templates | `internal/admin/invitation_access.go`, `handler.go`, `templates/admin/` |
| 6 | Pending-list summary + docs | `templates/admin/invite_user.html`, `AGENTS.md` |
| 7 | Docs: AGENTS.md invitations bullet, README if affected | — |

## Tests

- **Migration:** a database populated at 034 upgrades; users, sessions and pending
  invitations survive.
- **Cascade:** deleting the invite, the app, a group and a role each removes only
  the staged rows.
- **Apply:** staged rows land in the live grant tables — asserted through
  `app.Service.HasAccess` and `ListUserAssignments`, not raw SQL.
- **Atomicity:** force mark-accepted to fail; no user, no grants, staging intact,
  retry succeeds.
- **Nil applier:** every existing invitation test passes unchanged.
- **Cross-app rejection:** staging a foreign group stores nothing and errors.
- **Re-invite:** the superseded invite's staging is gone.
- **Handler:** accepts with registration off, sets grants, replay returns
  `ErrInvitationAccepted`.

## Decisions

- An app ticked with no roles or groups gets the access row only (`role='member'`,
  the vestigial column stays untouched).
- An app, group or role deleted while pending cascades the intent away silently;
  accept succeeds with the smaller set. V1 logs it; a badge on the pending list is
  a follow-on.
- An accepted invitation cannot be edited — the accepted row is audit trail.
- Audit event `user.invite_access` on save; `user.invite` gains an app count.

## Out of scope

- Invitation templates ("invite as: Finance user").
- Naming the granted apps in the invitation email (impossible under a
  stage-after-send flow) or on the acceptance page.
- Applying staged access to OIDC auto-created accounts (same mechanics, separate
  card).
- Any change to `internal/policy`.
