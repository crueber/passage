# demo-seed

Builds the disposable, sanitized SQLite database behind the README demo and the
website gallery. It is demo tooling, not part of the Passage server.

The seeder is the canonical source of the demo data. When a migration, setting,
seeded row or the app inventory changes, update this program in the same change
and re-capture any affected media. `main_test.go` checks the seeded shape so a
schema change fails in CI instead of at capture time.

## Usage

```sh
# Create a fresh database (deletes the old one and its .key file).
go run ./scripts/demo-seed \
  -db /tmp/passage-demo.db \
  -base-url http://127.0.0.1:8099 \
  -force

# Run Passage against it.
PASSAGE_DATABASE_PATH=/tmp/passage-demo.db \
PASSAGE_SERVER_BASE_URL=http://127.0.0.1:8099 \
PASSAGE_SERVER_PORT=8099 \
PASSAGE_SESSION_COOKIE_SECURE=false \
  go run ./cmd/passage
```

Sign in as `alex` with `DemoPassage!2026` (change it with `-password`). The
other accounts — `loom`, `scriobh` and `guest` — use the same password.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-db` | `passage.db` | SQLite database to create |
| `-base-url` | `http://127.0.0.1:8080` | public URL baked into OAuth and provider rows |
| `-password` | `DemoPassage!2026` | password for every seeded account |
| `-force` | `false` | delete an existing database and its `.key` file first |

Without `-force` the seeder refuses to touch an existing database or key file.
Never point it at a database you care about: `-force` removes the database, its
WAL/SHM files and the sibling encryption key.

## What it creates

- **Users** — Alex Rivera (admin, Cool Slate, iconized default view), Loom,
  Scríobh and Guest. Fictional accounts only.
- **18 apps** — Nextcloud, Immich, Jellyfin, Navidrome, Home Assistant,
  Paperless, Grafana, Uptime Kuma, Mealie, Actual Budget, Linkding, Portainer,
  Grist, Forgejo, Audiobookshelf, Loom, Weave and Scríobh. Every host is under
  `*.example.com`; OAuth clients are enabled on Grafana, Forgejo and Nextcloud.
- **Grants, favourites and policy** — Alex has every app, with Loom, Weave and
  Scríobh pinned. Grafana carries a `platform` group, an `ops` role, the
  documentation CIDRs `198.51.100.0/24` and `2001:db8::/32`, hours `09:00-17:00`
  and weekdays `1-5`. Jellyfin has a `family` group.
- **History** — 16 authentication events over roughly eight hours (including a
  policy denial, an upstream sign-in, MFA and OAuth) and six admin audit
  events. Every address is RFC 5737 documentation space.
- **Keys and tokens** — a three-key OIDC rotation history (current, active,
  retired) and two API tokens, one live and one revoked.
- **Providers** — Authentik (auto-create) and Keycloak (link only).
- **Settings** — public registration, magic-link sign-in and the Cool Slate
  default theme, so the login page shows every enabled method.

The seeder writes data only. The demo-only “Passage contributors” footer and the
browser-capture shims live with the capture process, not here.
