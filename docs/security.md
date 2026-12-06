# Passage Security Reference

This document covers the trust model, session cookie scope, known limitations, and operational security requirements for Passage deployments.

---

## Section 1 — Trust Model

Passage is a **forward-authentication proxy**, not an edge proxy. It sits behind a reverse proxy (Nginx, Traefik, Caddy) and is never directly exposed to the internet.

### Trust Boundary

The reverse proxy is trusted to forward the following headers accurately. Passage uses these headers to determine which downstream application is being accessed:

- `X-Original-URL`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

**`X-Passage-*` headers on incoming requests to Passage are NOT trusted.** Passage sets `X-Passage-User`, `X-Passage-Email`, and `X-Passage-Is-Admin` on outgoing responses to the reverse proxy. Any such headers arriving on an inbound request are ignored.

### Deployment Constraint

Passage must only listen on `127.0.0.1` or a private network interface. It must never be directly exposed to the internet. The reverse proxy and Passage must run on the same host or in the same trusted private network.

---

## Section 2 — Session Cookie Scope

The session cookie (`passage_session` by default, configurable via `PASSAGE_SESSION_COOKIE_NAME`) is scoped to the **Passage host only**. It is not sent to downstream applications.

Downstream apps receive identity via headers injected by the reverse proxy after Passage returns `200 OK` from `/auth/nginx` or `/auth/traefik`:

- `X-Passage-User` — the authenticated username
- `X-Passage-Email` — the authenticated user's email address
- `X-Passage-Is-Admin` — whether the user has admin privileges

### Cookie Attributes

| Attribute | Value |
|---|---|
| `HttpOnly` | `true` — not accessible to JavaScript |
| `Secure` | configurable — must be `true` in production |
| `SameSite` | `Lax` |

### CSRF Protection

`SameSite: Lax` provides partial CSRF protection for cross-origin top-level navigations, but browser behaviour is inconsistent. Full CSRF protection is provided by the **synchronizer token pattern**: an HMAC-signed `_csrf` token is embedded in every POST form and verified server-side. htmx requests may supply this value via the `HX-CSRF-Token` request header instead.

---

## Section 3 — Known Limitations

### 1. Passkeys: HTTPS, origin, and relying party

The WebAuthn API is disabled by browsers on non-HTTPS origins (except
`localhost`). Passage must be served over HTTPS in production for passkeys to
work.

The relying party ID and allowed origin come from `server.base_url`: `rp_id` is
its hostname — a registrable domain, **not an IP address** (`localhost` is the
one exception) — and the origin must match the address bar exactly, scheme and
port included. If they do not, the browser will not offer a registered passkey
and either registration or sign-in fails. Passage logs both at startup, so this
is the first thing to check:

```
level=INFO msg="webauthn relying party" rp_id=auth.example.com origins=[https://auth.example.com]
```

Password managers index passkeys by relying party ID, so a passkey created for
one hostname will not appear for another.

**Passkeys created before Passage requested discoverable credentials** may be
non-resident. They still work in either of these ways:

- type the username in the login form, then click *Sign in with a passkey* —
  Passage sends that account's credentials as `allowCredentials`, which a
  non-resident credential can satisfy;
- or delete the passkey and register it again: new registrations request a
  resident (discoverable) credential, which is what the username-less button
  needs.

### 2. Per-IP Rate Limiting Is In-Memory

The sliding-window IP limiters live in the process heap and reset on restart. This is acceptable for single-instance home-lab deployments, but burst attacks can succeed immediately after a process restart. Persistent rate limiting (e.g. Redis-backed) would be required for multi-instance or adversarial deployments.

Per-account password-login throttling is separate and **is** persistent: `login_throttle` is a SQLite table keyed by the lowercased username, so a lockout survives a restart. Locks expire automatically (`auth.lockout_minutes`), and an admin can clear one early from the Users page.

Magic-link requests have their own persistent per-address throttle for the same reason: `magic_link_throttle` records requests that name an address with no account. The response never varies — an existing account, an unknown one, a blocked client and a mail failure all render the same "if there is an account at that address, it has been sent" page — so the form cannot be used to test whether an address is registered. The threshold and window are the admin “Magic link” rate limit (N requests per window, default 5 per 60 minutes); reaching it blocks the client address for 24 hours. Requesting a link for a real account is never counted, so a mistyped address costs a guess, not a lockout.

### 3. `SameSite: Lax` Is Not Full CSRF Protection

Modern browsers have inconsistencies in when `SameSite: Lax` cookies are sent. The synchronizer token (HMAC-signed `_csrf` field) is the authoritative CSRF defence; `SameSite: Lax` is an additional layer.

### 4. Password Reset Token in URL

The reset token appears in the path `/reset/{token}` and may be logged by the chi access logger. In a home-lab context this is an acceptable trade-off. Production deployments should review access log retention and access controls. Reset tokens are single-use with a 1-hour expiry.

### 5. RSA Key Size Is 2048 Bits

The OIDC signing key is RSA-2048. While still considered acceptable, 3072-bit RSA or an elliptic-curve key (P-256 or P-384) would provide a stronger security margin. Rotating to an EC key would require a migration-triggered key regeneration.

### 6. WebAuthn Challenges Are Single-Instance

WebAuthn challenges are persisted in SQLite (as of Phase 6 of the security audit). If two Passage instances were run against the same database simultaneously, there would be a race on challenge consumption. Passage is designed for single-instance deployments; this is not a supported configuration.

### 7. Signing-key rotation is manual

The OIDC keyring (see [docs/oauth-signing-key-rotation.md](oauth-signing-key-rotation.md)) signs with the newest active key and publishes every active key in JWKS, so rotating does not invalidate live id_tokens. There is no schedule and no automatic retirement: rotate from **System → Signing keys** and retire the old key once the longest id_token lifetime has passed. A retired key verifies nothing, including a logout `id_token_hint`, and the last active key cannot be retired.

---

## Section 4 — Security Event Webhook

Passage can POST every recorded authentication event (login success/failure, logout, passkey and magic-link use, registration) to an operator-supplied HTTP endpoint — useful for alerting, for example turning a burst of failed logins into a notification. It is disabled unless `security.webhook_url` (env `PASSAGE_SECURITY_WEBHOOK_URL`) is set.

### Payload

Each delivery is a `POST` with `Content-Type: application/json` and exactly these fields — nothing else:

| Field | Example | Notes |
|---|---|---|
| `event` | `login.failure` | One of the event names shown in the admin security log |
| `outcome` | `failure` | `success`, `failure`, or `throttled` |
| `username` | `alice` | As submitted, truncated to 128 bytes |
| `user_id` | `01f1b0a5…` | Empty when no user matched (e.g. unknown username) |
| `ip` | `192.0.2.10` | Client address without the port |
| `user_agent` | `Mozilla/5.0 …` | Truncated to 256 bytes |
| `detail` | `invalid password` | Free-form context, truncated to 512 bytes |
| `created_at` | `2026-11-10T12:34:56Z` | RFC 3339, UTC |

**Deliberately not sent:** passwords and password hashes, session IDs or cookie values, CSRF tokens, OAuth authorization codes or tokens, password-reset and magic-link tokens, and the internal event ID. A receiver learns that an event happened; it never receives a credential that could be replayed.

### Signature

When `security.webhook_secret` is set, the raw request body is signed with HMAC-SHA256 under that secret and the digest is sent as:

```
X-Passage-Signature: sha256=<hex>
```

Verify against the **exact raw body bytes** before parsing them, then compare in constant time:

```go
mac := hmac.New(sha256.New, []byte(secret))
mac.Write(rawBody)
want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Passage-Signature"))) {
    http.Error(w, "bad signature", http.StatusUnauthorized)
    return
}
```

### Delivery guarantees

- **Asynchronous.** `Recorder.Record` writes to SQLite as before and only enqueues the event on a buffered channel (256 slots). A slow, hanging, or dead endpoint can never delay or fail a login.
- **At-most-once.** One attempt per event with a per-request timeout (`security.webhook_timeout_seconds`, default 5 s, range 1–60). There is no retry queue and no persistence: if the endpoint is down, times out, answers non-2xx, or the queue overflows, the event is dropped with a WARN log. The authentication event log in the admin UI remains the durable record.
- **In-memory only.** Events still queued when Passage shuts down are discarded.
- **Never fatal.** Delivery errors are logged server-side only; they are never surfaced to the authenticating user and cannot change an auth outcome.

Set `webhook_secret` whenever the receiver is not on the same trusted host: the signature is what lets the receiver tell a genuine Passage delivery from one forged by anything that can reach the endpoint.

### Example: ntfy

ntfy does not accept this payload as-is, so point `webhook_url` at a small relay (a few lines of shell/Python) that receives the JSON and republishes it through ntfy's JSON publish API (`POST https://ntfy.sh` with `{"topic":"...","message":"..."}`) — no ntfy-specific code ships with Passage.

---

## Section 5 — Two-Factor Authentication

Passage supports time-based one-time passwords (TOTP, RFC 6238 with SHA-1,
6 digits, 30-second steps, ±1 step of clock skew) plus single-use recovery
codes. Anything that produces an `otpauth://` URI works — 1Password, Bitwarden,
Aegis, Google Authenticator, and so on.

### Where it applies

Enforcement is on the **password flow only**. After a correct password, an
account with a completed enrollment gets a pending challenge and no session:
the browser is sent to `/login/mfa`, and a session is created only after a TOTP
code, a recovery code, or a passkey assertion verifies.

Passkeys and magic links deliberately do **not** get a second step:

| Flow | Why no second factor |
|---|---|
| Passkey (WebAuthn) | The assertion already proves possession of the authenticator, which is itself "something you have" plus a local gesture/biometric. |
| Magic link | Clicking the link proves control of the mailbox that received it. |

That table is about *primary* sign-in. A password sign-in can still be completed
with a passkey instead of a code — see below.

### Passkeys as the second factor

When the account has at least one passkey and passkeys are enabled, `/login/mfa`
offers "Use a passkey instead" alongside the code field. The ceremony is
user-bound (`allowCredentials` is the account's own credentials) and requires
user verification, so it is a genuine second factor rather than a repeat of the
password.

The WebAuthn session data is stored under the pending challenge token
(`mfa:<token>` in the challenge store) and deleted on use, so an assertion begun
for one sign-in cannot complete another. Success goes through the same
completion path as a code (`completeMFAChallenge`), including the per-app
session duration, the throttle reset, and the `mfa.success` event with detail
`passkey`. A failed assertion leaves the challenge intact, so the code field and
recovery codes remain available.

### Enrollment

Self-service from the Security page. The page shows a QR code (served by
`GET /mfa/qr`, generated on demand for the pending secret only and never
cached) plus the same key as text for manual entry, then asks for one code to
confirm. Recovery codes are shown once, immediately after confirmation.

### Storage

| Value | At rest |
|---|---|
| TOTP secret | `user_mfa.secret`: base32 (no padding), sealed with AES-256-GCM as `v1:` + base64(nonce‖ciphertext). See [Encryption at rest](#encryption-at-rest). |
| Recovery codes | `user_mfa_recovery_codes.hash`, hex SHA-256 of the normalised code. The plaintext exists once, in the response that issues it. |
| Pending challenge | `mfa_challenges` row (32 random bytes, hex, 5-minute expiry) named by an HttpOnly `passage_mfa` cookie. It is **not** a session: `RequireSession` never reads it and it grants nothing until a factor verifies. |

No TOTP code, secret, or recovery code is ever written to a log, an
authentication event, or the security webhook. Events name the method
(`mfa.success` with detail `totp` or `recovery`) and nothing more. Neither the
key nor the encryption key file is ever logged.

### Encryption at rest

TOTP secrets are encrypted before they reach the database. Each value uses a
fresh 96-bit nonce and the owning user's ID as additional authenticated data, so
a ciphertext copied onto another user's row fails to decrypt instead of
transferring the second factor. The stored form is
`v1:` + base64(nonce‖ciphertext).

The key is resolved in this order:

1. `security.encryption_key` (`PASSAGE_SECURITY_ENCRYPTION_KEY`) — 64 hex
   characters or the base64 encoding of 32 bytes. `openssl rand -hex 32`
   produces a valid value.
2. Otherwise a key file next to the database, `<database.path>.key`, created on
   first use from `crypto/rand`, hex encoded, mode 0600. A `:memory:` database
   gets a process-local key, since there is nowhere to keep one.

**The key must be stable across restarts, and the key file is exactly as
sensitive as the database.** Losing it does not corrupt anything, but every
enrolled secret becomes unreadable: those users cannot complete a second-factor
challenge and need an **admin MFA reset** from the Users page, after which they
enrol again. Back it up together with the database, do not overwrite it to
"rotate" (there is no re-keying path), and treat a copy of it as a credential.

Secrets written before encryption existed (a value with no `v1:` prefix) are
returned unchanged, so upgrading can never lock anyone out. When a key is in
use, a single sequential startup pass rewrites those legacy rows in place and
logs the count; it is idempotent, and a failure is logged without blocking
startup. After the first start with a key, a scan finds no plaintext row unless
an older backup was restored — the pass-through is a compatibility window, not
a supported storage mode.

Rolling back to a release that predates encryption is not a supported path: it
reads `v1:…` as a plaintext secret, every TOTP verification fails closed, and
affected users need an admin MFA reset.

### Single use

- A TOTP step is accepted only once. The accepted step is persisted in
  `user_mfa.last_step` with a conditional `UPDATE … WHERE last_step < ?`, so a
  replayed code — and any code from an earlier window, including the one used to
  enroll — fails even under concurrent requests.
- A recovery code is claimed with `UPDATE … WHERE used_at IS NULL` and the
  rows-affected count is checked, so two racing submissions cannot both win.
- The pending challenge row is deleted as part of completing the sign-in. If the
  delete fails, no session is created.

Practical consequence: because the enrollment code is consumed too, signing in on
a second device within the same 30-second window will be rejected with the generic
"not valid" message. Wait for the next code.

### Requiring MFA instance-wide

Turn on **Settings → Authentication methods → Require two-factor
authentication**, or set `auth.require_mfa: true` / `PASSAGE_AUTH_REQUIRE_MFA=true`
as the default (the saved setting wins). A signed-in user without a completed
enrollment is redirected to `/mfa/setup` from the app and admin pages; the
enrollment page, the Security page, sign-out, and static assets stay reachable
so the gate can always be satisfied.

If the MFA lookup itself fails (a database problem), the gate fails **open**
with a WARN log rather than locking every user out of an authentication proxy.
The policy applies again on the next request.

Forward-auth is covered by the same policy: `/auth/nginx` and `/auth/traefik`
return `403 Forbidden` for a signed-in user who has not enrolled, so an upstream
app cannot be used to slip past the gate. It is a 403 rather than a redirect
because nginx's `auth_request` treats a 3xx from the subrequest as an error; the
browser can open `/mfa/setup` directly to satisfy the policy.

Failed second-factor codes increment the **same per-account login throttle** as
bad passwords, so the six-digit code cannot be brute forced with a stolen
password: a run of bad codes locks the account exactly like a run of bad
passwords, and a successful code clears the counter.

### Lockout and recovery

- **Self-service:** disable MFA or regenerate recovery codes from the Security
  page. Both require the current password.
- **Admin:** the Users page shows an `MFA` badge and a **Reset MFA** button,
  which deletes the credential and every recovery code for that user and writes
  a `user.mfa_reset` audit event.
- **Last resort, directly in SQLite** (stop Passage first, or accept a brief
  write lock):

  ```sql
  DELETE FROM user_mfa WHERE user_id = '<user id>';
  DELETE FROM user_mfa_recovery_codes WHERE user_id = '<user id>';
  DELETE FROM mfa_challenges WHERE user_id = '<user id>';
  ```

  Deleting only the `user_mfa` row is enough to stop the second factor being
  enforced; the other two are stale leftovers that the next enrollment replaces.

### Residual risks

1. **The database and its encryption key are a credential together.** TOTP
   secrets are encrypted at rest, but by default the key sits next to the
   database (`passage.db.key`). Anyone who can read both files can generate
   valid codes. Restrict both to mode 0600, or supply the key through
   `PASSAGE_SECURITY_ENCRYPTION_KEY` and keep it out of the data directory.
2. **TOTP is phishable in real time.** A proxy that relays a code as it is typed
   defeats it. Passkeys are the phishing-resistant option and are unaffected by
   this design.
3. **`/login/mfa` is rate-limited per client address**, using the same limiter
   as `/login`. It is not per account: a distributed attacker is bounded only by
   the six-digit space and the five-minute challenge lifetime.
4. **Recovery codes are bearer secrets.** They are shown once and stored hashed;
   a user who loses both the device and the codes needs an admin reset.

---

## Section 6 — Step-up Authentication

`/oauth/authorize` honours `prompt=login`, `prompt=none`, `max_age`, and the
`acr_values` marker `urn:passage:reauth`. A session older than **60 seconds**
cannot satisfy a step-up request: the browser is sent through the normal login
flow (password, passkey, magic link, upstream IdP or MFA) and returns to the
same authorize URL. That window is the loop guard — the newly created session
is fresh, so the next request proceeds without bouncing again.

`prompt=none` never shows UI: without a usable session (or when the age/ACR
requirement is not met) the response is `error=login_required` **redirected to
the client's registered `redirect_uri` only**. An unregistered or unknown
client gets a JSON error instead, so the endpoint cannot be used as an open
redirector. No `acr` claim is added to the id_token; `auth_time` continues to
reflect when the session was created, which is what the client asked about.

---

## Section 7 — Durable Lifecycle Webhooks

Separate from the in-memory security event webhook above, Passage supports **durable lifecycle webhooks** for user and app-access provisioning integrations (such as syncing deactivations or app grants to downstream services). Targets are configured globally or per-app under **System → Webhooks** (or an app's **Webhooks** tab) and queued in a SQLite outbox (`lifecycle_webhooks` and `webhook_deliveries`).

### Subscribable events

- `user.deactivated` — an administrator deactivated a user
- `user.reactivated` — an administrator reactivated a user
- `user.deleted` — an administrator deleted a user
- `app.access_granted` — a user was granted access to an app
- `app.access_revoked` — a user's access to an app was revoked

Manual test deliveries use event type `webhook.test`. Payloads include `event_id`, `event`, `timestamp` (UTC RFC 3339), and—for lifecycle events—`user` and `app` / `apps` snapshots (never credentials, password hashes, or session IDs).

### Headers and signature verification

Each delivery is a `POST` (`Content-Type: application/json`, redirects disabled) with these headers:

| Header | Value |
|---|---|
| `X-Passage-Event` | Event name (e.g. `user.deactivated`) |
| `X-Passage-Delivery` | Unique delivery ID from `webhook_deliveries` |
| `X-Passage-Timestamp` | Unix epoch seconds as a string |
| `X-Passage-Signature` | Present when a secret is set: `sha256=<hex>` HMAC-SHA256 over `<X-Passage-Timestamp>.<rawBody>` |

Note the signed message format: lifecycle webhooks bind the timestamp into the MAC (`"<timestamp>." + rawBody`) so receivers can reject stale replays.

### Delivery, retries, and secret storage

- **Durable outbox and retries:** deliveries are persisted before sending and processed asynchronously by `webhook.Dispatcher.Run`. Non-2xx responses, timeouts (`1`–`60` seconds, default `10` s), and transport errors schedule retries up to **5 total attempts** with backoff steps `10s`, `30s`, `2m`, `10m`, and `30m`. Failed deliveries can be retried manually from **System → Logs**; completed deliveries are purged after **30 days**.
- **Encryption at rest:** webhook HMAC signing secrets are sealed with `mfa.Cipher` (AES-256-GCM using `security.encryption_key` or `<database.path>.key`) bound to the webhook ID as additional authenticated data (`lifecycle-webhook:<id>`). Keep the key backed up with the database—losing it makes stored webhook secrets unreadable.

---

## Section 8 — Admin User Impersonation

Administrators can temporarily impersonate an active non-admin account from **Users** (`POST /admin/users/{id}/impersonate`) to debug access or app behaviour without resetting the user's credentials.

### Guardrails

- **In-place session binding:** impersonation updates `impersonating_user_id` and `impersonation_expires_at` on the admin's existing `sessions` row rather than issuing a second cookie, with a **30-minute** default lifetime (`DefaultImpersonationDuration`, clamped to the underlying session's `expires_at`).
- **Target restrictions:** only active administrators can impersonate; self-impersonation, impersonating another administrator, and impersonating inactive accounts are rejected.
- **Privilege and mutation lockouts:** `admin.RequireAdmin` rejects impersonating sessions (`303` to `/`, or `403` with `HX-Redirect: /` for htmx). `session.ForbidImpersonation` blocks self-service mutations (`403`) on `POST /profile`, `POST /password`, MFA enrollment/disable/recovery regeneration, passkey registration/deletion, favorites, email verification resend, and session revocation.
- **Scoped CSRF:** `csrf.ProtectAuthenticatedWithScope` mixes `"imp:<targetID>"` into the CSRF signing key so tokens minted before impersonation cannot be replayed during impersonation (or vice versa).
- **Clean exit:** `POST /impersonate/stop` sits outside `RequireMFA` and `/admin` so an admin viewing an un-enrolled user can always stop impersonating and return to `/admin/users/{id}`. `GET /logout` and `/auth/sign_out` also end impersonation without revoking the admin's underlying session.
- **OAuth and forward-auth limits:** active impersonation skips the `RequireMFA` gate, sets `X-Passage-Impersonated-By: <admin_username>` on forward-auth responses, adds `act: {"sub": "<admin_user_id>"}` to issued OAuth JWT access tokens and `id_token`s, caps OAuth access token TTL at **15 minutes**, and suppresses `refresh_token` issuance.

### Audit and security-log visibility

- Starting and stopping impersonation write both admin audit entries (`user.impersonate.start`, `user.impersonate.stop`) and security-log events (`impersonation.start`, `impersonation.stop`, with `detail` `actor=<admin_username>`).
- Forward-auth policy denials and `/oauth/authorize` events during impersonation append `impersonated_by=<admin_username>` to their event detail.
- **System → Sessions** highlights active impersonating sessions, and `GET /api/v1/sessions` exposes `impersonating_user_id`.

### Downstream app cookie caveat

Stopping impersonation (`POST /impersonate/stop`, `/logout`, or `/auth/sign_out`) clears Passage's impersonation state only. If the acting administrator visited a downstream forward-auth or OIDC application while impersonating and that application set its own origin-scoped session cookie, that downstream cookie remains valid in the browser until the admin signs out of that application (or clears cookies / uses an isolated browser profile).

---

## Section 9 — OIDC Back-Channel Logout 1.0 & OAuth Access Token Lifetime

### Back-Channel Logout 1.0

Passage advertises `backchannel_logout_supported: true` and `backchannel_logout_session_supported: true` in `/.well-known/openid-configuration`, includes `sid` (the session's `public_id`) in `id_token`s, and tracks browser-to-client sessions in `oauth_backchannel_sessions` for OAuth apps with a `backchannel_logout_uri` configured (plus optional `backchannel_logout_session_required`).

When a user logs out, a session is revoked, an account is deactivated or deleted, or app access is revoked, Passage asynchronously POSTs `application/x-www-form-urlencoded` `logout_token=<jwt>` to each affected app's `backchannel_logout_uri` (redirects disabled, 5 s HTTP timeout, 10 s context timeout; outcomes recorded as `oauth.backchannel_logout`). Each `logout_token` is an RS256 JWT with header `typ: "logout+jwt"`, `iss`, `sub`, `aud` (`client_id`), `iat`, `exp` (2 minutes), `jti`, `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`, optional `sid`, and no `nonce`.

### Immediate OAuth revocation and configurable token TTL

- Deactivating a user (`RevokeAllByUser`) or revoking app access (`RevokeAllByUserAndApp`) immediately deletes their OAuth authorization codes, opaque access tokens, and refresh tokens. JWT access-token validation (`userinfo`, `introspect`, and `ValidateAccessToken`) also checks live `users.is_active` and `apps.HasAccess`.
- **OAuth access token lifetime:** `oauth_access_token_ttl_minutes` (**Settings → Authentication methods → OAuth access token lifetime (minutes)**, default `60`, range `1`–`1440`) sets the lifetime of newly issued JWT access tokens (impersonated tokens remain capped at `15` minutes). Lower this value if downstream resource servers validate JWT access tokens locally without calling `/oauth/introspect`.

---

## Section 10 — Operational Security Checklist

| Item | Requirement |
|---|---|
| Database file permissions | `chmod 600 passage.db` — readable only by the Passage process user. The MFA key file (`passage.db.key`, created automatically) needs the same treatment. |
| TOTP & webhook encryption key | Keep `PASSAGE_SECURITY_ENCRYPTION_KEY` (or the generated `<database.path>.key`) stable and backed up with the database. Losing it makes enrolled TOTP secrets and stored lifecycle webhook secrets unreadable; affected users need an admin MFA reset and webhook secrets must be re-entered. It is as sensitive as the database — never commit it or log it. |
| Secure cookies | `PASSAGE_SESSION_COOKIE_SECURE=true` must be set in production |
| Network binding | Passage should only listen on `127.0.0.1` or a private interface — never `0.0.0.0` exposed to the internet |
| Reverse proxy configuration | The reverse proxy must strip any inbound `X-Passage-*` headers before forwarding requests to upstream services, and must only forward requests to Passage's `/auth/*` endpoint — not to the admin UI |
| Admin credentials | The initial admin account should use a strong passphrase. Add a passkey (WebAuthn credential) as a second factor. |
| CSRF key | `PASSAGE_CSRF_KEY` should be set to a long random value in production (e.g. `openssl rand -hex 32`). If left unset, Passage will still start but the anonymous CSRF protection falls back to cookie-only signing, which provides weaker defence against subdomain attacks. |
| Security webhook | If `PASSAGE_SECURITY_WEBHOOK_URL` is set, also set `PASSAGE_SECURITY_WEBHOOK_SECRET` and verify `X-Passage-Signature` at the receiver; otherwise anything that can reach the endpoint can forge events. |
| Two-factor authentication | Enable `require_mfa` where the threat model warrants it. TOTP secrets are encrypted at rest with a key that is as sensitive as the database — keep both at mode 0600. An admin can reset a lost factor from the Users page. |
| HTTPS | TLS must be terminated at the reverse proxy. WebAuthn will not work without HTTPS. |
| Log retention | Access logs contain request paths, including `/reset/{token}` paths. Implement appropriate log retention and access controls. |
| `govulncheck` | Run `govulncheck ./...` periodically and after Go toolchain updates. |
