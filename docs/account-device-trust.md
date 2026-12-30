# P4.6.1 — Account device authorization foundation

## Scope and rollout barrier

This phase establishes a separate server-side account trust ledger, not a new
encryption protocol. No client UI, message delivery enforcement, migration,
key export, key rotation, history synchronization or device retirement
implementation is included. The existing registered-device `pending` status
and independent contact-fingerprint verification remain unchanged. This is
development-only and not a production security boundary until the cutover.

- Existing accounts have **no** ledger. Reading, login and device registration
  cannot create one. Existing devices, encrypted history and peer pins are
  untouched. The status endpoint reports `migration-required`.
- New signups explicitly initialize a version-1 ledger. Only the original
  slot-zero device can bootstrap, and only with a fresh signature from its
  registered Ed25519 signing key. A stolen account credential before the
  legitimate owner registers the first device could still win that initial
  enrollment; no existing authorization root exists yet.
- A subsequent device signs its own request. An already-authorized device
  signs approval of the exact requested device's fingerprint. The operator
  must actually compare the fingerprint via a trusted independent channel;
  the server cannot attest that a human performed that comparison.
- All ledger updates use a conditional single-document MongoDB update on
  account and revision. Concurrent changes require a fresh challenge; the
  client should reload the state after an ambiguous network response.
- Password-only retirement remains available for legacy accounts, but is
  blocked for accounts provisioned with the new trust ledger until signed
  retirement is implemented. This intentionally avoids a retirement/approval
  race and silent replacement of the first-device authorization root.
- No changes to the existing five-lifetime-device limit. No automatic account
  recovery, and no reset or downgrade to bootstrap.

## Development-only API

All paths are under `/api/crypto`, and require an authenticated current session.
Write operations use the existing same-origin, JSON-only boundary, bounded
body size, and account rate limiter.

| Method | Path                    | Description                                                 |
| ------ | ----------------------- | ----------------------------------------------------------- |
| GET    | /device-trust           | Trust state of authenticated account                        |
| POST   | /device-trust/challenge | Issue a two-minute, one-use signed action challenge         |
| POST   | /device-trust/commit    | Verify signature, revalidate eligibility and CAS the ledger |

Request fields for challenge: `sessionId`, `action`, `deviceId`,
`targetDeviceId`, `fingerprint`. Valid actions: `bootstrap`, `request`,
`approve`. Bootstrap and request use the same actor/target ID. Approval
uses distinct IDs. Fingerprint must be canonical uppercase 64 hex characters
as derived by the existing Parallax fingerprint specification. The challenge
returns `nonce` and `revision`. Commit additionally requires `nonce` and
`signature` (unpadded standard base64). The future client constructs the
signature text locally with `deviceTrustBinding` followed by
`deviceTrustSignatureMessage` from the shared package; it does not sign an
opaque string supplied by the server. Scope binds account, session, actor,
action, target fingerprint, target ID, revision and nonce. Existing device
proof store is bounded and expires challenges; restart invalidates challenges.

A successful commit or state lookup returns `state`, `revision`,
`rootDeviceId`, `authorized` and `requested`. States are
`migration-required`, `bootstrap-required` and `initialized`.
Trust metadata is not in general user serialization or peer directory.

## Next steps and cutover constraints

1. Add real client-side proof signing, fingerprint comparison and device
   management controls, including status reconciliation after refresh or unlock.
2. Implement signed revocation that coordinates with the authoritative ledger,
   protects the last authorized device, and closes the retirement race.
3. Perform explicit development-only migration with the server stopped for
   identified existing accounts. Independently match the selected device's
   fingerprint, preserve device records and browser stores, and require proof
   of possession. Never grant trust based only on an existing account's
   password, first historical slot, or the presence of a device record.
4. Enforce account authorization on all messaging/key-claim/inbox/maintenance
   boundaries as appropriate, while retaining independent contact fingerprints.
   Consider in-flight requests, queued messages from retired senders, and
   revocation freshness. Test before activating enforcement for every account.
5. Review lost-device recovery, the lifetime device limit and browser storage
   limitations. No claim of multi-device history or server-compromise resistance.

Run `npm run test:device-trust` and `npm run test:device-trust-db`. The latter
uses a randomly named, isolated temporary database and drops only the
collections it creates. It requires the existing development environment.

## P4.6.2 — Device management interface

Settings → Encryption devices displays the account registry and authorization
ledger separately from sign-in sessions. Open Chats to initialize or unlock
encryption first. The unlocked store owns the signing capability; navigating
between application pages does not open another Matrix store. All writes use
the existing exclusive, abortable crypto operation and authenticated session
checks. Every operation re-reads the trust ledger and registered device keys,
checks eligibility and verifies the challenge revision before signing.

For a newly registered development account, explicitly authorize its original
first registered browser. The server alone enforces the slot-zero restriction.
An additional browser must submit its own signed request. On an authorized
browser, refresh the list, verify the requesting device ID and enter the exact
fingerprint displayed on that requesting browser through an independent
trusted channel. A mismatch sends no challenge and grants no trust.

Locking encryption, changing auth session or leaving the management panel
cancels the local operation. A commit already received by the server may still
succeed; after any attempt, re-read state rather than automatically resubmit.
Refresh the device list to see another browser's changes. The current device
is identified only when its registered keys match the active local lease.

This release does **not** enable account-device delivery enforcement, migration,
signed retirement, history transfer, recovery, or additional device slots.
Existing accounts report migration required; no legacy keys or storage are
changed. Password-only retirement remains available only for legacy accounts,
and is hidden when authorization status is unavailable or the account has a ledger.

Run `npm run test:device-trust` (server and client suites) and
`npm run test:device-trust-db`. Manually verify enrollment, wrong fingerprint
rejection, approval and persistence in two separate browser profiles of one
disposable new account. Retest existing account conversations without modifying
their browser storage.

## P4.6.3 — Signed device retirement

The same challenge/commit API now accepts `retire`. An initialized account's
active, already-authorized device signs a fresh request for a different,
active registered device (authorized, awaiting approval, or not authorized).
The revision, account, session, actor, target ID and target fingerprint are
bound to the signature; existing CSRF, rate-limit and proof expiry apply.

Settings → Encryption devices → Review retirement displays the affected
device ID and consequences. Confirm by typing RETIRE. The client re-reads
the registry and compares the exact reviewed target keys before signing.
It verifies the resulting ledger transition and the retired registry entry.
If any result is ambiguous, refresh and inspect; never auto-retry.

The target is removed from both authorized/requested sets and marked
permanently retired in the existing registry. The signer survives.
Self-retirement and retirement of the last authorized device are forbidden.
If the root is retired, the authorized signer becomes the ledger anchor.
A retired identity cannot re-register; a retired slot is not recycled.
No browser keys, local history, contact pins or encrypted messages are erased.

Ledger CAS and registry update execute in a single MongoDB replica-set
transaction with snapshot reads and majority writes. Both writes must
succeed; a conflict or missing record aborts the transaction. A retry of
the transaction callback must reproduce the signed revision and target
binding. Proof consumption happens once outside the transaction. A
standalone MongoDB installation without transaction support will fail; no
non-atomic fallback exists.

The client refreshes authorization on page change, lease change, manual
refresh and window focus. When an initialized account's local registry
entry is confirmed retired, the local lease is closed and an explicit
retired-device screen replaces the unlock form. This is not an instant
remote lock, remote data wipe or general authorization enforcement. The
existing active-device checks exclude retired identities from new lookups;
operations already in flight can finish. Account-device authorization on
all messaging and key paths is still a separate cutover phase. Legacy
accounts remain migration-required; their existing password-only recovery
path and data are unchanged.

Deferred validation: run both device-trust suites, including the isolated
replica-set transaction rollback and competing retirements test. In a
disposable initialized account with two authorized browsers, verify target
retirement, root handoff, last-authorized protection, registry persistence,
and the retired browser's refresh/lock behavior. Do not use the existing
legacy accounts for destructive retirement testing. Complete explicit
migration and enforcement only in later reviewed phases.

## P4.6.4 — Explicit legacy migration (development only)

No account is migrated by installing these files, starting the app, signing
in, registering a device or unlocking encryption. No HTTP migration endpoint
exists. The operator must have direct authorized access to the development
MongoDB and physically control the chosen unlocked browser.

The initial root is **one existing, active, independently identified legacy
device**, not necessarily slot zero. Retired devices cannot migrate. All
other devices remain exactly as registered, including historical retired
slots, but are not account-authorized until they separately request approval.
Contact verification, local keys, browser stores, message history and device
registry documents are not rewritten. Once migrated, password-only retirement
is disabled by the existing ledger guard; no reset to legacy or bootstrap
is available.

### Operator procedure (defer until the migration/test checkpoint)

1. Back up the development database and preserve browser profiles. Unlock
   encryption on the trusted browser you intend to authorize. Open Settings →
   Encryption devices. Read its device ID and its full fingerprint directly,
   not from another user's message or from the database alone.
2. Keep the dev server running for proof generation. Open a separate local
   PowerShell in the repository root and run:

   ```powershell
   npm run device-trust:migrate
   ```

   The tool uses the existing `server/.env` development MongoDB settings.
   Check the displayed database name; enter the exact account username, that
   browser's device ID and fingerprint. The tool reads and matches the
   account and registered keys, then issues a ten-minute challenge kept only
   in memory.

3. Copy the complete JSON challenge line. Return to the chosen browser,
   wait for Settings to refresh if necessary, and use **Generate legacy
   migration proof**. Paste the challenge, review database/account/device
   and fingerprint, type `MIGRATE`, then sign. Copy the resulting signature
   and retain it privately. The browser signs using its existing unlocked
   identity; it does not send a migration mutation to the server.
4. Stop **all** API/dev processes using that database (including any remote
   instance); do not close the migration terminal. Paste the signature into
   its prompt. Confirm exactly `MIGRATE <database>/<username>` as prompted.
   The tool reserves the configured loopback API port through completion,
   refusing to apply if the local server still occupies it. This local
   guard cannot establish that no other process or remote API is using
   the database. The operator must ensure exclusive offline access.
5. The tool verifies the signature over the exact in-memory challenge,
   revalidates account status, target keys, expiry and absence of a ledger
   in a replica-set transaction, and CAS-writes only the newly initialized
   trust ledger (revision 1) on the user record. It does not update registry
   documents or message content. On success restart the dev server, unlock
   the same browser, refresh Encryption devices, and verify it is Authorized.
   Any other active device must request approval separately. Repeat only for
   another deliberately selected account.

If a step fails, cancel or exit, review the current state, restart the
server for a fresh proof only if the account still requires migration.
Never paste a signature or challenge into an external service, manually
set deviceTrust in Atlas, force a bootstrap, reset encryption, or delete
browser stores to fix a migration. The CLI requires explicit development
environment configuration and a loopback API address, a MongoDB replica set,
and an interactive terminal. It is not an account recovery tool or a
production migration solution.

### Verification and next phase

`npm run test:device-trust` includes offline migration service and browser
signing negative/positive fixtures. The isolated `npm run test:device-trust-db`
suite covers an actual legacy nonzero-slot selection after historical
retirement, failed transaction rollback, registry preservation and durable
ledger initialization. Validate the terminal/browser flow against a
disposable legacy fixture before migrating the existing accounts. Only
after migration, integration and manual regression are reviewed should
P4.6.5 enforce account authorization on every applicable delivery boundary.

## P4.6.5 — Staged account-device delivery enforcement

The runtime switch `PARALLAX_DEVICE_AUTHORIZATION_ENFORCEMENT=off` is the
default (including when absent). Only the exact value `on` enables the
boundary, and other values prevent API startup. The example environment file
documents it; do not change the real server environment yet. Installation,
startup and unlock never migrate or authorize a legacy account. Keep it off
until the separate migration and cutover verification checkpoint is complete.
Do not enable it on a production database or on mixed-version API processes.

With enforcement on:

- Registered devices must prove possession and have an initialized, valid
  account trust ledger with an authorized entry and an active registry record
  to send ciphertext, claim peer keys, receive encrypted inboxes, discover
  pending inbox conversations, acknowledge receipt, and receive live inbox
  hints. Peer identity directories and new message targets are limited to
  authorized active peer devices. Independent peer fingerprint verification
  remains necessary; account authorization does not replace it.
- Initial device registration, account's own device directory, signed
  enrollment/approval/retirement and read-only maintenance possession proof
  remain available for enrollment. Unapproved devices can unlock to manage
  authorization but cannot replenish prekeys or operate messaging. Initial
  registration can store the initial key bundle, but it is not exposed for
  peer delivery until authorization. After approval of a proof-only lease,
  lock and unlock to complete maintenance.
- Legacy password-only device retirement is disabled under enforcement, and
  only signed ledger retirement is available for initialized accounts.
  Account-authenticated conversation metadata/discovery and account settings
  remain available without an encryption lease; public identity lookup only
  exposes eligible peer devices. This is not a full metadata-hiding protocol.
- Pending inbox pages exclude ineligible senders while advancing the raw
  cursor; prior encrypted rows are withheld, not deleted. An authorized
  recipient can acknowledge a previously received envelope scoped to its
  exact target identity even if the sender's authorization later changed.
  The same signed send may return an existing matching durable receipt while
  the sender is still authorized; it never creates a new envelope in that case.
- SSE requires a fresh device signature bound to the cookie session,
  account, device, stream selector and a two-minute timestamp window.
  The server rechecks current source authorization before each notification;
  heartbeat frames have no data and the stream is bounded to two minutes.
  A proof is reusable within its timestamp window with the matching
  authenticated session, not a single-use challenge. Never log signed SSE
  query strings. The stream uses polling fallback on failure.
- The unlocked UI refreshes trust on focus, page changes and periodically
  during enforcement; a failed trust read disables messaging. A server
  rejection triggers an additional refresh. Backend checks, not the UI
  or a client cache, are the security boundary.

Authorization is rechecked near each operation's read/write admission
boundary. Registry, ledger and encrypted message operations are separate
database operations, not a serializable cross-collection revocation
transaction; an operation admitted just before retirement or a trust change
may finish. This phase does not revoke ciphertext already downloaded, remotely
wipe browser keys, provide cross-device history recovery, or prove production
security. Strict revocation race semantics and deployment review must precede
any production reliance.

### Deferred rollout verification

Run `npm run test:device-trust` for the existing trust/migration tests and
new policy, client proof-only and signed stream fixtures. The enforced HTTP
fixture is in `server/tests/conversationKeyClaim.test.js` and exercises the
source/target checks of key claims, message send, inbox, acknowledgement and
signed SSE. Verify isolated real MongoDB transactions and concurrent
retirement/operations; use disposable accounts to verify bootstrap, proof-only
unlock, approval, lock/unlock, independent contact verification, pending
outbox/inbox recovery, two-way delivery, and inability of unapproved and
retired devices to receive or send. Confirm legacy accounts and all prior
functionality with enforcement off. Only after these checks, explicit
migration and a reviewed cutover plan should the switch be activated.

## P4.6.6 — Cutover validation and audit checkpoint (30 December 2026)

Baseline audited: GitHub commit
`b938d12785993e2517ce3ce8e786c72df53e6e2a` ("auth enforcement").
All 44 files changed from the previous commit matched the local test baseline
by Git blob SHA. The cutover package adds regression coverage, an offline test
runner, formatting cleanup and a targeted Mongoose dependency patch.

### Verification performed

- All 234 database-independent Node tests passed, with no failures or skips,
  including the new combined migration/maintenance/retirement and pending-inbox
  cursor/filter regressions. Test fixtures use real Ed25519 signatures but
  memory-backed records; they cannot establish MongoDB transactional correctness.
- The production client build, ESLint-compatible Oxlint checks (zero errors;
  six existing warnings), and Prettier checks passed.
- The dependency audit initially identified the moderate Mongoose advisory
  GHSA-5cx5-32j5-vrmm. The server dependency and lockfile were upgraded to
  Mongoose 9.13.5; the subsequent npm audit returned zero known vulnerabilities.
- The headless Chromium fixture exercised actual Matrix WASM, browser stores,
  the enrollment UI, proof-only unlock, first-device authorization, a second
  independent browser's fingerprint approval/re-unlock, the contact
  verification gate and signed retirement disabling the retired browser. The API used real trust and inventory services with
  fixture records and mocked account/session/conversation metadata, not Atlas.
- The real MongoDB integration suite was extended to check the authorization
  boundary before bootstrap, after enrollment, after signed retirement and
  before/after legacy migration. The real database tests remain unexecuted
  in this environment: disposable local MongoDB binaries could not start.

### Required operator verification before activation

1. Keep `PARALLAX_DEVICE_AUTHORIZATION_ENFORCEMENT=off`; do not change
   browser storage, retire devices, or alter existing account ledgers.
2. Install the verified lockfile using `npm ci`. Run
   `npm run test:device-cutover-db` against the existing development environment.
   It invokes the device trust, conversation and key inventory integration
   tests sequentially. They create isolated, randomly named
   `parallax_test_...` databases and clean up their test collections. Do not
   run against a production environment. MongoDB must support transactions.
3. Complete a disposable-account, real database and real browser test of
   authorized send/receive, peer verification, locked/offline outbox and inbox
   recovery, and rejection of unapproved/retired devices. Confirm the previous
   behavior with enforcement off. No test may automatically migrate live accounts.
4. Review the selected original device/fingerprint for each actual legacy account
   and follow the explicit migration procedure in P4.6.4 only after the
   integration result is reviewed. Do not clear browser storage.
5. Enable enforcement only for a reviewed local development cutover after all
   participating accounts and intended devices are ready; restart all API
   processes consistently and verify both directions of messaging. Keep an
   operational rollback plan. Switching the flag off changes enforcement,
   not migrated ledger or retired device state.

The test checkpoint does not establish strict serializable revocation,
production-deployment safety, or transferable history. Do not label
enforcement activated or production-ready based on offline tests alone.
File-sharing implementation may proceed independently, but encrypted file
delivery must adopt the same authorized-device and independent contact
verification boundaries before it is enabled.
