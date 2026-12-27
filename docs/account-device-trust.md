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
