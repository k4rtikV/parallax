# Parallax — Project Baseline

## Product Identity

- Name: Parallax
- Tagline: Private by design.
- Primary accent: #A99BFA
- Background: #09090C
- Visual direction: Minimal, near-black and muted lavender
- Signature animation: The two lowercase l characters transform into authentication input containers, then into the authenticated application's topbar and footer.

## Architectural Decisions

- MERN stack with plain JavaScript
- Modular monolith
- npm workspaces
- Same-origin deployment architecture
- Free-tier infrastructure only
- Corporate workspaces deferred to V2
- Established encryption protocol required; custom cryptographic protocols prohibited

## Authentication

- Username and password
- Optional verified recovery email
- Exact username discovery
- Argon2id password hashing
- Revocable server-managed sessions
- Separate account recovery and cryptographic key recovery
- Backend-enforced validation and authorization

## Storage and Retention

| Parameter                            | Approved value |
| ------------------------------------ | -------------- |
| Maximum individual attachment        | 50 MB          |
| Individual storage quota             | 250 MB         |
| Global storage warning               | 6 GB           |
| Automatic cleanup threshold          | 7 GB           |
| Hard upload cutoff                   | 8 GB           |
| Upload recovery threshold            | Below 6 GB     |
| Minimum routine attachment retention | 30 days        |
| Class A operation cutoff             | 800,000        |
| Class B operation cutoff             | 8,000,000      |

Attachments become eligible for oldest-first cleanup after 30 days, rather than automatically expiring. Text messages and unavailable attachment records remain persistent.

File operations must be restricted when quota availability cannot be verified. Quota reservations, concurrency controls, usage reconciliation, cleanup warnings and manual attachment deletion are mandatory.

Free-tier expenditure is a target, not an absolute billing guarantee.

## Security Invariants

- Encrypt message and file contents before transmission.
- Never transmit unencrypted private keys.
- Never silently ignore recipient identity changes.
- Never fall back to plaintext transmission after encryption failure.
- Never let password resets bypass message encryption.
- Never expose credentials or plaintext conversation content in server logs.
- Keep presentation animations independent of authentication state.
- Document browser-based encryption limitations.

## Quality Gates

- PAR-SPR-MISC
- CCRA
- Stale-navigation auditing
- Multi-user journey testing
- Cryptographic lifecycle testing
- Dependency auditing
- Concurrency testing
- Failure and recovery testing
- Responsive and accessibility testing

## Outstanding Decisions

- Encryption protocol and library feasibility
- Formal threat model
- MongoDB storage capacity management
- Production-grade readiness checks
- Production database credential isolation
- Production cluster isolation
- Graceful shutdown verification
- Cloudflare R2 billing safeguards
- Encrypted history recovery architecture

## Development Exceptions

Local development currently uses an existing MongoDB Atlas cluster and shared database credentials. Dedicated restricted credentials must be configured before public deployment.
