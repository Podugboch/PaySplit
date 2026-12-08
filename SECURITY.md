# Security Policy

PaySplit is a sandbox-assessment backend for salary routing. This policy
explains how to report vulnerabilities responsibly and what kinds of
testing are — and are not — permitted against it.

> **Scope honesty:** PaySplit is an assessment project running with
> provider **sandbox/test** credentials. Nothing in this document claims
> regulatory compliance (e.g. NDPR/PCI DSS), security certification,
> independent penetration testing, production readiness, or guaranteed
> response/acknowledgement times. Security-relevant design and known
> residual risks are documented in
> [`docs/SECURITY_AND_FINANCIAL_SAFETY.md`](docs/SECURITY_AND_FINANCIAL_SAFETY.md)
> and [`docs/SECURITY_AUDIT_REPORT.md`](docs/SECURITY_AUDIT_REPORT.md);
> read them before reporting.

## Supported versions

Only the latest `main` branch is supported. There are no maintained
release backports; fixes land on `main` and are rolled into new
deployments/releases as maintainers choose.

## Reporting a vulnerability (private reporting only)

**Never report a security vulnerability in a public issue, PR, or
discussion** — especially anything involving authentication bypass,
ledger manipulation, identity/KYC data, or theft-enabling flaws. Public
reports alert attackers before a fix exists.

Preferred channel, in order:

1. **GitHub Private Vulnerability Reporting (enabled)** — use the
   **Report a vulnerability** button on the repository's **Security**
   tab (<https://github.com/Podugboch/PaySplit/security>). Reports made
   this way are private to the reporters and maintainers until
   coordinated disclosure.
2. If that button is unavailable to you, contact a project maintainer
   privately through GitHub (e.g. a maintainer profile) with a minimal
   description ("I found an authentication bypass in PaySplit, here is
   how to reach me privately") — **without** exploit details, tokens,
   credentials, or personal data — and wait for a private channel.

Please include, privately: affected component/endpoint, impact, steps to
reproduce with sandbox/test data only, and whether you have disclosed it
anywhere else. There is **no guaranteed response time**; maintainers aim
to acknowledge in good faith and will coordinate disclosure after a fix.

### Responsible-testing rules

- Test **only** against your own local instance (`docker compose up`) or
  accounts/endpoints you own. Never test against other users' accounts
  or the public deployment with attack traffic.
- Use **sandbox/test providers and synthetic data only**. Never submit
  real BVN/NIN, real bank details, or anyone else's personal data —
  anywhere, including private reports (describe the data class, don't
  send the data).
- **Unauthorized real-money testing is prohibited.** No live provider
  keys, no real transfers, no abuse of webhook endpoints belonging to
  Paystack/Monnify/Bytid or any third party.
- Stop at proof-of-concept: demonstrate impact on your own data, then
  stop. No data exfiltration, persistence, or lateral movement.
- Coordinate before any public disclosure, write-up, or CVE discussion.

## In-scope vulnerability classes (report privately)

Indicative, mapped to the system's actual attack surface — see
`docs/SECURITY_AND_FINANCIAL_SAFETY.md` for the full model:

| Class | Examples in PaySplit |
|---|---|
| Authentication & authorization | JWT/refresh-token flaws, session fixation, refresh-token reuse handling, password-reset/verification token prediction or replay, bcrypt/pepper misuse, brute-force/rate-limit bypass, privilege escalation to `/v1/admin/*` |
| Object-level authorization (BOLA/IDOR) | Accessing another user's wallets, splits, payouts, KYC records, or receipts by ID manipulation |
| KYC & personal data protection | Raw BVN/NIN storage/logging/exposure, identity-fingerprint (HMAC) weaknesses or key-version confusion, liveness/session ownership flaws, tier-boundary bypasses (disbursing above your KYC tier) |
| Financial ledger manipulation | Unbalanced or forgeable ledger entries, negative/overflow amounts, non-integer-money paths, audit-log tampering, salary-confirmation bypass (spending unconfirmed deposits) |
| Duplicate payment prevention | Idempotency-Key bypass/replay, duplicate payout/transfer submission, race conditions double-spending a deposit or reservation |
| Payment provider security | Forged provider responses treated as success, fabricated-success fallbacks, client-supplied amounts/statuses trusted over provider truth, routing/failover to unverified providers |
| Webhook signature verification | Missing/weak HMAC verification, replay without dedupe, unsigned-sandbox-webhook acceptance in production, timestamp-window abuse |
| Idempotency vulnerabilities | Idempotency keys scoped to the wrong user, key reuse across endpoints, non-atomic check-then-act allowing double execution |
| Credential exposure | Committed `.env`/keys, secrets or tokens in logs/errors/Postman files, verbose errors leaking internals |
| Dependency vulnerabilities | Exploitable flaws in pinned Go modules (`go.mod`) or the Docker base image — report with the affected version and reachable path |

Out of scope unless they chain into the above: missing security headers
on their own, theoretical issues requiring physical access, and reports
generated by automated scanners without a demonstrated impact.

## Security controls maintainers rely on (for reporter context)

Highlights only — full detail in
[`docs/SECURITY_AND_FINANCIAL_SAFETY.md`](docs/SECURITY_AND_FINANCIAL_SAFETY.md):

- Short-lived JWT access tokens with rotating, single-use refresh tokens
  (reuse revokes the token family); bcrypt password hashing; tokens are
  hashed at rest.
- Owner-scoped queries everywhere (other users' objects → 404); strict
  JSON decoding (mass assignment rejected); allow-list CORS; body-size
  caps; PostgreSQL-backed distributed rate limiting.
- Versioned HMAC identity fingerprints — raw BVN/NIN are never stored or
  logged; HMAC keys are separate from JWT/refresh secrets.
- Append-only double-entry ledger; money is integer kobo; uncertain
  provider outcomes remain reserved/unknown until authoritative.
- HMAC-verified webhooks with deduplication and replay windows;
  unsigned sandbox webhooks are rejected in production.
- Fail-closed production config validation (HTTPS `BASE_URL`, minimum
  secret lengths, required HMAC keys, sandbox/live endpoint rules under
  `SANDBOX_ASSESSMENT`); provider keys are never needed by the test suite.
- CI runs `gitleaks` secret scanning and `govulncheck` on every change;
  the repository also enables GitHub secret scanning and Dependabot
  alerts for dependency vulnerabilities.

## Disclosure

Once a fix is available, maintainers will describe the issue, impact,
and fix in the commit/PR and release notes, credit the reporter if they
wish, and may request a short coordinated-disclosure embargo. Please do
not publish details before a fix is released or maintainers agree
otherwise.
