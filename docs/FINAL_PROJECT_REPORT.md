# PaySplit — Final Project Report

Date: 2026-12-07 · Talent Nation Backend Engineering Assessment submission
companion to `ASSESSMENT_SUBMISSION_CHECKLIST.md`.

## Executive summary

PaySplit is a Go/PostgreSQL salary-routing API: a worker receives salary
into a provider-issued dedicated account, and PaySplit splits it — into
savings and beneficiary payouts — under rules the worker configured in
advance. The system is built around financial safety rather than demo
speed: a balanced double-entry ledger is the source of truth, provider
outcomes that are uncertain stay explicitly *unknown* with funds reserved,
and automatic cross-provider failover is deliberately restricted to proven
pre-submission rejections (and disabled by default). Identity is verified
through Bytid with an ownership model in which demographic checks alone
grant no money privileges — liveness-backed face matching does.

Evidence state, honestly: 305 automated test functions pass against
embedded PostgreSQL and faithful fake providers, including real-process
SIGKILL recovery tests and a full race-detector run; the Bytid KYC journey
and Monnify read flows were verified against real sandboxes; Monnify
disbursements, the simulated salary deposit (simulator HTTP 403), live
webhook delivery, and real failover/failback remain externally gated and
are labeled as such in every document. Phases 5 and 6 acceptance remain
**pending** on those external items; Phases 7 (infrastructure, engineering
scope), 8 (testing/QA) and 10 (protected salary identification, V1/V2
engineering closure owner-approved in Phase 10E) are accepted.

## Problem statement

Nigerian salary earners must manually move income to savings and family
obligations every pay cycle — forgettable, unauditable, and immediately
exposed to spending. Apps that automate this sometimes demand debit
authority over the user's bank account, which is both risky and
unnecessary: income can be *received* into a dedicated account and split
there without ever pulling funds externally.

## Solution

- One dedicated collection account per user (Paystack NUBAN; Monnify
  reserved account as secondary). Salary landing there is verified
  against the provider, attributed to the account, credited to the
  collection wallet, and distributed by pre-configured rules.
- Rules: fixed-kobo amounts, basis-point percentages, savings allocations,
  priority-ordered, with preview, strict total validation, schedules, and
  idempotent manual execution. Remainder stays in the collection wallet.
- Beneficiary payouts execute through canonical payment intents with
  persisted routing decisions — exactly-once submission and settlement,
  even across worker crashes (verified by real SIGKILL tests).
- A discovery reconciler recovers missed deposits by listing/verifying
  provider transactions; credits only ever come from verified evidence.

## Architecture

Two binaries (`cmd/api`, `cmd/worker`) share one composition root
(`internal/app`): a **Chi** router (`github.com/go-chi/chi/v5` — planned
framework was Gin; Chi was chosen for stdlib-compatible handlers and
auditable middleware; see `TECHNICAL_DECISIONS.md` §2), services over
repositories, and PostgreSQL as both system of record and the only
coordination store (rate limiting, circuit-breaker state, job queue
claims — no Redis). Providers sit behind a gateway behind adapters with
normalized statuses and PostgreSQL-shared circuit breakers (with local
fallback on store errors). Webhooks are verified, deduplicated, stored,
and processed asynchronously. 43 tables, goose migrations 00001–00015,
append-only ledger enforced by DB triggers. Full detail and 10 diagrams:
`ARCHITECTURE.md`. Deployment (proposed, not executed): Render blueprint
+ Docker, optional Supabase-hosted PostgreSQL (`DEPLOYMENT_GUIDE.md`).

## Technology choices (summary; rationale in TECHNICAL_DECISIONS.md)

| Choice | Why | Status |
|---|---|---|
| Go 1.26 | Static binaries, strong concurrency, pgx/Postgres fit | Implemented |
| Chi (not Gin) | net/http handlers, explicit security middleware, httptest-friendly | Implemented |
| PostgreSQL 16 | Transactions/locks/unique constraints for money + coordination | Implemented (local/Compose; Supabase-hosted compatible, untested) |
| JWT + rotating refresh | Stateless access, immediate revocation via per-request DB re-read | Implemented |
| Paystack | Primary: dedicated accounts, transfers, verification, webhooks | Sandbox-verified reads + full fake suites |
| Monnify | Secondary rail with explicit MFA modeling | Sandbox reads + 1 reserved account; disbursements pending approval |
| Bytid | BVN/NIN + liveness + face match with sandbox determinism | Sandbox journey verified |
| Email: log/SMTP/Resend | Dev/local/real delivery; Brevo via SMTP relay is compatible but untested (no Brevo sender) | Mock-verified |
| Docker + GitHub Actions + Render blueprint | Packaging, CI (fmt/vet/build/test/race/gitleaks/govulncheck), proposed hosting | Artifacts ready; CI not yet run on GitHub; Render not deployed |

## Features

Authentication with email verification and rotating sessions; tiered KYC
(T0 none → T1 demographic → T2/T3 liveness-backed face match) with
HMAC-bound identity ownership; collection/savings wallets with history,
statements, and receipts; beneficiaries with provider resolution and
per-provider verified bank mappings; salary deposits with authoritative
verification and discovery reconciliation; deposit classification with
mandatory owner confirmation, payroll sources, and deposit-level
provenance accounting; split rules (fixed/percentage/savings) with
preview/execution/schedules capped to identified funds; manual
deposit/profile selection; verified-reversal detection with visible
deficits; durable global distribution suspension; payouts via payment
intents with evidence-gated routing, funding freshness/reservations, and
admin controls; durable ops alerts and an admin health snapshot.

## Security

Identity ownership (authoritative-record matching, demographic-only
ceiling), versioned HMAC fingerprints with raw identifiers never stored,
owner-bound single-use liveness sessions, tier-based authorization
re-checked from the DB per request, strict JSON decoding (mass assignment
rejected — Phase 8 verified), BOLA-safe ownership scoping (404 on
cross-user access), allow-list CORS, security headers, body caps,
PostgreSQL distributed rate limiting, HMAC webhooks with dedupe, and
fail-closed provider classification (message text never moves money).
OWASP-mapped audit with tool evidence (govulncheck clean, gitleaks clean
in tree and in committed history preliminary scan):
`SECURITY_AUDIT_REPORT.md`; model: `SECURITY_AND_FINANCIAL_SAFETY.md`.

## Financial safety

Integer-kobo money end-to-end; balanced double-entry postings in the same
transaction as each business change; append-only entries; split
conservation (allocations + remainder ≡ deposit, rounding-safe);
idempotency everywhere money moves; ambiguous provider outcomes park in
`unknown` with funds reserved until authoritative evidence arrives;
contradictory evidence blocks settlement and raises discrepancies;
exactly-once credit/settlement asserted under duplicates, concurrency,
and real process kills. No code path debits a user's external account.
Automatic distribution additionally requires owner-confirmed salary
classification, consumes deposit-level provenance atomically, and is
suspended by any reversal deficit or durable global hold; confirmed funds
only are scheduler-spendable.

## Testing evidence (summary; FINAL_TESTING_SUMMARY.md is the record)

- **Mock/fake:** 305 test functions PASS (`go test ./...`), full
  `go test -race ./...` PASS with zero data races, vet/build/fmt clean —
  phases 1–10 coverage from core money flows through KYC ownership,
  routing safety (F3/F4), distributed coordination, and protected salary
  identification/provenance/suspension.
- **Actual sandbox:** Bytid full KYC journey incl. Tier 3 and all
  rejection paths; Monnify auth/banks/balance reads and one reserved
  account with duplicate protection.
- **Actual process failure:** worker SIGKILL mid-transfer/at-claim, API
  SIGKILL/restart, PostgreSQL SIGKILL/restart — all recover with
  exactly-once settlement and balanced ledger.
- **Performance (local):** ~880–930 rps wallet/beneficiary reads on a
  4-core box in Phase 8; Phase 10D.1 repeats (555–869 rps reads) track
  the pre-10D.1 tree measured on the same box at the same time, so no
  Phase 10 regression is attributable; login bcrypt-bound under burst
  load; duplicate protection 1-of-20 under concurrency. No production
  benchmarks claimed.
- **Scans:** gitleaks 0 in repo tree and (preliminary) 0 across committed
  history; govulncheck reports no PaySplit-code vulnerabilities, but the
  default go1.26.0 toolchain has stdlib advisories fixed by go1.26.11
  (release blocker B16); staticcheck only pre-existing lows.

## Limitations and remaining work

Externally gated (not code-complete claims): Monnify simulator deposit
(HTTP 403) and disbursement/MFA acceptance (approval pending); live
webhook delivery (needs public URL); real failover/failback acceptance;
NIN sandbox sign-off; Brevo live email; real-tool `pg_dump` restore
drill; circuit-breaker fallback safety verification in a deployed
multi-instance setting; GitHub Actions execution; repository
publication; public deployment; demo recording. Phase 5 and Phase 6
acceptance remain **pending** until the Monnify/webhook/failover items
close with evidence. Known code-level lows are documented
(staticcheck style/test-helper notes) with no Critical/High defects open.

Two Phase 10E release blockers remain open for the final prepublication
gate: **B16** (vulnerable default Go toolchain — pin and verify a patched
toolchain in local builds, CI, containers and deployment) and **B17**
(cross-version payroll-source duplication after HMAC rotation —
transactional uniqueness plus concurrency regression tests). The
uncaptured Phase 10D race-mode failure is retained as a documented testing
limitation, not claimed root-caused. V1/V2 are closed at the engineering
level with owner approval; external salary-deposit acceptance is still
blocked by B1/B2/B5.

## Conclusion

PaySplit demonstrates the assessment's core demands — auth, KYC,
ledger-backed wallets, beneficiaries, salary splitting, dual-provider
payments, safe failover thinking, tested resilience — with an unusually
explicit evidence trail separating what is proven locally, proven in
sandbox, and still awaiting external gates. The submission package
(README, architecture, API docs + cURL + Postman, onboarding, decisions,
security/financial-safety, testing summaries, deployment guide, demo
script, publication plan, and this report) is ready for assessor review;
the pending items above are owner/provider actions, enumerated in
`ASSESSMENT_SUBMISSION_CHECKLIST.md` and `KNOWN_ISSUES_AND_BLOCKERS.md`.
