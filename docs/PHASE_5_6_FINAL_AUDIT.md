# Phase 5 and Phase 6 — Final Completion Audit

Date: 2026-12-06 · Branch: `feat/paysplit-backend` (HEAD `63eb0aa`, heavily
uncommitted — see §1) · Auditor mode: independent inspection + actual test
execution + read-only sandbox checks. No features implemented, no fixes made,
no Phase 7 work, no mutating sandbox operations performed in this audit.

> Note on scope: the audit request as received ends mid-sentence in §8
> ("Do not classify a …"). This audit covers every numbered requirement in
> §§1–8 as listed; any acceptance-format rules after that point were not
> received.

## Verdict

| Phase | Verdict |
|---|---|
| **Phase 5 — secondary provider (Monnify)** | **NOT ACCEPTED as complete.** The Monnify adapter is implemented and mock-tested, and read-only sandbox capabilities (auth, bank list, wallet balance) plus direct-API reserved-account CRUD are genuinely sandbox-verified. But the app-level collection chain is broken (F1), account resolution is sandbox-blocked, and deposits, transfers/MFA and real webhook delivery were never sandbox-verified (§6). |
| **Phase 6 — routing & automatic failover** | **NOT ACCEPTED for real-money enablement.** The routing engine, failover policy, funding separation, idempotency, concurrency controls and crash recovery are implemented and pass the full automated suite in this audit, including a real SIGKILL process test. However: real controlled failover/failback was never run in sandbox (blocked), the post-submission terminal-failure guarantee is **unverified with both providers** (F3), a verified beneficiary bank mapping cannot be recorded through the app at all (F2), and an admin can assert provider "verified" without evidence (F4, mitigated by remaining gates and by all enablement flags being off). |

The safety posture today is fail-closed by configuration: automatic failover
off, Monnify transfers off, Monnify unverified. Nothing in the current
`.env` can route real money to Monnify. That is the correct state until the
conditions in §9 are met.

---

## 1. Repository and configuration inspection

### Git state

- Branch `feat/paysplit-backend`; upstream `origin/feat/paysplit-backend`
  is **[gone]**.
- **19 tracked files modified** (5,605 insertions / 2,300 deletions) and
  **≈55 untracked files** — effectively all of Phase 2–6
  (`internal/payment/gateway`, `internal/payment/monnify`,
  `internal/payment/routing`, `internal/resilience`, migrations
  `00004`–`00007`, the new test suites, and all Phase 5/6 docs) is
  **uncommitted**. Acceptance can only be recorded against a committed tree.
- Backup branches exist: `backup/paysplit-pre-v2-20261206`,
  `backup/paysplit-full-20261205`. The checkpoint path cited in
  `docs/PHASE_6_TEST_REPORT.md`
  (`/tmp/opencode/paysplit-phase6-checkpoint/phase5.tar.gz`) **no longer
  exists** on this machine.
- Untracked `cmd/payout-audit/main.go` is a read-only historical payout
  inspection command (no mutations by design).

### Environment variables (presence only — no values printed)

| Variable | In `.env` | Code default if unset (`internal/config/config.go`) |
|---|---|---|
| `PAYSTACK_SECRET_KEY` | SET | `""` (Paystack disabled) |
| `PAYSTACK_BASE_URL` | SET | `https://api.paystack.co` (:177) |
| `MONNIFY_API_KEY` | SET | `""` (Monnify unregistered) |
| `MONNIFY_SECRET_KEY` | SET | `""` |
| `MONNIFY_CONTRACT_CODE` | SET | `""` |
| `MONNIFY_SOURCE_ACCOUNT_NUMBER` | SET | `""` (Monnify transfers/balance then fail locally) |
| `MONNIFY_BASE_URL` | SET | `https://sandbox.monnify.com` (:186) |
| `PAYMENT_PROVIDER` | **MISSING** | `paystack` (:175) |
| `MONNIFY_ALLOW_UNSIGNED_SANDBOX_WEBHOOKS` | MISSING | `false` (:188) |
| `ROUTING_AUTO_FAILOVER_ENABLED` | MISSING | `false` (:231) |
| `ROUTING_SECONDARY_PROVIDER` | MISSING | `monnify` (:233) |
| `ROUTING_REQUIRE_PROVIDER_VERIFICATION` | MISSING | `true` (:235) |
| `ROUTING_MAX_FAILOVER_ATTEMPTS` | MISSING | `1` (cap 2 validated :340) |
| `ROUTING_FUNDING_FRESHNESS` | MISSING | `10m` (:237) |
| `ROUTING_DECISION_TIMEOUT` | MISSING | `5s` (:241) |
| `ROUTING_RECOVERY_STABLE_PERIOD` | MISSING | `2m` (:242) |
| `ROUTING_PAYSTACK_TRANSFER_ENABLED` | MISSING | `true` (:243) |
| `ROUTING_MONNIFY_TRANSFER_ENABLED` | MISSING | `false` (:244) |
| `ROUTING_PAYSTACK_VERIFIED` | MISSING | `true` (:245) |
| `ROUTING_MONNIFY_VERIFIED` | MISSING | `false` (:246) |
| `ROUTING_MIN_FUNDING_BUFFER_KOBO`, `PAYSTACK_MIN_FUNDING_BUFFER_KOBO`, `MONNIFY_MIN_FUNDING_BUFFER_KOBO` | MISSING | `0` (:238–240) |
| `PAYSTACK_TRANSFER_FEE_KOBO`, `MONNIFY_TRANSFER_FEE_KOBO` | MISSING | `0` (:247–248) |
| `ROUTING_SANDBOX_ONLY` | MISSING | `false` (:249) |
| `APP_ENV` | SET, **not production** | `development` (:152) |

Key classes (prefix only): Paystack key is a **test** key, Monnify key is
`MK_TEST_`, Monnify base URL is the **sandbox** host. No live credentials
are present in this environment.

### Registration vs configuration vs authentication (kept distinct)

| Concern | Paystack | Monnify |
|---|---|---|
| Registered in gateway | Always (`internal/app/app.go:121`) | Only when API key + secret + contract code all present (`app.go:133`, `config.go:281`) — **yes today** |
| Configured (descriptor) | `paystackClient.Enabled()` = secret set (`app.go:533`) — **yes** | `cfg.MonnifyEnabled` (`app.go:549`) — **yes** |
| Transfer-enabled (Phase 6 gate) | `ROUTING_PAYSTACK_TRANSFER_ENABLED` default `true` | default `false` — **not enabled** |
| Verified (Phase 6 gate) | default `true` | default `false` — **not verified** |
| Authentication actually works | **Yes** — read-only `GET /balance` + `GET /bank` returned HTTP 200 in this audit (test key) | **Yes** — `POST /api/v1/auth/login` returned HTTP 200 in this audit |
| Eligible for sandbox failover today | Primary path only (routing engine disabled) | **No** — router disabled (`Enabled=false` ⇒ legacy path, `internal/payout/routing.go:20-22`), transfer-disabled, unverified, and no verified bank mapping can exist (F2) |

`PAYMENT_PROVIDER` unset ⇒ Paystack is the default for beneficiaries,
virtual accounts, transactions and webhooks (`app.go:164-188`). Note:
`PAYMENT_PROVIDER=monnify` would **fail application startup**, because
`gatewayRegistry.Beneficiaries("monnify")` requires
`CapBeneficiaryRegistration`, which the Monnify adapter does not implement
(`app.go:169-173`, `internal/payment/gateway/registry.go:143-151`). Monnify
is secondary-only by construction, consistent with the design.

---

## 2. Critical findings

### F1 (Phase 5, high) — App-level Monnify collection provisioning cannot work end-to-end

- `payment.Service.Setup` (`internal/payment/account.go:55`) calls
  `ProvisionVirtualAccount` **without** `IdentityType`/`IdentityNumber`
  (`account.go:66-70`), but the Monnify client provably rejects requests
  without BVN/NIN **before any network call**
  (`internal/payment/monnify/client.go:350-358`). With
  `PAYMENT_PROVIDER=monnify` the app cannot provision at all; with the
  default Paystack provider the Monnify path is simply never exercised.
- Even if provisioning succeeded, `Setup` inserts into `virtual_accounts`
  **without `provider_account_reference`** (`account.go:85-88`); the gateway
  `VirtualAccount` model has no such field
  (`internal/payment/gateway/models.go:84-93`), and the Monnify adapter puts
  the account reference into `CustomerCode` instead (`adapter.go:72`).
  Deposit attribution looks up owners **by `provider_account_reference`**
  (`internal/payout/repository.go:452`, used at
  `internal/webhook/monnify.go:147`). An app-provisioned Monnify account
  would therefore be quarantined as `unmatched_deposit`.
- Tests bypass this: `tests/monnify_test.go:15` inserts
  `provider_account_reference` directly, and adapter tests call
  `ProvisionVirtualAccount` with identity at the adapter layer only
  (`adapter_test.go:218,226`). No test drives `payment.Service.Setup` with
  Monnify. The prior session's sandbox reserved-account probes called the
  Monnify API directly (and without BVN, which the sandbox accepted for
  general accounts — a documented conservative discrepancy), not through
  PaySplit's provisioning path.

### F2 (Phase 6, high) — No production path can record a verified Monnify bank mapping

Monnify eligibility for a payout requires
`beneficiary_provider_mappings.status='verified'` for that beneficiary+bank
(`internal/payment/routing/routing.go:627-643`;
`internal/payment/routing/repository.go:303-319`). `UpsertBeneficiaryMapping`
(`repository.go:322-328`) has **no production caller** — no admin endpoint,
no resolution-driven write; only a direct test INSERT
(`tests/routing_test.go:79`). The runbook's enablement checklist
(`docs/FAILOVER_RECOVERY_RUNBOOK.md:38-39`) therefore cannot be executed
through the application. Real Monnify failover is unreachable in a deployed
app even if every flag is flipped, until a mapping-recording path exists
(and Monnify sandbox resolution, the natural verification source, currently
rejects all probed accounts — §6).

### F3 (Phase 6 §4B/§4C, critical residual) — Post-submission failover rests on an unverified provider guarantee

Failover after submission is allowed on (a) a transfer result with status
`failed`, or (b) an HTTP rejection classified
`invalid_request`/`insufficient_funding`/`unsupported`/`authentication`/
`terminal_failure` (routing.go:178-183; applied at
`internal/payout/routing.go:155-163,173-179`). Safety depends entirely on
the provider guarantee *"this rejection/failed status means no transfer was
created and none can subsequently execute."* **No such guarantee was
obtained or sandbox-tested for either provider in this work**: no Monnify
disbursement has ever been attempted (approval pending), and no Paystack
transfer was attempted in sandbox. The repo itself acknowledges the
residual double-execution risk if a provider contradicts its terminal
failure (`docs/CROSS_PROVIDER_IDEMPOTENCY.md`, final section).

Compounding this, Monnify maps **every** HTTP-200 `requestSuccessful=false`
response to `ErrInvalidRequest`
(`internal/payment/monnify/client.go:205-208`). Ambiguous Monnify messages
are rescued only by a substring heuristic
(`internal/payout/routing.go:198-213`: "timed out", "timeout", "re-query",
"in progress", "currently unavailable", "delayed processing", "try again",
"processing in progress"). A message such as "transaction currently being
processed" matches **none** of these and would fall through to the terminal
branch and fail over. `messageLooksAmbiguous` has **no unit/integration
test coverage** (grep: only the definition and its single call site). Until
classification is driven by Monnify `responseCode` semantics verified in
sandbox, post-submission automatic failover must be classified **unsafe/
unverified for enablement**, exactly as §4B prescribes.

### F4 (Phase 6 §4D, medium) — "Verified" can be asserted without evidence

`POST /v1/admin/routing/providers/{provider}/verify` with `{"verified":true}`
sets `provider_routing_status.verified` with **no evidence check**
(`internal/payment/routing/admin.go:213-215,227`;
`repository.go:178-187`), and the result is merged into routing descriptors
in both the app builder (`app.go:578-580`) and the payout transaction
(`internal/payout/routing.go:308-310`), overriding
`ROUTING_MONNIFY_VERIFIED=false`. The config flag itself is also an
assertion, not evidence. Mitigations that keep this from being immediately
exploitable: the endpoint is admin-only and audited (`app.go:353,363`);
the engine additionally requires credentials, `transfer_enabled`, live
**provider-verified fresh funding** (operator snapshots cannot substitute,
§4A), a verified bank mapping (currently unrecordable, F2), healthy/circuit
state and capabilities. With today's defaults (failover off, Monnify
transfer off, verified off) the endpoint has no financial effect. It must
nevertheless be evidence-gated or removed before acceptance, because the
design claim "configuration flags alone never make a provider eligible"
(`routing.go:12-16`) is not literally true for the verification gate.

### F5 (Phase 6, medium) — Two engine gates are dead in production wiring

- `Descriptor.RequiresAuthorization` is never set by the app descriptor
  builder (`app.go:523-569`); `AuthorizationSatisfied` is hardcoded `true`
  (`app.go:526`). The authorization/MFA eligibility gate
  (`routing.go:648-650`) therefore never fires in production. MFA safety
  currently rests on post-submission status normalization
  (`PENDING_AUTHORIZATION → processing`, `adapter.go:158`), which is sound,
  but the claimed pre-submission MFA eligibility check is not wired.
- `BankSupportKnown`/`SupportedBanks` are likewise never set; Paystack
  eligibility in practice relies on the registered-recipient path
  (`routing.go:628-634`), and Monnify on mappings (F2). Behaviour is safe
  (fail-closed) but the descriptor contract is misleading.

### F6 (Phase 6, low-medium) — Contradiction detection is not wired into the engine

`AttemptOutcome.Contradictory` exists and the engine denies failover on it
(`routing.go:141,158,209-211`), and late-superseded evidence is detected
and recorded as a critical discrepancy
(`internal/payout/service.go:669` `recordSupersededAttemptEvent`). But no
production code ever sets `Contradictory` —
`outcomeFromAttempt` (`internal/payout/routing.go:511-526`) does not, and
the only setter is a unit test (`routing_test.go:191`). Detection works via
the webhook superseded-guard, not via the engine input the docs describe.

### F7 (Phase 6, low) — Primary stale-funding behaviour contradicts the liquidity doc

`CheckFunding` returns stale as **non-blocking for the primary**
(`routing.go:373-375`, `fundingRequired=false`), while
`docs/PROVIDER_LIQUIDITY_MANAGEMENT.md` claims a stale primary snapshot
blocks submission. Insufficient funding does block the primary
(`routing.go:376-378`). Behaviour is defensible (provider itself rejects);
the doc is wrong.

---

## 3. Phase 5 requirement audit (§2 of the request)

Status vocabulary as specified in §8 of the request. "Mock" = mocked HTTP /
fake provider / embedded-PostgreSQL harness. Real-sandbox column refers to
evidence in `docs/SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md` addendum plus
this audit's read-only rechecks (§6).

| # | Requirement | Status | Implementation evidence (file : line, function) | Test evidence | Real sandbox | Remaining limitation |
|---|---|---|---|---|---|---|
| 1 | Paystack primary | COMPLETE — AUTOMATED TEST VERIFIED | `config.go:175,232`; `app.go:120-124,246-252` | Registry/routing suites pass | n/a (designation) | — |
| 2 | Monnify secondary | IMPLEMENTED — MOCK TESTED ONLY | `app.go:133-163,257-261`; `monnify/adapter.go:34,37-50` | `tests/routing_test.go` fake-Monnify failover pass | Registration+auth only; no transfer | Disbursement approval pending |
| 3 | Provider-neutral gateway, both providers | COMPLETE — AUTOMATED TEST VERIFIED | `gateway/interfaces.go`, `registry.go:30-180`; both adapters | `TestPaystackAdapterContract`, `TestFakeProviderContract`, `TestRegistryUnsupportedCapability` | — | — |
| 4 | Monnify authentication | COMPLETE — REAL SANDBOX VERIFIED | `monnify/client.go:117 login` | `TestAuthenticationTokenIsCached`, `TestInvalidCredentialsAreAuthenticationErrors` (mock) | HTTP 200 login (prior session + this audit) | — |
| 5 | Token cache/expiry | IMPLEMENTED — MOCK TESTED ONLY | `client.go:118-155,221-231` (TTL − 60s, 401 refresh-once at :188-194) | `TestAuthenticationTokenIsCached` | Login works; natural expiry not waited out | — |
| 6 | Provider health checks | COMPLETE — REAL SANDBOX VERIFIED (connectivity) | Paystack `ListBanks` probe `paystack/adapter.go:273-281`; Monnify login probe `monnify/adapter.go:339-348`, `client.go:666-671`; `app.go:409 CheckProviders`, worker ticker `cmd/worker/main.go:96` | `TestHealthMonitorDegradesAndRecovers` | Paystack `/bank` 200; Monnify login 200 (this audit) | Probe ≠ payout capability (by design) |
| 7 | Bank listing | COMPLETE — REAL SANDBOX VERIFIED | Paystack `adapter.go:109-120`; Monnify documented `GET /api/v1/banks` `adapter.go:98-108`, `client.go:605-620` | `TestBankListingUsesDocumentedEndpoint` (mock) | Monnify 374 entries incl. `058`; Paystack 299 (this audit) | Routing does not use Monnify listing for eligibility (F5) |
| 8 | Bank account resolution | PARTIALLY IMPLEMENTED | Paystack `adapter.go:122-130`; Monnify v2 `client.go:290-301` | `TestAccountResolution` (mock, both) | Paystack: prior placeholder correctly rejected; no successful real resolution evidenced. Monnify: **BLOCKED** — sandbox 404 "Invalid account details supplied" for doc-example and sandbox-issued accounts | Monnify needs a Monnify-approved resolvable test account |
| 9 | Provider-specific beneficiary handling | PARTIALLY IMPLEMENTED | Paystack recipient code `paystack/adapter.go:131-139`; Monnify explicit destination `routing.go:734-765`; `beneficiaries.recipient_code` has no provider column (`migrations/00001:141`) and routing hardcodes `RecipientProvider="paystack"` (`payout/routing.go:275,380`) | `TestBeneficiaryModesNeverCrossProviders` | Not sandbox-tested | Beneficiary creation always registers a Paystack recipient; cross-provider misuse is prevented by hardcoding + `PrepareDestination`, not by schema |
| 10 | Reserved/virtual account provisioning | PARTIALLY IMPLEMENTED | Adapter `monnify/adapter.go:54-76`, `client.go:336-409` (nested `accounts[]` parse) | `TestReservedAccountRequiresIdentity` (mock) | Direct-API create/get/list verified in prior session (ACTIVE, 2 accounts each) — **not via the app** | **F1**: app `Setup` supplies no BVN/NIN and stores no `provider_account_reference` (`account.go:66-88`) |
| 11 | Approved sandbox BVN/NIN handling | IMPLEMENTED — MOCK TESTED ONLY | Transient forward only, never persisted: `client.go:350-354`, `gateway/models.go:69-78` | `TestReservedAccountRequiresIdentity` | No approved sandbox identity ever used | App layer cannot supply identity today (F1); sandbox direct probes succeeded without BVN (conservative discrepancy, documented) |
| 12 | Simulated salary deposits (Monnify) | BLOCKED BY EXTERNAL REQUIREMENT | Webhook deposit path implemented (below) | `TestMonnifyDepositWebhookCreditsOnce` (mock) | No funded sandbox deposit ever made | Needs funded deposit into a PaySplit-owned reserved account + a collection mapping (blocked by F1 for app-provisioned accounts) |
| 13 | Deposit discovery & transaction verification | IMPLEMENTED — MOCK TESTED ONLY | `monnify/adapter.go:167-210`; `client.go:424-495`; Paystack `adapter.go:169-211` | `TestMonnifyDepositWebhookCreditsOnce`, reconciliation suite | Empty-list case only (prior session) | Funded-transaction verification mock-only |
| 14 | Authoritative collection attribution | PARTIALLY IMPLEMENTED | Enforcement: `webhook/monnify.go:136-156` + `payout/repository.go:452` (provider+reference+active) | `TestMonnifyUnknownReservedAccountQuarantined`, `TestMonnifyAmountMismatchNotCredited`, `TestMismatchedReceivingAccountQuarantined` | Not end-to-end in sandbox | Enforcement correct; **app-provisioned accounts unattributable (F1)** |
| 15 | Verified deposits split exactly once | COMPLETE — AUTOMATED TEST VERIFIED | `payout/service.go:114 RecordDepositFrom`, `:134 ProcessSalaryDeposit`; `payout/repository.go:24-41` ON CONFLICT (provider, reference) | Duplicate-delivery tests (Monnify + Paystack) pass | Mock/embedded-PG only (deposit itself blocked, #12) | — |
| 16 | Monnify transfer initiation | IMPLEMENTED — MOCK TESTED ONLY | `client.go:520-554`; `adapter.go:112-126`; exact kobo→naira `client.go:257-287` | `TestTransferAmountIsExactKoboToNaira`, `TestTransferRequiresDestination`, `TestDroppedTransferResponseIsAmbiguous` | **Blocked**: disbursement approval PENDING with Monnify | Cannot be sandbox-tested until approval + MFA decision |
| 17 | Transfer status verification | IMPLEMENTED — MOCK TESTED ONLY | `client.go:557-573`; `adapter.go:129-163` | `TestTransferStatusNormalization` | Not sandbox-tested (no transfer exists) | As #16 |
| 18 | Pending MFA modeled | IMPLEMENTED — MOCK TESTED ONLY | `adapter.go:158` (`PENDING_AUTHORIZATION→processing`); routing authorization classification `routing.go:162-164,217-218` | Normalization tests; policy matrix | Real MFA flow never observed | Pre-submission eligibility gate unwired (F5); post-submission handling sound |
| 19 | Webhook signature verification | IMPLEMENTED — MOCK TESTED ONLY | Monnify HMAC-SHA512 `adapter.go:234-258`; Paystack `paystack/adapter.go:213-221` | `TestWebhookSignature`, `TestUnsignedWebhookPolicy`, `TestForgedWebhookSignatureRejected` | Real Monnify delivery unverified (sandbox deliveries unsigned; no public URL configured) | Monnify HMAC construction rests on official-SDK evidence in docs, not a live signed delivery |
| 20 | Webhook normalization | COMPLETE — AUTOMATED TEST VERIFIED | `adapter.go:262-319`; `paystack/adapter.go:222-271` | `TestWebhookNormalization`, contract tests | Mock only for events | Disbursement event names documentation-derived (see §7) |
| 21 | Duplicate webhook safety | COMPLETE — AUTOMATED TEST VERIFIED | Durable record `(provider,event_id)` `webhook/service.go:36`; processed-guard `webhook/monnify.go:79-81` | `TestMonnifyDepositWebhookCreditsOnce` (delivered twice) | — | — |
| 22 | Out-of-order / late webhooks | COMPLETE — AUTOMATED TEST VERIFIED | Terminal-never-rewound `payout/service.go:857 transitionIntent`, `:431 completePayout` late-success discrepancy | Webhook-resilience suite; `TestRoutingLateSuccessWebhookAfterFailover` | — | — |
| 23 | Provider-specific reconciliation | COMPLETE — AUTOMATED TEST VERIFIED | `payout/deposit_reconcile.go:25-157`; owner-only `reconcileIntent` `service.go:989-1017` | `tests/reconciliation_test.go` (8 tests) | Mock/embedded-PG | — |
| 24 | Provider balance retrieval | COMPLETE — REAL SANDBOX VERIFIED (read-only) | Monnify `client.go:634-663`; Paystack `paystack/client.go:70` `FetchBalances`; live wiring `app.go:603-661` | `TestWalletBalanceParsesExactKobo` (mock) | Monnify wallet-balance HTTP 200 positive (this audit); Paystack `/balance` HTTP 200 NGN entry (this audit) | Amounts deliberately not recorded in reports |
| 25 | Provider-specific reference uniqueness | COMPLETE — AUTOMATED TEST VERIFIED | Deposits: `(provider, provider_reference)` conflict key; intents: partial unique (`00004`); attempts: deterministic refs `payout/routing.go:504-509` | Attribution/routing suites | — | DB-level: `payment_attempts (provider, provider_reference)` index is **non-unique** (`00004`); uniqueness enforced by locks + deterministic derivation (doc claim overstated, §7) |
| 26 | Sensitive data / credential protection | COMPLETE — AUTOMATED TEST VERIFIED | Kind-only error summaries `payout/service.go:832`; BVN transient (`client.go:311`); decisions contain no account data by construction (`routing.go:232-255`) | `TestDecisionContainsNoAccountData` | — | — |
| 27 | Migration `00006_multi_provider.sql` | COMPLETE — AUTOMATED TEST VERIFIED | `migrations/00006_multi_provider.sql:6-11` additive column + partial unique index; clean Down | `TestMigrationsRollbackAndReapply` | — | Migration correct; the **writer** for the column is missing (F1) |
| 28 | OpenAPI / Postman / config docs accuracy | PARTIALLY IMPLEMENTED | OpenAPI includes Monnify webhook + all routing admin endpoints (`docs/openapi.yaml:1157,1352-1501`); Postman mirrors them; `.env.example` defaults match `config.go` | `TestOpenAPI…` suite passes | — | Multiple stale narrative docs (§7) |
| 29 | Real Paystack sandbox testing | PARTIALLY IMPLEMENTED | — | — | Auth/balance/banks verified (this audit + prior). Successful resolution, dedicated-account provisioning, deposits, transfers: **not evidenced** | Needs approved sandbox data + explicit approval for mutating ops |
| 30 | Real Monnify sandbox testing | PARTIALLY IMPLEMENTED | — | — | Auth, banks, balance, reserved-account create/get/list (direct API, prior session) verified. Resolution blocked; deposits/transfers/webhooks not attempted | Disbursement approval, resolvable test account, funded deposit, public webhook URL |

---

## 4. Phase 6 requirement audit (§3 of the request)

| # | Requirement | Status | Implementation evidence | Test evidence | Limitation |
|---|---|---|---|---|---|
| 1 | Provider-neutral routing | COMPLETE — AUTOMATED TEST VERIFIED | `routing.Engine.Evaluate` `routing.go:385`; `payout/routing.go:57-121` | Full routing suite (this audit, incl. `-race`) | — |
| 2 | Primary/secondary priority | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:521-566` | `TestPrimaryHealthySelected` | — |
| 3 | Capability-aware routing | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:594-596` | `TestSecondaryGates` (missing capability) | — |
| 4 | Configuration/enablement checks | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:576-590` | `TestSecondaryGates` | — |
| 5 | Operational verification checks | PARTIALLY IMPLEMENTED | Gate `routing.go:591-593`; **bypass F4** | `TestSecondaryGates/unverified` | Admin/config can assert verified without evidence |
| 6 | Health-aware routing | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:597-607` (secondary unknown blocked) | `TestSecondaryGates` | Health from worker-started probes; healthy API-only process may show unknown (fail-closed for secondary) |
| 7 | Circuit-breaker-aware routing | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:608-610`; breaker state `app.go:545,558`; pre-submission marking `gateway/errors.go:77-83` | `TestPrimaryCircuitOpenSelectsSecondaryPreSubmission`; `TestCircuitOpensBlocksAndRecovers` | — |
| 8 | Currency/amount compatibility | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:614-620` | `TestUnsupportedCurrencyAndBank` | Descriptors currently NGN-only by construction |
| 9 | Bank compatibility | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:627-643` | `TestUnsupportedCurrencyAndBank/unsupported_bank_no_mapping` | Satisfying Monnify's gate is operationally impossible today (F2/F5) |
| 10 | Beneficiary compatibility | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:688-765` | `TestBeneficiaryModesNeverCrossProviders` | — |
| 11 | Authorization/MFA eligibility | PARTIALLY IMPLEMENTED | Engine gate `routing.go:648-650`; **never set in app wiring (F5)**; post-submission MFA→processing sound | Engine-level gates test | Pre-submission MFA gate dead in production |
| 12 | Failover before submission | COMPLETE — AUTOMATED TEST VERIFIED | Pre-submission selection `routing.go:447-460`; local rejections `payout/routing.go:136-142` | `TestRoutingPrimaryCircuitOpenPreSubmission` | — |
| 13 | Authoritative terminal failures | IMPLEMENTED — MOCK TESTED ONLY | `routing.go:156-230`; `payout/routing.go:155-163,173-179` | `TestRoutingTerminalFailureFailsOverToMonnify`, `TestTerminalFailureFailoverAndMaxAttempts` (fakes) | **Provider guarantee unverified (F3)** |
| 14 | No failover on ambiguous outcomes | IMPLEMENTED — MOCK TESTED ONLY | Kind-based: `routing.go:184-185,221-222`; verify-then-unknown `payout/routing.go:143-153` | `TestRoutingAmbiguousOutcomeNeverFailsOver`, `TestFailoverDeniedForAmbiguousPreviousOutcome` | Monnify message heuristic untested/incomplete (F3) → not classified higher |
| 15 | No failover on pending authorization | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:162-164,217-218` | Policy matrix | — |
| 16 | No failover after success/submission | COMPLETE — AUTOMATED TEST VERIFIED | Existing-attempt ownership `routing.go:403-415`; one-active index | `TestExistingAttemptNeverMoved` | — |
| 17 | Automatic failback | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:465-481,521-542` | `TestFailbackHysteresis` (fake clocks) | Real failback blocked (#46) |
| 18 | Recovery stability / anti-flapping | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:486-514`; `ROUTING_RECOVERY_STABLE_PERIOD` default 2m (`config.go:242`) | `TestFailbackHysteresis` | In-process hysteresis state resets on restart (conservative direction) |
| 19 | Canonical payment intents | COMPLETE — AUTOMATED TEST VERIFIED | `migrations/00004_payment_intents.sql:9-27` (`payout_id` UNIQUE) | Intent suites | — |
| 20 | Provider-specific attempts | COMPLETE — AUTOMATED TEST VERIFIED | `00004:29-46`; `00007:99-110` one-active partial unique index | Routing suites | — |
| 21 | Cross-provider idempotency | COMPLETE — AUTOMATED TEST VERIFIED | Deterministic refs `payout/routing.go:504-509`; per-provider resolution `repository.go` ownership queries | Routing/attribution suites | Attempt-1 reference is the canonical payout reference for **both** providers (safe: only one attempt-1 submission can exist per intent) |
| 22 | No simultaneous active attempts | COMPLETE — AUTOMATED TEST VERIFIED | Row locks + guarded transitions + `00007:108-110` unique index | `TestRoutingConcurrentWorkersSubmitOnce` (also `-race`) | — |
| 23 | No duplicate external execution | PARTIALLY IMPLEMENTED | Ledger-level: complete (#21/#48). External-level: residual via provider contradiction or F3 misclassification → second provider executes after first later succeeds; ledger protected, external transfer not un-executable | `TestRoutingLateSuccessWebhookAfterFailover` proves ledger/discrepancy handling | **CRITICAL residual (F3)**: cannot be closed in code alone; needs provider guarantees + sandbox disbursement evidence |
| 24 | Persistent routing decisions | COMPLETE — AUTOMATED TEST VERIFIED | `routing/repository.go:70-93 InsertDecision` inside attempt tx (`payout/routing.go:434`) **before** network call | Routing suites assert persisted decisions | — |
| 25 | Immutable failover audit history | COMPLETE — AUTOMATED TEST VERIFIED | `routing_decisions_immutable` trigger `00007:29-31`; append-only intent events `00004` | Admin failovers endpoint test | `provider_routing_status` itself is mutable by design (current-state table) |
| 26 | Funding awareness | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:359-380 CheckFunding` | `TestPrimaryUnknownFundingAllowedButSecondaryBlocked` | — |
| 27 | Authoritative balance retrieval | COMPLETE — REAL SANDBOX VERIFIED (read-only) | Live fetch `app.go:603-661` (Paystack `/balance`, Monnify wallet-balance), TTL cache `app.go:477-495` | `TestWalletBalanceParsesExactKobo` | `RecordProviderFundingSnapshot` (`repository.go:231`) has no production caller; live fetch is the operative path |
| 28 | Funding snapshot freshness | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:373-375`; freshness default 10m | `TestSecondaryGates` (stale), funding tests | Primary stale is non-blocking (F7) |
| 29 | Funding reservations | COMPLETE — AUTOMATED TEST VERIFIED | `00007:52-71`; insert `payout/routing.go:440-448`; lifecycle in `transitionIntent` | Funding suites | Reservation written only when funding known — secondary strictness guarantees known+verified for failover targets |
| 30 | Concurrent funding allocation protection | COMPLETE — AUTOMATED TEST VERIFIED | Advisory locks `payout/routing.go:294-300`; consumed-since-snapshot accounting `repository.go:249-257`; one-active-reservation index `00007:69-71` | `TestRoutingConcurrentFundingAllocation`, `TestConcurrentEvaluateAndFundingBookAllocation` (both `-race` pass this audit) | — |
| 31 | Fee & buffer handling | COMPLETE — AUTOMATED TEST VERIFIED | `routing.go:376`; config fees/buffers `config.go:238-240,247-248` | `TestFundingFeeBufferReservedMath` | Fees default 0 (none invented) |
| 32 | Provider balance separation | COMPLETE — AUTOMATED TEST VERIFIED | Snapshots/reservations keyed `(provider, currency)` throughout | Funding suites | — |
| 33 | Provider collection-account ownership | PARTIALLY IMPLEMENTED | Read/enforcement complete (#14 Phase 5); **write path broken (F1)** | Mock-path attribution tests | Same root cause as Phase 5 #14 |
| 34 | Provider-specific reconciliation | COMPLETE — AUTOMATED TEST VERIFIED | `reconcileIntent` owner-only (`service.go:989-1017`); deposit reconcile per provider | Reconciliation suites | Crash-before-networkcall intents can remain `submitted` until provider answers (safe, documented; manual review path) |
| 35 | Worker-crash recovery | COMPLETE — AUTOMATED TEST VERIFIED | Lease reclaim `worker/queue.go:154 ReclaimStale`; intent-state recovery | `TestRoutingCrashAfterSubmissionNeverResubmits`; **`TestProcessCrashRecovery` real SIGKILL pass (this audit)** | Process test uses fake provider HTTP, real binaries + real PostgreSQL |
| 36 | Application-restart recovery | COMPLETE — AUTOMATED TEST VERIFIED | Same mechanisms; mid-failover resume `payout/routing.go:345-383` | `TestRoutingResumeMidFailoverAfterRestart`; process test scenario B | — |
| 37 | Late success for superseded attempts | COMPLETE — AUTOMATED TEST VERIFIED | `recordSupersededAttemptEvent` `service.go:669` (critical discrepancy, never settles) | `TestRoutingLateSuccessWebhookAfterFailover` | Ledger protected; the external money itself is F3's residual |
| 38 | Contradictory outcome detection | PARTIALLY IMPLEMENTED | Engine support `routing.go:209-211`; detection via superseded-guard/discrepancy; **flag never set in prod (F6)** | Engine matrix (synthetic flag) | Docs overstate engine-level detection |
| 39 | Admin-only routing controls | COMPLETE — AUTOMATED TEST VERIFIED | `RequireRole("admin")` `app.go:363`; handlers `routing/admin.go:41-52` | `TestRoutingAdminEndpoints` (non-admin 403) | — |
| 40 | Administrator action auditing | COMPLETE — AUTOMATED TEST VERIFIED | Audit middleware on all authenticated mutating requests `app.go:353`, `internal/audit`; `updated_by` on status writes `routing/admin.go:196,217` | Admin endpoint test (audit table not asserted) | Audit records method+path+status, not request bodies — a `verify` call is attributable by path/actor/time, the asserted value only via current state |
| 41 | Safe enable/disable | PARTIALLY IMPLEMENTED | Disable: `routing/admin.go:203-207`, merged `payout/routing.go:305-307`, existing attempts untouched. Enable does not verify (`admin.go:208-212`) | `TestRoutingAdminEndpoints` | **Verify path unrestricted (F4)** |
| 42 | Failover disabled by default | COMPLETE — AUTOMATED TEST VERIFIED | `config.go:231` default `false`; engine `Enabled` gates legacy path (`payout/routing.go:20-22`) | `TestRoutingDisabledByDefaultNeverFailsOver` | — |
| 43 | Unverified providers blocked from failover | PARTIALLY IMPLEMENTED | Engine gate `routing.go:591-593`; defaults unverified+transfer-off. As an **invariant**, falsified by F4 | `TestRoutingSecondaryGatesBlockFailover/unverified` | True in current configuration; not enforced against privileged assertion |
| 44 | Migration `00007_payment_routing.sql` | COMPLETE — AUTOMATED TEST VERIFIED | `migrations/00007_payment_routing.sql` additive; immutable decisions trigger; clean Down | `TestMigrationsRollbackAndReapply` | Header comment stale (§7) |
| 45 | Real sandbox controlled failover | BLOCKED BY EXTERNAL REQUIREMENT | — | — | Monnify disbursement approval pending; F2 mapping path missing; flags off by design |
| 46 | Real sandbox controlled failback | BLOCKED BY EXTERNAL REQUIREMENT | — | — | Same as #45 |
| 47 | Actual process termination/recovery testing | COMPLETE — AUTOMATED TEST VERIFIED | `tests/crash_process_test.go:42 TestProcessCrashRecovery` (real binaries, SIGKILL mid-transfer and at claim, real PostgreSQL process, fake provider HTTP) | **Re-run this audit: PASS (73.6s)** | Fake providers — proves process/DB recovery, not provider behaviour |
| 48 | Ledger consistency through recovery | COMPLETE — AUTOMATED TEST VERIFIED | Idempotent ledger keys (`payout_settle:` etc.), `requireLedgerBalanced` harness assertions across suites incl. process test | All suites pass this audit | External double-execution residual is #23/F3, distinct from ledger consistency |

---

## 5. Critical financial-safety investigation (§4 of the request)

### A. Operator-sourced funding snapshots — PASS (with F7 doc correction)

- Distinguishable: `LatestFunding` derives `ProviderVerified` solely from
  `source='provider_api'` (`routing/repository.go:193-216`); operator writes
  always store `operator_manual:<actor>` (`:221-226`); provider-API writes
  store `provider_api` (`:231-236`, currently exercised via live fetch in
  `app.go:603-661` rather than the repository writer).
- Cannot authorize failover: `CheckFunding` blocks strict (secondary)
  candidates with `funding_unverified_source` when not provider-verified
  (`routing.go:366-369`), regardless of amount or freshness.
  `TestManualFundingCannotAuthorizeFailover` passes.
- Unknown/stale/insufficient block the secondary (`routing.go:360-378`);
  insufficient also blocks the primary; stale does not block the primary
  (F7).
- Concurrent allocation cannot double-spend: per-provider
  `pg_advisory_xact_lock` inside the attempt transaction
  (`payout/routing.go:294-300`), reserved totals recomputed under lock
  including consumed-since-snapshot reservations
  (`repository.go:249-257`), one-active-reservation partial unique index
  (`00007:69-71`). Proven by `TestRoutingConcurrentFundingAllocation`
  (integration + race, this audit).

### B. Terminal-failure guarantees — UNVERIFIED (F3)

Ambiguous outcomes **do** remain attached to the original provider
(verify-via-owner → `unknown`, funds reserved, no failover —
`payout/routing.go:143-153`; engine denies ambiguous/processing/
authorization/success/reversed/contradictory — `routing.go:208-230`).
Post-submission failover occurs only on provider-reported `failed` status
or non-ambiguous HTTP rejections. But whether Monnify/Paystack guarantee
that such outcomes *cannot subsequently execute* has **not been established
from provider documentation in this repo, nor sandbox-tested** (no
disbursement has ever been sent to Monnify; no Paystack sandbox transfer
evidenced). Per the request's own rule, post-submission automatic failover
is therefore classified **unsafe/unverified for enablement**. The Monnify
message-substring heuristic (F3) additionally leaves a concrete
misclassification path that no test covers.

### C. Duplicate external payments — ledger-safe; external residual is critical

No scenario was found in which PaySplit's **ledger** settles twice:
provider+intent locks, guarded transitions, one-active-attempt index,
attempt persisted **before** the network call (`payout/routing.go:417-448`),
fenced worker leases (`worker/queue.go:66-123`), owner-only verification
on recovery, superseded-webhook guard. Timeout, lost response, concurrent
workers, process termination (real SIGKILL test), restart, duplicate
webhooks and DB-failure-after-submission (attempt already persisted;
recovery verifies, never resubmits) are all covered by passing tests.

The one remaining **external** double-payment composition is
provider-contradiction / misclassification (F3): provider A returns an
authoritative-looking terminal failure → PaySplit fails over → provider B
executes → provider A later executes/_reports success for the same
obligation. PaySplit then records a critical discrepancy and protects the
ledger, but **two real transfers exist**. This is documented in-repo
(`CROSS_PROVIDER_IDEMPOTENCY.md`) and is classified **CRITICAL residual
risk gated on F3**, not on further ledger code.

### D. Provider verification — FAILING as an invariant (F4)

An administrator **can** mark a provider verified with no evidence
(`admin.go:213-215`), and a config flag asserts the same. Other gates
(credentials, transfer-enabled, provider-verified fresh funding, bank
mapping, health, circuit, capability) still apply, and all enablement
flags are off in the current environment — so this is a **privileged-action
integrity flaw, not a live exposure**. Acceptance requires evidence-gating
(or removing) the verify operation.

### E. Sandbox isolation — PASS for the current environment

- Only test credentials present (prefix-checked); Monnify sandbox host;
  `APP_ENV` non-production. Production validation rejects sandbox Monnify
  URLs and unsigned-webhook allowance (`config.go:317-324`) and rejects
  `ROUTING_AUTO_FAILOVER_ENABLED + ROUTING_SANDBOX_ONLY` in production
  (`config.go:361-363`).
- Test suites use embedded PostgreSQL processes and fake provider HTTP
  servers; the process crash test's subprocesses run in a temp workdir
  without the developer `.env` (`tests/crash_process_test.go` header).
  No test path touches production records or real provider accounts with
  mutations.
- MFA cannot be bypassed: there is no OTP-submission code path anywhere in
  the Monnify/routing code (grep: OTP appears only in status strings);
  `PENDING_AUTHORIZATION` is nonterminal processing with funds reserved.
- Credentials are not printed or logged by the audited code paths
  (kind-only error summaries; presence-only reporting in this audit).
  Caveat: sandbox isolation ultimately rests on env correctness — there is
  no additional hard guard tying e.g. a live Paystack key to routing
  disablement, by design for eventual production.

---

## 6. Actual automated test verification (§5 of the request)

All commands executed in this audit on the current tree. **No test was
modified or "fixed" during the audit.**

| Command | Result | Duration |
|---|---|---|
| `gofmt -l .` | Clean (no files listed), exit 0 | — |
| `go vet ./...` | Clean, exit 0 | — |
| `go build ./...` | OK, exit 0 | — |
| `go test ./... -count=1` | **PASS** — all packages with tests (`tests` pkg 62.5s) | 65.0s wall |
| `go test -race ./internal/payment/... ./internal/resilience/ -count=1` | **PASS** (gateway, monnify, paystack, routing, resilience) | 3.9s |
| `go test -race ./tests/ -run TestRouting -count=1` | **PASS** — all 11 routing integration tests incl. 5 secondary-gate subtests | 49.3s wall (45.6s pkg) |
| `PAYSplit_PROCESS_CRASH_TEST=1 go test ./tests/ -run TestProcessCrashRecovery -count=1 -v` | **PASS** — real `api`/`worker` binaries as OS processes, worker SIGKILLed mid-transfer and at job claim, exactly one provider submission per payout, ledger balanced | 83.2s wall (73.6s test) |

Inventory: 189 `func Test` definitions repo-wide. Default `go test ./...`
**skips** `TestProcessCrashRecovery` (env-gated, `crash_process_test.go:44`);
run explicitly above. No other skips were reported in the passing run
output. Coverage mapping (requirement → suite):

- Monnify auth/collections/transfers: `internal/payment/monnify/adapter_test.go`
  (17 mock-HTTP tests), `tests/monnify_test.go` (4 embedded-PG tests).
- Provider contracts: `gateway/registry_test.go`, `gateway/gatewaytest`,
  `paystack/adapter_test.go`, `resilience` gateway tests.
- Webhook auth: adapter signature tests + `TestForgedWebhookSignatureRejected`,
  `TestMonnifyUnsignedWebhookRejected`, webhook-resilience suite.
- Deposit attribution: `tests/attribution_test.go`, `tests/reconciliation_test.go`,
  `tests/monnify_test.go`.
- Routing/failover/failback/funding/idempotency/concurrency/ambiguity:
  `internal/payment/routing/routing_test.go` (16 unit tests),
  `tests/routing_test.go` (11 embedded-PG integration tests).
- Worker crash / restart: persisted-state simulations in `tests/routing_test.go`
  + real-process `TestProcessCrashRecovery`.
- Ledger invariants: harness `requireLedgerBalanced` asserted across the
  integration suites.
- Migration rollback/reapply: `TestMigrationsRollbackAndReapply` (00001–00007).

Test-environment honesty: unit suites use mock HTTP servers; integration
suites use embedded PostgreSQL + fake provider HTTP servers; the crash test
uses real OS processes + real PostgreSQL + fake providers; **no automated
test in the repo talks to a real sandbox** (by design — sandbox evidence is
manual/read-only, §7).

**Missing coverage identified:** `messageLooksAmbiguous` (F3);
`payment.Service.Setup` with Monnify (F1); any production writer for
beneficiary mappings (F2, `UpsertBeneficiaryMapping` untested in prod path);
admin `verify` evidence behaviour (F4); `RecordProviderFundingSnapshot`
production path (unused); `Contradictory` production setter (F6).

---

## 7. Real sandbox evidence verification (§6 of the request)

Evidence sources: `docs/SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md`
(2026-12-06 addendum, sanitized) **rechecked read-only in this audit**.
Operations performed in this audit (non-mutating only, per instructions):
Monnify login + bank list + wallet-balance; Paystack balance + bank list.
No accounts created, no deposits simulated, no transfers initiated, no
records modified. (One transient observation: a first UA-less probe batch
returned HTTP 403 from both providers; the Go-client user-agent returns
200, verified explicitly — no client impact identified.)

| Operation | Paystack | Monnify |
|---|---|---|
| Authentication | ✅ Verified (HTTP 200 balance/banks, this audit) | ✅ Verified (HTTP 200 login, this audit + prior) |
| Bank listing | ✅ Verified (299 entries, this audit) | ✅ Verified (374 entries incl. `058`, this audit + prior) |
| Balance retrieval | ✅ Verified (NGN entry present; amount not recorded) | ✅ Verified (`availableBalance` present & positive; amount not recorded) |
| Account resolution | ⚠️ Prior session: placeholder correctly rejected (negative evidence only) | ❌ **Blocked**: v2 endpoint reachable; sandbox 404 for Monnify's doc-example and sandbox-issued accounts |
| Reserved/virtual account provisioning | ⚠️ Not evidenced in sandbox (mock + prior-phase claims only) | ⚠️ Direct-API create/get/list verified in prior session (ACTIVE) — **not through the app (F1)**; this audit created nothing |
| Simulated deposits | ❌ Not evidenced | ❌ Not evidenced (no funded sandbox deposit) |
| Transaction verification (funded) | ❌ Mock only | ❌ Mock only (empty-list verified prior) |
| Transfer initiation | ❌ Not evidenced | ❌ **Blocked**: disbursement approval PENDING; MFA enabled |
| Transfer verification | ❌ Mock only | ❌ Mock only |
| Reconciliation (real) | ❌ | ❌ |
| Controlled failover / failback | ❌ Both blocked (§3 #45–46) | ❌ |

**Exact blockers:** (1) Monnify disbursement approval still pending
(owner-submitted dashboard toggle); (2) no Monnify-approved resolvable
sandbox test account for name enquiry; (3) no funded sandbox deposit into a
PaySplit-owned reserved account (and F1 blocks app-provisioned attribution);
(4) no publicly reachable webhook URL configured/tested (sandbox deliveries
unsigned by Monnify design — live-signature behaviour therefore remains
mock-verified only); (5) MFA authorization path never exercised;
(6) missing production writer for verified bank mappings (F2).

**Approval requested before any of the following** (not performed here):
initiating a sandbox disbursement (incl. handling its MFA/OTP step);
creating further reserved accounts; depositing already-available sandbox
funds into a probe reserved account; configuring a public tunnel URL for
webhook delivery tests; any Paystack sandbox transfer. Each needs explicit
owner approval per the audit instructions.

---

## 8. Documentation consistency audit (§7 of the request)

`docs/PHASE_5_FINAL_ACCEPTANCE.md` and `docs/PHASE_6_FINAL_ACCEPTANCE.md`
**do not exist**.

| Document | Finding |
|---|---|
| `PHASE_5_TEST_REPORT.md` | **Stale/superseded**: states "No real sandbox calls… credentials not available" — superseded by the sandbox-report addendum but never marked as such. |
| `PHASE_6_TEST_REPORT.md` | **Stale**: classification still says "No real Monnify sandbox credentials were available"; checkpoint tarball path no longer exists (§1). Its executed-command claims are consistent with this audit's rerun. |
| `SECONDARY_PROVIDER_SANDBOX_TEST_REPORT.md` | **Most accurate Phase 5 doc**; addendum matches this audit's read-only rechecks. Does not disclose F1 (it records direct-API probes, which bypass app provisioning). |
| `SECONDARY_PROVIDER_INTEGRATION.md` | **Outdated**: bank listing listed as unsupported/"no"; endpoint list omits `GET /api/v1/banks`, wallet-balance and the v2 validate path now implemented (`client.go:605,634,290`). |
| `SECONDARY_PROVIDER_CONFIGURATION.md` | Broadly accurate; closing line "no real sandbox call has been made" now stale. |
| `SECONDARY_PROVIDER_EVALUATION.md` | Historical evaluation record; accurate as a dated snapshot ("no request was made" at that time). |
| `PROVIDER_CAPABILITIES.md` | **Outdated**: "Paystack is the only real provider in this phase"; Monnify bank listing "not yet real-sandbox verified pending credentials" (now verified); "No balance endpoint is wired" for Paystack (now wired, `app.go:616-633`). |
| `PAYMENT_GATEWAY_ARCHITECTURE.md` | **Self-contradictory**: "What is NOT implemented yet — No automatic failover… No circuit breaker" sits above a Phase 6 addendum stating the opposite; dependency diagram omits the Monnify adapter. |
| `AUTOMATIC_FAILOVER_POLICY.md` | **Two material errors**: (a) lines 85–93 claim Monnify bank listing is documentation-unverified/no endpoint used and that an operator-recorded snapshot can make Monnify eligible — both contradicted by current code (listing implemented+verified; operator snapshots can *never* authorize failover, §4A). (b) "No combination of flags waives verification" (line ~120) is inaccurate per F4. |
| `PROVIDER_LIQUIDITY_MANAGEMENT.md` | Mostly accurate on source distinction; **stale**: "Until real Monnify sandbox credentials exist, no real Monnify balance can be observed" (now observed); primary-stale-blocks claim wrong (F7); admin-endpoint note in `routing/admin.go:250-251` calls operator input an "authoritative observation" — misleading wording vs the stored `operator_manual` source. |
| `PAYMENT_ROUTING_ARCHITECTURE.md` | Largely accurate; line ~95 "no documented balance source is wired" is outdated (live fetch wired). |
| `CROSS_PROVIDER_IDEMPOTENCY.md` | Accurate and commendably explicit about the F3 residual. One overstatement: `payment_attempts.provider_reference` "unique per (provider, reference)" — the DB index is non-unique (`00004`); enforcement is via locks/deterministic refs. |
| `FAILOVER_RECOVERY_RUNBOOK.md` | Checklist is sound; step 6 (record verified bank mapping) exposes F2 — no app mechanism exists to perform it. |
| `README.md` | Broadly accurate; "disabled for real failover until sandbox-verified" remains directionally true for transfers. |
| `migrations/00007` header comment | Stale: "administrator-recorded… PaySplit invents no balance endpoint" vs current `provider_api` source + live fetch. |
| `docs/openapi.yaml`, `postman/PaySplit.postman_collection.json` | **Consistent**: Monnify webhook and all 10 routing admin endpoints present in both; OpenAPI test suite passes. `.env.example` defaults match `config.go`. |

Net: the *normative safety* docs (failover policy core, idempotency,
liquidity source model, runbook) describe the implemented safety model
correctly in most respects, but a reader trusting the older Phase 5 papers
or `PROVIDER_CAPABILITIES.md` would be materially misled about what is
sandbox-verified. Documentation must be reconciled before acceptance — the
docs currently both overclaim (stale "verified" assertions) and underclaim
(stale "unsupported/blocked" assertions).

---

## 9. Conditions before acceptance (recommendation)

Phase 5 and Phase 6 should **not** be accepted as fully complete until, at
minimum:

1. **F1 fixed and tested through the app path**: `payment.Service.Setup`
   supplies approved identity inputs for providers that require them and
   persists `provider_account_reference`; an integration test drives
   Monnify provisioning → deposit attribution → split via the app, not
   direct inserts.
2. **F2 closed**: a production mechanism (admin endpoint or
   resolution-driven write) records verified beneficiary bank mappings,
   with tests; Monnify resolution unblocked by an approved resolvable
   sandbox account.
3. **F3 evidence obtained**: provider-documented (and sandbox-demonstrated)
   semantics that rejected/failed disbursements cannot subsequently
   execute — for both providers — or failover restricted to
   pre-submission-only until then. Replace/augment the message heuristic
   with `responseCode`-driven classification and add tests for every
   ambiguous Monnify message/code (F3).
4. **F4 closed**: the admin verify operation requires recorded evidence
   (or is removed); config-flag assertion documented as an operational
   attestation with the same evidence bar.
5. **F5/F6 wired or claims corrected**: set `RequiresAuthorization` for
   Monnify in app descriptors (or drop the pre-submission MFA claim);
   set `Contradictory` from late-event evidence in the resolver path (or
   restate #38).
6. **Sandbox completion (§7 matrix)**: controlled Monnify disbursement
   incl. MFA behaviour, funded deposit → attribution → split, real
   webhook delivery (signed), Paystack transfer/resolution positives, and
   one controlled sandbox failover + failback under explicit approval.
7. **Docs reconciled** per §8, final-acceptance docs created, and the
   tree **committed** (currently ≈55 untracked + 19 modified files;
   upstream branch gone).

Until then, the correct classification is: **Phase 5 — implemented,
mock-tested, partially sandbox-verified (read-only), with a broken
app-level collection chain. Phase 6 — implemented and automated-test
verified (including real process-crash recovery), fail-closed by
configuration, but not sandbox-verified for failover/failback and not
safe to enable for real money.**
