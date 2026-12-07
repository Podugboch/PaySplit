# Assessment traceability — PaySplit KYC (Bytid)

Maps the Talent Nation PaySplit assessment KYC requirements to implementation
and evidence after the Dojah → Bytid migration (2026-12-05). Detail:
[`KYC_PROVIDER_MIGRATION.md`](KYC_PROVIDER_MIGRATION.md).

| Assessment requirement | Implementation | Evidence | Status |
|---|---|---|---|
| Real Nigerian KYC provider integration | `internal/kyc/bytid.go` against `https://api.bytid.com/v1` (official docs) | Client unit tests vs documented envelope/sandbox rules | PARTIAL — live sandbox proof pending owner's `uvk_test_…` key |
| NIN verification | `POST /v1/kyc/nin` → Bytid `POST /identity/nin`; tier 1 | `TestBytidSandboxOutcomes` (unit), `TestKYCFlowAndWebhook` (integration: suffix `00`→422, `…99`→502) | PASS (local) |
| BVN verification | `POST /v1/kyc/bvn` → Bytid `POST /identity/bvn`; tier 2 | `TestBytidBVNVerifiedAndAuthHeader`, `TestKYCFlowAndWebhook`, raw-BVN non-leakage assertion | PASS (local) |
| Liveness check | Hosted Bytid sessions `POST /v1/kyc/liveness/sessions`; result via signed webhook or polling; sandbox simulate guard | `TestBytidFaceMatchSelfieAndLiveness`, `TestKYCBytidFaceMatch`, `TestKYCFlowAndWebhook` (webhook→tier 3) | PASS (local) |
| Face matching to ID record | `…/face-match` with selfie or passed `liveness_session_id`; selfie-only does not grant liveness tier | `TestBytidFaceMatchSelfieAndLiveness`, `TestKYCBytidFaceMatch` (tier 2 vs 3) | PASS (local) |
| Free sandbox usage | Sandbox key `uvk_test_…`, deterministic outcomes by test-number suffix | `docs/KYC_PROVIDER_MIGRATION.md` §2/§8 | PASS (docs); NOT VERIFIED (no live call made) |
| No fabricated provider responses | Empty/missing key → `503 kyc_not_configured`; provider outage → `502`; inconclusive results fail closed | Config defaults, `mapOutcome`, integration `…99`→502 | PASS |
| Verification-based disbursement restrictions | Tier 0 payout limit 0; payout service enforces `kyc.Limits.CheckPayout` | Existing payout-blocking integration tests (suite PASS) | PASS |
| Tiered financial limits | Env-configured tier policy (tiers 0–3), unchanged by migration | `TestTierLimits`, `TestTierForOutcome`, full suite | PASS |
| Secure documented API | JWT-protected KYC routes; OpenAPI 3.1 + Postman; webhook HMAC with 5-min replay window and event dedupe | `TestOpenAPIMatchesRouter`, `TestVerifyBytidSignature`, webhook integration tests | PASS |
| Auditable verification records | `kyc_verifications` rows per attempt (masked identifier, provider, provider verification id, face/liveness outcomes, tier, failure reason) + notifications/audit log | Repository + migration `00003_kyc_provider_bytid.sql`; status endpoint | PASS |
| Webhook authenticity | `Bytid-Signature: t=…,v1=<HMAC-SHA256>` constant-time verify, event-id dedupe in `webhook_events`, pending-only finalize | `TestVerifyBytidSignature`, `TestKYCFlowAndWebhook` duplicate/expired cases | PASS (local) |

Overall: **PARTIAL** — implementation, security, tiers and documentation are
complete and locally verified; the only outstanding item is an authenticated
live Bytid sandbox run, which requires the owner's free sandbox key.
