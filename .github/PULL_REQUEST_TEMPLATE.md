<!--
Thanks for contributing to PaySplit. Fill in every section; write "N/A"
with a one-line reason where a section truly does not apply.
Never paste secrets, tokens, credentials, BVN/NIN, or customer data
into this template, commit messages, or test fixtures.
-->

## Summary of changes

<!-- What changed and why, in 2–4 sentences. Link design docs if relevant. -->

## Related issues

<!-- e.g. Closes #123, Refs #45. Link the originating issue. -->

## Type of change

- [ ] Bug fix (non-breaking)
- [ ] Feature (non-breaking)
- [ ] Feature / fix (breaking change — explain below)
- [ ] Refactor / chore
- [ ] Documentation / OpenAPI / Postman only
- [ ] Migration / deployment-affecting change

## Testing evidence

<!-- Exact commands run and their results. CI must mirror this. -->

- [ ] `gofmt -l .` is clean
- [ ] `go vet ./...` passes
- [ ] `go build ./...` passes
- [ ] `go test ./... -count=1` passes (embedded PostgreSQL; no provider keys)
- [ ] New/changed behaviour has tests, including negative cases
      (wrong owner, duplicate/idempotent replay, insufficient KYC tier,
      webhook replay/forgery) where relevant
- [ ] Race-sensitive packages re-run under `-race` if concurrency changed

Commands/results:

```
<paste command output summary here — redacted>
```

## Documentation updates

- [ ] `docs/openapi.yaml` updated (required for any route/shape change)
- [ ] Postman collection (`postman/`) and/or `docs/API_CURL_EXAMPLES.md` updated if flows changed
- [ ] README / relevant `docs/` runbook updated
- [ ] No documentation change needed (explain why)

## Migration impact

- [ ] No migration
- [ ] New numbered Goose migration added in `migrations/` (applied migrations untouched)
- [ ] Rollback/down behaviour considered (additive vs destructive explained)

## Backward compatibility

<!-- Will existing clients, stored data (ledger rows, fingerprints,
     idempotency keys), or older binaries break? How is rotation handled
     (e.g. HMAC _PREVIOUS_KEYS)? -->

## Security considerations

- [ ] No new secrets, tokens, or PII (BVN/NIN, bank details) logged, stored, or committed
- [ ] AuthN/AuthZ impact reviewed (owner-scoping, admin gating, token handling)
- [ ] Webhook signature/dedupe behaviour preserved or strengthened
- [ ] Production config validation impact reviewed (HTTPS, secret strength)
- [ ] No production-safety weakening (unsigned webhooks, live keys in
      sandbox mode, disabled failover/MFA guards) — or justified below

## Financial integrity checklist

- [ ] Amounts remain integer kobo; no float money paths introduced
- [ ] Ledger entries balance; no history rewritten
- [ ] Money-moving POSTs still require `Idempotency-Key` and are retry-safe
- [ ] Uncertain provider outcomes still fail closed (reserved/unknown, never fabricated success)
- [ ] No duplicate-payment or double-spend path introduced
- [ ] Salary/KYC tier gates (tier limits, owner confirmation) preserved

## Deployment considerations

<!-- Env vars added/changed (name only — never values), render.yaml or
     Docker impact, migration ordering, anything ops must do on rollout. -->
