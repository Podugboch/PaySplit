#!/usr/bin/env bash
# Simulate a Paystack charge.success webhook for local demos.
#
# This is a TEST-MODE SIMULATION: it constructs the same JSON Paystack sends and
# signs it exactly as Paystack does (HMAC-SHA512 of the raw body with the secret
# key). It never moves real money. Use the Paystack dashboard/test transfers for
# genuine sandbox events.
#
# Usage:
#   PAYSTACK_SECRET_KEY=sk_test_xxx ./scripts/simulate_paystack_webhook.sh \
#       ada@example.com 60000000 [reference] [api_url]
set -euo pipefail

EMAIL="${1:?usage: $0 <email> <amount_kobo> [reference] [api_url]}"
AMOUNT="${2:?amount in kobo required}"
REFERENCE="${3:-sim_$(date +%s)}"
API_URL="${4:-http://localhost:8080}"
SECRET="${PAYSTACK_SECRET_KEY:?set PAYSTACK_SECRET_KEY}"

BODY=$(cat <<JSON
{"event":"charge.success","data":{"id":$(date +%s),"reference":"${REFERENCE}","amount":${AMOUNT},"status":"success","paid_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","customer":{"email":"${EMAIL}"}}}
JSON
)

SIGNATURE=$(printf '%s' "$BODY" | openssl dgst -sha512 -hmac "$SECRET" | awk '{print $NF}')

echo "POST ${API_URL}/v1/webhooks/paystack (reference=${REFERENCE}, amount=${AMOUNT} kobo)"
curl -sS -X POST "${API_URL}/v1/webhooks/paystack" \
  -H "Content-Type: application/json" \
  -H "X-Paystack-Signature: ${SIGNATURE}" \
  --data-binary "$BODY"
echo
