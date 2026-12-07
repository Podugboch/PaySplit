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
#       ada@example.com 60000000 [reference] [api_url] [receiver_account_number]
#
# Strict attribution (current code) credits a deposit only when the event
# carries authorization.channel=dedicated_nuban AND
# authorization.receiver_bank_account_number matching the user's dedicated
# account, AND the transaction verifies with the provider. Pass the user's
# dedicated account number as the 5th argument to include that attribution;
# without it the webhook is stored and flagged, but NOT credited. Even with
# it, a purely local demo cannot credit until the provider-side transaction
# verifies (real Paystack sandbox transfer, or the fake provider in the
# Go test harness) — see docs/DEMO_VIDEO_SCRIPT.md.
set -euo pipefail

EMAIL="${1:?usage: $0 <email> <amount_kobo> [reference] [api_url] [receiver_account_number]}"
AMOUNT="${2:?amount in kobo required}"
REFERENCE="${3:-sim_$(date +%s)}"
API_URL="${4:-http://localhost:8080}"
RECEIVER_ACCOUNT="${5:-}"
SECRET="${PAYSTACK_SECRET_KEY:?set PAYSTACK_SECRET_KEY}"

AUTH_JSON=""
if [ -n "$RECEIVER_ACCOUNT" ]; then
  AUTH_JSON=",\"authorization\":{\"channel\":\"dedicated_nuban\",\"receiver_bank_account_number\":\"${RECEIVER_ACCOUNT}\"}"
fi

BODY=$(cat <<JSON
{"event":"charge.success","data":{"id":$(date +%s),"reference":"${REFERENCE}","amount":${AMOUNT},"status":"success","paid_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","customer":{"email":"${EMAIL}"}${AUTH_JSON}}}
JSON
)

SIGNATURE=$(printf '%s' "$BODY" | openssl dgst -sha512 -hmac "$SECRET" | awk '{print $NF}')

echo "POST ${API_URL}/v1/webhooks/paystack (reference=${REFERENCE}, amount=${AMOUNT} kobo)"
curl -sS -X POST "${API_URL}/v1/webhooks/paystack" \
  -H "Content-Type: application/json" \
  -H "X-Paystack-Signature: ${SIGNATURE}" \
  --data-binary "$BODY"
echo
