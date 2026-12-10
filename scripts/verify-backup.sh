#!/usr/bin/env bash
# Strict signed-backup verification (Security 2.0 Phase 20).
#
# Usage: verify-backup.sh --artifact F --manifest F.manifest.json \
#          --pubkey trusted.pem [--index backup-index.log] \
#          [--expected-env ID] [--allow-rollback] [--min-db-major N]
# Exit 0 only if ALL checks pass: manifest parses with no duplicate keys,
# canonical bytes match canonical_sha256, Ed25519 signature verifies under
# the named trusted key, artifact sha256+size match the manifest, env and
# DB-major constraints hold, and (when --index is given) the manifest
# sequence equals the index head sequence — a correctly signed OLD backup
# is rejected as a rollback unless --allow-rollback is explicit.
set -euo pipefail

ARTIFACT=""; MANIFEST=""; PUBKEY=""; INDEX=""; EXPECTED_ENV=""; ALLOW_ROLLBACK=0; MIN_DB_MAJOR=0
while [ $# -gt 0 ]; do
  case "$1" in
    --artifact) ARTIFACT="$2"; shift 2;;
    --manifest) MANIFEST="$2"; shift 2;;
    --pubkey) PUBKEY="$2"; shift 2;;
    --index) INDEX="$2"; shift 2;;
    --expected-env) EXPECTED_ENV="$2"; shift 2;;
    --allow-rollback) ALLOW_ROLLBACK=1; shift;;
    --min-db-major) MIN_DB_MAJOR="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ -n "$ARTIFACT" ] && [ -f "$ARTIFACT" ] || { echo "artifact missing" >&2; exit 1; }
[ -n "$MANIFEST" ] && [ -f "$MANIFEST" ] || { echo "manifest missing" >&2; exit 1; }
[ -n "$PUBKEY" ] && [ -f "$PUBKEY" ] || { echo "trusted pubkey missing" >&2; exit 1; }
for t in openssl python3; do command -v "$t" >/dev/null || { echo "$t not found" >&2; exit 1; }; done

TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT

# 1) Parse manifest rejecting duplicate keys; recompute canonical bytes.
python3 - "$MANIFEST" "$TMPD/canon" <<'PY' || { echo "manifest parse/canonicalization FAILED" >&2; exit 1; }
import hashlib, json, sys
def no_dups(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate manifest field: {k}")
        obj[k] = v
    return obj
raw = open(sys.argv[1]).read()
m = json.loads(raw, object_pairs_hook=no_dups)
required = ["version","backup_id","created_at","env_id","db_version","migration_version",
            "artifact_sha256","artifact_size","encryption","signing_key_id","sequence",
            "canonical_sha256","signature"]
for f in required:
    if f not in m:
        raise ValueError(f"missing manifest field: {f}")
# Final acceptance §E: unknown top-level fields are rejected outright
# (aligns with the Go verifier in internal/recovery/backupverify.go —
# an extra field must never pass one verifier and fail the other).
allowed = set(required) | {"audit_checkpoint"}
for f in m:
    if f not in allowed:
        raise ValueError(f"unknown manifest field: {f}")
if m["version"] != 1:
    raise ValueError(f"unsupported manifest version: {m['version']}")
body = {k: v for k, v in m.items() if k not in ("canonical_sha256", "signature")}
canon = ("paysplit-backup-manifest/v1\n" + json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n").encode()
if hashlib.sha256(canon).hexdigest() != m["canonical_sha256"]:
    raise ValueError("canonical hash mismatch (manifest modified)")
open(sys.argv[2], "wb").write(canon)
PY

# 2) Signature verification under the trusted key.
python3 - "$MANIFEST" "$TMPD/sig.bin" <<'PY' || exit 1
import base64, json, sys
m = json.load(open(sys.argv[1]))
open(sys.argv[2], "wb").write(base64.b64decode(m["signature"]))
PY
if ! openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin -in "$TMPD/canon" -sigfile "$TMPD/sig.bin" >/dev/null 2>&1; then
  echo "SIGNATURE VERIFICATION FAILED" >&2; exit 1
fi

# 3) Artifact digest + size binding.
EXPECTED_SHA=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['artifact_sha256'])" "$MANIFEST")
EXPECTED_SIZE=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['artifact_size'])" "$MANIFEST")
ACTUAL_SHA=$(sha256sum "$ARTIFACT" | cut -d' ' -f1)
ACTUAL_SIZE=$(stat -c%s "$ARTIFACT")
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || { echo "artifact digest MISMATCH" >&2; exit 1; }
[ "$ACTUAL_SIZE" = "$EXPECTED_SIZE" ] || { echo "artifact size MISMATCH" >&2; exit 1; }

# 4) Environment + DB compatibility.
if [ -n "$EXPECTED_ENV" ]; then
  M_ENV=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['env_id'])" "$MANIFEST")
  [ "$M_ENV" = "$EXPECTED_ENV" ] || { echo "environment mismatch: manifest=$M_ENV expected=$EXPECTED_ENV" >&2; exit 1; }
fi
if [ "$MIN_DB_MAJOR" -gt 0 ]; then
  M_MAJOR=$(python3 -c "import json,re,sys; v=json.load(open(sys.argv[1]))['db_version']; print(re.match(r'(\d+)', v).group(1) if re.match(r'(\d+)', v) else 0)" "$MANIFEST")
  [ "$M_MAJOR" -ge "$MIN_DB_MAJOR" ] || { echo "db major $M_MAJOR below minimum $MIN_DB_MAJOR" >&2; exit 1; }
fi

# 5) Freshness: sequence must equal the trusted index head unless rollback
#    was explicitly acknowledged by the operator.
if [ -n "$INDEX" ]; then
  [ -f "$INDEX" ] || { echo "backup index missing" >&2; exit 1; }
  HEAD_SEQ=$(tail -n 1 "$INDEX" | awk '{print $1}')
  M_SEQ=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['sequence'])" "$MANIFEST")
  if [ "$M_SEQ" != "$HEAD_SEQ" ] && [ "$ALLOW_ROLLBACK" -ne 1 ]; then
    echo "ROLLBACK detected: manifest sequence $M_SEQ != index head $HEAD_SEQ (pass --allow-rollback only by explicit operator decision)" >&2
    exit 1
  fi
fi

echo "backup verification OK"
