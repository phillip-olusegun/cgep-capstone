#!/usr/bin/env bash
# scripts/policy-gate.sh
# Usage: policy-gate.sh --workspace <path> [--policy <dir>] [--evidence <dir>]
# Requires a saved tfplan inside the workspace (from terraform plan -out=tfplan).
# Fails closed: exits non-zero if ANY policy fails.
set -euo pipefail

# The HIPAA policy suite. Every namespace listed here is enforced.
# A policy not listed here is NOT run, so add new policies to this list.
NAMESPACES=(
  hipaa.s3_cmk               # GAP-01  164.312(a)(2)(iv)
  hipaa.dynamodb_cmk         # GAP-02  164.312(a)(2)(iv)
  hipaa.s3_tls_only          # GAP-03  164.312(e)(1)
  hipaa.s3_versioning        # GAP-04  164.308(a)(7)(ii)(A)
  hipaa.lambda_in_vpc        # GAP-05  164.312(e)(1)
  hipaa.iam_least_privilege  # GAP-07  164.312(a)(1)
)

POLICY_DIR="policies"
WORKSPACE=""
EVIDENCE_DIR="evidence/policy-gate"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workspace) WORKSPACE="$2"; shift 2 ;;
    --policy)    POLICY_DIR="$2"; shift 2 ;;
    --evidence)  EVIDENCE_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

[[ -z "$WORKSPACE" ]] && { echo "Usage: $0 --workspace <path>" >&2; exit 2; }
mkdir -p "$EVIDENCE_DIR"

# Write plan.json next to tfplan (-chdir avoids doubled relative paths).
terraform -chdir="$WORKSPACE" show -json tfplan > "$WORKSPACE/plan.json"

EXIT=0
{
  echo "["
  FIRST=1
  for ns in "${NAMESPACES[@]}"; do
    [[ $FIRST -eq 1 ]] && FIRST=0 || printf ","
    # Capture JSON even when conftest exits non-zero; use that exit code for the gate.
    set +e
    OUT=$(conftest test --policy "$POLICY_DIR" --namespace "$ns" --output=json "$WORKSPACE/plan.json")
    STATUS=$?
    set -e
    [[ $STATUS -eq 0 ]] || EXIT=1
    printf '%s' "$OUT"
  done
  echo
  echo "]"
} > "$EVIDENCE_DIR/conftest-results.json"

if [[ $EXIT -eq 0 ]]; then
  echo "policy-gate: PASS (${#NAMESPACES[@]} HIPAA policies)"
else
  echo "policy-gate: FAIL"
  # Print each failure message so it appears in the CI log, not only in the JSON.
   for ns in "${NAMESPACES[@]}"; do
        conftest test --no-color --policy "$POLICY_DIR" --namespace "$ns" "$WORKSPACE/plan.json" 2>/dev/null | grep 'FAIL - ' | sed 's/.*FAIL - [^ ]* - /  - /' || true
  done
fi
exit $EXIT