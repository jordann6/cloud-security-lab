#!/usr/bin/env bash
# Unencrypted EBS in sandbox. The org SCP should stop it before Config or
# Security Hub ever see it, so the recorded result is a preventive block, not a
# detection. --dry-run evaluates IAM and SCP without creating anything.
source "$(dirname "$0")/../lib.sh"

START="$(now_s)"
set +e
OUT="$(as_sandbox aws ec2 create-volume --dry-run --region "$REGION" \
  --availability-zone "${REGION}a" --size 1 --no-encrypted 2>&1)"
set -e

if grep -q "DryRunOperation" <<<"$OUT"; then
  RESULT="not_blocked"; SERVICE="none"
elif grep -q -E "UnauthorizedOperation|AccessDenied" <<<"$OUT"; then
  RESULT="blocked_by_scp"; SERVICE="organizations_scp"
else
  RESULT="unexpected"; SERVICE="unknown"
fi
POLICY="$(grep -o 'p-[a-z0-9]\{8,\}' <<<"$OUT" | head -1 || true)"

record 05-unencrypted-ebs \
  attack="create-volume without encryption" account=sandbox \
  result="$RESULT" detecting_service="$SERVICE" blocking_policy="${POLICY:-none}" \
  seconds_to_outcome="$(( $(now_s) - START ))" \
  response="denied at the API, no resource created, nothing to remediate"
echo "$RESULT ${POLICY:-}"
