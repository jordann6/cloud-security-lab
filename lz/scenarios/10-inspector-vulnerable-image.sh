#!/usr/bin/env bash
# Vulnerable container image in a sandbox ECR repo. An old Amazon Linux 2 image is
# copied in with crane (no Docker daemon needed). Inspector enhanced scanning is
# turned on for ECR in sandbox from the security account, the delegated admin, if
# it is not already on. The script measures time from push to the first Inspector
# finding and to the same finding in Security Hub. The repo is force-deleted at the end.
source "$(dirname "$0")/../lib.sh"

TIMEOUT="${TIMEOUT:-1200}"
IMAGE="${IMAGE:-public.ecr.aws/amazonlinux/amazonlinux:2.0.20210126.0}"
ACCT="$(acct_id sandbox)"
REPO="lz-lab-vuln-$(tr 'A-Z' 'a-z' <<<"$RUN_ID")"
REGISTRY="${ACCT}.dkr.ecr.${REGION}.amazonaws.com"
cleanup() {
  as_sandbox aws ecr delete-repository --repository-name "$REPO" --force --region "$REGION" >/dev/null 2>&1 || true
}
trap cleanup EXIT

ECR_STATE="$(as_sandbox aws inspector2 batch-get-account-status --region "$REGION" --query 'accounts[0].resourceState.ecr.status' --output text)"
ECR_WAS="$ECR_STATE"
if [[ "$ECR_STATE" != "ENABLED" ]]; then
  as_security aws inspector2 enable --region "$REGION" --account-ids "$ACCT" --resource-types ECR >/dev/null
  for _ in $(seq 1 20); do
    ECR_STATE="$(as_sandbox aws inspector2 batch-get-account-status --region "$REGION" --query 'accounts[0].resourceState.ecr.status' --output text)"
    [[ "$ECR_STATE" == "ENABLED" ]] && break; sleep 15
  done
fi

as_sandbox aws ecr create-repository --repository-name "$REPO" --region "$REGION" \
  --image-tag-mutability IMMUTABLE --encryption-configuration encryptionType=KMS \
  --tags Key=lz-lab,Value=true >/dev/null

# Registry login and copy. The token is parsed with read -r and never printed.
read -r PW <<<"$(as_sandbox aws ecr get-login-password --region "$REGION")"
printf '%s' "$PW" | crane auth login "$REGISTRY" -u AWS --password-stdin >/dev/null 2>&1
unset PW
START="$(now_s)"
crane copy --platform linux/amd64 "$IMAGE" "${REGISTRY}/${REPO}:old" >/dev/null 2>&1
PUSHED="$(( $(now_s) - START ))"

INSP_S="none"; INSP_COUNT="0"; INSP_SEV="none"; SH_S="none"
ARN_PREFIX="arn:aws:ecr:${REGION}:${ACCT}:repository/${REPO}"
while (( $(now_s) - START < TIMEOUT )); do
  if [[ "$INSP_S" == "none" ]]; then
    OUT="$(as_security aws inspector2 list-findings --region "$REGION" --max-results 100 \
      --filter-criteria "{\"ecrImageRepositoryName\":[{\"comparison\":\"EQUALS\",\"value\":\"$REPO\"}]}" \
      --query '[length(findings), findings[0].severity]' --output text 2>/dev/null || true)"
    read -r INSP_COUNT INSP_SEV <<<"$OUT"
    [[ "${INSP_COUNT:-0}" != "0" && "$INSP_COUNT" != "None" ]] && INSP_S="$(( $(now_s) - START ))"
  fi
  if [[ "$INSP_S" != "none" && "$SH_S" == "none" ]]; then
    C="$(as_security aws securityhub get-findings --region "$REGION" --max-items 1 \
      --filters "{\"ResourceId\":[{\"Value\":\"$ARN_PREFIX\",\"Comparison\":\"PREFIX\"}],\"ProductName\":[{\"Value\":\"Inspector\",\"Comparison\":\"EQUALS\"}]}" \
      --query 'Findings[0].CreatedAt' --output text 2>/dev/null || true)"
    [[ -n "$C" && "$C" != "None" ]] && SH_S="$(( $(now_s) - START ))"
  fi
  [[ "$INSP_S" != "none" && "$SH_S" != "none" ]] && break
  sleep 20
done

record 10-inspector-vulnerable-image \
  attack="old Amazon Linux 2 image pushed to a sandbox ECR repo" account=sandbox repo="$REPO" image="$IMAGE" \
  inspector_ecr_before="$ECR_WAS" seconds_to_push="$PUSHED" detecting_service=inspector \
  seconds_to_inspector_finding="$INSP_S" findings_at_first_poll="$INSP_COUNT" top_severity="$INSP_SEV" \
  seconds_to_securityhub="$SH_S" \
  response="detective only; the repo and image are deleted at the end"
echo "pushed=${PUSHED}s inspector=$INSP_S (n=$INSP_COUNT sev=$INSP_SEV) securityhub=$SH_S"
