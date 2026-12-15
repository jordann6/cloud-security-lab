#!/usr/bin/env bash
# Fake PII in a sandbox bucket. Every value is fabricated (SSA sample SSN, the
# standard Visa test card). A one-time Macie classification job is created from
# the security account, the delegated admin, and the script measures how long it
# takes to produce a sensitive data finding and for Security Hub to carry it.
# The object and bucket are deleted at the end.
source "$(dirname "$0")/../lib.sh"

TIMEOUT="${TIMEOUT:-1500}"
ACCT="$(acct_id sandbox)"
BUCKET="lz-lab-pii-${ACCT}-$(tr 'A-Z' 'a-z' <<<"$RUN_ID")"
cleanup() {
  as_sandbox aws s3 rm "s3://${BUCKET}/customers.csv" --region "$REGION" >/dev/null 2>&1 || true
  as_sandbox aws s3api delete-bucket --bucket "$BUCKET" --region "$REGION" >/dev/null 2>&1 || true
}
trap cleanup EXIT

as_sandbox aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" >/dev/null
as_sandbox aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging 'TagSet=[{Key=lz-lab,Value=true}]' >/dev/null
as_sandbox aws s3api put-bucket-encryption --bucket "$BUCKET" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}' >/dev/null
TMP="$(mktemp)"
cat >"$TMP" <<'CSV'
name,social security number,credit card number,email
Jane Example,219-09-9999,4111 1111 1111 1111,jane.example@example.com
John Sample,078-05-1120,5500 0000 0000 0004,john.sample@example.com
CSV
as_sandbox aws s3api put-object --bucket "$BUCKET" --key customers.csv --body "$TMP" \
  --server-side-encryption AES256 --region "$REGION" >/dev/null
rm -f "$TMP"

START="$(now_s)"
JOB="none"
for _ in 1 2 3 4 5 6 7 8; do
  JOB="$(as_security aws macie2 create-classification-job --region "$REGION" --job-type ONE_TIME \
    --name "lz-lab-pii-${RUN_ID}" --client-token "$(python3 -c 'import uuid;print(uuid.uuid4())')" \
    --s3-job-definition "{\"bucketDefinitions\":[{\"accountId\":\"${ACCT}\",\"buckets\":[\"${BUCKET}\"]}]}" \
    --query jobId --output text 2>/dev/null || true)"
  [[ -n "$JOB" && "$JOB" != "None" ]] && break
  JOB="none"; sleep 30
done

JOB_DONE="none"; MACIE_S="none"; MACIE_TYPE="none"; SH_S="none"
while [[ "$JOB" != "none" ]] && (( $(now_s) - START < TIMEOUT )); do
  if [[ "$JOB_DONE" == "none" ]]; then
    ST="$(as_security aws macie2 describe-classification-job --region "$REGION" --job-id "$JOB" --query jobStatus --output text 2>/dev/null || true)"
    [[ "$ST" == "COMPLETE" ]] && JOB_DONE="$(( $(now_s) - START ))"
  fi
  if [[ "$MACIE_S" == "none" ]]; then
    FID="$(as_security aws macie2 list-findings --region "$REGION" \
      --finding-criteria "{\"criterion\":{\"resourcesAffected.s3Bucket.name\":{\"eq\":[\"$BUCKET\"]}}}" \
      --query 'findingIds[0]' --output text 2>/dev/null || true)"
    if [[ -n "$FID" && "$FID" != "None" ]]; then
      MACIE_S="$(( $(now_s) - START ))"
      MACIE_TYPE="$(as_security aws macie2 get-findings --region "$REGION" --finding-ids "$FID" --query 'findings[0].type' --output text 2>/dev/null || echo unknown)"
    fi
  fi
  if [[ "$SH_S" == "none" && "$MACIE_S" != "none" ]]; then
    C="$(as_security aws securityhub get-findings --region "$REGION" --max-items 1 \
      --filters "{\"ResourceId\":[{\"Value\":\"arn:aws:s3:::${BUCKET}\",\"Comparison\":\"EQUALS\"}],\"ProductName\":[{\"Value\":\"Macie\",\"Comparison\":\"EQUALS\"}]}" \
      --query 'Findings[0].CreatedAt' --output text 2>/dev/null || true)"
    [[ -n "$C" && "$C" != "None" ]] && SH_S="$(( $(now_s) - START ))"
  fi
  [[ "$JOB_DONE" != "none" && "$MACIE_S" != "none" && "$SH_S" != "none" ]] && break
  sleep 30
done

record 09-macie-fake-pii \
  attack="fabricated SSNs and card numbers in an S3 object" account=sandbox bucket="$BUCKET" \
  detecting_service=macie job_id="$JOB" seconds_to_job_complete="$JOB_DONE" \
  seconds_to_macie_finding="$MACIE_S" macie_finding_type="$MACIE_TYPE" seconds_to_securityhub="$SH_S" \
  response="detective only; the object and bucket are deleted at the end, the completed job record stays"
echo "job=$JOB complete=$JOB_DONE finding=$MACIE_S ($MACIE_TYPE) securityhub=$SH_S"
