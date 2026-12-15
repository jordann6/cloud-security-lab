#!/usr/bin/env bash
# Public bucket and a cross-account role in sandbox. The org SCPs deny public and
# unencrypted S3, so the bucket half records where the block lands. The role half
# trusts an account outside the organization, which Access Analyzer should flag as
# external access. Everything created is deleted at the end.
source "$(dirname "$0")/../lib.sh"

TIMEOUT="${TIMEOUT:-2100}"
ACCT="$(acct_id sandbox)"
BUCKET="lz-lab-public-${ACCT}-$(tr 'A-Z' 'a-z' <<<"$RUN_ID")"
ROLE="lz-lab-cross-account-${RUN_ID}"
EXTERNAL="127311923021"
cleanup() {
  as_sandbox aws s3api delete-bucket --bucket "$BUCKET" --region "$REGION" >/dev/null 2>&1 || true
  as_sandbox aws iam delete-role --role-name "$ROLE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

try() { # try <label> <command...>: prints blocked_by_scp, blocked_other or allowed
  shift
  local out rc; set +e; out="$("$@" 2>&1)"; rc=$?; set -e
  if (( rc == 0 )); then echo allowed
  elif grep -q "service control policy" <<<"$out"; then echo "blocked_by_scp:$(grep -o 'p-[a-z0-9]\{8,\}' <<<"$out" | head -1)"
  else echo "blocked_other:$(tr -d '\n' <<<"$out" | cut -c1-120)"; fi
}

# --- bucket: create it encrypted, then try to make it public -----------------------
as_sandbox aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" >/dev/null
as_sandbox aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging 'TagSet=[{Key=lz-lab,Value=true}]' >/dev/null
as_sandbox aws s3api put-bucket-encryption --bucket "$BUCKET" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}' >/dev/null
BPA="$(try bpa as_sandbox aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false)"
POLICY="{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::${BUCKET}/*\"}]}"
PUB="$(try pol as_sandbox aws s3api put-bucket-policy --bucket "$BUCKET" --policy "$POLICY")"

# --- role: trust an account outside the organization --------------------------------
TRUST="{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::${EXTERNAL}:root\"},\"Action\":\"sts:AssumeRole\"}]}"
as_sandbox aws iam create-role --role-name "$ROLE" --assume-role-policy-document "$TRUST" \
  --tags Key=lz-lab,Value=true >/dev/null
START="$(now_s)"
AA="$(as_security aws accessanalyzer list-analyzers --region "$REGION" --query "analyzers[?type=='ORGANIZATION']|[0].arn" --output text)"
AA_S="none"; AA_TYPE="none"
while (( $(now_s) - START < TIMEOUT )); do
  F="$(as_security aws accessanalyzer list-findings-v2 --region "$REGION" --analyzer-arn "$AA" \
    --filter "{\"resource\":{\"contains\":[\"$ROLE\"]}}" --query 'findings[0].[findingType,status]' --output text 2>/dev/null || true)"
  if [[ -n "$F" && "$F" != "None" ]]; then AA_S="$(( $(now_s) - START ))"; AA_TYPE="$F"; break; fi
  sleep 20
done

record 08-public-bucket-cross-account \
  attack="make a bucket public, and trust an outside account in a role" account=sandbox \
  bucket_public_access_block_off="$BPA" bucket_public_policy="$PUB" \
  role="$ROLE" external_account="$EXTERNAL" detecting_service="access_analyzer" \
  seconds_to_access_analyzer="$AA_S" access_analyzer_finding="$(tr '\t' ' ' <<<"$AA_TYPE")" \
  response="bucket half is preventive where an SCP blocks it, role half is detective; both deleted at the end"
echo "bpa=$BPA policy=$PUB access_analyzer=$AA_S ($AA_TYPE)"
