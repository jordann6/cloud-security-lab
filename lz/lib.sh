#!/usr/bin/env bash
# Shared helpers for LZ mode. Attacks run in the sandbox account only. Detections
# are read from the security account (the delegated admin). Credentials are parsed
# with read -r and never printed.
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
ORG_ROLE="OrganizationAccountAccessRole"
RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
EVIDENCE_DIR="${EVIDENCE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/evidence/${RUN_ID}}"
mkdir -p "$EVIDENCE_DIR"

acct_id() { aws organizations list-accounts --query "Accounts[?Name=='$1'].Id" --output text; }

# as_account <name> <command...>: run a command with that account's temporary credentials.
as_account() {
  local name="$1"; shift
  local id; id="$(acct_id "$name")"
  local ak sk st
  read -r ak sk st <<<"$(aws sts assume-role --role-arn "arn:aws:iam::${id}:role/${ORG_ROLE}" \
    --role-session-name "lz-lab-${RUN_ID}" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)"
  AWS_ACCESS_KEY_ID="$ak" AWS_SECRET_ACCESS_KEY="$sk" AWS_SESSION_TOKEN="$st" "$@"
}
as_sandbox() { as_account sandbox "$@"; }
as_security() { as_account security "$@"; }

now_s() { date -u +%s; }

# record <scenario> <key=value>...: write one evidence JSON file for the scenario.
record() {
  local scenario="$1"; shift
  python3 - "$EVIDENCE_DIR/${scenario}.json" "$scenario" "$@" <<'PY'
import json, sys
path, scenario, *pairs = sys.argv[1:]
doc = {"scenario": scenario}
for p in pairs:
    k, _, v = p.partition("=")
    doc[k] = v
json.dump(doc, open(path, "w"), indent=2, sort_keys=True)
print(path)
PY
}

# --- detection polling (security account) ---------------------------------------
detector_id() { as_security aws guardduty list-detectors --region "$REGION" --query 'DetectorIds[0]' --output text; }

# gd_wait <instance-id> <finding-type-prefix> <timeout-s>: poll GuardDuty in the
# security account for a finding on that instance. Prints "<finding-id> <type> <sev> <updated>"
# or "none" after the timeout.
gd_wait() {
  local iid="$1" ftype="$2" timeout="$3" det start; det="$(detector_id)"; start="$(now_s)"
  local crit; crit="$(python3 -c 'import json,sys;print(json.dumps({"Criterion":{"resource.instanceDetails.instanceId":{"Eq":[sys.argv[1]]},"type":{"Eq":[sys.argv[2]]}}}))' "$iid" "$ftype")"
  while (( $(now_s) - start < timeout )); do
    local ids; ids="$(as_security aws guardduty list-findings --region "$REGION" --detector-id "$det" \
      --finding-criteria "$crit" --query 'FindingIds[0]' --output text 2>/dev/null || true)"
    if [[ -n "$ids" && "$ids" != "None" ]]; then
      as_security aws guardduty get-findings --region "$REGION" --detector-id "$det" --finding-ids "$ids" \
        --query 'Findings[0].[Id,Type,Severity,CreatedAt]' --output text
      return 0
    fi
    sleep 30
  done
  echo none
}

# sh_wait <instance-id> <timeout-s>: has Security Hub (security account) ingested a
# finding for that instance? Prints the first finding's CreatedAt or "none"/"not_enrolled".
sh_wait() {
  local iid="$1" timeout="$2" start; start="$(now_s)"
  if ! as_sandbox aws securityhub describe-hub --region "$REGION" >/dev/null 2>&1; then echo not_enrolled; return 0; fi
  # ResourceId accepts EQUALS and PREFIX only, so match the instance ARN exactly.
  local arn; arn="arn:aws:ec2:${REGION}:$(acct_id sandbox):instance/${iid}"
  local filt; filt="$(python3 -c 'import json,sys;print(json.dumps({"ResourceId":[{"Value":sys.argv[1],"Comparison":"EQUALS"}],"ProductName":[{"Value":"GuardDuty","Comparison":"EQUALS"}]}))' "$arn")"
  while (( $(now_s) - start < timeout )); do
    local c; c="$(as_security aws securityhub get-findings --region "$REGION" --filters "$filt" \
      --max-items 1 --query 'Findings[0].CreatedAt' --output text 2>&1 || true)"
    [[ -n "$c" && "$c" != "None" ]] && { echo "$c"; return 0; }
    sleep 30
  done
  echo none
}

# runbook_outcome <finding-id>: did the forensics runbook start for this finding?
# Executions are named <finding-id>-<suffix>. Sandbox has no forensics target role,
# so the expected result is a SUCCEEDED run that reports and does not act.
runbook_outcome() {
  local fid="$1" arn
  arn="$(as_account forensics aws stepfunctions list-state-machines --region "$REGION" --query 'stateMachines[0].stateMachineArn' --output text)"
  as_account forensics aws stepfunctions list-executions --region "$REGION" --state-machine-arn "$arn" --max-results 5 \
    --query "executions[?starts_with(name, '$fid')].status | [0]" --output text 2>/dev/null | sed 's/None/no_execution/'
}
