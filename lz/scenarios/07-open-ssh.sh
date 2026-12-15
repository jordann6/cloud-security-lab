#!/usr/bin/env bash
# Open SSH in sandbox. Creates a security group with 22 open to the world in the
# default VPC, then measures how long Config and Security Hub take to flag it.
# The group is deleted at the end, pass or fail.
source "$(dirname "$0")/../lib.sh"

TIMEOUT="${TIMEOUT:-900}"
ACCT="$(acct_id sandbox)"
VPC="$(as_sandbox aws ec2 describe-vpcs --region "$REGION" --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)"
SG="$(as_sandbox aws ec2 create-security-group --region "$REGION" --vpc-id "$VPC" \
  --group-name "lz-lab-open-ssh-${RUN_ID}" --description "lz-lab open ssh scenario" \
  --tag-specifications 'ResourceType=security-group,Tags=[{Key=lz-lab,Value=true}]' --query GroupId --output text)"
cleanup() { as_sandbox aws ec2 delete-security-group --region "$REGION" --group-id "$SG" >/dev/null 2>&1 || true; }
trap cleanup EXIT

as_sandbox aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG" \
  --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
START="$(now_s)"

CONFIG_S="none"; CONFIG_RULE="none"; SH_S="none"; SH_CONTROL="none"
while (( $(now_s) - START < TIMEOUT )); do
  if [[ "$CONFIG_S" == "none" ]]; then
    R="$(as_sandbox aws configservice get-compliance-details-by-resource --region "$REGION" \
      --resource-type AWS::EC2::SecurityGroup --resource-id "$SG" --compliance-types NON_COMPLIANT \
      --query 'EvaluationResults[0].EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName' --output text 2>/dev/null || true)"
    if [[ -n "$R" && "$R" != "None" ]]; then CONFIG_S="$(( $(now_s) - START ))"; CONFIG_RULE="$R"; fi
  fi
  if [[ "$SH_S" == "none" ]]; then
    F="$(as_security aws securityhub get-findings --region "$REGION" --max-items 1 \
      --filters "{\"ResourceId\":[{\"Value\":\"arn:aws:ec2:${REGION}:${ACCT}:security-group/$SG\",\"Comparison\":\"EQUALS\"}],\"ComplianceStatus\":[{\"Value\":\"FAILED\",\"Comparison\":\"EQUALS\"}]}" \
      --query 'Findings[0].Compliance.SecurityControlId' --output text 2>/dev/null || true)"
    if [[ -n "$F" && "$F" != "None" ]]; then SH_S="$(( $(now_s) - START ))"; SH_CONTROL="$F"; fi
  fi
  [[ "$CONFIG_S" != "none" && "$SH_S" != "none" ]] && break
  sleep 20
done

record 07-open-ssh \
  attack="security group with tcp 22 open to 0.0.0.0/0" account=sandbox security_group="$SG" \
  detecting_service="config+securityhub" config_rule="$CONFIG_RULE" seconds_to_config="$CONFIG_S" \
  securityhub_control="$SH_CONTROL" seconds_to_securityhub="$SH_S" \
  response="detective only, nothing blocks it; the group is deleted when the scenario ends"
echo "config=$CONFIG_S ($CONFIG_RULE) securityhub=$SH_S ($SH_CONTROL)"
