#!/usr/bin/env bash
# Crypto-mining DNS from a sandbox instance. A DNS lookup of a mining-pool name is
# harmless, but GuardDuty's DNS analysis treats it as the first step of mining.
# Records time to GuardDuty, time to Security Hub, and whether the forensics
# runbook acted (sandbox has no target role, so it should only report).
source "$(dirname "$0")/../lib.sh"
source "$(dirname "$0")/../.stack.env"
FINDING_TYPE="${FINDING_TYPE:-CryptoCurrency:EC2/BitcoinTool.B!DNS}"
DOMAINS="${DOMAINS:-pool.minergate.com xmr.pool.minergate.com}"
TIMEOUT="${TIMEOUT:-2400}"

START="$(now_s)"
CMD="for i in 1 2 3 4 5 6; do for d in $DOMAINS; do getent hosts \$d >/dev/null 2>&1; done; sleep 5; done; echo done"
CID="$(as_sandbox aws ssm send-command --region "$REGION" --instance-ids "$INSTANCE" --document-name AWS-RunShellScript \
  --parameters "commands=[\"$CMD\"]" --query 'Command.CommandId' --output text)"
ATTACK_END="$(now_s)"
echo "lookups sent ($CID); waiting up to ${TIMEOUT}s for GuardDuty"

read -r GID GTYPE GSEV GCREATED <<<"$(gd_wait "$INSTANCE" "$FINDING_TYPE" "$TIMEOUT")"
if [[ "$GID" == "none" ]]; then
  T_GD="none"; SH="n/a"; RB="n/a"
else
  T_GD="$(( $(now_s) - START ))"
  SH="$(sh_wait "$INSTANCE" 600)"
  RB="$(runbook_outcome "$GID")"
fi
record 06-crypto-dns \
  attack="DNS lookups of mining pool domains" account=sandbox instance="$INSTANCE" \
  expected_finding="$FINDING_TYPE" finding_id="$GID" finding_type="${GTYPE:-}" severity="${GSEV:-}" \
  detecting_service=guardduty seconds_to_guardduty="$T_GD" securityhub="$SH" forensics_runbook="$RB" \
  response="GuardDuty finding to security-findings; runbook reports, sandbox has no target role"
