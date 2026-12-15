#!/usr/bin/env bash
# Fails if any live resource tagged lz-lab=true is left in sandbox. The tagging
# index keeps terminated instances and deleted volumes for about an hour, so each
# hit is confirmed against the service before it counts.
source "$(dirname "$0")/lib.sh"
LEFT=0
for arn in $(as_sandbox aws resourcegroupstaggingapi get-resources --region "$REGION" \
    --tag-filters Key=lz-lab,Values=true --query 'ResourceTagMappingList[].ResourceARN' --output text); do
  id="${arn##*/}"
  case "$arn" in
    *:instance/*)
      st="$(as_sandbox aws ec2 describe-instances --region "$REGION" --instance-ids "$id" --query 'Reservations[0].Instances[0].State.Name' --output text 2>/dev/null || echo gone)"
      [[ "$st" == "terminated" || "$st" == "gone" ]] && continue ;;
    *:volume/*)
      as_sandbox aws ec2 describe-volumes --region "$REGION" --volume-ids "$id" >/dev/null 2>&1 || continue ;;
    *:security-group/*)
      as_sandbox aws ec2 describe-security-groups --region "$REGION" --group-ids "$id" >/dev/null 2>&1 || continue ;;
    arn:aws:s3:::*)
      as_sandbox aws s3api head-bucket --bucket "${arn#arn:aws:s3:::}" >/dev/null 2>&1 || continue ;;
    *:repository/*)
      as_sandbox aws ecr describe-repositories --region "$REGION" --repository-names "${arn##*repository/}" >/dev/null 2>&1 || continue ;;
    *:role/*)
      as_sandbox aws iam get-role --role-name "$id" >/dev/null 2>&1 || continue ;;
  esac
  echo "left: $arn"; LEFT=$((LEFT+1))
done
[[ "$LEFT" == "0" ]] && echo "verify-gone: clean" || { echo "verify-gone: $LEFT resources left"; exit 1; }
