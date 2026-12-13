#!/usr/bin/env bash
# Fails if any resource tagged lz-lab=true is left in sandbox.
source "$(dirname "$0")/lib.sh"
LEFT="$(as_sandbox aws resourcegroupstaggingapi get-resources --region "$REGION" \
  --tag-filters Key=lz-lab,Values=true --query 'length(ResourceTagMappingList)' --output text)"
[[ "$LEFT" == "0" ]] && echo "verify-gone: clean" || { echo "verify-gone: $LEFT resources left"; exit 1; }
