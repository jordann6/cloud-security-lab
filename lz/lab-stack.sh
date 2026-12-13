#!/usr/bin/env bash
# up/down/status for the small sandbox stack the GuardDuty scenarios use: one
# t3.micro with an instance role (SSM + list buckets), IMDSv2 required, encrypted
# volume, no inbound. Everything carries lz-lab=true so verify-gone can find it.
# State lives in lz/.stack.env (gitignored).
source "$(dirname "$0")/lib.sh"
STATE="$(dirname "$0")/.stack.env"
NAME="lz-lab-victim"
TAGS="Key=Project,Value=cloud-security-lab Key=Environment,Value=sandbox Key=Owner,Value=jordan Key=ManagedBy,Value=cli Key=CostCenter,Value=cc-0003 Key=lz-lab,Value=true"
tagspec() { echo "ResourceType=$1,Tags=[$(sed 's/Key=\([^,]*\),Value=\([^ ]*\)/{Key=\1,Value=\2}/g; s/} {/},{/g' <<<"$TAGS"),{Key=Name,Value=$NAME}]"; }

up() {
  [[ -f "$STATE" ]] && { echo "stack already up ($STATE)"; return 0; }
  local trust='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
  as_sandbox aws iam create-role --role-name "$NAME" --path /lz-lab/ --assume-role-policy-document "$trust" --tags $TAGS >/dev/null
  as_sandbox aws iam attach-role-policy --role-name "$NAME" --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
  as_sandbox aws iam put-role-policy --role-name "$NAME" --policy-name list-buckets \
    --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]}'
  as_sandbox aws iam create-instance-profile --instance-profile-name "$NAME" --path /lz-lab/ --tags $TAGS >/dev/null
  as_sandbox aws iam add-role-to-instance-profile --instance-profile-name "$NAME" --role-name "$NAME"
  sleep 12  # instance profile propagation
  local vpc ami subnet sg iid
  vpc="$(as_sandbox aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
  subnet="$(as_sandbox aws ec2 describe-subnets --region "$REGION" --filters Name=vpc-id,Values="$vpc" Name=default-for-az,Values=true --query 'Subnets[0].SubnetId' --output text)"
  ami="$(as_sandbox aws ssm get-parameter --region "$REGION" --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)"
  sg="$(as_sandbox aws ec2 create-security-group --region "$REGION" --vpc-id "$vpc" --group-name "$NAME" --description "lz lab victim, no inbound" --tag-specifications "$(tagspec security-group)" --query GroupId --output text)"
  iid="$(as_sandbox aws ec2 run-instances --region "$REGION" --image-id "$ami" --instance-type t3.micro --subnet-id "$subnet" \
    --security-group-ids "$sg" --iam-instance-profile Name="$NAME" --metadata-options HttpTokens=required,HttpEndpoint=enabled \
    --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=8,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}' \
    --tag-specifications "$(tagspec instance)" "$(tagspec volume)" --query 'Instances[0].InstanceId' --output text)"
  printf 'INSTANCE=%s\nSG=%s\n' "$iid" "$sg" > "$STATE"
  as_sandbox aws ec2 wait instance-running --region "$REGION" --instance-ids "$iid"
  echo "waiting for SSM registration"
  for _ in $(seq 1 30); do
    [[ "$(as_sandbox aws ssm describe-instance-information --region "$REGION" --filters Key=InstanceIds,Values="$iid" --query 'length(InstanceInformationList)' --output text)" == "1" ]] && { echo "up: $iid"; return 0; }
    sleep 10
  done
  echo "SSM never registered" >&2; return 1
}

down() {
  [[ -f "$STATE" ]] && source "$STATE" || { INSTANCE=""; SG=""; }
  if [[ -n "${INSTANCE:-}" ]]; then
    as_sandbox aws ec2 terminate-instances --region "$REGION" --instance-ids "$INSTANCE" >/dev/null
    as_sandbox aws ec2 wait instance-terminated --region "$REGION" --instance-ids "$INSTANCE"
  fi
  [[ -n "${SG:-}" ]] && as_sandbox aws ec2 delete-security-group --region "$REGION" --group-id "$SG" || true
  as_sandbox aws iam remove-role-from-instance-profile --instance-profile-name "$NAME" --role-name "$NAME" 2>/dev/null || true
  as_sandbox aws iam delete-instance-profile --instance-profile-name "$NAME" 2>/dev/null || true
  as_sandbox aws iam delete-role-policy --role-name "$NAME" --policy-name list-buckets 2>/dev/null || true
  as_sandbox aws iam detach-role-policy --role-name "$NAME" --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore 2>/dev/null || true
  as_sandbox aws iam delete-role --role-name "$NAME" 2>/dev/null || true
  rm -f "$STATE"; echo down
}

case "${1:-}" in up) up;; down) down;; status) cat "$STATE" 2>/dev/null || echo "no stack";; *) echo "usage: $0 up|down|status"; exit 2;; esac
