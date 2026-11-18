#!/usr/bin/env bash
# kdt-down.sh — 재구현 EC2 전부 중지 (디스크·EIP 요금만 남음)
set -euo pipefail
R=ap-northeast-2
IDS=$(aws ec2 describe-instances --region "$R" \
  --filters "Name=tag:Project,Values=kdt-rebuild" "Name=instance-state-name,Values=pending,running" \
  --query "Reservations[].Instances[].InstanceId" --output text)
if [ -z "$IDS" ]; then echo "켜진 인스턴스 없음"; exit 0; fi
aws ec2 stop-instances --region "$R" --instance-ids $IDS \
  --query "StoppingInstances[].[InstanceId,CurrentState.Name]" --output text
