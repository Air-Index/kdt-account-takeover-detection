#!/usr/bin/env bash
# kdt-up.sh — 재구현 EC2 켜기 + 관리 EC2의 새 공인 IP를 ~/.ssh/config에 반영
# 순서: Suricata 먼저(NAT 관문) → 나머지 3대. 관리 EC2는 EIP가 없어 켤 때마다 공인 IP가 바뀐다.
set -euo pipefail
R=ap-northeast-2

ids() {
  aws ec2 describe-instances --region "$R" \
    --filters "Name=tag:Project,Values=kdt-rebuild" "Name=tag:Name,Values=$1" \
              "Name=instance-state-name,Values=stopped,stopping,pending,running" \
    --query "Reservations[].Instances[].InstanceId" --output text
}

SUR=$(ids kdt-suricata)
OTHERS=$(ids kdt-web,kdt-mgmt,kdt-search)

echo "[1/3] Suricata 시작: $SUR"
aws ec2 wait instance-stopped --region "$R" --instance-ids $SUR 2>/dev/null || true
aws ec2 start-instances --region "$R" --instance-ids $SUR >/dev/null
aws ec2 wait instance-running --region "$R" --instance-ids $SUR

echo "[2/3] 나머지 시작: $OTHERS"
aws ec2 start-instances --region "$R" --instance-ids $OTHERS >/dev/null
aws ec2 wait instance-running --region "$R" --instance-ids $OTHERS

MGMT_IP=$(aws ec2 describe-instances --region "$R" \
  --filters "Name=tag:Project,Values=kdt-rebuild" "Name=tag:Name,Values=kdt-mgmt" "Name=instance-state-name,Values=running" \
  --query "Reservations[0].Instances[0].PublicIpAddress" --output text)

echo "[3/3] ~/.ssh/config의 kdt-mgmt HostName → $MGMT_IP"
cp ~/.ssh/config ~/.ssh/config.bak-kdt-up
awk -v ip="$MGMT_IP" '
  /^Host[[:space:]]/ { inblk = ($2 == "kdt-mgmt") }
  inblk && /^[[:space:]]*HostName[[:space:]]/ { sub(/HostName[[:space:]].*/, "HostName " ip) }
  { print }
' ~/.ssh/config.bak-kdt-up > ~/.ssh/config

echo "완료. 부팅에 1분 정도 더 걸릴 수 있음 → ssh kdt-mgmt 로 확인"
