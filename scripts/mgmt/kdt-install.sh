#!/usr/bin/env bash
# kdt-install.sh — 관리 EC2에서 실행: bash ~/kdt-detect/kdt-install.sh
# 전제: 탐지 코드가 ~/kdt-detect/에, 서비스 파일 3개가 /tmp/에 있음 (내 PC에서 scp)
# 1) 전용 가상환경(.venv) + 의존성 설치, 설치된 버전을 requirements.lock.txt로 기록
# 2) systemd 서비스 3개 등록 — 시작은 하지 않음(.env와 사전 점검 후에 시작)
set -euo pipefail
D=/home/ubuntu/kdt-detect
cd "$D"
mkdir -p logs

if ! dpkg -s python3-venv >/dev/null 2>&1; then
  sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
fi
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
# 원본 requirements.txt는 버전이 없다 → 이번에 실제로 설치된 버전을 남겨 재현 가능하게
.venv/bin/pip freeze | grep -iE '^(boto3|botocore|opensearch-py|python-dotenv|urllib3)==' > requirements.lock.txt
echo "[설치된 버전] $(.venv/bin/python --version)"
sed 's/^/  /' requirements.lock.txt

for s in kdt-detect kdt-network-detect kdt-upload-detect; do
  sudo install -m 644 "/tmp/$s.service" "/etc/systemd/system/$s.service"
done
sudo systemctl daemon-reload
echo "[서비스] 3개 등록 완료 — 아직 시작하지 않음 (.env → 사전 점검 → 시작 순서)"
