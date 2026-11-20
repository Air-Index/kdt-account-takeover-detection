#!/usr/bin/env bash
# kdt-make-env.sh — 관리 EC2에서 실행. 표준입력으로 OpenSearch 비밀번호를 받아 ~/kdt-detect/.env 생성
# 내 PC에서:
#   ssh kdt-search 'sudo cat /opt/kdt-opensearch/pipeline.pass' | ssh kdt-mgmt "bash ~/kdt-detect/kdt-make-env.sh <web_nacl_id>"
# 비밀번호는 화면·명령 기록에 남지 않는다. 결과는 비밀번호를 가린 요약만 출력
set -euo pipefail
NACL_ID=${1:?web NACL ID를 인자로 (terraform output -raw web_nacl_id)}
case "$NACL_ID" in acl-*) ;; *) echo "NACL ID 형식이 아님: $NACL_ID"; exit 1 ;; esac
read -r OS_PASS
[ -n "$OS_PASS" ] || { echo "비밀번호가 비어 있음 — 파이프 앞부분 확인"; exit 1; }

ENV=/home/ubuntu/kdt-detect/.env
umask 077
cat > "$ENV" <<EOF
# 2026.11 개인 재구현 — kdt-make-env.sh가 생성 (원본 .env.example과 같은 키)
OS_HOST=10.27.40.41
OS_PORT=9200
OS_USER=kdt-pipeline
OS_PASS=$OS_PASS
NACL_ID=$NACL_ID
WEB_NACL_ID=
REGION=ap-northeast-2
POLL_SEC=10
# 관리 EC2만 예외. 집 IP는 넣지 않는다 — R6에서 집 IP가 공격자 역할이라 실제 차단되어야 함
WHITELIST_IPS=10.27.30.62
EOF
echo "[.env] $(stat -c '%a %U' "$ENV") $ENV"
sed -E 's/^(OS_PASS=).*/\1********/' "$ENV" | grep -v '^#'
