#!/usr/bin/env bash
# opensearch-up.sh — kdt-search에서 실행. OpenSearch + Dashboards 컨테이너 기동
# 1) 관리자 비밀번호를 처음 한 번만 무작위 생성해 /opt/kdt-opensearch/.env(root만 읽기)에 저장
# 2) docker compose up → 9200·5601 응답까지 대기 → 버전·클러스터 상태 출력
# 비밀번호는 화면에 출력하지 않는다
set -euo pipefail
DIR=/opt/kdt-opensearch
sudo install -d -m 755 "$DIR"
sudo install -m 644 /tmp/docker-compose.yml "$DIR/docker-compose.yml"
if ! sudo test -f "$DIR/.env"; then
  sudo sh -c "umask 077; printf 'OPENSEARCH_INITIAL_ADMIN_PASSWORD=Kdt_%s\n' \$(openssl rand -hex 16) > $DIR/.env"
  echo "관리자 비밀번호 생성 → $DIR/.env (root만 읽기)"
fi
cd "$DIR" && sudo docker compose up -d

ADMIN=$(sudo sed -n 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//p' "$DIR/.env")
echo "OpenSearch 준비 대기 (1~3분)..."
for _ in $(seq 1 60); do curl -skf -o /dev/null -u "admin:$ADMIN" https://localhost:9200 && break; sleep 5; done
echo "Dashboards 준비 대기..."
for _ in $(seq 1 60); do curl -sf -o /dev/null -u "admin:$ADMIN" http://localhost:5601/api/status && break; sleep 5; done

sudo docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
echo "OpenSearch 버전: $(curl -sk -u "admin:$ADMIN" https://localhost:9200 | jq -r .version.number)"
echo "클러스터 상태:   $(curl -sk -u "admin:$ADMIN" https://localhost:9200/_cluster/health | jq -r .status)"
echo "Dashboards:      $(curl -s -o /dev/null -w '%{http_code}' -u "admin:$ADMIN" http://localhost:5601/api/status)"
