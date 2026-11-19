#!/usr/bin/env bash
# opensearch-security.sh — kdt-search에서 실행. 인덱스 템플릿 + 수집 전용 사용자(최소 권한)
# 프로젝트 당시: Fluent Bit 3곳과 탐지 데몬이 마스터 계정(kdt-T07) 하나를 같이 씀
# 재구현: 3개 인덱스만 읽고 쓸 수 있는 kdt-pipeline 사용자를 따로 만든다
# 비밀번호는 /opt/kdt-opensearch/pipeline.pass(root만 읽기)에 저장, 화면에 출력하지 않음
set -euo pipefail
DIR=/opt/kdt-opensearch
OS=https://localhost:9200
ADMIN=$(sudo sed -n 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//p' "$DIR/.env")
api() { curl -sk -u "admin:$ADMIN" -H 'Content-Type: application/json' "$@"; }

echo "[1] 인덱스 템플릿"
# 단일 노드라 복제본 0 (안 하면 새 인덱스마다 yellow)
# nginx-access.status를 keyword로 — 당시 'status'가 text로 자동 매핑돼
#   "웹 상태코드 추이" 패널이 Terms 집계 오류로 안 그려졌음 (대시보드_수정필요_목록 2026-08-28 #1, 미해결로 종료)
api -X PUT "$OS/_index_template/kdt-nginx-access" -d '{
  "index_patterns": ["nginx-access*"], "priority": 100,
  "template": {
    "settings": {"number_of_replicas": 0},
    "mappings": {"properties": {"status": {"type": "keyword"}}}
  }}' | jq -c '{template: "kdt-nginx-access", acknowledged}'
api -X PUT "$OS/_index_template/kdt-other" -d '{
  "index_patterns": ["suricata-eve*", "security-response*"], "priority": 100,
  "template": {"settings": {"number_of_replicas": 0}}}' | jq -c '{template: "kdt-other", acknowledged}'
# 보안 감사 로그(security-auditlog-날짜)도 매일 새로 생기며 기본 복제본 1 → 단일 노드에서 yellow
# (권한 거부 403 시험이 감사 로그를 처음 만들면서 드러남)
api -X PUT "$OS/_index_template/kdt-auditlog" -d '{
  "index_patterns": ["security-auditlog-*"], "priority": 100,
  "template": {"settings": {"number_of_replicas": 0}}}' | jq -c '{template: "kdt-auditlog", acknowledged}'
api -X PUT "$OS/security-auditlog-*/_settings?expand_wildcards=all" -d '{"index":{"number_of_replicas":0}}' >/dev/null || true

echo "[2] 역할 kdt_pipeline — 3개 인덱스 읽기·쓰기만"
api -X PUT "$OS/_plugins/_security/api/roles/kdt_pipeline" -d '{
  "cluster_permissions": ["cluster_monitor", "cluster_composite_ops"],
  "index_permissions": [{
    "index_patterns": ["nginx-access*", "suricata-eve*", "security-response*"],
    "allowed_actions": ["crud", "create_index", "indices_monitor"]
  }]}' | jq -c .

echo "[3] 사용자 kdt-pipeline"
if ! sudo test -f "$DIR/pipeline.pass"; then
  sudo sh -c "umask 077; printf 'Kdt_%s\n' \$(openssl rand -hex 16) > $DIR/pipeline.pass"
fi
PASS=$(sudo cat "$DIR/pipeline.pass")
api -X PUT "$OS/_plugins/_security/api/internalusers/kdt-pipeline" \
  -d "{\"password\":\"$PASS\",\"description\":\"Fluent Bit x3 + kdt-detect\"}" | jq -c .
api -X PUT "$OS/_plugins/_security/api/rolesmapping/kdt_pipeline" -d '{"users":["kdt-pipeline"]}' | jq -c .

echo "[4] 확인"
curl -sk -u "kdt-pipeline:$PASS" "$OS/_plugins/_security/authinfo" | jq -c '{user: .user_name, roles: .roles}'
echo "허용 인덱스 쓰기(nginx-access-permtest): $(curl -sk -o /dev/null -w '%{http_code}' -u "kdt-pipeline:$PASS" -H 'Content-Type: application/json' -X POST "$OS/nginx-access-permtest/_doc" -d '{"permtest":true}')  (기대 201)"
echo "다른 인덱스 쓰기(other-index):          $(curl -sk -o /dev/null -w '%{http_code}' -u "kdt-pipeline:$PASS" -H 'Content-Type: application/json' -X POST "$OS/other-index/_doc" -d '{"permtest":true}')  (기대 403)"
echo "보안 설정 읽기(_plugins/_security):     $(curl -sk -o /dev/null -w '%{http_code}' -u "kdt-pipeline:$PASS" "$OS/_plugins/_security/api/internalusers")  (기대 403)"
api -X DELETE "$OS/nginx-access-permtest" >/dev/null
