#!/usr/bin/env bash
# export-evidence.sh — 철거(terraform destroy) 전에 서버 데이터를 가린 사본으로 저장소에 남긴다
# 내 PC Git Bash, 저장소 안에서:  ./scripts/r7/export-evidence.sh      (EC2 4대가 켜져 있어야 함)
# 결과: evidence/export/
#   response.log, forensics.log                 관리 EC2 대응 기록 전체
#   security-response.ndjson                    대응 기록 인덱스(security-response*, 옮긴 기록 포함)
#   suricata-local-alerts.ndjson                커스텀 룰(SID 1000000~1999999) alert 전체
#   indices.txt                                 인덱스별 문서 수
#   web-nacl-final.json                         Web NACL 마지막 상태
#   SHA256SUMS
# 집 IP·EIP·관리 EC2 IP·NACL ID·계정 ID는 저장 전에 이름으로 바꾼다. 마지막에 scan-public.sh로 다시 확인
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
OUT=evidence/export
mkdir -p "$OUT"

HOME_IP=$(curl -s --max-time 5 https://checkip.amazonaws.com | tr -d '\r\n')
EIP=$(terraform -chdir=infra output -raw suricata_eip)
MGMT=$(terraform -chdir=infra output -raw mgmt_public_ip)
NACL=$(terraform -chdir=infra output -raw web_nacl_id)
ACC=$(aws sts get-caller-identity --query Account --output text)
esc() { printf '%s' "$1" | sed 's/[.]/\\./g'; }
mask() {
  sed -E "s/$(esc "$HOME_IP")/HOME_IP/g; s/$(esc "$EIP")/SURICATA_EIP/g; s/$(esc "$MGMT")/MGMT_PUBLIC_IP/g; s/$NACL/acl-MASKED/g; s/$ACC/ACCOUNT_ID/g"
}

echo "[1/4] 관리 EC2 로그"
ssh kdt-mgmt 'cat ~/kdt-detect/logs/response.log' | mask > "$OUT/response.log"
ssh kdt-mgmt 'cat ~/kdt-detect/logs/forensics.log 2>/dev/null || true' | mask > "$OUT/forensics.log"

echo "[2/4] OpenSearch"
ssh kdt-search 'bash -s' > "$OUT/.os.tmp" <<'EOS'
set -euo pipefail
A=$(sudo sed -n 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//p' /opt/kdt-opensearch/.env)
q() { curl -sk -u "admin:$A" -H 'Content-Type: application/json' "$@"; }
echo "### security-response"
q "https://localhost:9200/security-response*/_search" \
  -d '{"size":10000,"sort":[{"@timestamp":"asc"}]}' | jq -c '.hits.hits[] | {_index} + ._source'
echo "### suricata-local-alerts"
q "https://localhost:9200/suricata-eve/_search" -d '{"size":10000,"sort":[{"@timestamp":"asc"}],
  "query":{"bool":{"filter":[{"term":{"event_type.keyword":"alert"}},
  {"range":{"alert.signature_id":{"gte":1000000,"lte":1999999}}}]}}}' | jq -c '.hits.hits[]._source'
echo "### indices"
q "https://localhost:9200/_cat/indices/nginx-access,suricata-eve,security-response*?v&h=index,docs.count,store.size&s=index"
EOS
mask < "$OUT/.os.tmp" | awk -v d="$OUT" '
  /^### security-response$/ {f = d "/security-response.ndjson"; next}
  /^### suricata-local-alerts$/ {f = d "/suricata-local-alerts.ndjson"; next}
  /^### indices$/ {f = d "/indices.txt"; next}
  {print > f}'
rm -f "$OUT/.os.tmp"

echo "[3/4] Web NACL 마지막 상태"
aws ec2 describe-network-acls --network-acl-ids "$NACL" \
  --query 'NetworkAcls[0].{Entries: Entries, Associations: length(Associations)}' --output json | mask > "$OUT/web-nacl-final.json"

echo "[4/4] 해시"
(cd "$OUT" && sha256sum response.log forensics.log security-response.ndjson suricata-local-alerts.ndjson indices.txt web-nacl-final.json > SHA256SUMS)
wc -l "$OUT"/*.log "$OUT"/*.ndjson | sed 's/^/  /'
echo "남은 원본 값 확인:"
grep -rlF -e "$HOME_IP" -e "$EIP" -e "$MGMT" -e "$NACL" -e "$ACC" "$OUT" && { echo "가리지 못한 값 있음"; exit 1; } || echo "  없음"
