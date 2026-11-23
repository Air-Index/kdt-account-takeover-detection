#!/usr/bin/env bash
# kdt-os-import-dashboard — kdt-search에서 실행: sudo kdt-os-import-dashboard /tmp/kdt-dashboard.ndjson
# 원본 대시보드 ndjson에는 인덱스 패턴 객체가 빠져 있고 ID로만 참조한다
# → 같은 ID로 인덱스 패턴 3개를 먼저 만들고 가져오면 화면에서 다시 연결할 필요가 없다
# 공유 테넌트(Global)에 넣는다 — 로그인 후 테넌트 선택 화면에서 Global을 고를 것
set -euo pipefail
FILE=${1:?ndjson 경로}
[ -f "$FILE" ] || { echo "파일 없음: $FILE — 내 PC에서 scp로 다시 보내세요 (/tmp는 재부팅 때 비워짐)"; exit 1; }
A=$(sed -n 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//p' /opt/kdt-opensearch/.env)
OSD=http://localhost:5601
osd() { curl -s -u "admin:$A" -H 'osd-xsrf: true' -H 'securitytenant: global' "$@"; }

pattern() {  # $1=원본 ID  $2=인덱스 이름
  osd -X POST "$OSD/api/saved_objects/index-pattern/$1?overwrite=true" -H 'Content-Type: application/json' \
    -d "{\"attributes\":{\"title\":\"$2\",\"timeFieldName\":\"@timestamp\"}}" |
  jq -r --arg t "$2" '"인덱스 패턴 \($t) → \(.id // ("실패: " + (.message // "?")))"'
}
pattern 6561d890-9d03-11f1-b843-85da38b1690a nginx-access
pattern 6bf18890-9d03-11f1-b843-85da38b1690a suricata-eve
# security-response*: 시험 사이에 옮긴 security-response-archive(kdt-os-archive-ip)도 같이 보이게 (R6에서 변경)
pattern 86615e20-9f89-11f1-b843-85da38b1690a "security-response*"

echo "대시보드 가져오기:"
osd -X POST "$OSD/api/saved_objects/_import?overwrite=true" --form file=@"$FILE" |
  jq -c '{success, successCount, errors: [.errors[]? | {id, type: .error.type}]}'
