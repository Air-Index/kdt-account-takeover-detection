#!/usr/bin/env bash
# kdt-os-archive-ip — kdt-search에서 실행: sudo kdt-os-archive-ip <IP> [IP...]
# security-response에서 web_attacker_ip가 주어진 IP인 대응 기록을 security-response-archive로 옮긴다(복사 → 개수 확인 → 삭제).
# 왜: kdt-detect는 security-response에 "65분보다 오래된 기록"이 있는 IP에 재공격이력 +20을 붙인다(enrich.repeat_attackers).
#     공격자 역할이 집 IP 하나뿐이라, 앞 시험의 기록이 다음 시험 점수에 섞이지 않게 시험 사이에 옮긴다.
# 지우지 않고 옮기므로 대시보드(security-response* 패턴)에서는 계속 보인다. 비밀번호는 출력하지 않음
set -euo pipefail
[ $# -ge 1 ] || { echo "사용: sudo kdt-os-archive-ip <IP> [IP...]"; exit 1; }
A=$(sed -n 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//p' /opt/kdt-opensearch/.env)
OS=https://localhost:9200
q() { curl -sk -u "admin:$A" -H 'Content-Type: application/json' "$@"; }

ips=$(printf '"%s",' "$@"); ips="[${ips%,}]"
Q="{\"terms\":{\"web_attacker_ip.keyword\":$ips}}"
cnt() { q "$OS/$1/_count?ignore_unavailable=true" -d "{\"query\":$Q}" | jq -r '.count // 0'; }

before=$(cnt security-response)
echo "== 옮길 대응 기록: ${before}건 (IP $#개)"
[ "$before" -gt 0 ] || { echo "옮길 것 없음"; exit 0; }

# reindex는 문서 ID를 그대로 쓴다 → 중간에 멈춘 뒤 다시 실행해도 archive에 중복이 생기지 않고 덮어쓴다
# (jq 객체 키가 한글이면 따옴표 필수 — 2026-11-23 첫 실행에서 여기서 멈춤)
q -X POST "$OS/_reindex?refresh=true" \
  -d "{\"source\":{\"index\":\"security-response\",\"query\":$Q},\"dest\":{\"index\":\"security-response-archive\"}}" |
  jq -c '{"새로 복사": .created, "덮어씀": .updated, "실패": (.failures | length)}'
arch=$(cnt security-response-archive)
[ "$arch" -ge "$before" ] || { echo "archive에 ${arch}건뿐(필요 ${before}) — 삭제하지 않음"; exit 1; }

q -X POST "$OS/security-response/_delete_by_query?refresh=true" -d "{\"query\":$Q}" | jq -c '{"삭제": .deleted}'
echo "== security-response 남은 해당 기록: $(cnt security-response)건 / archive의 해당 IP 기록: ${arch}건"
