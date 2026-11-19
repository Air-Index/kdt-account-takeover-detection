#!/usr/bin/env bash
# kdt-os-check — kdt-search에서 실행: sudo kdt-os-check [찾을글자]
# 클러스터 상태, 3개 인덱스 문서 수, 인덱스별 최신 문서 1건(주요 필드만) 출력. 비밀번호는 출력하지 않음
set -euo pipefail
A=$(sed -n 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//p' /opt/kdt-opensearch/.env)
OS=https://localhost:9200
q() { curl -sk -u "admin:$A" -H 'Content-Type: application/json' "$@"; }

echo "== 클러스터: $(q "$OS/_cluster/health" | jq -r .status)"
q "$OS/_cat/indices/nginx-access,suricata-eve,security-response?v&h=health,index,docs.count&s=index&ignore_unavailable=true"
for i in nginx-access suricata-eve security-response; do
  echo "== $i 최신 1건"
  q "$OS/$i/_search?ignore_unavailable=true" \
    -d '{"size":1,"sort":[{"@timestamp":{"order":"desc","unmapped_type":"date"}}]}' |
  jq -c '(.hits.hits[0]._source // null) as $s |
    if $s == null then "없음" else
      {ts: $s["@timestamp"], time_local: $s.time_local, eve_ts: $s.timestamp,
       src_ip: $s.src_ip, dest_ip: $s.dest_ip, uri: $s.request_uri, status: $s.status,
       event_type: $s.event_type, sid: $s.alert.signature_id, sig: $s.alert.signature,
       web_attacker_ip: $s.web_attacker_ip, threat_score: $s.threat_score, reasons: $s.reasons}
      | with_entries(select(.value != null)) end'
done

echo "== suricata-eve 최근 15분 alert (룰 번호별)"
q "$OS/suricata-eve/_search?ignore_unavailable=true" -d '{"size":0,
  "query":{"bool":{"filter":[{"term":{"event_type.keyword":"alert"}},{"range":{"@timestamp":{"gte":"now-15m"}}}]}},
  "aggs":{"sid":{"terms":{"field":"alert.signature_id","size":20}}}}' |
  jq -c '[.aggregations.sid.buckets[]? | {sid: .key, count: .doc_count}]'

# 인자를 주면 nginx-access에서 request_uri에 그 글자가 들어간 문서 수 (예: sudo kdt-os-check r4buffer)
if [ -n "${1:-}" ]; then
  echo "== nginx-access 중 request_uri에 '$1' 포함: $(q "$OS/nginx-access/_count" \
    -d "{\"query\":{\"wildcard\":{\"request_uri.keyword\":\"*$1*\"}}}" | jq -r .count)건"
fi
