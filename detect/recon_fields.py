# -*- coding: utf-8 -*-
# Phase 0 정찰: 계정 식별·권한변경 관측 가능성 확인 (읽기 전용, 변경 없음)
import json, urllib3
urllib3.disable_warnings()
import paths
from opensearch_client import client

def idx(name, default):
    return getattr(paths, name, default)

NGINX = idx("NGINX_ACCESS_INDEX", "nginx-access")
EVE   = idx("SURICATA_EVE_INDEX", "suricata-eve")
RESP  = idx("SECURITY_RESPONSE_INDEX", "security-response")
print("인덱스명:", NGINX, "/", EVE, "/", RESP)

def flat_keys(d, prefix=""):
    ks=set()
    if isinstance(d, dict):
        for k,v in d.items():
            p=f"{prefix}{k}"
            ks.add(p)
            if isinstance(v,(dict,)):
                ks|=flat_keys(v, p+".")
    return ks

def sample(index, n=3):
    try:
        r=client.search(index=index, body={"query":{"match_all":{}},"size":n,"sort":[{"@timestamp":"desc"}]})
    except Exception as e:
        print(f"  [조회실패] {index}: {e}"); return []
    return [h["_source"] for h in r["hits"]["hits"]]

for name in (NGINX, EVE, RESP):
    print("\n"+"="*60)
    print("인덱스:", name)
    docs=sample(name, 3)
    if not docs:
        print("  (문서 없음)"); continue
    allk=set()
    for d in docs: allk|=flat_keys(d)
    print("  필드 키:", sorted(allk))
    print("  최근 1건 샘플:")
    print("   ", json.dumps(docs[0], ensure_ascii=False)[:600])

# 계정 식별자(@kdt.local)가 어디든 남는지 전 인덱스 검색
print("\n"+"="*60)
print("계정 식별자(@kdt.local / honey / admin) 캡처 여부:")
for name in (NGINX, EVE, RESP):
    try:
        r=client.search(index=name, body={
            "query":{"query_string":{"query":"*kdt.local* OR *honey01* OR *admin04*"}},
            "size":2})
        hits=r["hits"]["hits"]
        print(f"  {name}: {len(hits)}건 매치", ("→ "+json.dumps(hits[0]['_source'],ensure_ascii=False)[:300]) if hits else "")
    except Exception as e:
        print(f"  {name}: 검색불가 {e}")

# nginx-access 의 URI 종류 (권한변경 엔드포인트 탐색)
print("\n"+"="*60)
print("nginx-access request_uri 상위 종류 (최근):")
try:
    r=client.search(index=NGINX, body={
        "size":0,
        "aggs":{"uris":{"terms":{"field":"request_uri.keyword","size":25}}}})
    for b in r["aggregations"]["uris"]["buckets"]:
        print(f"  {b['doc_count']:>5}  {b['key']}")
except Exception as e:
    print("  agg 실패(키워드 필드명 다를 수 있음):", e)
    # fallback: 최근 문서에서 uri 수집
    docs=sample(NGINX, 50)
    uris={}
    for d in docs:
        u=d.get("request_uri") or d.get("uri") or "?"
        m=d.get("request_method") or d.get("method") or ""
        uris[f"{m} {u}"]=uris.get(f"{m} {u}",0)+1
    for k,v in sorted(uris.items(), key=lambda x:-x[1])[:25]:
        print(f"  {v:>3}  {k}")

# suricata-eve event_type 분포
print("\n"+"="*60)
print("suricata-eve event_type 분포:")
try:
    r=client.search(index=EVE, body={"size":0,
        "aggs":{"et":{"terms":{"field":"event_type.keyword","size":15}}}})
    for b in r["aggregations"]["et"]["buckets"]:
        print(f"  {b['doc_count']:>5}  {b['key']}")
except Exception as e:
    print("  agg 실패:", e)
