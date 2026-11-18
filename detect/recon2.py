# -*- coding: utf-8 -*-
# Phase 0-b: 권한변경 엔드포인트 + Suricata 본문 검사 가능성 (읽기 전용)
import json, urllib3
urllib3.disable_warnings()
import paths
from opensearch_client import client
NGINX = getattr(paths,"NGINX_ACCESS_INDEX","nginx-access")
EVE   = getattr(paths,"SURICATA_EVE_INDEX","suricata-eve")

print("="*60)
print("① 계정/권한 변경 관련 엔드포인트 탐색 (nginx-access)")
for kw in ["change-password","/api/Users","reset-password","/rest/user","password","/rest/basket"]:
    try:
        r=client.search(index=NGINX, body={
            "query":{"wildcard":{"request_uri":{"value":f"*{kw}*"}}},
            "size":0,
            "aggs":{"u":{"terms":{"field":"request_uri.keyword","size":10}},
                    "m":{"terms":{"field":"request_method.keyword","size":8}}}})
        tot=r["hits"]["total"]["value"] if isinstance(r["hits"]["total"],dict) else r["hits"]["total"]
        uris=[(b["key"],b["doc_count"]) for b in r["aggregations"]["u"]["buckets"]]
        meth=[(b["key"],b["doc_count"]) for b in r["aggregations"]["m"]["buckets"]]
        print(f"\n  [{kw}] 총 {tot}건")
        for u,c in uris: print(f"     {c:>4}  {u}")
        if meth: print(f"     methods: {meth}")
    except Exception as e:
        print(f"  [{kw}] 조회실패: {e}")

print("\n"+"="*60)
print("② Suricata http 이벤트 샘플 (본문/필드 확인) — POST 위주")
try:
    r=client.search(index=EVE, body={
        "query":{"bool":{"must":[{"term":{"event_type.keyword":"http"}}]}},
        "size":3,"sort":[{"@timestamp":"desc"}]})
    for h in r["hits"]["hits"]:
        s=h["_source"]; http=s.get("http",{})
        print("   http keys:", sorted(http.keys()))
        print("   ", json.dumps({k:http.get(k) for k in http}, ensure_ascii=False)[:500])
        print("   ---")
except Exception as e:
    print("  실패:", e)

print("\n"+"="*60)
print("③ Suricata alert 이벤트 샘플 (signature 구조)")
try:
    r=client.search(index=EVE, body={
        "query":{"term":{"event_type.keyword":"alert"}},
        "size":3,"sort":[{"@timestamp":"desc"}]})
    for h in r["hits"]["hits"]:
        s=h["_source"]; a=s.get("alert",{})
        print(f"   sig={a.get('signature')!r} sid={a.get('signature_id')} src={s.get('src_ip')} dst={s.get('dest_ip')}")
except Exception as e:
    print("  실패:", e)

print("\n"+"="*60)
print("④ 로그인 POST가 Suricata http로 잡히나 (본문 검사 룰 가능성)")
try:
    r=client.search(index=EVE, body={
        "query":{"bool":{"must":[
            {"term":{"event_type.keyword":"http"}},
            {"wildcard":{"http.url":{"value":"*user/login*"}}}]}},
        "size":2,"sort":[{"@timestamp":"desc"}]})
    hits=r["hits"]["hits"]
    print(f"   로그인 http 이벤트 {len(hits)}건")
    for h in hits:
        s=h["_source"]
        print("   ", json.dumps(s.get("http",{}), ensure_ascii=False)[:500])
except Exception as e:
    print("  실패:", e)
