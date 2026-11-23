# -*- coding: utf-8 -*-
"""계정 시나리오 보조 신호 조회 (aux 빌더).
scoring.score_detailed()에 주입할 IP별 부가 신호를 OpenSearch에서 조회한다.
- account_classes : suricata-eve alert(계정층 SID) → {ip: {"honeytoken"/"admin"/"dormant"}}
- is_new_ip       : nginx-access 에 현재 창 이전 이력이 없는 IP(전역 신규)
- is_repeat_attacker : security-response 에 과거 web_attacker_ip 기록이 있는 IP

모든 조회는 실패해도 빈 값으로 폴백한다(탐지 자체는 계속 동작).
"""
from typing import Dict, List
import thresholds as T


def _before(ts_raw, cut) -> bool:
    from unblock_state import _parse
    ts = _parse(ts_raw)
    return ts is not None and ts <= cut


def _terms(field, values):
    return {"terms": {field: list(values)}}


def account_classes_by_ip(client, eve_index: str, minutes: int, since=None) -> Dict[str, set]:
    """since: {ip: 해제 시각} — [개선 2026.11] 해제 이전 계정층 alert는 빼고 본다."""
    sigs = T.ACCOUNT_ALERT_SIGNATURES
    out: Dict[str, set] = {}
    if not sigs:
        return out
    q = {"query": {"bool": {"must": [
            {"term": {"event_type.keyword": "alert"}},
            _terms("alert.signature.keyword", list(sigs.keys())),
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}]}},
         "size": 2000, "sort": [{"@timestamp": "desc"}]}
    try:
        res = client.search(index=eve_index, body=q)
    except Exception as e:
        print("[enrich] 계정층 alert 조회 실패:", e)
        return out
    for hit in res["hits"]["hits"]:
        s = hit["_source"]
        ip = s.get("src_ip")
        sig = (s.get("alert") or {}).get("signature")
        cls = sigs.get(sig)
        if since and ip in since and _before(hit["_source"].get("@timestamp"), since[ip]):
            continue
        if ip and cls:
            out.setdefault(ip, set()).add(cls)
    return out


def new_ips(client, nginx_index: str, ips: List[str], window_min: int) -> set:
    """현재 창(window_min) 이전에 nginx 이력이 전혀 없는 IP = 신규."""
    ips = [ip for ip in ips if ip]
    if not ips:
        return set()
    q = {"query": {"bool": {"must": [
            _terms("src_ip.keyword", ips),
            {"range": {"@timestamp": {"lt": f"now-{window_min}m"}}}]}},
         "size": 0,
         "aggs": {"ips": {"terms": {"field": "src_ip.keyword", "size": len(ips)}}}}
    try:
        res = client.search(index=nginx_index, body=q)
        seen = {b["key"] for b in res["aggregations"]["ips"]["buckets"]}
    except Exception as e:
        print("[enrich] 신규IP 조회 실패:", e)
        return set()   # 폴백: 신규 판정 안 함
    return set(ips) - seen


def repeat_attackers(client, resp_index: str, ips: List[str], window_min: int) -> set:
    """security-response 에 현재 창 이전 web_attacker_ip 기록이 있는 IP = 재공격 이력."""
    ips = [ip for ip in ips if ip]
    if not ips:
        return set()
    q = {"query": {"bool": {"must": [
            _terms("web_attacker_ip.keyword", ips),
            {"range": {"@timestamp": {"lt": f"now-{window_min}m"}}}],
            # [개선 2026.11] 점수 하락 '해소' 줄은 공격 이력이 아니다
            "must_not": [{"term": {"event_type.keyword": "해소"}}]}},
         "size": 0,
         "aggs": {"ips": {"terms": {"field": "web_attacker_ip.keyword", "size": len(ips)}}}}
    try:
        res = client.search(index=resp_index, body=q)
        return {b["key"] for b in res["aggregations"]["ips"]["buckets"]}
    except Exception as e:
        print("[enrich] 재공격이력 조회 실패:", e)
        return set()


def build_aux(client, events: Dict[str, List[dict]], nginx_index: str,
              eve_index: str, resp_index: str, window_min: int, since=None) -> dict:
    ips = list(events.keys())
    classes = account_classes_by_ip(client, eve_index, window_min, since)
    new_set = new_ips(client, nginx_index, ips, window_min)
    repeat_set = repeat_attackers(client, resp_index, ips, window_min)
    aux = {}
    for ip in ips:
        aux[ip] = {
            "account_classes": classes.get(ip, set()),
            "is_new_ip": ip in new_set,
            "is_repeat_attacker": ip in repeat_set,
        }
    return aux
