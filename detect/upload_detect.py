"""파일 업로드 검증 우회 자동 탐지·대응 데몬.
- Nginx(nginx-access, /file-upload) + Suricata fileinfo(suricata-eve)를 상관분석
- 위험도 >= UPLOAD_BLOCK_MIN 이면 공격자 IP를 Custom NACL 인바운드(rule 900~1299)로 차단
- 시작 시 reconcile_upload_state()로 실제 NACL 상태 복원(재시작 영속화)"""
import time
import thresholds as T
import config
from opensearch_client import client
from upload_scoring import score_uploads
from responder import block_nacl, reconcile_upload_state, _log
import unblock_state as UB   # [개선 2026.11] 운영자 해제 기록 공유

blocked_uploaders = {}      # ip -> rule_no
_next_upload_rule = 900
_UPLOAD_RULE_MAX = 1299
_upload_reported = {}       # ip -> level (비멱등 로그)
_unblocks = UB.Tracker()


def apply_unblocks(state):
    """[개선 2026.11] 새 해제 기록을 보면 그 IP의 차단·보고 메모리를 비운다."""
    for ip in _unblocks.new_unblocks(state):
        a = blocked_uploaders.pop(ip, None)
        b = _upload_reported.pop(ip, None)
        if a is not None or b is not None:
            _log("[UNBLOCK-ACK] %s 해제 기록 확인 — 해제 이전 사건은 채점 제외, 메모리 초기화" % ip)


def _fetch_nginx_uploads(minutes):
    q = {"query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": "now-%dm" % minutes}}},
            {"match_phrase": {"request_uri": T.UPLOAD_ENDPOINT}},
         ]}}, "size": 2000}
    out = {}
    try:
        r = client.search(index="nginx-access", body=q)
    except Exception as e:
        print("nginx 조회 실패:", e)
        return out
    for h in r["hits"]["hits"]:
        s = h["_source"]
        if s.get("request_uri") != T.UPLOAD_ENDPOINT:
            continue
        ip = s.get("src_ip")
        if not ip:
            continue
        try:
            rl = int(s.get("request_length") or 0)
        except (ValueError, TypeError):
            rl = 0
        out.setdefault(ip, []).append({"request_length": rl, "ts": s.get("@timestamp")})
    return out


def _fetch_suricata_files(minutes):
    q = {"query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": "now-%dm" % minutes}}},
            {"match": {"event_type": "fileinfo"}},
            {"match_phrase": {"http.url": T.UPLOAD_ENDPOINT}},
         ]}}, "size": 2000}
    out = {}
    try:
        r = client.search(index="suricata-eve", body=q)
    except Exception as e:
        print("suricata 조회 실패:", e)
        return out
    for h in r["hits"]["hits"]:
        s = h["_source"]
        http = s.get("http") or {}
        if http.get("url") != T.UPLOAD_ENDPOINT:
            continue
        ip = s.get("src_ip")
        if not ip:
            continue
        fi = s.get("fileinfo") or {}
        out.setdefault(ip, []).append({"filename": fi.get("filename"),
                                       "size": fi.get("size") or 0,
                                       "ts": s.get("@timestamp")})
    return out


def _do_block(ip):
    global _next_upload_rule
    if ip in blocked_uploaders:
        return
    if _next_upload_rule > _UPLOAD_RULE_MAX:
        _log("[UPLOAD-RULE-EXHAUSTED] %s" % ip)
        return
    block_nacl(ip, rule_no=_next_upload_rule)
    blocked_uploaders[ip] = _next_upload_rule
    _next_upload_rule += 1


def respond(ip, info):
    score = info["score"]
    reasons = "; ".join(info["reasons"])
    fnames = ",".join(info["filenames"]) or "-"
    if score >= T.UPLOAD_CRITICAL_MIN:
        level = "즉시차단"
    elif score >= T.UPLOAD_BLOCK_MIN:
        level = "차단"
    elif score >= T.UPLOAD_ALERT_MIN:
        level = "경보"
    else:
        return
    # 비멱등: 같은 IP·같은 등급이면 최초 1회만 로그(차단 등급은 차단 시도 유지)
    if _upload_reported.get(ip) == level:
        if level in ("즉시차단", "차단"):
            _do_block(ip)
        return
    _upload_reported[ip] = level
    if level in ("즉시차단", "차단"):
        _log("[%s] c2=None web_attacker=%s (%d) | files=%s | 업로드검증우회: %s" % (level, ip, score, fnames, reasons))
        _do_block(ip)
    else:
        _log("[%s] c2=None web_attacker=%s (%d) | files=%s | 업로드검증우회(경보): %s | 자동차단 보류"
             % (level, ip, score, fnames, reasons))


def main():
    config.check_required()
    _log("=== upload_detect 시작 ===")
    _rb, _rn = reconcile_upload_state()
    blocked_uploaders.update(_rb)
    global _next_upload_rule
    if _rn > _next_upload_rule:
        _next_upload_rule = _rn
    _log("[STATE-RECONCILE] upload restored=%d next_rule=%d" % (len(_rb), _next_upload_rule))
    while True:
        state = UB.load()
        apply_unblocks(state)
        nginx = UB.filter_by_ip(_fetch_nginx_uploads(T.UPLOAD_FETCH_WINDOW_MIN), state, ts_key="ts")
        suri = UB.filter_by_ip(_fetch_suricata_files(T.UPLOAD_FETCH_WINDOW_MIN), state, ts_key="ts")
        for ip, info in score_uploads(nginx, suri).items():
            if info["score"] >= T.UPLOAD_ALERT_MIN:
                respond(ip, info)
        time.sleep(config.POLL_SEC)


if __name__ == "__main__":
    main()
