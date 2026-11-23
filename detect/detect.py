# -*- coding: utf-8 -*-
"""계정 탈취 탐지 데몬 (확정본 2026-08-27 반영)
nginx-access 를 폴링해 IP별 위험도를 산출하고, 계정 식별/이력 신호는
enrich(OpenSearch 조회)로 보강해 확정본 점수표대로 판정·대응한다.
"""
import time
import config
import paths
import thresholds as T
from opensearch_client import fetch_recent, client
from responder import block_nacl, lock_account, _log
from scoring import score_detailed
from enrich import build_aux
import response_policy as RP      # [개선 2026.11] 등급 하락은 '해소'로 구분
import unblock_state as UB        # [개선 2026.11] 운영자 해제 기록 공유

blocked = {}     # ip -> rule_no (이중 차단 방지)
next_rule = 100
NEXT_RULE_MAX = 499
reported = {}    # ip -> 마지막 로그 등급
_unblocks = UB.Tracker()

# 인덱스명 (log_paths.json 한 곳에서 관리 — 없으면 기본값)
NGINX_INDEX = getattr(paths, "NGINX_ACCESS_INDEX", "nginx-access")
EVE_INDEX = getattr(paths, "SURICATA_EVE_INDEX", "suricata-eve")
RESP_INDEX = getattr(paths, "SECURITY_RESPONSE_INDEX", "security-response")

# 성공 후 민감 API 스캔(최대 60분)까지 한 배치에서 같이 보도록 넉넉히
FETCH_WINDOW_MIN = max(
    max(T.BF_TIER_WINDOWS),
    T.SUCCESS_TRANSITION_WINDOW_MIN + T.POST_SUCCESS_SCAN_MIN,
)


def respond(ip: str, total: int, reasons_str: str) -> None:
    # 확정본 등급: 0~19 정상 · 20~39 의심(기록) · 40~59 위험(경보) · 60+ 고위험(차단)
    level = RP.level_for(total)
    prev = reported.get(ip)
    change = RP.transition(prev, level)
    if change == "none":
        return
    if change == "same":
        if level in RP.BLOCK_LEVELS:
            _do_block(ip)
        return
    if change in ("deescalate", "clear"):
        # [개선 2026.11] 원본은 여기서 [경보]·[기록]을 새로 찍었다(공격 종료 뒤 점수 하락).
        # 판정이 아니라 '해소'로 남기고, 이미 건 차단은 그대로 둔다(해제는 운영자가 kdt_nacl.py로).
        _log(f"[해소] c2=None web_attacker={ip} ({total}) | {prev}→{level or '정상'} 점수 하락(공격 종료), 대응 유지")
        if level is None:
            reported.pop(ip, None)
        else:
            reported[ip] = level
        return
    reported[ip] = level

    if level == "즉시차단+잠금":
        _log(f"[즉시차단+잠금] c2=None web_attacker={ip} ({total}) | {reasons_str}")
        _do_block(ip)
        lock_account(ip)
    elif level == "차단":
        _log(f"[차단] c2=None web_attacker={ip} ({total}) | {reasons_str}")
        _do_block(ip)
    elif level == "경보":
        _log(f"[경보] c2=None web_attacker={ip} ({total}) | {reasons_str}")
    elif level == "기록":
        _log(f"[기록] c2=None web_attacker={ip} ({total}) | {reasons_str}")


def _do_block(ip: str) -> None:
    global next_rule
    if ip in config.WHITELIST_IPS:
        _log(f"[예외-화이트리스트] {ip} 차단 스킵")
        return
    if ip in blocked:
        return
    if next_rule > NEXT_RULE_MAX:
        _log(f"[BLOCK-NACL-RULE-EXHAUSTED] {ip} rule_no가 {NEXT_RULE_MAX} 초과. 수동 확인 필요.")
        return
    ok = block_nacl(ip, rule_no=next_rule)
    if ok:
        blocked[ip] = next_rule
        next_rule += 1


def main() -> None:
    config.check_required()
    _log("=== detect 시작 (확정본 v3 반영) ===")
    while True:
        state = UB.load()
        apply_unblocks(state)
        events = UB.filter_by_ip(fetch_recent(NGINX_INDEX, minutes=FETCH_WINDOW_MIN), state)
        aux = build_aux(client, events, NGINX_INDEX, EVE_INDEX, RESP_INDEX, FETCH_WINDOW_MIN, since=state)
        scores = score_detailed(events, aux)
        for ip, d in scores.items():
            respond(ip, d["score"], ", ".join(d["reasons"]) or "위험도 판정")
        for ip in [i for i in reported if i not in scores]:   # 조회창에서 완전히 빠진 IP → 해소
            respond(ip, 0, "-")
        time.sleep(config.POLL_SEC)


def apply_unblocks(state) -> None:
    """[개선 2026.11] 새 해제 기록을 보면 그 IP의 차단·보고 메모리를 비운다 → 해제 뒤 새 공격은 다시 차단."""
    for ip in _unblocks.new_unblocks(state):
        had_block = blocked.pop(ip, None) is not None
        had_report = reported.pop(ip, None) is not None
        if had_block or had_report:
            _log(f"[UNBLOCK-ACK] {ip} 해제 기록 확인 — 해제 이전 사건은 채점 제외, 메모리 초기화")


if __name__ == "__main__":
    from responder import reconcile_account_state as _recon_acct
    _rb, _rn = _recon_acct()
    blocked.update(_rb)
    if _rn > next_rule:
        next_rule = _rn
    _log("[STATE-RECONCILE] account inbound restored=" + str(len(_rb)) + " next_rule=" + str(next_rule))
    main()
