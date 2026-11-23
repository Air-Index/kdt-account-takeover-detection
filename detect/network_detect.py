"""
네트워크1(리버스쉘→C2) 탐지·대응 메인 루프.

detect.py(계정 시나리오)와 별도 프로세스로 돌린다.
  python detect.py            # 계정 탈취 탐지
  python network_detect.py    # 리버스쉘/C2 탐지

두 프로세스를 같은 관리 EC2에서 동시에 상시 실행해도 된다. 단, 인바운드
차단(rule_no)이 같은 NACL_ID를 공유하므로 번호 구간을 아예 겹치지 않게
나눴다 (detect.py: 100~499, 여기: 500~899). 아웃바운드는 Egress 플래그가
달라 AWS NACL 사양상 번호 공간이 원래 분리돼 있어 100부터 써도 무방하다.
"""

import time

import config
import paths
import thresholds as T
from opensearch_client import fetch_events
from network_scoring import score_network, NetworkIncident
import unblock_state as UB   # [개선 2026.11] 운영자 해제 기록 공유
from responder import (
    block_nacl,
    block_nacl_outbound,
    record_forensics,
    lock_account,
    _log,
)

# 이미 차단한 대상 추적 (이중 차단 방지) — 인바운드/아웃바운드 별도 관리
blocked_web_attackers = {}   # ip -> rule_no
blocked_c2_targets = {}      # dest_ip -> rule_no

# rule_no 구간 분리: detect.py(계정)의 인바운드가 100~499를 쓰므로,
# 여기(네트워크1)의 인바운드는 500부터 시작해서 절대 겹치지 않게 한다.
_next_inbound_rule = 500    # ⚙️ [환경별 확인] 기존 NACL 인바운드 규칙과 안 겹치는지
_INBOUND_RULE_MAX = 899

_next_outbound_rule = 100   # ⚙️ [환경별 확인] 기존 egress 허용 규칙보다
                            # 작은 번호인지 AWS 콘솔에서 확인 (안 그러면 무시됨)
_OUTBOUND_RULE_MAX = 499

FETCH_WINDOW_MIN = max(
    T.NETWORK_SEQUENCE_WINDOW_MIN + 2,
    T.REPEAT_CONNECTION_WINDOW_MIN + 2,
)


# 비멱등 방지: c2 목적지 -> 마지막으로 로그한 등급 (중복 로그 억제)
_net_reported = {}
_unblocks = UB.Tracker()


def apply_unblocks(state) -> None:
    """[개선 2026.11] 새 해제 기록(공격자 인바운드든 C2 아웃바운드든)을 보면 그 IP의 메모리를 비운다."""
    for ip in _unblocks.new_unblocks(state):
        hits = [d.pop(ip, None) for d in (blocked_web_attackers, blocked_c2_targets, _net_reported)]
        if any(h is not None for h in hits):
            _log(f"[UNBLOCK-ACK] {ip} 해제 기록 확인 — 해제 이전 사건은 채점 제외, 메모리 초기화")

def respond(incident: NetworkIncident) -> None:
    score = incident.score
    reasons = "; ".join(incident.reasons)

    if not incident.has_high_risk_signal:
        level = "경보-차단보류"
    elif score >= T.NET_CRITICAL_MIN:
        level = "즉시격리+포렌식"
    elif score >= T.NET_BLOCK_MIN:
        level = "차단+격리"
    elif score >= T.NET_ALERT_MIN:
        level = "경보"
    else:
        return

    key = incident.c2_dest_ip or incident.web_attacker_ip
    # 같은 목적지·같은 등급 이미 로그했으면 로그 스킵. 격리 등급이면 격리 시도는 유지.
    if _net_reported.get(key) == level:
        if level in ("즉시격리+포렌식", "차단+격리"):
            _isolate(incident)
        return
    _net_reported[key] = level

    if level == "경보-차단보류":
        _log(f"[경보-차단보류] c2={incident.c2_dest_ip} "
             f"web_attacker={incident.web_attacker_ip} ({score}) | {reasons} "
             f"| 고위험 시그니처 미확인이라 자동 차단은 보류함 (수동 확인 필요)")
        return

    if level == "즉시격리+포렌식":
        _log(f"[즉시격리+포렌식] c2={incident.c2_dest_ip} "
             f"web_attacker={incident.web_attacker_ip} ({score}) | {reasons}")
        _isolate(incident)
        record_forensics(incident.c2_dest_ip, "즉시격리 등급 - 증적 보존 필요")
        if incident.web_attacker_ip:
            lock_account(incident.web_attacker_ip)
    elif level == "차단+격리":
        _log(f"[차단+격리] c2={incident.c2_dest_ip} "
             f"web_attacker={incident.web_attacker_ip} ({score}) | {reasons}")
        _isolate(incident)
    elif level == "경보":
        _log(f"[경보] c2={incident.c2_dest_ip} "
             f"web_attacker={incident.web_attacker_ip} ({score}) | {reasons}")


def _isolate(incident: NetworkIncident) -> None:
    """대상 분리: 웹 공격 IP는 인바운드 차단, C2 목적지는 아웃바운드 격리.
    둘은 서로 다른 조치이므로 절대 서로 바꿔 부르면 안 된다.
    """
    global _next_inbound_rule, _next_outbound_rule

    if incident.web_attacker_ip and incident.web_attacker_ip not in config.WHITELIST_IPS:
        if incident.web_attacker_ip not in blocked_web_attackers:
            if _next_inbound_rule > _INBOUND_RULE_MAX:
                _log(f"[BLOCK-NACL-RULE-EXHAUSTED] {incident.web_attacker_ip} "
                     f"인바운드 rule_no가 {_INBOUND_RULE_MAX}를 초과. 수동 확인 필요.")
            else:
                ok = block_nacl(incident.web_attacker_ip, rule_no=_next_inbound_rule)
                if ok:
                    blocked_web_attackers[incident.web_attacker_ip] = _next_inbound_rule
                    _next_inbound_rule += 1
                # 실패하면 blocked_web_attackers에 등록 안 하므로 다음 폴링에서 재시도됨
    elif incident.web_attacker_ip:
        _log(f"[예외-화이트리스트] 웹공격IP {incident.web_attacker_ip} 차단 스킵")
    else:
        # C2가 이미 격리된 뒤 동일한 미확인 로그가 반복되는 것을 방지한다.
        if incident.c2_dest_ip not in blocked_c2_targets:
            _log(
                f"[알림] 웹 공격 IP 미확인 (c2={incident.c2_dest_ip}) — "
                f"상관 근거 없음 또는 시퀀스 시간창 밖. C2 격리만 수행."
            )

    if incident.c2_dest_ip not in blocked_c2_targets:
        if _next_outbound_rule > _OUTBOUND_RULE_MAX:
            _log(f"[BLOCK-NACL-OUTBOUND-RULE-EXHAUSTED] {incident.c2_dest_ip} "
                 f"아웃바운드 rule_no가 {_OUTBOUND_RULE_MAX}를 초과. 수동 확인 필요.")
        else:
            ok = block_nacl_outbound(incident.c2_dest_ip, rule_no=_next_outbound_rule)
            if ok:
                blocked_c2_targets[incident.c2_dest_ip] = _next_outbound_rule
                _next_outbound_rule += 1
            # 실패하면 blocked_c2_targets에 등록 안 하므로 다음 폴링에서 재시도됨


def main() -> None:
    config.check_required()
    _log("=== network_detect 시작 ===")
    while True:
        # 인덱스명은 log_paths.json(paths.py) 한 곳에서만 관리한다.
        # nginx_events는 계정 시나리오(detect.py)와 같은 인덱스를 봐야
        # 하므로 반드시 같은 paths.NGINX_ACCESS_INDEX를 쓴다.
        state = UB.load()
        apply_unblocks(state)
        nginx_events = UB.filter_list(
            fetch_events(paths.NGINX_ACCESS_INDEX, minutes=FETCH_WINDOW_MIN), state, ("src_ip",))
        suricata_events = UB.filter_list(
            fetch_events(paths.SURICATA_EVE_INDEX, minutes=FETCH_WINDOW_MIN), state, ("dest_ip", "src_ip"))

        incidents = score_network(nginx_events, suricata_events)
        for incident in incidents:
            if incident.score >= T.NET_ALERT_MIN:
                respond(incident)

        time.sleep(config.POLL_SEC)


if __name__ == "__main__":
    # 재시작 상태 복원: 실제 NACL의 기존 deny 규칙에서 웹공격자/C2/카운터 재구성
    from responder import reconcile_network_state as _recon_net
    _rw, _rc, _ri, _ro = _recon_net()
    blocked_web_attackers.update(_rw)
    blocked_c2_targets.update(_rc)
    if _ri > _next_inbound_rule:
        _next_inbound_rule = _ri
    if _ro > _next_outbound_rule:
        _next_outbound_rule = _ro
    _log("[STATE-RECONCILE] net web=" + str(len(_rw)) + " c2=" + str(len(_rc)) + " next_in=" + str(_next_inbound_rule) + " next_out=" + str(_next_outbound_rule))
    main()
