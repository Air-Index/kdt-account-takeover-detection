# -*- coding: utf-8 -*-
"""2026.11 개인 개선 3개 단위테스트 — OpenSearch·AWS·.env 없이 실행:  python3 test_improvements.py

① 해제 상태 공유(unblock_state): 해제 이전 사건은 채점 제외, 해제 뒤 새 공격은 다시 차단
② 등급 하락은 '해소'(response_policy + detect.respond): 공격 종료 뒤 [경보]·[기록]이 새로 찍히지 않음
③ 허용 포트·IPv6 멀티캐스트(network_scoring): NTP·ff02::2 보류 경보 없음, 진짜 C2는 그대로

detect.py는 AWS·OpenSearch 모듈을 import하므로 가짜 모듈을 먼저 넣고 불러온다(실제 respond·apply_unblocks를 시험).
"""
import os
import sys
import tempfile
import types
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import thresholds as T            # noqa: E402
import unblock_state as UB        # noqa: E402
import response_policy as RP      # noqa: E402
from network_scoring import score_network   # noqa: E402

# ---------- detect.py를 불러오기 위한 가짜 모듈 ----------
LOG, BLOCKS = [], []


def _fake(name, **attrs):
    m = types.ModuleType(name)
    m.__dict__.update(attrs)
    sys.modules[name] = m


_fake("config", WHITELIST_IPS={"10.27.30.62"}, POLL_SEC=10, check_required=lambda: None)
_fake("opensearch_client", fetch_recent=lambda *a, **k: {}, client=None)
_fake("responder", block_nacl=lambda ip, rule_no=100: BLOCKS.append((ip, rule_no)) or True,
      lock_account=lambda ip: LOG.append(f"[LOCK-ACCOUNT] {ip}"), _log=LOG.append)
_fake("scoring", score_detailed=lambda *a, **k: {})
_fake("enrich", build_aux=lambda *a, **k: {})
import detect                     # noqa: E402

IP = "203.0.113.10"
T0 = datetime(2026, 11, 23, 1, 25, 30, tzinfo=timezone.utc)


def z(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def reset_detect():
    LOG.clear(); BLOCKS.clear()
    detect.blocked.clear(); detect.reported.clear()
    detect.next_rule = 100
    detect._unblocks = UB.Tracker()


# ---------- ③ ----------
def flow(dest, port, t, proto="UDP", src="10.27.20.185"):
    return {"@timestamp": z(t), "event_type": "flow", "src_ip": src, "dest_ip": dest,
            "dest_port": port, "proto": proto}


def case_ntp():
    evs = [flow("185.125.190.58", 123, T0 + timedelta(seconds=40 * i)) for i in range(5)]
    return [i for i in score_network([], evs) if i.score >= T.NET_ALERT_MIN]


def case_ipv6_multicast():
    evs = [flow("ff02:0000:0000:0000:0000:0000:0000:0002", None, T0 + timedelta(seconds=30 * i), "IPv6-ICMP")
           for i in range(4)]
    return [i for i in score_network([], evs) if i.score >= T.NET_ALERT_MIN]


def case_c2_still_isolated():
    marker = {"@timestamp": z(T0), "src_ip": IP, "request_uri": "/__kdt_rce_simulate"}
    alert = {"@timestamp": z(T0 + timedelta(seconds=2)), "event_type": "alert", "src_ip": "10.27.20.185",
             "dest_ip": "203.0.113.77", "dest_port": 4555, "proto": "TCP",
             "alert": {"signature": "KDT Suspicious Outbound Non-Standard Port (Reverse Shell Behavior)",
                       "severity": 1}}
    return score_network([marker], [alert])


def case_shell_on_443():
    alert = {"@timestamp": z(T0), "event_type": "alert", "src_ip": "10.27.20.185", "dest_ip": "198.51.100.9",
             "dest_port": 443, "proto": "TCP",
             "alert": {"signature": "KDT Reverse Shell /bin/sh Outbound", "severity": 1}}
    return score_network([], [alert])


# ---------- ② ----------
def case_decay():
    """R6 저속 BF 뒤처럼 점수가 20 → 40 → 60으로 올랐다가 조회창에서 빠지며 40 → 20 → 0."""
    reset_detect()
    for s in (20, 40, 60, 60, 40, 20):
        detect.respond(IP, s, f"점수{s}")
    detect.respond(IP, 0, "-")
    return list(LOG), list(BLOCKS)


# ---------- ① ----------
def case_unblock_files():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "unblocked.json")
    old = T0 - timedelta(days=2)
    UB.record("198.51.100.1", "in", 101, path=p, now=old)
    cut = UB.record(IP, "in", 100, path=p, now=T0 + timedelta(minutes=10))
    state = UB.load(p)
    evs = {IP: [{"@timestamp": z(T0)}, {"@timestamp": z(T0 + timedelta(minutes=12))}],
           "198.51.100.2": [{"@timestamp": z(T0)}]}
    kept = UB.filter_by_ip(evs, state)
    tr = UB.Tracker()
    return state, cut, kept, tr.new_unblocks(state), tr.new_unblocks(state)


def case_unblock_rearm():
    """차단된 채(메모리에 '차단함') 운영자가 해제 → 같은 IP가 새로 공격하면 다시 차단되는가."""
    reset_detect()
    detect.respond(IP, 100, "허니토큰+100")            # 첫 차단 rule 100
    first = list(BLOCKS)
    detect.respond(IP, 100, "허니토큰+100")            # 원본: 같은 등급이면 _do_block → 이미 blocked → 아무것도 안 함
    no_dup = list(BLOCKS) == first
    # 원본 동작: 운영자가 NACL만 지우면 메모리는 그대로라 새 공격에도 차단 시도가 없다
    state = {IP: T0 + timedelta(minutes=5)}
    detect.apply_unblocks(state)                       # 개선: 해제 기록을 보고 메모리 초기화
    cleared = IP not in detect.blocked and IP not in detect.reported
    detect.respond(IP, 100, "허니토큰+100")            # 해제 뒤 새 공격
    return first, no_dup, cleared, list(BLOCKS), list(LOG)


def main():
    results = []

    def check(no, name, ok, detail):
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] {no} {name}\n        {detail}")

    print("== ③ 허용 포트·IPv6 멀티캐스트 (network_scoring)")
    r = case_ntp()
    check("N1", "NTP(UDP 123) 5회 재연결 → 보류 경보 없음 (원본: 40점 경보-차단보류)", r == [], f"경보 {len(r)}건")
    r = case_ipv6_multicast()
    check("N2", "IPv6 멀티캐스트 ff02::2 → 경보 없음 (원본: 40점)", r == [], f"경보 {len(r)}건")
    r = case_c2_still_isolated()
    ok = len(r) == 1 and r[0].score == 100 and r[0].web_attacker_ip == IP and r[0].has_high_risk_signal
    check("N3", "진짜 C2(4555, SID 1000210 + 마커)는 그대로 100점·공격자 연결", ok,
          f"{[(i.c2_dest_ip, i.score, i.web_attacker_ip) for i in r]}")
    r = case_shell_on_443()
    ok = len(r) == 1 and r[0].score >= T.NET_ALERT_MIN and r[0].has_high_risk_signal
    check("N4", "443 위의 셸 시그니처는 허용 포트여도 계속 평가", ok, f"{[(i.c2_dest_ip, i.score) for i in r]}")

    print("== ② 등급 하락은 '해소' (detect.respond)")
    logs, blocks = case_decay()
    kinds = [line.split("]")[0] + "]" for line in logs]
    want = ["[기록]", "[경보]", "[차단]", "[해소]", "[해소]", "[해소]"]
    check("D1", "20→40→60→60→40→20→0: 판정은 오를 때만, 내릴 땐 해소 3줄", kinds == want, f"{kinds}")
    check("D2", "차단은 한 번만(같은 등급 반복·하락 때 추가 차단 없음)", blocks == [(IP, 100)], f"{blocks}")
    check("D3", "등급표 경계", [RP.level_for(x) for x in (19, 20, 39, 40, 59, 60, 89, 90)] ==
          [None, "기록", "기록", "경보", "경보", "차단", "차단", "즉시차단+잠금"], "19/20/39/40/59/60/89/90")

    print("== ① 해제 상태 공유 (unblock_state + detect.apply_unblocks)")
    state, cut, kept, fresh1, fresh2 = case_unblock_files()
    check("U1", "해제 기록 저장·읽기, 하루 지난 기록 정리", list(state) == [IP] and state[IP] == cut, f"{sorted(state)}")
    ok = len(kept[IP]) == 1 and kept[IP][0]["@timestamp"] == z(T0 + timedelta(minutes=12)) and "198.51.100.2" in kept
    check("U2", "해제 이전 사건 제외·이후 사건 유지·다른 IP는 그대로 (재시작해도 옛 사건으로 재차단 안 함)",
          ok, f"{ {k: len(v) for k, v in kept.items()} }")
    check("U3", "같은 해제 기록은 한 번만 '새 해제'로 처리", fresh1 == [IP] and fresh2 == [], f"{fresh1} → {fresh2}")
    first, no_dup, cleared, blocks, logs = case_unblock_rearm()
    check("U4", "첫 차단 rule 100, 같은 등급 반복에도 중복 차단 없음", first == [(IP, 100)] and no_dup, f"{first}")
    ok = cleared and blocks == [(IP, 100), (IP, 101)] and any("[UNBLOCK-ACK]" in x for x in logs)
    check("U5", "해제 기록을 보면 메모리 초기화 → 해제 뒤 새 공격은 다시 차단(rule 101)", ok,
          f"{blocks} / ACK {sum('[UNBLOCK-ACK]' in x for x in logs)}줄")

    n = len(results); p = sum(results)
    print(f"\n결과: {p}/{n}")
    print("OK" if p == n else "FAILED")
    return 0 if p == n else 1


if __name__ == "__main__":
    sys.exit(main())
