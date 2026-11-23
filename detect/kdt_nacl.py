# -*- coding: utf-8 -*-
"""Web NACL 차단 규칙 조회·재차단 점검·해제 (2026.11 개인 재구현에서 추가)
관리 EC2에서:  cd ~/kdt-detect
  .venv/bin/python kdt_nacl.py list               # 탐지가 만든 deny 규칙과 담당 데몬
  .venv/bin/python kdt_nacl.py check              # 지금 데몬을 재시작하면 다시 차단될 대상(읽기 전용)
  .venv/bin/python kdt_nacl.py unblock in 100     # 인바운드 rule 100 해제
  .venv/bin/python kdt_nacl.py unblock out 100    # 아웃바운드(C2 격리) rule 100 해제

- 해제는 원본 responder.unblock_nacl / unblock_nacl_outbound를 그대로 써서 response.log에
  [UNBLOCK-NACL] 증적이 남는다.
- [개선 2026.11] 해제할 때 그 IP와 시각을 logs/unblocked.json에 남긴다(unblock_state.py).
  데몬은 그 IP의 해제 이전 사건을 채점에서 빼므로, 해제 직후 재시작해도 다시 차단하지 않고
  해제 뒤 새 공격은 다시 차단한다. check도 같은 기준으로 계산한다.
  (원본에서는 해제 후 재시작을 조회창이 지날 때까지 미뤄야 했다 — '웹_C2_상관분석_구현_검증' 9절)
"""
import sys
import warnings

import urllib3

urllib3.disable_warnings()   # 자체 서명 인증서 경고 숨김(점검 출력용)
warnings.filterwarnings("ignore", message=".*verify_certs=False.*")

import config          # noqa: E402
import responder       # noqa: E402
import unblock_state as UB   # noqa: E402

RANGES = [  # (egress, 시작, 끝, 담당)
    (False, 100, 499, "kdt-detect(계정)"),
    (False, 500, 899, "kdt-network-detect(웹 공격자)"),
    (False, 900, 1299, "kdt-upload-detect"),
    (True, 100, 499, "kdt-network-detect(C2 격리)"),
]


def _owner(egress, rn):
    for eg, lo, hi, name in RANGES:
        if eg == egress and lo <= rn <= hi:
            return name
    return "탐지 범위 밖(수동 규칙?)"


def list_rules():
    acl = responder.ec2.describe_network_acls(NetworkAclIds=[config.NACL_ID])["NetworkAcls"][0]
    rows = sorted((e for e in acl["Entries"] if e["RuleAction"] == "deny" and e["RuleNumber"] != 32767),
                  key=lambda e: (e["Egress"], e["RuleNumber"]))
    print(f"[NACL] {config.NACL_ID} 탐지가 만든 deny 규칙 {len(rows)}개")
    for e in rows:
        way = "아웃바운드" if e["Egress"] else "인바운드"
        print(f"  {way} rule={e['RuleNumber']:<5} {e.get('CidrBlock')}  ← {_owner(e['Egress'], e['RuleNumber'])}")


def check():
    import paths
    import thresholds as T
    import detect
    import network_detect
    import upload_detect
    from opensearch_client import client, fetch_recent, fetch_events
    from enrich import build_aux
    from scoring import score_detailed
    from network_scoring import score_network
    from upload_scoring import score_uploads

    danger = []
    state = UB.load()
    if state:
        print(f"[해제 기록] {len(state)}개 IP — 각 IP의 해제 이전 사건은 채점에서 뺌")

    w = detect.FETCH_WINDOW_MIN
    ev = UB.filter_by_ip(fetch_recent(detect.NGINX_INDEX, minutes=w), state)
    aux = build_aux(client, ev, detect.NGINX_INDEX, detect.EVE_INDEX, detect.RESP_INDEX, w, since=state)
    acc = {ip: d for ip, d in score_detailed(ev, aux).items() if d["score"] >= T.RECORD_MIN}
    print(f"[계정 {w}분] 기록(20) 이상 {len(acc)}개")
    for ip, d in sorted(acc.items(), key=lambda x: -x[1]["score"]):
        hit = d["score"] >= T.BLOCK_MIN and ip not in config.WHITELIST_IPS
        print(f"  {ip} {d['score']} | {', '.join(d['reasons'])}{'  ← 재시작하면 다시 차단' if hit else ''}")
        if hit:
            danger.append(f"kdt-detect {ip}")

    w = network_detect.FETCH_WINDOW_MIN
    incs = [i for i in score_network(
                UB.filter_list(fetch_events(paths.NGINX_ACCESS_INDEX, minutes=w), state, ("src_ip",)),
                UB.filter_list(fetch_events(paths.SURICATA_EVE_INDEX, minutes=w), state, ("dest_ip", "src_ip")))
            if i.score >= T.NET_ALERT_MIN]
    print(f"[네트워크 {w}분] 경보(40) 이상 {len(incs)}개")
    for i in incs:
        hit = i.has_high_risk_signal and i.score >= T.NET_BLOCK_MIN
        print(f"  c2={i.c2_dest_ip} web_attacker={i.web_attacker_ip} {i.score}"
              f"{'' if i.has_high_risk_signal else ' (고위험 시그니처 없음 → 차단 보류)'}"
              f"{'  ← 재시작하면 다시 격리' if hit else ''}")
        if hit:
            danger.append(f"kdt-network-detect {i.c2_dest_ip}")

    w = T.UPLOAD_FETCH_WINDOW_MIN
    up = score_uploads(UB.filter_by_ip(upload_detect._fetch_nginx_uploads(w), state, ts_key="ts"),
                       UB.filter_by_ip(upload_detect._fetch_suricata_files(w), state, ts_key="ts"))
    up = {ip: d for ip, d in up.items() if d["score"] >= T.UPLOAD_ALERT_MIN}
    print(f"[업로드 {w}분] 경보(40) 이상 {len(up)}개")
    for ip, d in up.items():
        hit = d["score"] >= T.UPLOAD_BLOCK_MIN
        print(f"  {ip} {d['score']} | {'; '.join(d['reasons'])}{'  ← 재시작하면 다시 차단' if hit else ''}")
        if hit:
            danger.append(f"kdt-upload-detect {ip}")

    if danger:
        print("재시작 보류 — " + ", ".join(danger) + " (조회창에서 빠질 때까지 기다림)")
    else:
        print("재시작 안전")


def unblock(way, rule_no):
    egress = way == "out"
    acl = responder.ec2.describe_network_acls(NetworkAclIds=[config.NACL_ID])["NetworkAcls"][0]
    cidr = next((e.get("CidrBlock") for e in acl["Entries"]
                 if e["Egress"] == egress and e["RuleNumber"] == rule_no and e["RuleAction"] == "deny"), None)
    ok = responder.unblock_nacl_outbound(rule_no) if egress else responder.unblock_nacl(rule_no)
    if not ok:
        print("해제 실패 — response.log의 오류 확인")
        return False
    print("해제 성공")
    if cidr and cidr.endswith("/32"):
        ip = cidr[:-3]
        ts = UB.record(ip, way, rule_no)
        responder._log(f"[UNBLOCK-RECORD] {ip} way={way} rule={rule_no} 해제시각={ts.isoformat()} — 이전 사건은 채점 제외")
        print(f"해제 기록: {ip} (이 시각 이전 사건은 세 데몬 모두 채점에서 뺌 — 바로 재시작해도 됨)")
    else:
        print("해제 기록 없음 — 규칙의 CIDR을 찾지 못함(이미 지워졌거나 /32가 아님)")
    return True


def main(argv):
    if argv[:1] == ["list"]:
        list_rules()
    elif argv[:1] == ["check"]:
        check()
    elif len(argv) == 3 and argv[0] == "unblock" and argv[1] in ("in", "out") and argv[2].isdigit():
        return 0 if unblock(argv[1], int(argv[2])) else 1
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    config.check_required()
    sys.exit(main(sys.argv[1:]))
