# -*- coding: utf-8 -*-
"""점수 엔진 단위테스트 — 확정본 점수표(2026-08-27) 기준 19개 시나리오 + 추가 6개

2026.11 개인 재구현에서 다시 작성했다.
- 당시 test_scoring.py는 제출물에 남아 있지 않다. "정상·의심·위험·고위험·허니토큰·관리자·업로드 등
  19개, 19/19 통과"라는 결과 기록(Python 자동화 중간본)만 있어서, 같은 범주로 thresholds.py 값에서
  기대값을 다시 계산해 작성했다. 기대 점수는 코드가 아니라 점수표에서 손으로 계산한 값이다.
- 합성 이벤트만 쓴다. OpenSearch·AWS·.env 없이 실행된다:  python3 test_scoring.py
- 계정 식별·이력 신호(허니토큰/관리자/휴면/신규IP/재공격)는 실제로는 enrich.py가 OpenSearch에서
  조회해 aux로 넣는다. 여기서는 aux를 직접 넣어 점수 결합만 검증한다.
"""
import sys
from datetime import datetime, timedelta, timezone

import thresholds as T
from scoring import score_detailed
from upload_scoring import score_uploads

IP = "203.0.113.10"                                   # 문서 예시 대역
DAY = datetime(2026, 11, 20, 5, 0, 0, tzinfo=timezone.utc)    # KST 14:00 (업무 시간)
NIGHT = datetime(2026, 11, 19, 18, 0, 0, tzinfo=timezone.utc)  # KST 03:00 (비정상 시간대)


def ev(t, uri, method="POST", status=401):
    """Nginx JSON 로그가 OpenSearch에 들어간 모양 (status는 실제처럼 문자열)."""
    return {"@timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "src_ip": IP, "request_uri": uri, "request_method": method, "status": str(status)}


def fails(n, every_sec, start=DAY):
    return [ev(start + timedelta(seconds=i * every_sec), T.LOGIN_URI) for i in range(n)]


def success(t):
    return ev(t, T.LOGIN_URI, status=200)


def bf10_then_success():
    """1분 안에 실패 10회(BF 의심) → 50초 뒤 로그인 성공. (events, 성공 시각)"""
    s = DAY + timedelta(seconds=50)
    return fails(10, 5) + [success(s)], s


def level(score):
    """detect.py respond()의 등급과 같은 기준."""
    if score >= T.LOCK_MIN:
        return "즉시차단+잠금"
    if score >= T.BLOCK_MIN:
        return "차단"
    if score >= T.ALERT_MIN:
        return "경보"
    if score >= T.RECORD_MIN:
        return "기록"
    return "무대응"


def upload_level(score):
    """upload_detect.py와 같은 기준."""
    if score >= T.UPLOAD_CRITICAL_MIN:
        return "즉시차단"
    if score >= T.UPLOAD_BLOCK_MIN:
        return "차단"
    if score >= T.UPLOAD_ALERT_MIN:
        return "경보"
    return "무대응"


def account(events, aux=None):
    d = score_detailed({IP: events}, {IP: aux} if aux else None)[IP]
    return d["score"], level(d["score"]), d["reasons"]


def upload(posts, files):
    d = score_uploads({IP: posts} if posts else {}, {IP: files} if files else {}).get(IP)
    s = d["score"] if d else 0
    return s, upload_level(s), (d["reasons"] if d else [])


def build_cases():
    ev9, s9 = bf10_then_success()
    cases = [
        # (번호, 이름, 실행 결과 (score, level, reasons), 기대 점수, 기대 등급)
        ("01", "정상: 실패 2회 후 성공", account(fails(2, 5) + [success(DAY + timedelta(seconds=10))]), 0, "무대응"),
        ("02", "BF 경계 N-1: 1분 실패 9회", account(fails(9, 5)), 0, "무대응"),
        ("03", "BF 의심: 1분 실패 10회", account(fails(10, 5)), 20, "기록"),
        ("04", "BF 위험: 1분 실패 15회", account(fails(15, 4)), 40, "경보"),
        ("05", "BF 위험 상단: 1분 실패 19회", account(fails(19, 3)), 40, "경보"),
        ("06", "BF 고위험: 1분 실패 20회", account(fails(20, 3)), 60, "차단"),
        ("07", "저속 BF: 20초 간격 15회(1분 최대 4회, 5분 15회)", account(fails(15, 20)), 20, "기록"),
        ("08", "다중 윈도우 동시 충족: 1분 25회 → 최고 강도 1개만", account(fails(25, 2)), 60, "차단"),
        ("09", "성공 전환: BF 의심 + 성공", account(ev9), 30, "기록"),
        ("10", "BF 미달 성공 전환: 실패 6회 + 성공 → 가산 없음",
         account(fails(6, 5) + [success(DAY + timedelta(seconds=40))]), 0, "무대응"),
        ("11", "민감 API 성공 3분 후 (+20 +15)",
         account(ev9 + [ev(s9 + timedelta(minutes=3), "/api/Users", "GET", 200)]), 65, "차단"),
        ("12", "민감 API 성공 12분 후 (+20 +5)",
         account(ev9 + [ev(s9 + timedelta(minutes=12), "/api/Users", "GET", 200)]), 55, "경보"),
        ("13", "민감 API 성공 20분 후 (+20, 보너스 없음)",
         account(ev9 + [ev(s9 + timedelta(minutes=20), "/rest/order-history/orders", "GET", 200)]), 50, "경보"),
        ("14", "허니토큰 접근 (실패 1회라도 +100)",
         account(fails(1, 5), {"account_classes": {"honeytoken"}}), 100, "즉시차단+잠금"),
        ("15", "관리자 계정: BF + 성공 (+20)", account(ev9, {"account_classes": {"admin"}}), 50, "경보"),
        ("16", "관리자 계정 단독 성공 (BF 없으면 가산 없음)",
         account([success(DAY)], {"account_classes": {"admin"}}), 0, "무대응"),
        ("17", "휴면 계정 성공 + 신규 IP (+20 +5)",
         account([success(DAY)], {"account_classes": {"dormant"}, "is_new_ip": True}), 25, "기록"),
        ("18", "비정상 시간대(KST 03시) + 재공격 이력 (+10 +20)",
         account(fails(1, 5, start=NIGHT), {"is_repeat_attacker": True}), 30, "기록"),
        ("19", "업로드 위장: invoice.pdf.php (허용 밖 +40, 이중 확장자 +20)",
         upload([{"request_length": 2000, "ts": "t"}], [{"filename": "invoice.pdf.php", "size": 1500, "ts": "t"}]),
         60, "차단"),
    ]
    extra = [
        ("E1", "권한변경: 비번 변경 성공 3분 후 (+40)",
         account(ev9 + [ev(s9 + timedelta(minutes=3), "/rest/user/change-password", "GET", 200)]), 70, "차단"),
        ("E2", "권한변경: 계정정보 수정(PUT /api/Users) 3분 후 (+40, 민감API 아님)",
         account(ev9 + [ev(s9 + timedelta(minutes=3), "/api/Users/22", "PUT", 200)]), 70, "차단"),
        ("E3", "권한변경 12분 후 (+20)",
         account(ev9 + [ev(s9 + timedelta(minutes=12), "/rest/user/change-password", "GET", 200)]), 50, "경보"),
        ("E4", "권한변경 20분 후 (+0)",
         account(ev9 + [ev(s9 + timedelta(minutes=20), "/rest/user/change-password", "GET", 200)]), 30, "기록"),
        ("E5", "권한변경 실패(401)는 가산 없음",
         account(ev9 + [ev(s9 + timedelta(minutes=3), "/rest/user/change-password", "GET", 401)]), 30, "기록"),
        ("E6", "정상 업로드: report.pdf 1회",
         upload([{"request_length": 2000, "ts": "t"}], [{"filename": "report.pdf", "size": 1500, "ts": "t"}]),
         0, "무대응"),
    ]
    return cases, extra


def run(title, cases):
    print(f"== {title}")
    passed = 0
    for no, name, (score, lv, reasons), exp_score, exp_lv in cases:
        ok = (score == exp_score and lv == exp_lv)
        passed += ok
        mark = "PASS" if ok else "FAIL"
        detail = ", ".join(reasons) if reasons else "-"
        print(f"[{mark}] {no} {name}")
        print(f"        기대 {exp_score:>3} {exp_lv} / 실제 {score:>3} {lv} | {detail}")
    return passed, len(cases)


def main():
    cases, extra = build_cases()
    p1, n1 = run("확정본 대표 시나리오", cases)
    p2, n2 = run("추가: 권한변경·정상 업로드", extra)
    print(f"\n결과: 대표 {p1}/{n1}, 추가 {p2}/{n2}")
    print("OK" if (p1 == n1 and p2 == n2) else "FAILED")
    return 0 if (p1 == n1 and p2 == n2) else 1


if __name__ == "__main__":
    sys.exit(main())
