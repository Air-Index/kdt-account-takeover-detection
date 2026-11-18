# -*- coding: utf-8 -*-
"""위험도 점수 계산 (확정본 2026-08-27 반영)
--------------
detect.py 가 fetch_recent()로 받은 {ip: [event,...]}(nginx-access) 를 받아
IP별 총점을 낸다. 계정 식별이 필요한 신호(허니토큰/관리자/퇴사휴면)와
IP 이력 신호(신규 IP/재공격)는 detect.py(enrich)가 조회해 aux 로 주입한다.

aux 형식: {ip: {"is_new_ip": bool, "is_repeat_attacker": bool,
               "account_classes": set([...])}}   # 없으면 전부 무신호로 처리
"""
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from zoneinfo import ZoneInfo
import thresholds as T

_KST = ZoneInfo("Asia/Seoul")


# ---------- 필드 정규화 ----------
def _parse_ts(raw: str) -> Optional[datetime]:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _get_uri(e: dict) -> str:
    return str(e.get("request_uri") or e.get("uri") or "")


def _get_method(e: dict) -> str:
    return str(e.get("request_method") or e.get("method") or "")


def _get_status(e: dict) -> Optional[int]:
    try:
        return int(e.get("status"))
    except (TypeError, ValueError):
        return None


def _sorted_events(evs: List[dict]) -> List[dict]:
    return sorted(evs, key=lambda e: e.get("@timestamp") or "")


def _max_count_in_window(times: List[datetime], minutes: int) -> int:
    if not times:
        return 0
    ordered = sorted(times)
    window = timedelta(minutes=minutes)
    left = 0
    best = 0
    for right, current in enumerate(ordered):
        while left <= right and current - ordered[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def _login_times(evs: List[dict], status: Optional[int]) -> List[datetime]:
    """POST /login 이벤트 시각. status=None이면 상태 무관(모든 로그인 시도)."""
    out = []
    for e in evs:
        if _get_uri(e) != T.LOGIN_URI:
            continue
        if _get_method(e).upper() != "POST":
            continue
        if status is not None and _get_status(e) != status:
            continue
        ts = _parse_ts(e.get("@timestamp"))
        if ts is not None:
            out.append(ts)
    return out


# ---------- 개별 신호 ----------
def _bf_tier_and_score(evs: List[dict]):
    """브루트포스 3단계. 여러 윈도우가 동시에 걸리면 가장 높은 강도 1개만 적용.
    반환: (tier, score)  tier 0=없음 1=의심 2=위험 3=고위험"""
    fails = _login_times(evs, 401)
    if not fails:
        return 0, 0
    tier = 0
    for minutes, (susp, danger, crit) in T.BF_TIER_WINDOWS.items():
        c = _max_count_in_window(fails, minutes)
        if c >= crit:
            t = 3
        elif c >= danger:
            t = 2
        elif c >= susp:
            t = 1
        else:
            t = 0
        tier = max(tier, t)
    score = {0: 0, 1: T.SCORE_BF_SUSPECT, 2: T.SCORE_BF_DANGER, 3: T.SCORE_BF_CRITICAL}[tier]
    return tier, score


def _find_success_transition(evs_sorted: List[dict]) -> Optional[dict]:
    """5분 내 로그인 실패 5회 이상 뒤 이어지는 200 성공만 성공 전환으로 인정."""
    failures = []
    window = timedelta(minutes=T.SUCCESS_TRANSITION_WINDOW_MIN)
    for e in evs_sorted:
        if _get_uri(e) != T.LOGIN_URI or _get_method(e).upper() != "POST":
            continue
        ts = _parse_ts(e.get("@timestamp"))
        if ts is None:
            continue
        st = _get_status(e)
        if st == 401:
            failures.append(ts)
        elif st == 200:
            recent = [f for f in failures if timedelta(0) <= ts - f <= window]
            if len(recent) >= T.SUCCESS_TRANSITION_MIN_FAILURES:
                return e
            failures = []
    return None


def _sensitive_after_success(evs_sorted: List[dict], success_ts: datetime) -> int:
    """성공 후 민감 API 접근: 기본 +20 (1회) + 경과시간 감쇠 보너스."""
    if success_ts is None:
        return 0
    earliest = None
    scan = timedelta(minutes=T.POST_SUCCESS_SCAN_MIN)
    for e in evs_sorted:
        ts = _parse_ts(e.get("@timestamp"))
        if ts is None or ts <= success_ts or ts - success_ts > scan:
            continue
        if _get_status(e) != 200:
            continue
        if _get_method(e).upper() != "GET":   # 조회(GET)만 민감API — 쓰기(변경)는 권한변경이 담당
            continue
        uri = _get_uri(e)
        if any(p in uri for p in T.SENSITIVE_API_PATTERNS):
            if earliest is None or ts < earliest:
                earliest = ts
    if earliest is None:
        return 0
    score = T.SCORE_SENSITIVE_API_BASE
    elapsed_min = (earliest - success_ts).total_seconds() / 60.0
    bonus = 0
    for limit, pts in T.SENSITIVE_API_TIME_BONUS:
        if elapsed_min <= limit:
            bonus = pts
            break
    return score + bonus


def _perm_change_after_success(evs_sorted: List[dict], success_ts: datetime) -> int:
    """성공 후 권한/계정정보 변경(쓰기) 접근: 경과시간 구간점수(기본점수 없음).
    - 비번변경(GET /rest/user/change-password)·계정정보/권한변경(쓰기 /api/Users) 대상
    - 성공(2xx; 201 포함)한 변경만 인정, 동일 창 1회만 가산(가장 이른 것)."""
    if success_ts is None:
        return 0
    earliest = None
    scan = timedelta(minutes=T.POST_SUCCESS_SCAN_MIN)
    for e in evs_sorted:
        ts = _parse_ts(e.get("@timestamp"))
        if ts is None or ts <= success_ts or ts - success_ts > scan:
            continue
        st = _get_status(e)
        if st is None or not (200 <= st < 300):   # 성공한 변경(2xx)만
            continue
        uri = _get_uri(e)
        method = _get_method(e).upper()
        for pat, methods in T.PERM_CHANGE_RULES:
            if pat in uri and (methods is None or method in methods):
                if earliest is None or ts < earliest:
                    earliest = ts
                break
    if earliest is None:
        return 0
    elapsed_min = (earliest - success_ts).total_seconds() / 60.0
    for limit, pts in T.PERM_CHANGE_TIME_SCORE:   # [(5,40),(10,30),(15,20)]
        if elapsed_min <= limit:
            return pts
    return 0   # 15분 초과 = +0


def _offhours(evs: List[dict]) -> int:
    """KST 00~06시 로그인 시도(성공/실패 무관) 존재 시 +10 (1회)."""
    for ts in _login_times(evs, None):
        hour = ts.astimezone(_KST).hour
        s, e = T.OFFHOURS_START_HOUR, T.OFFHOURS_END_HOUR
        off = (s <= hour < e) if s <= e else (hour >= s or hour < e)
        if off:
            return T.SCORE_OFFHOURS
    return 0


# ---------- 결합 ----------
def score_detailed(events: Dict[str, List[dict]], aux: Optional[dict] = None) -> Dict[str, dict]:
    aux = aux or {}
    result = {}
    for ip, evs in events.items():
        evs_sorted = _sorted_events(evs)
        a = aux.get(ip, {})
        classes = set(a.get("account_classes") or [])
        has_success = len(_login_times(evs_sorted, 200)) > 0

        total = 0
        reasons = []

        # ① 브루트포스 3단계
        bf_tier, bf_score = _bf_tier_and_score(evs_sorted)
        if bf_score:
            total += bf_score
            reasons.append({1: "BF의심", 2: "BF위험", 3: "BF고위험"}[bf_tier] + f"+{bf_score}")

        # ② 성공 전환 (BF 의심 이상 연계 시)
        succ = _find_success_transition(evs_sorted)
        if succ is not None and bf_tier >= 1:
            total += T.SCORE_SUCCESS_TRANSITION
            reasons.append(f"성공전환+{T.SCORE_SUCCESS_TRANSITION}")

        # ③ 계정 중요도 (Suricata 계정층)
        if "honeytoken" in classes:
            total += T.SCORE_HONEYTOKEN
            reasons.append(f"허니토큰+{T.SCORE_HONEYTOKEN}")
        if "admin" in classes and bf_tier >= 1 and has_success:
            total += T.SCORE_ADMIN_LOGIN
            reasons.append(f"관리자로그인+{T.SCORE_ADMIN_LOGIN}")
        if "dormant" in classes:
            total += T.SCORE_DORMANT_LOGIN
            reasons.append(f"휴면로그인+{T.SCORE_DORMANT_LOGIN}")

        # ④ 로그인 이상징후
        if a.get("is_new_ip") and has_success:
            total += T.SCORE_NEW_IP
            reasons.append(f"신규IP+{T.SCORE_NEW_IP}")
        oh = _offhours(evs_sorted)
        if oh:
            total += oh
            reasons.append(f"비정상시간대+{oh}")

        # ⑤ 재공격 이력 IP
        if a.get("is_repeat_attacker"):
            total += T.SCORE_REPEAT_ATTACKER
            reasons.append(f"재공격이력+{T.SCORE_REPEAT_ATTACKER}")

        # ⑥ 후속 민감 API (성공 후 시간감쇠)
        if succ is not None:
            sens = _sensitive_after_success(evs_sorted, _parse_ts(succ.get("@timestamp")))
            if sens:
                total += sens
                reasons.append(f"민감API+{sens}")

        # ⑦ 후속 권한/계정정보 변경 (성공 후 시간감쇠, 쓰기)
        if succ is not None:
            perm = _perm_change_after_success(evs_sorted, _parse_ts(succ.get("@timestamp")))
            if perm:
                total += perm
                reasons.append(f"권한변경+{perm}")

        result[ip] = {"score": total, "reasons": reasons}
    return result


def score(events: Dict[str, List[dict]], aux: Optional[dict] = None) -> Dict[str, int]:
    """하위호환: IP별 총점만 반환."""
    return {ip: d["score"] for ip, d in score_detailed(events, aux).items()}
