"""
네트워크1(리버스 쉘 → C2) 위험도 점수
------------------------------------
계정 시나리오(scoring.py)와 다른 점: 여기서는 IP가 하나가 아니라 **둘**이다.

  - web_attacker_ip : 웹쉘을 올린 최초 공격자 (Nginx 로그의 src_ip)
  - c2_dest_ip       : 웹서버가 역연결하는 외부 C2 (Suricata flow/alert의 목적지)

이 둘을 혼동하면 엉뚱한 IP를 차단하게 되므로, 반드시 구분해서 반환한다.
(문서 "대응 대상 분리" 표 참고)

입력:
  nginx_events    : opensearch_client.fetch_events(paths.NGINX_ACCESS_INDEX, ...) 결과
  suricata_events : opensearch_client.fetch_events(paths.SURICATA_EVE_INDEX, ...) 결과

suricata_events의 각 이벤트는 최소 다음 필드를 기대한다 (실제 EVE 필드명이
다르면 _get_dest_ip / _get_severity 쪽만 고치면 됨):
  @timestamp, src_ip(내부 웹서버), dest_ip 또는 dst_ip(외부),
  event_type("flow"|"alert"), alert.signature, alert.severity

출력: List[NetworkIncident] — 점수 높은 순.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import thresholds as T


@dataclass
class NetworkIncident:
    c2_dest_ip: str
    web_attacker_ip: Optional[str]
    score: int
    reasons: List[str] = field(default_factory=list)
    evidence: List[dict] = field(default_factory=list)
    # 실제 셸 시그니처/critical alert(N-②④)가 있었는지. False면 "허용목록에
    # 없는 목적지 + 반복연결"만으로 점수가 쌓인 것일 수 있어, 자동 차단 전에
    # 이 플래그를 반드시 확인해야 한다 (network_detect.py의 respond() 참고).
    has_high_risk_signal: bool = False


def _parse_ts(raw) -> Optional[datetime]:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None


def _get_dest_ip(e: dict) -> Optional[str]:
    # ⚙️ [환경별 필수 확인] 실제 Suricata EVE JSON에서 목적지 IP 필드명이
    #    dest_ip/dst_ip/network_dst_ip 중 무엇도 아니면 여기에 실제
    #    필드명을 추가할 것. (Suricata 기본 EVE는 보통 "dest_ip")
    return e.get("dest_ip") or e.get("dst_ip") or e.get("network_dst_ip")


def _get_severity(e: dict) -> Optional[str]:
    # ⚙️ [환경별 필수 확인] alert.severity 필드 위치/이름이 실제 EVE
    #    스키마와 다르면 수정. thresholds.CRITICAL_SEVERITY_VALUES와
    #    짝을 맞춰야 함.
    alert = e.get("alert") or {}
    return alert.get("severity") or e.get("severity")


def _is_high_risk(e: dict) -> bool:
    sev = _get_severity(e)
    return sev in T.CRITICAL_SEVERITY_VALUES


def _is_allowlisted(dest_ip: str, dest_port=None) -> bool:
    import ipaddress
    for entry in T.OUTBOUND_ALLOWLIST_IPS:
        try:
            if "/" in str(entry):
                if ipaddress.ip_address(dest_ip) in ipaddress.ip_network(entry, strict=False):
                    return True
            elif dest_ip == entry:
                return True
        except ValueError:
            continue
    return False


def _is_allowed_port(e: dict) -> bool:
    """[개선 2026.11] 목적지 포트가 허용 포트(80/443/123)인가."""
    try:
        return int(e.get("dest_port")) in T.OUTBOUND_ALLOWLIST_PORTS
    except (TypeError, ValueError):
        return False


def _has_shell_signature(e: dict) -> bool:
    alert = e.get("alert") or {}
    sig = (alert.get("signature") or "") + " " + str(e.get("payload_printable", ""))
    sig = sig.lower()
    return any(s.lower() in sig for s in T.SHELL_SIGNATURES)


def _event_uri(e: dict) -> str:
    """Nginx 실제 필드와 기존 예비 필드를 모두 지원한다."""
    return str(e.get("request_uri") or e.get("uri") or "")


def _find_preceding_web_exec(
    nginx_events_sorted: List[dict], before_ts: datetime
) -> Optional[dict]:
    """
    C2 이벤트 직전 NETWORK_SEQUENCE_WINDOW_MIN 이내의 웹 실행 마커를 찾는다.

    request_uri/uri를 모두 지원하고, src_ip가 있는 가장 최근 요청만 반환한다.
    마커가 비어 있으면 상관분석을 수행하지 않는다.
    """
    if not T.WEB_EXEC_URI_MARKERS:
        return None

    window = timedelta(minutes=T.NETWORK_SEQUENCE_WINDOW_MIN)
    best = None

    for e in nginx_events_sorted:
        ts = _parse_ts(e.get("@timestamp"))

        if ts is None or ts > before_ts:
            continue
        if before_ts - ts > window:
            continue
        if not e.get("src_ip"):
            continue

        uri = _event_uri(e)

        if any(marker in uri for marker in T.WEB_EXEC_URI_MARKERS):
            best = e

    return best


def score_network(
    nginx_events: List[dict], suricata_events: List[dict]
) -> List[NetworkIncident]:
    nginx_sorted = sorted(nginx_events, key=lambda e: e.get("@timestamp") or "")

    # dest_ip별로 아웃바운드 관련 이벤트 묶기
    by_dest: Dict[str, List[dict]] = {}
    for e in suricata_events:
        dest_ip = _get_dest_ip(e)
        if not dest_ip:
            continue
        # [개선 2026.11] 허용 포트로 가는 저위험 이벤트(NTP·웹 업데이트 등)는 정상 통신으로 제외.
        # 원본에서는 NTP(UDP 123)가 "허용목록 외 신규 아웃바운드 + 재연결"로 40점 보류 경보가 됐다.
        if _is_allowed_port(e) and not (_is_high_risk(e) or _has_shell_signature(e)):
            continue
        by_dest.setdefault(dest_ip, []).append(e)

    incidents: List[NetworkIncident] = []

    for dest_ip, evs in by_dest.items():
        if _is_allowlisted(dest_ip):
            continue  # N-① 허용 목록 내 목적지는 정상

        evs_sorted = sorted(evs, key=lambda e: e.get("@timestamp") or "")
        score = 0
        reasons = []

        # N-① 비정상 아웃바운드 (허용 목록에 없으므로 이미 여기까지 왔다는 것 자체가 신호)
        score += T.NET_SCORE_ABNORMAL_OUTBOUND
        reasons.append(f"허용목록 외 목적지 {dest_ip}로 신규 아웃바운드")

        # N-②④ 고위험 alert / 셸 시그니처
        high_risk_hits = [e for e in evs_sorted if _is_high_risk(e) or _has_shell_signature(e)]
        if high_risk_hits:
            score += T.NET_SCORE_HIGH_RISK_ALERT
            sigs = {(e.get("alert") or {}).get("signature", "?") for e in high_risk_hits}
            reasons.append(f"고위험 Suricata alert/셸 시그니처: {', '.join(sigs)}")
        # N-③ 반복·장기 세션 (같은 목적지로 짧은 시간 내 재연결)
        if _has_repeated_connections(evs_sorted):
            score += T.NET_SCORE_REPEAT_SESSION
            reasons.append(
                f"{T.REPEAT_CONNECTION_WINDOW_MIN}분 내 동일 목적지 재연결 "
                f"{len(evs_sorted)}건"
            )

        # N-⑤ 웹요청 -> 아웃바운드 시퀀스
        exec_req = None
        best_delta = None
        web_attacker_ip = None

        # 같은 C2 목적지에 이전 이벤트가 남아 있어도 첫 이벤트에 고정하지 않고,
        # 각 C2 이벤트와 가장 가까운 선행 웹 실행 요청을 찾는다.
        # 웹 마커는 고위험 C2/셸 이벤트에만 연결한다.
        # 일반 외부 통신과의 오상관을 방지한다.
        for outbound_event in high_risk_hits:
            c2_ts = _parse_ts(outbound_event.get("@timestamp"))
            if c2_ts is None:
                continue

            candidate = _find_preceding_web_exec(
                nginx_sorted,
                c2_ts,
            )

            if candidate is None:
                continue

            request_ts = _parse_ts(candidate.get("@timestamp"))
            if request_ts is None:
                continue

            delta = c2_ts - request_ts

            if best_delta is None or delta < best_delta:
                best_delta = delta
                exec_req = candidate

        if exec_req is not None:
            score += T.NET_SCORE_WEB_EXEC
            web_attacker_ip = exec_req.get("src_ip")
            reasons.append(
                f"직전 웹 실행 마커 발견 "
                f"(src_ip={web_attacker_ip}, uri={_event_uri(exec_req)})"
            )

        incidents.append(
            NetworkIncident(
                c2_dest_ip=dest_ip,
                web_attacker_ip=web_attacker_ip,
                score=score,
                reasons=reasons,
                evidence=(([exec_req] if exec_req else []) + evs_sorted)[:20],  # 증적은 너무 커지지 않게 상한
                has_high_risk_signal=bool(high_risk_hits),
            )
        )

    incidents.sort(key=lambda i: i.score, reverse=True)
    return incidents


def _has_repeated_connections(evs_sorted: List[dict]) -> bool:
    if len(evs_sorted) < T.REPEAT_CONNECTION_THRESHOLD:
        return False
    window = timedelta(minutes=T.REPEAT_CONNECTION_WINDOW_MIN)
    times = [t for t in (_parse_ts(e.get("@timestamp")) for e in evs_sorted) if t]
    if len(times) < T.REPEAT_CONNECTION_THRESHOLD:
        return False
    times.sort()
    for i in range(len(times) - T.REPEAT_CONNECTION_THRESHOLD + 1):
        span = times[i + T.REPEAT_CONNECTION_THRESHOLD - 1] - times[i]
        if span <= window:
            return True
    return False
