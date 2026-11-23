# -*- coding: utf-8 -*-
"""kdt-detect 임계값·점수 상수 (확정본 '임계값 및 점수표 3.docx' 2026-08-27 반영)
- 계정 시나리오: 확정본 점수표로 전면 교체 (BF 3단계 + 계정층 + 이상징후 + 민감API 시간감쇠)
- 네트워크1 / 업로드 시나리오 절은 기존값 그대로 보존.
"""

# ============================================================
# 계정 탈취 시나리오 (확정본 2026-08-27)
# ============================================================
LOGIN_URI = "/rest/user/login"

# --- 브루트포스 다중 윈도우 3단계 (분: (의심, 위험, 고위험) 회수) ---
# 여러 윈도우가 동시에 충족되면 가장 높은 강도 1개만 가산(scoring에서 처리).
BF_TIER_WINDOWS = {
    1:  (10, 15, 20),
    5:  (15, 20, 25),
    30: (15, 20, 25),
    60: (12, 18, 24),
}
SCORE_BF_SUSPECT = 20    # 의심
SCORE_BF_DANGER = 40     # 위험
SCORE_BF_CRITICAL = 60   # 고위험

# --- 인증 결과 ---
SCORE_SUCCESS_TRANSITION = 10   # 반복 실패 후 로그인 성공 (BF 의심 이상 연계 시)  [확정본 30→10]
SCORE_REPEAT_ATTACKER = 20      # 기존 공격 이력 IP 재접속/재공격
SUCCESS_TRANSITION_MIN_FAILURES = 5
SUCCESS_TRANSITION_WINDOW_MIN = 5

# --- 계정 중요도 (Suricata 계정층 alert 기반) ---
SCORE_ADMIN_LOGIN = 20      # 관리자 계정 로그인 성공 (BF 연계 시에만 가산)
SCORE_DORMANT_LOGIN = 20    # 퇴사자/휴면 계정 로그인 성공
SCORE_HONEYTOKEN = 100      # 허니토큰 계정 접근 (즉시 고위험)

# --- 로그인 이상징후 ---
SCORE_NEW_IP = 5            # 신규 IP에서 로그인 성공
SCORE_OFFHOURS = 10         # KST 00:00~06:00 접속
SCORE_MULTI_IP = 10         # 동일 계정 단시간 다중 IP  [한계: 계정 식별 불가 → 미구현]
OFFHOURS_START_HOUR = 0
OFFHOURS_END_HOUR = 6

# --- 후속 행위: 민감 API (BF 후 성공 후, 시간 감쇠) ---
SCORE_SENSITIVE_API_BASE = 20
SENSITIVE_API_TIME_BONUS = [(5, 15), (10, 10), (15, 5)]   # (경과분<=, 추가); 초과 시 기본 +20만
POST_SUCCESS_SCAN_MIN = 60
SENSITIVE_API_PATTERNS = [
    "/api/Users",
    "/rest/admin/",
    "/rest/order-history/orders",
]

# --- 후속 행위: 권한/계정정보 변경 (성공 후, 구간점수만 / 기본점수 없음) ---
# 실측(2026-08-28) Juice Shop 엔드포인트:
#   비번변경        GET  /rest/user/change-password  (앱이 GET으로 처리 → 메서드 무관)
#   계정정보/권한변경 POST·PUT·PATCH·DELETE /api/Users (쓰기 → GET 조회는 민감API가 담당)
# 규칙: (URI 부분일치, 허용 메서드 tuple 또는 None=전체). 성공(2xx; 201 포함)만 인정.
PERM_CHANGE_TIME_SCORE = [(5, 40), (10, 30), (15, 20)]   # (경과분<=, 점수); 초과 시 +0
PERM_CHANGE_RULES = [
    ("/rest/user/change-password", None),
    ("/api/Users", ("POST", "PUT", "PATCH", "DELETE")),
]

# --- 대응 구간 (확정본 등급표) ---
# 0~19 정상/관찰 · 20~39 의심(기록) · 40~59 위험(경보) · 60+ 고위험(자동차단)
RECORD_MIN = 20
ALERT_MIN = 40
BLOCK_MIN = 60
LOCK_MIN = 90     # 확정본 미규정 — 기존 계정 보호성 잠금 유지

# --- Suricata 계정층 마커 (local.rules SID 1000401~ 의 msg와 정합) ---
HONEYTOKEN_ACCOUNTS = ["honey01@kdt.local"]
ADMIN_ACCOUNTS = ["admin02@kdt.local", "admin03@kdt.local", "admin04@kdt.local"]
DORMANT_ACCOUNTS = ["dormant01@kdt.local", "dormant02@kdt.local"]
ACCOUNT_ALERT_SIGNATURES = {
    "KDT Honeytoken Login: honey01@kdt.local": "honeytoken",
    "KDT Admin Login: admin02@kdt.local": "admin",
    "KDT Admin Login: admin03@kdt.local": "admin",
    "KDT Admin Login: admin04@kdt.local": "admin",
    "KDT Dormant Login: dormant01@kdt.local": "dormant",
    "KDT Dormant Login: dormant02@kdt.local": "dormant",
}

# ============================================================
# 네트워크1 — 리버스 쉘/C2 (기존값 보존, 변경 없음)
# ============================================================
OUTBOUND_ALLOWLIST_IPS: list = ["10.27.40.41", "10.27.0.0/16", "169.254.0.0/16",
                               "ff00::/8", "fe80::/10"]   # [개선 2026.11] IPv6 멀티캐스트·링크로컬
# [개선 2026.11] 원본엔 {80, 443}이 정의만 되어 있고 어디서도 쓰이지 않았다(network_scoring이 포트를 안 봄).
# 이제 "이 포트로 가는 저위험 이벤트는 정상 통신"으로 실제 적용한다. 123 = NTP(시간 동기화) 추가.
# 고위험 alert·셸 시그니처는 포트와 상관없이 계속 평가한다(443으로 위장한 C2 대비).
OUTBOUND_ALLOWLIST_PORTS = {80, 443, 123}
SHELL_SIGNATURES = ["/bin/sh", "/bin/bash", "nc ", "python -c", "bash -i"]
REPEAT_CONNECTION_WINDOW_MIN = 5
REPEAT_CONNECTION_THRESHOLD = 3
CRITICAL_SEVERITY_VALUES = {"critical", 1, "1"}
NETWORK_SEQUENCE_WINDOW_MIN = 1
WEB_EXEC_URI_MARKERS: list = ["/__kdt_rce_simulate"]
NET_SCORE_WEB_EXEC = 20
NET_SCORE_ABNORMAL_OUTBOUND = 20
NET_SCORE_HIGH_RISK_ALERT = 60
NET_SCORE_REPEAT_SESSION = 20
NET_ALERT_MIN = 40
NET_BLOCK_MIN = 80
NET_CRITICAL_MIN = 100

# ============================================================
# 파일 업로드 검증 우회 시나리오 (기존값 보존, 변경 없음)
# ============================================================
UPLOAD_ENDPOINT = "/file-upload"
UPLOAD_ALLOWED_EXT = {"pdf", "zip"}
UPLOAD_MAX_BYTES = 100000
UPLOAD_REPEAT_THRESHOLD = 3
UPLOAD_FETCH_WINDOW_MIN = 5
UPLOAD_SCORE_BADEXT = 40
UPLOAD_SCORE_DOUBLEEXT = 20
UPLOAD_SCORE_OVERSIZE = 20
UPLOAD_SCORE_REPEAT = 20
UPLOAD_ALERT_MIN = 40
UPLOAD_BLOCK_MIN = 60
UPLOAD_CRITICAL_MIN = 100
