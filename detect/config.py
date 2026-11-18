import os
from dotenv import load_dotenv

load_dotenv()

OS_HOST = os.getenv("OS_HOST")
OS_PORT = int(os.getenv("OS_PORT", "443"))
OS_USER = os.getenv("OS_USER")
OS_PASS = os.getenv("OS_PASS")
NACL_ID = os.getenv("NACL_ID")
REGION = os.getenv("REGION", "ap-northeast-2")
POLL_SEC = int(os.getenv("POLL_SEC", "10"))


def _check_ascii(name: str, value: str) -> None:
    """OpenSearch Basic Auth 헤더(urllib3.make_headers)는 내부적으로 latin-1로
    인코딩한다. .env.example의 플레이스홀더(예: OS_PASS=여기_비번_채우기)를
    실제 값으로 안 바꾸고 그대로 두면 한글이 latin-1 인코딩 범위를 벗어나
    UnicodeEncodeError가 난다.

    이 검사를 여기(config.py, 모듈 로드 시점)에서 안 하면 opensearch_client.py가
    import되는 순간(= main()의 check_required()가 실행되기도 전) 바로 예외가
    터져서 원인을 알기 어려운 트레이스백만 남는다. 그래서 다른 모든 모듈이
    import되기 전에, 여기서 가장 먼저 걸러낸다.
    """
    if value and not value.isascii():
        raise RuntimeError(
            f".env의 {name} 값에 한글/특수문자가 포함되어 있습니다: {value!r}\n"
            f".env.example의 플레이스홀더를 실제 값으로 바꾸지 않고 그대로 "
            f"두었을 가능성이 높습니다. nano ~/kdt-detect/.env 로 열어서 "
            f"{name} 값을 실제(영문/숫자) 값으로 채워주세요."
        )


_check_ascii("OS_USER", OS_USER)
_check_ascii("OS_PASS", OS_PASS)

_wl = os.getenv("WHITELIST_IPS", "")
WHITELIST_IPS = {ip.strip() for ip in _wl.split(",") if ip.strip()}

# --- 네트워크1(리버스쉘→C2) 시나리오용 ---
# 인덱스명·로그 경로는 더 이상 여기서 관리하지 않는다 -> paths.py(log_paths.json 로더) 참고.
# (예전엔 SURICATA_INDEX를 .env에서 읽었지만, "로그 경로는 log_paths.json 하나로
#  모은다"는 원칙에 따라 옮김. .env엔 비밀값/리소스 id만 남긴다.)

# C2 아웃바운드 격리에 쓸 NACL. Web EC2가 속한 서브넷의 NACL을 지정.
# 계정 시나리오의 인바운드 차단과 같은 NACL(같은 서브넷)이면 .env에서
# WEB_NACL_ID를 따로 안 채워도 NACL_ID를 그대로 쓴다.
#
# 주의: os.getenv("WEB_NACL_ID", NACL_ID)로 쓰면 안 됨 — .env에
# WEB_NACL_ID= (빈 값)로 키 자체가 존재하면 os.getenv는 "키가 있다"고
# 판단해서 기본값(NACL_ID)을 적용하지 않고 빈 문자열을 그대로 반환한다.
# 그래서 "빈 문자열이면 대체"하는 or 방식을 쓴다.
WEB_NACL_ID = os.getenv("WEB_NACL_ID") or NACL_ID


def check_required() -> None:
    """필수 값이 비어있으면 즉시 실패시켜 실수(빈 .env로 운영)를 조기에 잡는다."""
    missing = [
        name
        for name, val in [
            ("OS_HOST", OS_HOST),
            ("OS_USER", OS_USER),
            ("OS_PASS", OS_PASS),
            ("NACL_ID", NACL_ID),
        ]
        if not val
    ]
    if missing:
        raise RuntimeError(
            f".env에 값이 비어있습니다: {', '.join(missing)}. "
            f".env.example을 참고해서 채워주세요."
        )
