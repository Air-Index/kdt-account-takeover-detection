"""
경로 로더
--------
log_paths.json 하나에 로그 관련 경로·인덱스명을 모아두고, 이 모듈이 읽어서
다른 파일들에게 상수 형태로 나눠준다. 안내데스크(config.py)가 .env를
읽어주는 것과 같은 역할인데, 대상이 비밀값이 아니라 "경로"라는 점만 다르다.

로그 경로를 바꿔야 하면 이 파일이 아니라 log_paths.json만 고치면 된다.
"""

import json
import os

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PATHS_FILE = os.path.join(_THIS_DIR, "log_paths.json")

try:
    with open(_PATHS_FILE, encoding="utf-8") as f:
        _raw = json.load(f)
except FileNotFoundError:
    raise RuntimeError(
        f"{_PATHS_FILE} 이 없습니다. log_paths.json이 kdt-detect/ 바로 "
        f"아래에 있는지 확인하세요."
    )


def _resolve_local(path: str) -> str:
    """상대경로면 이 프로젝트 루트 기준 절대경로로 바꿔준다.
    (감시 프로세스를 어느 디렉토리에서 실행하든 logs/ 위치가 항상 동일하게)
    """
    if os.path.isabs(path):
        return path
    return os.path.join(_THIS_DIR, path)


def _get(*keys):
    node = _raw
    for k in keys:
        try:
            node = node[k]
        except KeyError:
            raise KeyError(
                f"log_paths.json에 {'.'.join(keys)} 키가 없습니다. "
                f"파일 구조가 바뀌었으면 paths.py도 같이 확인하세요."
            )
    return node


# --- Nginx access log (계정 탈취 시나리오 주 로그원) ---
NGINX_ACCESS_INDEX = _get("logs", "nginx_access", "opensearch_index")
# ⚙️ [환경별 확인] Web EC2 상의 실제 원본 로그 경로. Python이 직접 읽지는
#    않고(Fluent Bit이 읽어서 OpenSearch로 보냄) 참고/문서화 목적.
NGINX_ACCESS_SOURCE_PATH = _get("logs", "nginx_access", "source_path")

# --- Suricata EVE JSON (네트워크1 시나리오 주 로그원) ---
SURICATA_EVE_INDEX = _get("logs", "suricata_eve", "opensearch_index")
# ⚙️ [환경별 확인] Suricata EC2 상의 실제 EVE JSON 경로 (참고/문서화 목적).
SURICATA_EVE_SOURCE_PATH = _get("logs", "suricata_eve", "source_path")

# --- 관리 EC2 로컬 증적 로그 ---
RESPONSE_LOG_PATH = _resolve_local(_get("logs", "response_log", "local_path"))
FORENSICS_LOG_PATH = _resolve_local(_get("logs", "forensics_log", "local_path"))
