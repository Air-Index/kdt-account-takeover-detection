from opensearchpy import OpenSearch
import config
import paths

client = OpenSearch(
    hosts=[{"host": config.OS_HOST, "port": config.OS_PORT}],
    http_auth=(config.OS_USER, config.OS_PASS),
    use_ssl=True,
    verify_certs=False,
)


def fetch_recent(index=None, minutes=1):
    """최근 N분 로그를 src_ip별로 모으기.

    index를 안 넘기면 log_paths.json에 정의된 Nginx 인덱스(paths.NGINX_ACCESS_INDEX)를
    기본으로 쓴다. 인덱스명을 바꿔야 하면 여기가 아니라 log_paths.json을 고칠 것.

    반환: {src_ip: [event_dict, ...]}
    event_dict는 최소한 @timestamp, status, uri, method, src_ip 필드를
    포함한다고 가정 (Fluent Bit 파이프라인에서 정규화됐다는 전제).
    ⚙️ [환경별 필수 확인] 이 필드명들이 실제 OpenSearch 인덱스 매핑과
       다르면, scoring.py의 e.get("uri") 등도 같이 바꿔야 함.
    """
    if index is None:
        index = paths.NGINX_ACCESS_INDEX

    q = {
        "query": {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        "size": 2000,
        "sort": [{"@timestamp": "asc"}],
    }
    try:
        res = client.search(index=index, body=q)
    except Exception as e:
        print("조회 실패(인덱스 없음 등):", e)   # 로그 인입 전엔 정상
        return {}

    events = {}
    for hit in res["hits"]["hits"]:
        s = hit["_source"]
        ip = s.get("src_ip")
        if not ip:
            # src_ip가 없는 이벤트를 그냥 None 키로 묶으면, 이후 scoring에서
            # "None IP"에 점수가 매겨지고 block_nacl(None, ...)까지 호출돼
            # 잘못된 CIDR("None/32")로 AWS 예외가 난다. 필드 누락은 여기서
            # 걸러낸다 (환경별 필드 매핑 확인 필요 — 계속 스킵되면 Fluent Bit
            # 파이프라인의 src_ip 매핑을 의심할 것).
            continue
        events.setdefault(ip, []).append(s)
    return events


def fetch_events(index: str, minutes: int = 5):
    """최근 N분 로그를 원본 리스트 그대로 반환 (ip별 그룹핑 없음).

    네트워크 시나리오는 웹 공격자 src_ip와 C2 목적지 dst_ip를 동시에
    다뤄야 해서, fetch_recent()처럼 하나의 ip 필드로 그룹핑하면 안 된다.

    index는 호출하는 쪽(network_detect.py)에서 paths.NGINX_ACCESS_INDEX /
    paths.SURICATA_EVE_INDEX를 넘겨준다. 인덱스명을 바꿔야 하면 여기가
    아니라 log_paths.json을 고칠 것.
    """
    q = {
        "query": {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        "size": 2000,
        "sort": [{"@timestamp": "asc"}],
    }
    try:
        res = client.search(index=index, body=q)
    except Exception as e:
        print(f"조회 실패({index}, 인덱스 없음 등):", e)
        return []
    return [hit["_source"] for hit in res["hits"]["hits"]]
