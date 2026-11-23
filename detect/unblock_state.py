# -*- coding: utf-8 -*-
"""운영자 해제 기록 공유 (2026.11 개인 개선에서 추가)

원본에서는 운영자가 NACL 차단을 풀어도 데몬이 그 사실을 몰랐다.
- 재시작하면 조회창(계정 65분·네트워크 7분·업로드 5분) 안의 옛 사건을 다시 채점해 곧바로 재차단했다.
- 재시작하지 않으면 메모리에 '이미 차단함'이 남아, 같은 IP가 새로 공격해도 다시 막지 않았다.
R6에서는 이 때문에 계정 시험마다 65분을 기다렸다.

개선: kdt_nacl.py unblock이 해제한 IP와 시각을 logs/unblocked.json에 남긴다.
세 데몬은 매 주기 이 파일을 읽어
  1) 그 IP의 '해제 시각 이전' 이벤트를 채점에서 뺀다 → 재시작해도 옛 사건으로 재차단하지 않음
  2) 새 해제 기록을 보면 메모리의 차단·보고 상태를 비운다 → 해제 뒤 새 공격은 다시 차단
"""
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List

_HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(_HERE, "logs", "unblocked.json")
KEEP = timedelta(days=1)   # 가장 긴 조회창(65분)보다 충분히 길게 보관


def _parse(raw):
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def load(path: str = PATH) -> Dict[str, datetime]:
    """{ip: 해제 시각(UTC)}. 파일이 없거나 깨져 있으면 빈 값(탐지는 계속)."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    for ip, v in raw.items():
        ts = _parse(v.get("ts") if isinstance(v, dict) else v)
        if ts:
            out[ip] = ts
    return out


def record(ip: str, way: str, rule: int, path: str = PATH, now: datetime = None) -> datetime:
    """해제 기록 추가(하루 지난 기록은 정리). 원자적으로 바꿔 써서 데몬이 반쯤 쓴 파일을 읽지 않게 한다."""
    now = now or datetime.now(timezone.utc)
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        raw = {}
    raw = {k: v for k, v in raw.items()
           if isinstance(v, dict) and _parse(v.get("ts")) and now - _parse(v.get("ts")) < KEEP}
    raw[ip] = {"ts": now.isoformat(), "way": way, "rule": rule}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(raw, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    return now


def before_unblock(ip, ts_raw, state: Dict[str, datetime]) -> bool:
    """이 이벤트가 그 IP의 해제 시각 이전(또는 같은 순간)인가."""
    cut = state.get(ip)
    if cut is None:
        return False
    ts = _parse(ts_raw)
    return ts is not None and ts <= cut


def filter_by_ip(events_by_ip: Dict[str, List[dict]], state, ts_key: str = "@timestamp") -> Dict[str, List[dict]]:
    """{ip: [이벤트]}에서 해제 이전 이벤트를 뺀다. 남은 게 없는 IP는 키째 뺀다."""
    if not state:
        return events_by_ip
    out = {}
    for ip, evs in events_by_ip.items():
        kept = [e for e in evs if not before_unblock(ip, e.get(ts_key), state)]
        if kept:
            out[ip] = kept
    return out


def filter_list(events: List[dict], state, fields: Iterable[str], ts_key: str = "@timestamp") -> List[dict]:
    """이벤트 목록에서 fields(src_ip, dest_ip 등) 중 하나라도 해제된 IP이고 해제 이전이면 뺀다."""
    if not state:
        return events
    fields = tuple(fields)
    return [e for e in events
            if not any(before_unblock(e.get(f), e.get(ts_key), state) for f in fields)]


class Tracker:
    """데몬마다 하나. 새 해제 기록을 처음 볼 때 메모리 상태를 비우도록 알려 준다."""

    def __init__(self):
        self.seen: Dict[str, datetime] = {}

    def new_unblocks(self, state: Dict[str, datetime]) -> List[str]:
        fresh = [ip for ip, ts in state.items() if self.seen.get(ip) != ts]
        self.seen.update({ip: state[ip] for ip in fresh})
        return fresh
