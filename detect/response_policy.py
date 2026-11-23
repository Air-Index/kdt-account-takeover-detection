# -*- coding: utf-8 -*-
"""계정 탐지 대응 등급과 등급 변화 판단 (2026.11 개인 개선에서 detect.py에서 분리)

원본 detect.respond()는 "직전에 보고한 등급과 다르면 새 판정으로 기록"만 봤다.
그래서 공격이 끝나 실패 기록이 조회창(65분)에서 빠지며 점수가 60 → 40 → 20으로 내려가면
[경보]·[기록]이 새 공격처럼 다시 찍혔다(R6, 2026-11-23 11:30·11:32 실측).
이 모듈은 등급이 오를 때만 판정으로, 내릴 때는 '해소'로 구분한다.
"""
import thresholds as T

LEVELS = ["기록", "경보", "차단", "즉시차단+잠금"]   # 낮은 → 높은
BLOCK_LEVELS = ("차단", "즉시차단+잠금")


def level_for(total: int):
    """점수 → 등급. 20 미만이면 None(정상)."""
    if total >= T.LOCK_MIN:
        return "즉시차단+잠금"
    if total >= T.BLOCK_MIN:
        return "차단"
    if total >= T.ALERT_MIN:
        return "경보"
    if total >= T.RECORD_MIN:
        return "기록"
    return None


def transition(prev, new) -> str:
    """직전 보고 등급(prev) → 지금 등급(new).
    none: 둘 다 정상 / same: 같음 / escalate: 처음이거나 올라감 /
    deescalate: 내려감(아직 기록 이상) / clear: 정상으로 돌아옴"""
    if new is None:
        return "none" if prev is None else "clear"
    if prev is None:
        return "escalate"
    if new == prev:
        return "same"
    return "escalate" if LEVELS.index(new) > LEVELS.index(prev) else "deescalate"
