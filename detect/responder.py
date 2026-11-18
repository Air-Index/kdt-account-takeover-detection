import datetime
import os

import boto3

import config
import paths

ec2 = boto3.client("ec2", region_name=config.REGION)


def _write_log(path: str, msg: str) -> None:
    line = f"{datetime.datetime.now().isoformat()} {msg}"
    print(line)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as f:
        f.write(line + "\n")


def _log(msg: str) -> None:
    # 대응(차단/롤백) 증적은 log_paths.json의 response_log 경로에 남긴다.
    _write_log(paths.RESPONSE_LOG_PATH, msg)


# 방법 A — NACL deny (권장: 인바운드 전체 프로토콜 차단)
#
# 반환값: 성공 True / 실패 False.
# ⚠️ AWS 호출에 실패해도 탐지 루프(detect.py/network_detect.py) 전체가
#    죽지 않도록 여기서 예외를 잡는다. 실패 사유는 그대로 response.log에
#    남기므로 "차단됐다고 잘못 기록되는" 일은 없다.
def block_nacl(ip: str, rule_no: int = 100) -> bool:
    try:
        ec2.create_network_acl_entry(
            NetworkAclId=config.NACL_ID,
            RuleNumber=rule_no,
            Protocol="-1",
            RuleAction="deny",
            Egress=False,
            CidrBlock=f"{ip}/32",
        )
    except Exception as e:
        _log(f"[BLOCK-NACL-FAILED] {ip} rule={rule_no} error={e}")
        return False
    _log(f"[BLOCK-NACL] {ip} rule={rule_no}")
    return True


def unblock_nacl(rule_no: int) -> bool:
    try:
        ec2.delete_network_acl_entry(
            NetworkAclId=config.NACL_ID, RuleNumber=rule_no, Egress=False
        )
    except Exception as e:
        # 이미 삭제된 규칙을 다시 지우려는 경우도 여기로 옴 (InvalidNetworkAclEntry.NotFound)
        _log(f"[UNBLOCK-NACL-FAILED] rule={rule_no} error={e}")
        return False
    _log(f"[UNBLOCK-NACL] rule={rule_no}")
    return True


# 표적 계정 보호성 잠금 — 실제 구현은 Juice Shop/애플리케이션 관리 API 또는
# DB 플래그 업데이트로 채워야 함 (엔드포인트는 구축 후 검증 필요).
def lock_account(identifier: str) -> None:
    # TODO: 애플리케이션 계정 잠금 API 연동
    # 계정 식별자(identifier)는 로그에 원문 저장하지 말고 마스킹/해시 처리할 것
    _log(f"[LOCK-ACCOUNT] {identifier} (구현 필요: 애플리케이션 잠금 API 연동)")


# ============================================================
# 네트워크1(리버스쉘→C2) 시나리오 — 대응 대상이 둘이라 함수도 분리한다.
#   - block_nacl()              : 최초 웹 공격 IP 인바운드 차단 (기존 함수 재사용)
#   - block_nacl_outbound()     : C2 목적지 아웃바운드 격리 (신규, Egress=True)
# ※ 문서 경고: SG는 명시적 deny 미지원 -> 인바운드/아웃바운드 모두 NACL deny로
#   통일해서 구현한다 (SG authorize/revoke는 쓰지 않음).
# ============================================================

def block_nacl_outbound(dest_ip: str, rule_no: int, nacl_id: str = None) -> bool:
    """Web EC2가 속한 서브넷 NACL에 아웃바운드 deny 규칙 추가 -> C2 격리.

    주의: 이미 0.0.0.0/0 egress 허용 규칙이 낮은 rule number로 존재하면
    NACL은 번호가 작은 규칙부터 평가하므로, 이 deny 규칙 번호가 그보다
    작아야 실제로 먹힌다. rule_no 배정 시 반드시 확인할 것 (검증 필요 항목).
    ⚙️ [환경별 필수 확인] 기존 NACL의 egress 허용 규칙 번호를 AWS 콘솔에서
       직접 확인하고, network_detect.py의 _next_outbound_rule 시작값(100)이
       그보다 작은지 반드시 확인할 것. 아니면 deny가 무시됨.
    """
    nacl = nacl_id or config.WEB_NACL_ID
    try:
        ec2.create_network_acl_entry(
            NetworkAclId=nacl,
            RuleNumber=rule_no,
            Protocol="-1",
            RuleAction="deny",
            Egress=True,
            CidrBlock=f"{dest_ip}/32",
        )
    except Exception as e:
        _log(f"[BLOCK-NACL-OUTBOUND-FAILED] dest={dest_ip} rule={rule_no} nacl={nacl} error={e}")
        return False
    _log(f"[BLOCK-NACL-OUTBOUND] C2목적지={dest_ip} rule={rule_no} nacl={nacl}")
    return True


def unblock_nacl_outbound(rule_no: int, nacl_id: str = None) -> bool:
    nacl = nacl_id or config.WEB_NACL_ID
    try:
        ec2.delete_network_acl_entry(
            NetworkAclId=nacl, RuleNumber=rule_no, Egress=True
        )
    except Exception as e:
        _log(f"[UNBLOCK-NACL-OUTBOUND-FAILED] rule={rule_no} nacl={nacl} error={e}")
        return False
    _log(f"[UNBLOCK-NACL-OUTBOUND] rule={rule_no} nacl={nacl}")
    return True


# 호스트 방화벽(iptables 등)으로 격리하는 경로 — NACL 방식이 막히거나
# (egress 규칙이 이미 많아 번호 충돌 등) 더 빠른 격리가 필요할 때의 대안.
# boto3 EC2 API만으로는 인스턴스 내부 방화벽을 못 건드리므로 SSM Run Command
# 등 별도 연동이 필요하다. 지금은 자리만 잡아둔다.
def block_host_firewall(dest_ip: str, instance_id: str) -> None:
    # TODO: boto3 ssm.send_command()로 `iptables -A OUTPUT -d {dest_ip} -j DROP`
    # 실행. 실습 환경에서 SSM 에이전트/IAM 권한 준비된 뒤 구현.
    # ⚙️ [환경별 필수 입력] instance_id는 호출할 때마다 Web EC2의 실제
    #    인스턴스 ID(i-xxxxxxxx)를 넘겨야 함. 지금은 아무 값도 안 채워짐.
    _log(
        f"[HOST-FIREWALL-TODO] dest={dest_ip} instance={instance_id} "
        f"(구현 필요: SSM Run Command 연동)"
    )


def record_forensics(dest_ip: str, note: str) -> None:
    """의심 파일/프로세스/연결 정보를 임의 삭제하기 전에 남기는 증적 기록.
    실제 파일 목록·프로세스 스냅샷 수집은 SSM/디스크 스냅샷 등으로 별도 구현.
    response.log와 섞이지 않게 log_paths.json의 forensics_log 경로에 따로 남긴다.
    """
    _write_log(paths.FORENSICS_LOG_PATH, f"[FORENSICS] dest={dest_ip} note={note}")


# ── 재시작 상태 복원(reconcile): 실제 NACL을 단일 진실원으로 메모리 재구성 ──
def _nacl_deny_entries(nacl_id=None):
    """지정 NACL(기본 config.NACL_ID)의 deny 규칙 목록 반환."""
    target = nacl_id or config.NACL_ID
    acl = ec2.describe_network_acls(NetworkAclIds=[target])
    return [e for e in acl["NetworkAcls"][0]["Entries"]
            if e.get("RuleAction") == "deny" and e.get("CidrBlock")]


def reconcile_account_state():
    """detect.py용: 인바운드 deny 100~499 -> ({ip: rule_no}, next_rule)."""
    blocked = {}
    max_rule = 99
    for e in _nacl_deny_entries():
        rn = e["RuleNumber"]
        if (not e["Egress"]) and 100 <= rn <= 499:
            blocked[e["CidrBlock"].split("/")[0]] = rn
            if rn > max_rule:
                max_rule = rn
    return blocked, max_rule + 1


def reconcile_network_state():
    """network_detect.py용: 인바운드 500~899=웹공격자, egress 100~499=C2.
       반환 (web_attackers, c2_targets, next_inbound, next_outbound)."""
    web, c2 = {}, {}
    max_in, max_out = 499, 99
    for e in _nacl_deny_entries():
        rn = e["RuleNumber"]
        ip = e["CidrBlock"].split("/")[0]
        if (not e["Egress"]) and 500 <= rn <= 899:
            web[ip] = rn
            if rn > max_in:
                max_in = rn
        elif e["Egress"] and 100 <= rn <= 499:
            c2[ip] = rn
            if rn > max_out:
                max_out = rn
    return web, c2, max_in + 1, max_out + 1


def reconcile_upload_state(nacl_id=None):
    """upload_detect용: 인바운드 deny 900~1299 -> ({ip: rule_no}, next_rule)."""
    blocked = {}
    max_rule = 899
    for e in _nacl_deny_entries(nacl_id):
        rn = e["RuleNumber"]
        if (not e["Egress"]) and 900 <= rn <= 1299:
            blocked[e["CidrBlock"].split("/")[0]] = rn
            if rn > max_rule:
                max_rule = rn
    return blocked, max_rule + 1
