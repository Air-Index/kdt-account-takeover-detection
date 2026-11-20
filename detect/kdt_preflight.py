# -*- coding: utf-8 -*-
"""데몬 시작 전 사전 점검 (2026.11 개인 재구현에서 추가)
관리 EC2에서:  cd ~/kdt-detect && .venv/bin/python kdt_preflight.py
- .env 필수값, OpenSearch 접속(kdt-pipeline 권한 범위), Web NACL 조회·차단 권한(DryRun)을 확인한다
- 실제로 NACL 규칙을 만들지 않는다(DryRun). 비밀번호는 출력하지 않는다
"""
import urllib3

urllib3.disable_warnings()   # 자체 서명 인증서 경고 숨김(점검 출력용)

import boto3                 # noqa: E402
import config                # noqa: E402

config.check_required()
from opensearch_client import client   # noqa: E402

ok = True
info = client.info()
print(f"[OpenSearch] {config.OS_HOST}:{config.OS_PORT} 사용자 {config.OS_USER} → 버전 {info['version']['number']}")
for idx in ("nginx-access", "suricata-eve", "security-response"):
    try:
        print(f"  {idx:<18} {client.count(index=idx)['count']}건")
    except Exception as e:
        ok = False
        print(f"  {idx:<18} 오류 {getattr(e, 'status_code', type(e).__name__)}")
try:
    client.count(index=".opendistro_security")
    ok = False
    print("  보안 설정 인덱스 읽기: 허용됨 ← 예상 밖(권한 과다)")
except Exception as e:
    print(f"  보안 설정 인덱스 읽기: 거부 {getattr(e, 'status_code', type(e).__name__)} (기대: 거부)")

ec2 = boto3.client("ec2", region_name=config.REGION)
acl = ec2.describe_network_acls(NetworkAclIds=[config.NACL_ID])["NetworkAcls"][0]
deny = [e for e in acl["Entries"] if e["RuleAction"] == "deny" and e["RuleNumber"] != 32767]
print(f"[NACL] {config.NACL_ID} 조회 성공, 탐지가 만든 deny 규칙 {len(deny)}개")
try:
    ec2.create_network_acl_entry(NetworkAclId=config.NACL_ID, RuleNumber=1299, Protocol="-1",
                                 RuleAction="deny", Egress=False, CidrBlock="203.0.113.99/32", DryRun=True)
    code = "실제로 생성됨(예상 밖)"
except Exception as e:
    code = getattr(e, "response", {}).get("Error", {}).get("Code", type(e).__name__)
print(f"  차단 규칙 생성 권한(DryRun): {code} (기대: DryRunOperation)")
ok = ok and code == "DryRunOperation"

print(f"[예외 IP] {sorted(config.WHITELIST_IPS)}")
print(f"[주기] {config.POLL_SEC}초마다 조회")
print("사전 점검 통과" if ok else "사전 점검 실패 — 위 항목 확인")
