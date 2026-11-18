import urllib3; urllib3.disable_warnings()
import paths, enrich
from opensearch_client import client
ip = "<ATTACKER_IP>"   # 아까 honey01/admin04 로그인한 IP
events = {ip: []}
NG=getattr(paths,"NGINX_ACCESS_INDEX","nginx-access")
EV=getattr(paths,"SURICATA_EVE_INDEX","suricata-eve")
RS=getattr(paths,"SECURITY_RESPONSE_INDEX","security-response")
print("=== 개별 조회 ===")
print("계정클래스:", enrich.account_classes_by_ip(client, EV, 65))
print("신규IP 판정:", enrich.new_ips(client, NG, [ip], 65))
print("재공격이력:", enrich.repeat_attackers(client, RS, [ip], 65))
print("=== build_aux 통합 ===")
print(enrich.build_aux(client, events, NG, EV, RS, 65))
