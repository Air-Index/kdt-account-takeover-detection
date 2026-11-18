import urllib3, json
urllib3.disable_warnings()
import paths
from opensearch_client import client
EVE=getattr(paths,"SURICATA_EVE_INDEX","suricata-eve")
sigs=["KDT Honeytoken Login Attempt","KDT Admin Account Login","KDT Dormant Account Login"]
r=client.search(index=EVE, body={"query":{"bool":{"must":[
  {"term":{"event_type.keyword":"alert"}},
  {"terms":{"alert.signature.keyword":sigs}},
  {"range":{"@timestamp":{"gte":"now-10m"}}}]}},"size":10,"sort":[{"@timestamp":"desc"}]})
hits=r["hits"]["hits"]
tot=r["hits"]["total"]["value"] if isinstance(r["hits"]["total"],dict) else r["hits"]["total"]
print(f"계정층 alert 최근 10분: 총 {tot}건")
for h in hits:
    s=h["_source"]; a=s.get("alert",{})
    print(f"  {s.get('@timestamp')}  src={s.get('src_ip')}  →  {a.get('signature')!r}  sid={a.get('signature_id')}")
if not hits:
    print("  ⚠️ 0건 — 룰이 발동 안 했거나 alert가 아직 안 실림. (본문 검사 방식 대체 검토)")
