import urllib3, json; urllib3.disable_warnings()
import paths
from opensearch_client import client
RS=getattr(paths,"SECURITY_RESPONSE_INDEX","security-response")
r=client.search(index=RS, body={"query":{"bool":{"must":[
  {"term":{"web_attacker_ip.keyword":"<ATTACKER_IP>"}},
  {"range":{"@timestamp":{"gte":"now-30m"}}}]}},"size":5,"sort":[{"@timestamp":"desc"}]})
for h in r["hits"]["hits"]:
    s=h["_source"]
    print(s.get("@timestamp"), "| score", s.get("threat_score"), "|", s.get("event_type"))
    print("   log:", s.get("log"))
    print("   reasons:", s.get("reasons"))
