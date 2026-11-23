#!/usr/bin/env bash
# r6.sh — 내 PC Git Bash에서 실행하는 R6 시험 요청. 대상은 내 AWS 시험 환경(Suricata EIP → Juice Shop)뿐이다.
# 승인된 시험 IP(terraform.tfvars의 attacker_ips)만 Suricata 80번에 들어갈 수 있다.
#   ./scripts/r6/r6.sh ping                       GET / 상태코드 (5초 제한 — 차단되면 000)
#   ./scripts/r6/r6.sh slow-bf <횟수> <간격초> <email>   로그인 실패를 일정 간격으로 (시각·번호·상태 출력)
#   ./scripts/r6/r6.sh fast-bf <횟수> <email>     로그인 실패를 연달아
#   ./scripts/r6/r6.sh login <email> <password>   로그인. 토큰은 ~/.kdt-r6-token(600)에 저장, 길이만 출력
#   ./scripts/r6/r6.sh get <uri>                  저장한 토큰으로 GET
#   ./scripts/r6/r6.sh upload <파일명>            짧은 글자만 든 시험 파일을 그 이름으로 /file-upload에 올림
#   ./scripts/r6/r6.sh marker                     GET /__kdt_rce_simulate (원본 팀이 쓴 교육용 웹 실행 마커)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
EIP=${KDT_EIP:-$(terraform -chdir="$HERE/../../infra" output -raw suricata_eip)}
BASE="http://$EIP"
TOKEN_FILE="$HOME/.kdt-r6-token"
now() { date +%H:%M:%S; }

login_req() {  # $1 email $2 password → 응답 본문 + 마지막 줄 상태코드
  curl -s --max-time 10 -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data-raw "{\"email\":\"$1\",\"password\":\"$2\"}" "$BASE/rest/user/login"
}

case "${1:-}" in
  ping)
    echo "$(now) GET / → $(curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$BASE/" || true)" ;;
  slow-bf)
    n=${2:?횟수}; gap=${3:?간격초}; email=${4:?email}
    for i in $(seq 1 "$n"); do
      echo "$(now) #$i $(login_req "$email" "wrong-r6-$i" | tail -1)"
      [ "$i" -lt "$n" ] && sleep "$gap"
    done ;;
  fast-bf)
    n=${2:?횟수}; email=${3:?email}
    for i in $(seq 1 "$n"); do printf '%s ' "$(login_req "$email" "wrong-r6-$i" | tail -1)"; done
    echo; echo "$(now) 실패 ${n}회 보냄" ;;
  login)
    out=$(login_req "${2:?email}" "${3:?password}")
    code=$(echo "$out" | tail -1)
    tok=$(echo "$out" | grep -o '"token":"[^"]*"' | cut -d'"' -f4 || true)
    (umask 077; printf '%s' "$tok" > "$TOKEN_FILE")
    echo "$(now) 로그인 $2 → $code (토큰 길이 ${#tok})" ;;
  get)
    uri=${2:?uri}
    echo "$(now) GET $uri → $(curl -s -o /dev/null --max-time 10 -w '%{http_code}' \
      -H "Authorization: Bearer $(cat "$TOKEN_FILE")" "$BASE$uri" || true)" ;;
  upload)
    name=${2:?파일명}
    tmp=$(mktemp -d "$HERE/.up.XXXX"); trap 'rm -rf "$tmp"' EXIT
    printf 'kdt r6 upload test\n' > "$tmp/$name"
    # 윈도우 curl은 /tmp 경로를 못 읽어서 상대 경로로 보낸다
    code=$(cd "$tmp" && curl -s -o /dev/null --max-time 10 -w '%{http_code}' -F "file=@$name" "$BASE/file-upload" || true)
    echo "$(now) 업로드 $name → $code" ;;
  marker)
    echo "$(now) GET /__kdt_rce_simulate → $(curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$BASE/__kdt_rce_simulate" || true)" ;;
  *)
    sed -n '2,11p' "$0"; exit 1 ;;
esac
