#!/usr/bin/env bash
# kdt-seed-accounts.sh — Juice Shop 계정 30개 생성 (일반 24 · 관리자 3 · 휴면/퇴사자 2 · 허니토큰 1)
#
# - Juice Shop은 컨테이너가 시작될 때마다 DB를 초기화한다 → 부팅 시 kdt-seed.service가 자동 실행
#   (프로젝트 당시에는 재기동 후 계정이 사라져 매번 손으로 다시 만들었음)
# - Nginx를 거치지 않고 127.0.0.1:3000으로 직접 생성 → 시드 요청이 탐지용 access.log에 섞이지 않음
# - 이메일·비밀번호는 KDT 7조 원본(계정 생성 코드)과 동일한 실습용 값. 다른 서비스에 쓰지 말 것.
# - admin04는 브루트포스 시나리오 대상, honey01은 thresholds.py HONEYTOKEN_ACCOUNTS와 일치해야 함
set -u
API="${API:-http://127.0.0.1:3000}"

# Juice Shop 준비 대기 (최대 5분)
for _ in $(seq 1 60); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$API/")" = "200" ] && break
  sleep 5
done

created=0; exists=0; failed=0
create() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API/api/Users/" \
    -H 'Content-Type: application/json' -d "{\"email\":\"$1\",\"password\":\"$2\",\"passwordRepeat\":\"$2\"}")
  printf '%-22s -> %s\n' "$1" "$code"
  case "$code" in 200|201) created=$((created+1));; 400) exists=$((exists+1));; *) failed=$((failed+1));; esac
}

for i in $(seq -w 1 24); do create "user$i@kdt.local" "UserPass2026$i"; done
create admin02@kdt.local   AdminPass2026B
create admin03@kdt.local   AdminPass2026C
create admin04@kdt.local   AdminPass2026
create dormant01@kdt.local DormantPass2026A
create dormant02@kdt.local DormantPass2026B
create honey01@kdt.local   HoneyBait2026

echo "== 생성 ${created} / 이미 있음 ${exists} / 실패 ${failed} (총 30)"
[ "$failed" -eq 0 ]
