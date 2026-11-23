#!/usr/bin/env bash
# scan-public.sh — 공개 전 점검: 현재 파일 + 전체 커밋 이력(모든 스냅샷)에서 개인·계정 식별자를 찾는다
# 내 PC Git Bash, 저장소 안에서:  ./scripts/r7/scan-public.sh [추가로 찾을 값 ...]
# - 찾을 값은 실행할 때 모은다(이 파일에 적지 않음): 집 IP, Suricata EIP, 관리 EC2 IP, Web NACL ID, AWS 계정 ID, git 전역 이메일
#   terraform 출력은 destroy 전에만 있으므로 이 점검은 destroy 전에 돌린다. 예전 관리 EC2 IP 등은 인자로 더 넘긴다
# - 값 자체는 출력하지 않는다. "이름: 현재 N곳 / 이력 커밋 N개"만. 하나라도 걸리면 종료 코드 1
# - 이미지(이진 파일)는 검사하지 않는다(-I) → 이미지는 사람이 눈으로 확인(가이드 R7-2)
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
# 이 스크립트 자신은 검사 패턴 정의(예: aws_secret_access_key 정규식)를 담고 있어 제외한다
SELF=":(exclude)scripts/r7/scan-public.sh"

names=(); vals=(); modes=()
add() { [ -n "${2:-}" ] && { names+=("$1"); vals+=("$2"); modes+=("$3"); }; }

add "집 IP" "$(curl -s --max-time 5 https://checkip.amazonaws.com | tr -d '\r\n')" F
if command -v terraform >/dev/null 2>&1 && [ -s infra/terraform.tfstate ]; then
  add "Suricata EIP" "$(terraform -chdir=infra output -raw suricata_eip 2>/dev/null)" F
  add "관리 EC2 IP" "$(terraform -chdir=infra output -raw mgmt_public_ip 2>/dev/null)" F
  add "Web NACL ID" "$(terraform -chdir=infra output -raw web_nacl_id 2>/dev/null)" F
fi
add "AWS 계정 ID" "$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" F
add "git 전역 이메일" "$(git config --global user.email 2>/dev/null)" F
i=0; for v in "$@"; do i=$((i + 1)); add "추가 값 $i" "$v" F; done

add "AWS 액세스 키" 'AKIA[0-9A-Z]{16}' E
add "비밀 키 문자열" 'aws_secret_access_key|BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY' E
add "AWS 리소스 ID" '\b(acl|vpc|subnet|sg|eni|eipalloc|igw|rtb|i)-0[0-9a-f]{8,}\b' E
add "개인 메일 주소" '[A-Za-z0-9._%+-]+@(gmail|naver|daum|hanmail|kakao|outlook|hotmail)\.' E
add "OpenSearch 관리자 비밀번호" 'Kdt_[0-9a-f]{8,}' E

revs=$(git rev-list --all)
bad=0
printf '%-28s %s\n' "검사 항목" "현재 / 이력"
for k in "${!names[@]}"; do
  m=${modes[$k]}; v=${vals[$k]}
  now=$(git grep -I -c -"$m" -e "$v" -- . "$SELF" 2>/dev/null | awk -F: '{s += $NF} END {print s + 0}')
  # shellcheck disable=SC2086
  hist=$(git grep -I -l -"$m" -e "$v" $revs -- . "$SELF" 2>/dev/null | cut -d: -f1 | sort -u | wc -l)
  mark="ok"; { [ "$now" -gt 0 ] || [ "$hist" -gt 0 ]; } && { mark="!!"; bad=1; }
  printf '%-28s %s곳 / 커밋 %s개  %s\n' "${names[$k]}" "$now" "$hist" "$mark"
done
echo "스냅샷 $(echo "$revs" | wc -l)개(전체 커밋) 검사"
[ "$bad" -eq 0 ] && echo "공개 전 점검 통과" || echo "걸린 항목 있음 — 공개하지 말 것"
exit "$bad"
