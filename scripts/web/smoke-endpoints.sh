#!/usr/bin/env bash
# smoke-endpoints.sh — 탐지 코드(thresholds.py)가 가정하는 Juice Shop 엔드포인트가 이 버전에서도 그대로인지 확인
# Web EC2에서 실행. Nginx를 거치지 않고 127.0.0.1:3000으로 직접 호출 → 탐지용 access.log에 섞이지 않음
API="${API:-http://127.0.0.1:3000}"
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
J='Content-Type: application/json'

echo "Juice Shop 버전: $(curl -s "$API/rest/admin/application-version")"
echo "[로그인] 틀린 비번              기대 401 → $(code -X POST "$API/rest/user/login" -H "$J" -d '{"email":"admin04@kdt.local","password":"wrong"}')"
TOKEN=$(curl -s -X POST "$API/rest/user/login" -H "$J" -d '{"email":"admin04@kdt.local","password":"AdminPass2026"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
# 토큰(JWT)에는 사용자 정보가 들어 있으므로 화면에 출력하지 않는다
echo "[로그인] 맞는 비번              기대 토큰 → $([ -n "$TOKEN" ] && echo "토큰 받음(${#TOKEN}자)" || echo 실패)"
A="Authorization: Bearer $TOKEN"
echo "[민감API] GET /api/Users 무토큰   기대 401 → $(code "$API/api/Users")"
echo "[민감API] GET /api/Users 토큰     기대 200 → $(code -H "$A" "$API/api/Users")"
echo "[민감API] /rest/order-history/orders 기대 404 아님(403=경로 있음·권한 검사) → $(code -H "$A" "$API/rest/order-history/orders")"
echo "[권한변경] GET /rest/user/change-password 틀린 현재비번 기대 401 → $(code -H "$A" "$API/rest/user/change-password?current=wrong&new=Smoke12345&repeat=Smoke12345")"
printf '%%PDF-1.4\n%%kdt smoke\n' > /tmp/kdt-smoke.pdf
echo "[업로드] POST /file-upload 정상 PDF 기대 204 → $(code -X POST -F "file=@/tmp/kdt-smoke.pdf;type=application/pdf" "$API/file-upload")"
rm -f /tmp/kdt-smoke.pdf
