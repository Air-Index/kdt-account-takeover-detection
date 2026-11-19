#!/usr/bin/env bash
# install-fluent-bit.sh — Web·Suricata·관리 EC2에서 실행: sudo bash /tmp/install-fluent-bit.sh web|suricata|mgmt
# 전제: /tmp/fb-<역할>.conf, /tmp/parsers-kdt.conf, /etc/fluent-bit/kdt.env(OS_PASS=..., 내 PC에서 미리 전달)
# 1) Fluent Bit 공식 apt 저장소 등록 후 설치 (처음 한 번)
# 2) 설정 배치 + systemd 드롭인(비밀번호 파일 주입, 우리 설정 파일로 실행)
# 3) --dry-run으로 설정 검사 → 재시작
set -euo pipefail
ROLE=${1:?역할을 지정하세요: web | suricata | mgmt}
[ "$(id -u)" -eq 0 ] || { echo "sudo로 실행하세요"; exit 1; }
[ -f "/tmp/fb-$ROLE.conf" ] || { echo "/tmp/fb-$ROLE.conf 없음"; exit 1; }
[ -s /etc/fluent-bit/kdt.env ] || { echo "/etc/fluent-bit/kdt.env 없음 — 내 PC에서 비밀번호 전달 단계를 먼저"; exit 1; }

if [ ! -x /opt/fluent-bit/bin/fluent-bit ]; then
  . /etc/os-release
  install -d -m 755 /etc/apt/keyrings
  curl -fsSL https://packages.fluentbit.io/fluentbit.key | gpg --dearmor --yes -o /etc/apt/keyrings/fluentbit.gpg
  echo "deb [signed-by=/etc/apt/keyrings/fluentbit.gpg] https://packages.fluentbit.io/ubuntu/$VERSION_CODENAME $VERSION_CODENAME main" \
    > /etc/apt/sources.list.d/fluent-bit.list
  apt-get update -qq && apt-get install -y -qq fluent-bit >/dev/null
fi

install -d -m 755 /etc/fluent-bit /var/lib/fluent-bit
install -m 644 /tmp/parsers-kdt.conf /etc/fluent-bit/parsers-kdt.conf
install -m 644 "/tmp/fb-$ROLE.conf" /etc/fluent-bit/kdt.conf
chmod 600 /etc/fluent-bit/kdt.env

install -d -m 755 /etc/systemd/system/fluent-bit.service.d
cat > /etc/systemd/system/fluent-bit.service.d/kdt.conf <<'EOF'
[Service]
EnvironmentFile=/etc/fluent-bit/kdt.env
ExecStart=
ExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/kdt.conf
EOF

set -a; . /etc/fluent-bit/kdt.env; set +a
/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/kdt.conf --dry-run
systemctl daemon-reload
systemctl enable --now fluent-bit >/dev/null 2>&1
systemctl restart fluent-bit
sleep 3
echo "[$ROLE] $(/opt/fluent-bit/bin/fluent-bit --version | head -1) / service: $(systemctl is-active fluent-bit) / enabled: $(systemctl is-enabled fluent-bit)"
