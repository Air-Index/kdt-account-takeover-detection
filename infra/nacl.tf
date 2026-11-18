# Web 서브넷 전용 Custom NACL.
# Terraform은 rule 32000(전체 허용)만 관리한다. 탐지 데몬이 만드는 deny 규칙(100~1299)은 건드리지 않는다.
# 주의: 이 리소스에 ingress/egress 블록을 직접 쓰면, apply할 때 데몬이 만든 차단 규칙을 지워 버린다.
resource "aws_network_acl" "web" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = [aws_subnet.this["web"].id]
  tags       = { Name = "kdt-web-nacl" }
}

resource "aws_network_acl_rule" "web_in_allow_all" {
  network_acl_id = aws_network_acl.web.id
  rule_number    = 32000
  egress         = false
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
}

resource "aws_network_acl_rule" "web_out_allow_all" {
  network_acl_id = aws_network_acl.web.id
  rule_number    = 32000
  egress         = true
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
}
