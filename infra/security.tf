locals {
  http_sources = distinct(concat(var.attacker_ips, [var.my_ip]))
}

resource "aws_security_group" "suricata" {
  name        = "kdt-suricata-sg"
  description = "Public gateway - HTTP from tester, SSH from me, NAT for web and search"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTP from tester"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = local.http_sources
  }
  ingress {
    description = "SSH from me"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_ip]
  }
  ingress {
    description = "Forwarded traffic from web and search subnets (NAT)"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [local.subnets.web, local.subnets.search]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "kdt-suricata-sg" }
}

resource "aws_security_group" "mgmt" {
  name        = "kdt-mgmt-sg"
  description = "Management - SSH from me"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH from me"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_ip]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "kdt-mgmt-sg" }
}

resource "aws_security_group" "web" {
  name        = "kdt-web-sg"
  description = "Web - HTTP via Suricata DNAT, SSH from management"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTP via Suricata DNAT (source stays the real client IP)"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    description     = "SSH from management"
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    security_groups = [aws_security_group.mgmt.id]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "kdt-web-sg" }
}

resource "aws_security_group" "search" {
  name        = "kdt-search-sg"
  description = "OpenSearch - 9200 from log shippers and detector, 5601 and SSH from management"
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "OpenSearch API"
    from_port       = 9200
    to_port         = 9200
    protocol        = "tcp"
    security_groups = [aws_security_group.suricata.id, aws_security_group.web.id, aws_security_group.mgmt.id]
  }
  ingress {
    description     = "Dashboards via SSH tunnel on management"
    from_port       = 5601
    to_port         = 5601
    protocol        = "tcp"
    security_groups = [aws_security_group.mgmt.id]
  }
  ingress {
    description     = "SSH from management"
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    security_groups = [aws_security_group.mgmt.id]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "kdt-search-sg" }
}
