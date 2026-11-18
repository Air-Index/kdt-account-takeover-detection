locals {
  subnets = {
    external = "10.27.10.0/24"
    web      = "10.27.20.0/24"
    mgmt     = "10.27.30.0/24"
    search   = "10.27.40.0/24"
  }
  # 어떤 서브넷이 어떤 라우팅 테이블을 쓰는지
  subnet_route = {
    external = "public"
    mgmt     = "public"
    web      = "via_suricata"
    search   = "via_suricata"
  }
  # 서브넷별 가용 영역 예외. 기본은 var.az(2a).
  # search: OpenSearch용 c7i-flex.large가 2a에 없음(2b·2d만 제공, 2026-11-18 확인) → 2b
  subnet_az = {
    search = "ap-northeast-2b"
  }
}

resource "aws_vpc" "main" {
  cidr_block           = "10.27.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "kdt-vpc" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "kdt-igw" }
}

resource "aws_subnet" "this" {
  for_each          = local.subnets
  vpc_id            = aws_vpc.main.id
  cidr_block        = each.value
  availability_zone = lookup(local.subnet_az, each.key, var.az)
  tags              = { Name = "kdt-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
  tags = { Name = "kdt-rt-public" }
}

# web·search의 기본 경로 = Suricata ENI (Suricata가 NAT 관문 + 이그레스 검사)
resource "aws_route_table" "via_suricata" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block           = "0.0.0.0/0"
    network_interface_id = aws_instance.suricata.primary_network_interface_id
  }
  tags = { Name = "kdt-rt-via-suricata" }
}

resource "aws_route_table_association" "this" {
  for_each       = local.subnet_route
  subnet_id      = aws_subnet.this[each.key].id
  route_table_id = each.value == "public" ? aws_route_table.public.id : aws_route_table.via_suricata.id
}
