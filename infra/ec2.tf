data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

resource "aws_key_pair" "main" {
  key_name   = "kdt-rebuild"
  public_key = file(pathexpand(var.public_key_path))
}

resource "aws_instance" "suricata" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.this["external"].id
  private_ip             = "10.27.10.187"
  vpc_security_group_ids = [aws_security_group.suricata.id]
  key_name               = aws_key_pair.main.key_name
  source_dest_check      = false # NAT·DNAT 관문이라 남의 패킷을 전달해야 함
  root_block_device {
    volume_type = "gp3"
    volume_size = 12
  }
  lifecycle {
    ignore_changes = [ami] # 새 AMI가 나와도 인스턴스를 다시 만들지 않음
  }
  tags = { Name = "kdt-suricata" }
}

resource "aws_eip" "suricata" {
  domain   = "vpc"
  instance = aws_instance.suricata.id
  tags     = { Name = "kdt-suricata-eip" }
}

resource "aws_instance" "web" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.small"
  subnet_id              = aws_subnet.this["web"].id
  private_ip             = "10.27.20.185"
  vpc_security_group_ids = [aws_security_group.web.id]
  key_name               = aws_key_pair.main.key_name
  root_block_device {
    volume_type = "gp3"
    volume_size = 12
  }
  lifecycle {
    ignore_changes = [ami]
  }
  tags = { Name = "kdt-web" }
}

resource "aws_instance" "mgmt" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = "t3.small"
  subnet_id                   = aws_subnet.this["mgmt"].id
  private_ip                  = "10.27.30.62"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.mgmt.id]
  key_name                    = aws_key_pair.main.key_name
  iam_instance_profile        = aws_iam_instance_profile.mgmt.name
  root_block_device {
    volume_type = "gp3"
    volume_size = 12
  }
  lifecycle {
    ignore_changes = [ami]
  }
  tags = { Name = "kdt-mgmt" }
}

resource "aws_instance" "search" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "c7i-flex.large" # OpenSearch는 메모리 4GB 필요. 무료 플랜은 t3.medium 불가(free-tier-eligible만 허용)
  subnet_id              = aws_subnet.this["search"].id
  private_ip             = "10.27.40.41" # thresholds.py 허용목록과 같은 IP
  vpc_security_group_ids = [aws_security_group.search.id]
  key_name               = aws_key_pair.main.key_name
  root_block_device {
    volume_type = "gp3"
    volume_size = 20
  }
  lifecycle {
    ignore_changes = [ami]
  }
  tags = { Name = "kdt-search" }
}
