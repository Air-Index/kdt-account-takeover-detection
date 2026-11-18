variable "region" {
  type    = string
  default = "ap-northeast-2"
}

variable "az" {
  type    = string
  default = "ap-northeast-2a"
}

variable "my_ip" {
  description = "내 PC 공인 IP (예: 1.2.3.4/32) — SSH와 웹 접속 허용"
  type        = string
}

variable "attacker_ips" {
  description = "칼리 공인 IP 목록 (/32). 내 PC와 같아도 됨"
  type        = list(string)
}

variable "public_key_path" {
  type    = string
  default = "~/.ssh/kdt-rebuild.pub"
}
