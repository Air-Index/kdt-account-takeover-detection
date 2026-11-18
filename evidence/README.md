# 증적 기록 (2026.11 개인 재구현)

> 원본 캡처는 `evidence/raw/`(커밋 안 됨). 포트폴리오에는 계정 ID·공인 IP·NACL ID를 가린 사본을 쓴다.

## R1 — 인프라 토대

| 번호 | 날짜 | 내용 | 결과 | 명령/위치 |
|---|---|---|---|---|
| R1-01 | 2026-11-18 | terraform output 4개 (`R1-01_terraform-output.png`) | Suricata·Web·관리·OpenSearch EC2 4대 running (OpenSearch만 2b) | `infra/` `terraform apply`, `terraform output` |
| R1-02 | 2026-11-18 | VPC 리소스 맵 (`R1-02_vpc-resource-map.png`) | external·mgmt → kdt-rt-public → IGW / web·search → kdt-rt-via-suricata (IGW 연결 없음) | VPC → kdt-vpc → 리소스 맵 |
| R1-03 | 2026-11-18 | 라우팅 테이블 (`R1-03_route-via-suricata.png`) | `kdt-rt-via-suricata`: 0.0.0.0/0 → `eni-0061766d…` = Suricata ENI(terraform output과 일치) | VPC → 라우팅 테이블 → 라우팅 탭 |
| R1-04 | 2026-11-18 | Suricata 소스/대상 확인 중지 (`R1-04_src-dst-check-off.png`, `R1-04a_suricata-ip.png`) | 같은 ENI에서 "중지" 체크. EIP + 사설 IP 10.27.10.187 | EC2 → kdt-suricata → 작업 → 네트워킹 → 소스/대상 확인 변경(취소로 닫음) |
| R1-05 | 2026-11-18 | Web NACL 초기 상태, 차단 전 (`R1-05_web-nacl-initial.png`) | 인바운드 rule 32000 Allow + * Deny 2줄뿐 — R6 차단 후 캡처와 비교용 | VPC → 네트워크 ACL → kdt-web-nacl → 인바운드 규칙 |
| R1-06 | 2026-11-18 | 관리 EC2 IAM 역할 + 최소 권한 | 역할 `kdt-mgmt-role` 확인. `create-network-acl-entry --dry-run`: Web NACL → `DryRunOperation`(허용), 같은 VPC 기본 NACL → `UnauthorizedOperation`(거부) | 관리 EC2에서 AWS CLI v2 |

### R1 접속·상태 확인 (2026-11-18)
- SSH 4대 모두 접속, Ubuntu 24.04.5 LTS
  - `kdt-suricata` 10.27.10.187 / `kdt-mgmt` 10.27.30.62 / `kdt-web` 10.27.20.185 / `kdt-search` 10.27.40.41
- Web 아웃바운드: `curl` 결과 000 (실패) — 정상. Suricata NAT 설정 전(R2)
- Suricata `net.ipv4.ip_forward` = 0 — R2에서 활성화 예정

### R1 중 만난 문제
1. OpenSearch EC2 `t3.medium` 생성 실패 — `InvalidParameterCombination: not eligible for Free Tier` (`R1-91_error-free-tier-instance.png`)
   → 무료 플랜 허용 종류 조회 후 `c7i-flex.large`(4GB)로 변경 (커밋 46d56e8)
2. `c7i-flex.large` 생성 실패 — `Unsupported ... Availability Zone (ap-northeast-2a)` (`R1-92_error-az-unsupported.png`)
   → 제공 영역 조회(2b·2d) 후 search 서브넷만 2b로 이동 (커밋 5120a0e)
3. 관리 EC2에서 `snap install aws-cli` 시간 초과 (snapcraft.io 응답 지연)
   → AWS 공식 설치 파일(awscli-exe-linux-x86_64.zip)로 설치
