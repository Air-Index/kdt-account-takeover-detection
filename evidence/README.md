# 증적 기록 (2026.11 개인 재구현)

> 원본 캡처는 `evidence/raw/`(커밋 안 됨). 포트폴리오에는 계정 ID·공인 IP·NACL ID를 가린 사본을 쓴다.

## R0 — 계정 준비 (보안·비용 통제)

| 번호 | 날짜 | 내용 | 포트폴리오 쓰임 |
|---|---|---|---|
| R0-01 | 2026-11-18 | 무료 플랜 크레딧·월별 비용 (`R0-01_credits-and-cost.png`) | 비용 제약 조건 (크레딧 $133.86, 12-17 종료) |
| R0-02 | 2026-11-18 | 루트 계정 MFA 2개(패스키·보안 키) (`R0-02_root-mfa-passkey.png`) ⚠️ 이메일·계정 ID 가릴 것 | 계정 보안 기본기 |
| R0-03 | 2026-11-18 | Identity Center 활성화 화면의 "조직 생성 시 크레딧 즉시 만료" 경고 (`R0-03_identity-center-credit-warning.png`) | 진행 전 경고를 읽고 IAM 사용자로 방향 전환한 판단 근거 |
| R0-04 | 2026-11-18 | 작업용 IAM 사용자 `kdt-admin` 정책 연결 (`R0-04_iam-user-admin-policy.png`) | 루트 대신 작업 계정 분리 |
| R0-05 | 2026-11-18 | 월 $20 비용 예산 + 85%·100%·예측 알림 (`R0-05_budget-monthly-20usd.png`) ⚠️ 이메일 가릴 것 | 비용 가드레일 |
| R0-06 | 2026-11-18 | 예산 고급 옵션 — Credit·Refund 제외 필터 (`R0-06_budget-advanced-options.png`) | 크레딧에 가려지지 않는 실사용량 기준 알림 |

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
   - 재시도 시 plan이 누락된 1개만 생성하는 것 확인 (`R1-93_plan-retry-1-to-add.png`)
3. 관리 EC2에서 `snap install aws-cli` 시간 초과 (snapcraft.io 응답 지연)
   → AWS 공식 설치 파일(awscli-exe-linux-x86_64.zip)로 설치

## R2 — Suricata 관문 (완료 2026-11-19)

| 번호 | 날짜 | 내용 | 결과 |
|---|---|---|---|
| R2-00 | 2026-11-19 | Suricata 카드·포워딩 초기 상태 (`R2-00_suricata-nic-forward-off.png`) | 카드 ens5, 기본 경로 10.27.10.1, ip_forward=0 |
| R2-00b | 2026-11-19 | IP 포워딩·NAT 설정 명령 실행 화면 (`R2-00b_nat-setup-commands.png`) | sysctl 1, MASQUERADE·FORWARD 추가 |
| R2-01 | 2026-11-19 | Web·OpenSearch 나가는 IP (`R2-01_egress-ip-is-suricata-eip.png`) | 둘 다 Suricata EIP → 이그레스 단일 관문 |
| R2-02a | 2026-11-19 | (재현) 출발지 제한 없는 DNAT 규칙 추가 (`R2-02a_repro-buggy-dnat-added.png`) | 08-21 버그 버전 그대로 |
| R2-02 | 2026-11-19 | 임시 웹서버 로그 전후 비교 (`R2-02_dnat-src-ip-before-after-fix.png`) | 15:24:47 `10.27.10.187`(수정 전) → 15:27:26 `14.37.x.x`(수정 후, 실제 접속자 IP) |

### R2 중 발견한 문제 — MASQUERADE 범위 (재구현에서 새로 드러남)
- **증상:** 외부 → Suricata EIP:80 → DNAT → Web 접속은 되지만, Web에 찍힌 출발지가 실제 접속자 IP가 아니라 Suricata(10.27.10.187) (`R2-91_found-src-ip-masqueraded.png`)
- **원인:** 당시 구축 로그(08-18)의 `-o ens5 -j MASQUERADE`는 출발지 제한이 없음. Suricata는 카드가 하나라서 DNAT된 인바운드 패킷도 ens5로 나가고, 같은 규칙에 걸려 출발지가 바뀜. 이대로면 Nginx `src_ip`가 전부 Suricata IP가 되어 공격자를 구분할 수 없음
- **해결:** `-s 10.27.0.0/16 ! -d 10.27.0.0/16 -o ens5 -j MASQUERADE` — 내부에서 출발해 외부로 나가는 트래픽만 마스커레이딩 (`R2-92_fix-masquerade-scoped.png`)
- **확인:** 인바운드는 실제 IP 보존(R2-02), 이그레스는 여전히 Suricata EIP (`R2-93_egress-still-ok-after-fix.png`)
- **참고:** 당시에도 08-21에 "Nginx 로그에 실제 공격자 IP 반영 확인"으로 기록돼 있으나, 그 사이 규칙을 어떻게 바꿨는지는 문서에 없음
| R2-03 | 2026-11-19 | (재현) Web → 443 성공 / 80 타임아웃 (`R2-03_repro-443-ok-80-timeout.png`) | 301 / 000 — 80번만 막힘 (08-21 증상과 동일) |
| R2-04 | 2026-11-19 | (재현) 수정 전 PREROUTING 카운터 (`R2-04_repro-dnat-counter-increases.png`) | source 0.0.0.0/0, Web의 80 요청 후 pkts 2→3 |
| R2-05 | 2026-11-19 | (재현) conntrack (`R2-05_repro-conntrack-reply-to-self.png`) | dst=1.1.1.1 요청의 응답 상대가 10.27.20.185(Web 자신), SYN_SENT·UNREPLIED, curl exit 28 |
| R2-06 | 2026-11-19 | DNAT 수정 + 확인 (`R2-06_fix-dnat-scoped-and-verified.png`) | source `!10.27.0.0/16`, 아웃바운드 80 → 301, 인바운드 정상, 실제 IP 유지 |
| R2-07 | 2026-11-19 | iptables 영구 저장 (`R2-07_iptables-saved-rules-v4.png`) | rules.v4에 수정본 DNAT·MASQUERADE·FORWARD 3줄 |
| R2-08 | 2026-11-19 | suricata.yaml 변경 + 룰 로드 (`R2-08a_suricata-yaml-configured.png`, `R2-08_suricata-11-rules-loaded.png`, `R2-08_suricata-rules-loaded.txt`) | HOME_NET 10.27.0.0/16, af-packet ens5, local.rules만 → 11 rules loaded, 0 failed |
| R2-09 | 2026-11-19 | 관리자 로그인 실패 12회 → alert (`R2-09_alerts-1000404-1000101.png`) | 1000404(admin04 식별) 1건, 1000101(로그인 반복) 2건 |
| R2-10 | 2026-11-19 | Web → 1.1.1.1:4444 연결 시도 (`R2-10_alert-1000210-egress-single.png`) | 1000210 1건, src 10.27.20.185 (Web 서브넷 제한 룰이라 NAT 후 패킷은 미매칭) |
| R2-11 | 2026-11-19 | (재현) NAT 중복 alert (`R2-11_repro-nat-duplicate-alerts.png`) | 임시 룰 1999210(`$HOME_NET`)은 SYN마다 src 10.27.20.185·10.27.10.187 2건씩, 현재 룰 1000210은 1건 → 08-25 "원본 IP 유실" 오해의 정체. 임시 룰은 삭제(11 rules 복귀) |

### R2 관찰 — 단일 NIC 관문에서 인바운드가 두 번 보임
- 로그인 요청 12건이 eve.json `http` 이벤트로 **24건**: dest `10.27.10.187`(DNAT 전) 12건 + dest `10.27.20.185`(DNAT 후) 12건 (15:42:00~10 jq 집계)
- Suricata가 카드 하나(ens5)로 들어오는 패킷과 Web으로 전달되는 패킷을 둘 다 봄 → flow가 2개로 잡힘
- 영향: `1000101`(by_src, 60초 11회 threshold)이 두 flow를 합쳐 세므로 **실제로는 약 6번째 요청에서 발화**하고 alert도 dest만 다른 2건 / 대시보드 alert·http 건수 2배
- 탐지 판정 영향 없음: 계정 데몬은 Nginx 로그(1요청 1건)로 실패 횟수를 셈. Suricata alert는 계정 식별(1000401~406)에만 쓰고, 이 룰들은 30초 1회 limit라 중복 영향 없음
- 개선 후보(이후 단계): 인바운드 룰 목적지를 Web(10.27.20.185)으로 한정하거나 BPF로 한쪽만 보게 해 이중 계측 제거 → 효과를 수치로 비교

## R3 — 웹 서비스 (완료 2026-11-19)

| 번호 | 날짜 | 내용 | 결과 |
|---|---|---|---|
| R3-01 | 2026-11-19 | Juice Shop 컨테이너 (`R3-01_juice-shop-container.txt`) | Up, `127.0.0.1:3000->3000/tcp`(외부 직접 접근 불가), 재시작 정책 `unless-stopped`, 버전 **20.4.0-SNAPSHOT**(이미지 877fc77b12d7). 프로젝트 당시 버전은 문서에 기록 없음 → 6단계 엔드포인트 점검으로 호환 확인 |
| R3-02 | 2026-11-19 | Nginx 설치·설정 적용 (`R3-02_nginx-config-test-ok.png`) | `nginx -t` syntax ok / test successful. 활성 사이트는 kdt-juice-shop 하나(default 제거). 로컬 프록시 확인 `<title>OWASP Juice Shop</title>`, access.log 첫 줄이 json_analytics 형식 |
| R3-03 | 2026-11-19 | 브라우저로 EIP 접속 (`R3-03_browser-juice-shop-via-eip.webp`) ⚠️ 주소창 공인 IP 가릴 것 | 내 PC → Suricata EIP:80 → DNAT → Web Nginx → Juice Shop 상품 목록 표시 |
| R3-04 | 2026-11-19 | 외부 로그인 실패 → Nginx JSON 로그 (`R3-04_nginx-json-log-real-src-ip.png`) ⚠️ 집 IP 가릴 것 | PC에서 EIP로 POST /rest/user/login → 401. access.log에 `src_ip` = 실제 접속자(집) IP, `request_uri` `/rest/user/login`, `status` 401, `request_length` 194. 이메일·비밀번호(요청 본문) 기록 없음. jq가 줄마다 JSON으로 파싱 |
| R3-05 | 2026-11-19 | 계정 30개 자동 생성 서비스 (`R3-05_seed-30-accounts-created.png`) | `kdt-seed.service` 실행: user01~24·admin02~04·dormant01~02·honey01 모두 201 → 생성 30 / 이미 있음 0 / 실패 0. 서비스 enabled(부팅 시 재실행). 시드 요청은 127.0.0.1:3000 직접 → access.log에 `/api/Users` 0줄(탐지 로그 오염 없음) |
| R3-06 | 2026-11-19 | 엔드포인트 점검 (`R3-06_smoke-endpoints.txt`, 첫 실행 캡처 `R3-06_smoke-endpoints-first-run.png` ⚠️ 토큰 노출 — 포트폴리오에 쓰지 않음) | 20.4.0-SNAPSHOT에서 탐지 코드가 가정한 경로 모두 동작: 로그인 401/토큰, `/api/Users` 401/200, order-history 403(경로 존재, 일반 고객 권한이라 거부 — 404 아님), change-password 401, file-upload 204 → R5에서 경로 수정 불필요 |
| R3-07 | 2026-11-19 | Web 재부팅 후 자동 복구 (`R3-07_reboot-auto-recovery.txt`) | 손대지 않고 컨테이너 Up, DB 초기화 후 계정 30개 자동 재생성(부팅 후 약 22초), admin04 로그인 200, 외부 EIP 접속 200. 당시 일일보고서의 "재기동 소실"(컨테이너 수동 시작·계정 재생성) 해소. 부팅 직후 약 20초는 Juice Shop 준비 전이라 502 |
| R3-08 | 2026-11-19 | Suricata도 Juice Shop 요청을 봄 (`R3-08_suricata-sees-juice-shop-http.txt`) | eve.json http 이벤트에 url `/`, status 502→200(재부팅 직후→준비 완료). 같은 요청이 DNAT 전·후 dst로 2건씩 → R2의 이중 계측 관찰 재확인 |

### R3 중 고친 점
- 점검 스크립트가 로그인 토큰(JWT) 전체를 화면에 출력함 — `${TOKEN:+토큰 받음}${TOKEN:-실패}`에서 토큰이 있으면 뒤쪽이 토큰 값으로 펼쳐짐. 토큰 길이만 출력하도록 수정 후 재실행
- 가이드 7단계의 계정 생성 결과 추출이 `tail -1`이라 systemd 종료 메시지("Finished ...")를 집어옴 → `grep "^== "`로 수정
- 브라우저에 "Repetitive Registration" 챌린지 해결 알림이 뜸 — 시드 스크립트가 `passwordRepeat` 없이 가입 요청을 보내 Juice Shop 챌린지 조건을 건드림. 실제 회원가입 화면과 같은 필드를 보내도록 수정(재실행 시 이미 있음 30 / 실패 0, 중복 실행 안전 확인)

## R4 — 로그 파이프라인 (완료 2026-11-20)

| 번호 | 날짜 | 내용 | 결과 |
|---|---|---|---|
| R4-01 | 2026-11-19 | OpenSearch·Dashboards 기동 (`R4-01_opensearch-up-green.png`) | OpenSearch 2.19.2, 클러스터 green, Dashboards 200. 두 컨테이너 재시작 정책 unless-stopped. 관리자 비밀번호 `/opt/kdt-opensearch/.env`(600 root, 화면 미출력). 메모리 3.8GB 중 사용 2.6GB(가용 1.2GB), 디스크 6.9/19GB |
| R4-02 | 2026-11-19 | 수집 전용 사용자 최소 권한 (`R4-02_pipeline-user-least-privilege.png`) | 템플릿 2개(복제본 0, nginx `status` keyword), 역할 `kdt_pipeline`·사용자 `kdt-pipeline` 생성. 그 사용자로 시험: 허용 인덱스 쓰기 201 / 다른 인덱스 403 / 보안 설정 403. 역할의 `own_index`는 OpenSearch가 모든 사용자에게 붙이는 기본 역할(자기 이름 인덱스만). 비밀번호 `pipeline.pass` 600 root. 원본은 마스터 계정 공유 |
| R4-03 | 2026-11-19 | Fluent Bit 3대 (`R4-03_fluent-bit-3-hosts.txt`) | Web·Suricata·관리 모두 v5.2.0 active·enabled, kdt.env 600, 오류 로그 없음. suricata-eve 첫 도착 20건, `@timestamp` = eve `timestamp`(이벤트 시각) 확인 |
| R4-04 | 2026-11-20 | 인덱스 3개 도착 (`R4-04_three-indices-arrived.png`) ⚠️ 집 IP 가릴 것 | 로그인 실패 12회 → nginx-access 12건(1요청 1건), `ts` 07:14:15.000Z = `time_local` 07:14:15 +0000, src_ip 실제 집 IP, status 401(keyword). suricata-eve `ts` = `eve_ts`. security-response 시험 1줄이 정규식 파서로 event_type·web_attacker_ip·threat_score(정수)·reasons 분리. 최근 15분 alert 1000101 2건(이중 계측)·1000404 1건 |
| R4-05 | 2026-11-20 | 대시보드 가져오기 (`R4-05_dashboard-import-global-tenant.txt`) | Global 테넌트에 13개 = 원본 ID 인덱스 패턴 3 + 원본 저장 객체 10(대시보드 1·시각화 7·검색 2). 원본 ndjson 수정 없음 |
| R4-06 | 2026-11-20 | 대시보드 전체 (`R4-06_dashboard-full.png`) ⚠️ 집 IP 가릴 것 | 9패널 모두 표시: 표적 계정 분포(Brute Force 2·admin04 1), 대응 등급(R4-TEST), 대응 현황 1/1, 시간별 공격 추이, 웹 상태코드, 공격자 IP×표적 계정, 업로드 파일명 |
| R4-07 | 2026-11-20 | "웹 상태코드 추이 (nginx)" 패널 (`R4-07_web-status-panel-fixed.png`, R4-06에서 잘라냄) | 401 막대 12건 정상 표시 — 당시 `status` text 매핑으로 Terms 집계 오류가 나 안 그려지던 패널(08-28 목록 #1, 미해결). 대시보드 원본 수정 없이 인덱스 템플릿으로 해결 |
| R4-06b | 2026-11-20 | 업로드 패널 노이즈 정리 (텍스트) | R4-06의 업로드 패널 fileinfo 61건이 `/rest/user/login` 48 + EC2 메타데이터(`/latest/api/token`, `iam/security-credentials` 등) 13, 진짜 업로드 0. Suricata Fluent Bit에 "fileinfo이면서 URL이 /file-upload가 아니면 제외" 필터(grep AND + 부정 전방탐색) 적용 — 표본 7건으로 동작 시험(업로드·alert·flow만 통과) 후 배포, 기존 노이즈 85건 삭제. 시험 업로드 1회 → fileinfo 2건 모두 `/file-upload`·`r4-upload-check.pdf`(2건은 이중 계측), 같은 시각 로그인 실패는 fileinfo로 안 들어옴 |
| R4-08 | 2026-11-20 | OpenSearch 중지 중 유실 없음 (`R4-08_no-loss-while-opensearch-down.png`, `R4-08_no-loss-retry-log.txt`) | OpenSearch를 끈 상태에서 요청 5개 → 다시 켠 뒤 5건 모두 도착, `@timestamp`는 요청 시각(07:29:26~28, 재시작 07:29:33 이전). Web Fluent Bit: 연결 거부 → 8·16·20초 재시도 → 재시도 2회째 성공. 원본 설정(재시도 1회)이면 버려졌을 데이터 |

### R4 중 고친 점
- R4-02 직후 클러스터가 yellow — 403 시험 때 보안 감사 로그 인덱스 `security-auditlog-2026.11.19`가 처음 생겼고 기본 복제본 1이라 단일 노드에서 배치 불가. 감사 로그용 템플릿(복제본 0) 추가 + 기존 인덱스 복제본 0 → green, 미배치 샤드 0. 스크립트에도 반영
- 재부팅으로 `/tmp`의 ndjson이 사라진 상태에서 가져오기 스크립트가 오류 없이 조용히 끝남(인덱스 패턴만 생성) → 시작 시 파일 확인 추가 (382167c)
- 업로드 패널 노이즈: 처음엔 socket.io만 제외했으나 로그인 응답·EC2 메타데이터 응답도 fileinfo로 수집됨 → fileinfo는 `/file-upload`만 남기도록 변경 (R4-06b)

### R4 정리
- 시험용 대응 기록 R4-TEST 삭제(`deleted 1`), 관리 EC2 시험 `response.log` 삭제 → R5에서 탐지 데몬이 새로 만들면 Fluent Bit이 처음부터 읽음
- R5에서 쓸 값: `OS_HOST=10.27.40.41`, `OS_PORT=9200`, `OS_USER=kdt-pipeline`, `OS_PASS`는 `pipeline.pass`에서 전달

## R5 — 탐지·대응 (완료 2026-11-20)

| 번호 | 날짜 | 내용 | 결과 |
|---|---|---|---|
| R5-01 | 2026-11-20 | 점수 엔진 단위테스트 (`R5-01_unit-test-19-of-19.png`, 전체 출력 `R5-01_unit-test-output.txt`) | 확정본 대표 19/19, 추가(권한변경·정상 업로드) 6/6. 원본 test_scoring.py는 제출물에 없어 점수표에서 기대값을 손으로 계산해 재작성(6e54fe7). 관리 EC2 Python 3.12, 탐지 코드 원본 그대로 |
| R5-02 | 2026-11-20 | 가상환경·서비스 등록 (`R5-02_venv-install-services.png`) | Python 3.12.3 .venv, boto3 1.44.7 / botocore 1.44.7 / opensearch-py 3.2.0 / python-dotenv 1.2.4 / urllib3 2.8.0 → `detect/requirements.lock.txt`로 저장소에도 기록. 서비스 3개 등록(미시작). debconf 경고는 비대화형 apt 설치 메시지(무해) → 스크립트에 DEBIAN_FRONTEND=noninteractive 추가 |
| R5-03 | 2026-11-20 | `.env` 생성 (`R5-03_env-created-masked.png`) ⚠️ NACL ID 가릴 것 | 600 ubuntu, OS_PASS 가림, OS_HOST 10.27.40.41:9200, OS_USER kdt-pipeline, NACL_ID = Web NACL, WHITELIST_IPS 10.27.30.62만(집 IP 미포함) |
| R5-04 | 2026-11-20 | 사전 점검 (`R5-04_preflight.txt`) | kdt-pipeline으로 OpenSearch 2.19.2 접속, 3개 인덱스 조회 / 보안 설정 인덱스 403 / Web NACL 조회 + 차단 규칙 생성 DryRunOperation(IAM 역할, 키 없음) / 예외 IP 10.27.30.62 → 통과 |
| R5-05 | 2026-11-20 | 데몬 3개 시작 (`R5-05_daemons-active-first-alerts.png`) ⚠️ 집 IP 가릴 것 | 3개 active, 부팅 시 자동 시작 등록. 첫 주기에 `[기록] web_attacker=집IP (20) BF의심+20`(R4의 실패 12회가 1시간 창 안) + network_detect `[경보-차단보류]` 7건(아래) |
| R5-06 | 2026-11-20 | 흐름 시험: 관리 EC2 → Web 로그인 실패 15회 (`R5-06_flow-test-alert-40.png`) ⚠️ 집 IP 가릴 것 | 401 ×15 → 약 20초 뒤 response.log `[경보] c2=None web_attacker=10.27.30.62 (40) \| BF위험+40` 1줄(같은 등급 반복 기록 없음) → security-response 문서 `event_type 경보 / threat_score 40(정수) / reasons BF위험+40` 확인. 차단 선(60) 아래라 NACL 변화 없음 |
| R5-07 | 2026-11-20 | 대시보드 대응 패널 (`R5-07_dashboard-response-panels.png`) ⚠️ 집 IP 가릴 것 | 대응 등급 분포에 경보-차단보류·경보·기록, 대응 현황 Count 18 / Unique 3, 웹 상태코드에 17:00 401 15건(흐름 시험)·204(업로드)·200. 판정 → 기록 → 관제까지 연결 |
| R5-08 | 2026-11-20 | 관리 EC2 재부팅 (`R5-08_mgmt-reboot-daemons-auto.png`) | 재부팅 후 손대지 않고 kdt-detect·network·upload·fluent-bit 4개 active, STATE-RECONCILE 3 → 6 |

### R5 관찰 — 네트워크 탐지의 NTP 오탐 (차단 보류로 안전하게 멈춤)
- network_detect가 시작 직후 `[경보-차단보류] c2=185.125.190.58 ... (40) | 허용목록 외 목적지 신규 아웃바운드; 5분 내 동일 목적지 재연결 N건 | 고위험 시그니처 미확인이라 자동 차단은 보류` 7건
- suricata-eve flow 확인: 7개 목적지 모두 **UDP 123(NTP, 시간 동기화)**. 185.125.190.56/58·91.189.91.157 = ntp.ubuntu.com, 나머지는 NTP 풀 서버. 출발지는 Web·OpenSearch·Suricata(+NAT 후 10.27.10.187로 한 번 더 보임)
- 원인: 아웃바운드 허용 포트가 {80, 443}뿐이라 NTP가 "허용목록 밖 신규 아웃바운드(+20) + 5분 내 재연결 3회↑(+20)" = 40점. 고위험 시그니처가 없으면 차단하지 않는 안전장치(NET_BLOCK_MIN 80) 덕분에 **실제 차단은 없음**
- 당시에도 08-26 기록에 `c2=211.108.117.211` 40점 사례가 남아 있음 — 그때는 원인을 특정하지 않았고, 이번에 NTP로 확인
- 개선 후보: EC2를 AWS 시간 동기화(169.254.169.123, 이미 허용목록)만 쓰게 하거나, UDP 123을 허용 목록에 추가 → 오탐 0건으로 비교

### R5 관찰 — "대응 현황" 숫자가 부풀려짐 (개선 후보)
- 재부팅 후 security-response 36건 분해: 경보-차단보류 20(NTP) · **파싱 안 된 줄 12**(`=== 시작 ===`·`[STATE-RECONCILE]`, 2회 기동 × 6줄) · 경보 2 · 기록 2
- Count에 판정이 아닌 줄이 섞이고, Unique count에는 네트워크 경보의 `web_attacker=None`이 IP 하나로 잡힘(R5-07의 3 = 집 IP·10.27.30.62·"None")
- 재시작하면 메모리의 "이미 보고한 등급"이 비워져 같은 판정(경보 40, 기록 20)이 한 번 더 기록됨 → 재공격 이력 신호(+20)에는 영향 없음(같은 IP)
- 개선 후보: 판정 줄만 인덱싱(관리 EC2 Fluent Bit에서 event_type 없는 줄 제외), `None` 제외, 시작 시 최근 판정 복원

## R6 — 시나리오 재현 (완료 2026-11-23: 준비·A·B·C·D·E)

종료 확인: Web NACL deny 규칙 0개, 마지막 기록 `[UNBLOCK-NACL] rule=100`(04:05:22Z), EC2 4대 stopped, 로그인 토큰 파일 삭제됨. 파트 E는 D 종료(11:50:53) 65분 뒤 12:56:49에 EC2를 켜서 진행 — 부팅 직후 재차단 없음 확인

### 준비에서 한 일
- 보조 도구 3개 추가·설치
  - `detect/kdt_nacl.py` (관리 EC2): `list` 탐지 deny 규칙과 담당 데몬 / `check` 지금 재시작하면 다시 차단될 대상(세 데몬의 채점 함수를 읽기 전용으로 실행) / `unblock in|out <번호>` 원본 `responder.unblock_*` 그대로 → response.log에 `[UNBLOCK-NACL]`
  - `scripts/search/kdt-os-archive-ip.sh` → `/usr/local/bin/kdt-os-archive-ip` (검색 EC2): 지정 IP의 대응 기록을 `security-response-archive`로 복사 → 개수 확인 → 삭제. 빈 결과 경로 시험 통과
  - `scripts/r6/r6.sh` (내 PC): slow-bf / fast-bf / login(토큰은 파일 600, 길이만 출력) / get / upload / marker / ping
- 출발점: NACL deny 0개, `[계정 65분] 0개`, `재시작 안전`
- 엔드포인트 사전 확인(Web 내부 127.0.0.1:3000, nginx·탐지 로그에 안 남게): `/api/Users` 200, 비밀번호 변경 200, `/__kdt_rce_simulate` 200, `.php` 업로드 204

### 왜 시험 순서를 나눴나 (코드에서 확인)
- 공격자 역할은 집 IP 하나(`attacker_ips` = `my_ip`). kdt-detect는 최근 65분을 매번 다시 채점한다(`FETCH_WINDOW_MIN = max(60, 5+60)`)
- 재공격 이력: security-response에 65분보다 오래된 기록이 있으면 **등급과 상관없이 요청 하나에도 +20**. R4·R5 기록 때문에 집 IP·관리 EC2가 이미 해당됐다 → 계정 시험 전마다 기록 이동
- 해제 후 재시작하면 다시 채점해서 바로 재차단한다. 재시작하지 않으면 메모리에 "차단함"이 남아 같은 IP를 다시 막지 못한다 → 계정 시험(A·D·E)마다 65분 간격과 재시작

### R6 증적
| 번호 | 날짜 | 파일 | 확인 |
|---|---|---|---|
| R6-00 | 2026-11-23 | 출발점 (`R6-00_start-clean-check.png`) ⚠️ NACL ID 가릴 것 | 대응 기록 이동 완료(집 IP·관리 EC2 4건 → `security-response-archive`, security-response에는 0건), NACL deny 0개, `[계정 65분] 0개`, `[업로드 5분] 0개`, `재시작 안전`. 네트워크 보류 경보 15건은 전부 NTP(최근 10분 외부 목적지: UDP 123 12곳·362건, 그 외 TCP 443·80뿐) — 부팅 직후라 시간 동기화 대상이 R5(7곳)보다 많음 |
| R6-01 | 2026-11-23 | 저속 BF 계단 (`R6-01_slow-bf-staircase.png`) ⚠️ 집 IP 가릴 것 | 20초 간격 24회(user05, 1분에 3회꼴 → 1분 창 미달). 판정 시각(UTC+9 환산)이 정확히 경계 사이: **기록 10:29:19**(#12 10:29:11 / #13 10:29:31), **경보 10:31:19**(#18 10:31:12 / #19 10:31:32), **차단 10:33:19**(#24 10:33:13) + `[BLOCK-NACL] rule=100` 0.2초 뒤. 지연 6~8초. #11·#17·#23 뒤에는 줄 없음 → 60분 창 12/18/24 경계가 실서버에서 그대로. OpenSearch: 집 IP 로그인 401 24건(01:25:30~01:33:13Z), NACL 인바운드 rule 100 집 IP/32 |
| R6-02 | 2026-11-23 | 차단 확인 4방향 (`R6-02a_console-web-nacl-rule100.png`, `R6-02b_ping000-nacl-list.png`, `R6-02c_dashboard-block.webp`, 관찰 창은 R6-01) ⚠️ 집 IP·NACL ID 가릴 것 | ① 10:37:04 `GET / → 000`(5초 제한) ② 콘솔 kdt-web-nacl 인바운드 `100 / 집 IP/32 / Deny`가 `32000 Allow` 위 ③ `kdt_nacl.py list` rule 100 ← kdt-detect(계정) ④ 대시보드 대응 등급 분포에 기록·경보·차단, 웹 상태코드 401이 10:25~10:33 분당 3건(저속 공격 모양). 표적 계정 분포는 비어 있음 — user05는 Suricata 계정층 룰 대상이 아니라 정상. 처음엔 같은 VPC의 기본 NACL(100 allow)을 열어 헷갈림 → 이름 `kdt-web-nacl`로 찾음 |
| R6-03 | 2026-11-23 | 차단된 채 재시작 (`R6-03_restart-restore.png`) ⚠️ 집 IP 가릴 것 | 01:42:39Z 재시작 → `[STATE-RECONCILE] account inbound restored=1 next_rule=101`(실제 NACL에서 복원) → 0.05초 뒤 다시 채점해 `[차단] (60)` 판정 줄은 또 기록 → 그러나 **`[BLOCK-NACL]` 새 줄 없음**(마지막은 01:33:19 rule=100), 규칙 1개 유지. 복원 덕분에 중복 차단·번호 충돌 없음. 판정 줄 재기록은 R5에서 본 현상과 같음 |
| R6-04 | 2026-11-23 | 해제, 재시작 안 함 (`R6-04_unblock-no-restart.png`) ⚠️ 집 IP·NACL ID 가릴 것 | 해제 직전 check: `[계정 65분] 집 IP 60 BF고위험 ← 재시작하면 다시 차단`(지금 재시작하면 안 되는 근거) → `[UNBLOCK-NACL] rule=100`(01:44:21Z, 원본 responder 함수) → 규칙 0개 → 10:44:23 `GET / → 200`. 이후 데몬은 메모리상 '차단함'이라 다시 막지 않음(해제 18초 뒤 01:44:40Z, 폴링 1~2회 지나도 BLOCK 줄 없음) — 의도한 동작이지만 개선 후보(메모리·NACL 불일치) |
| R6-05 | 2026-11-23 | 위장 업로드 차단 (`R6-05a_upload-204.png`, `R6-05b_ping000-rule900.png`, 텍스트 `R6-05_upload-correlation.txt`) ⚠️ 집 IP·NACL ID 가릴 것 | 10:48:01 `report.pdf` 204 → 판정 없음(E6과 같음). 10:48:26 `invoice.pdf.php` 204 → 13초 뒤 `[차단] (60) 화이트리스트 밖 확장자 + 이중 확장자` → `[BLOCK-NACL] rule=900` → 10:48:47 `GET / → 000`, 규칙 900 ← kdt-upload-detect. 파일명은 Suricata fileinfo, 업로드 수용은 nginx 204 — 두 로그 상관. fileinfo는 단일 NIC라 2번씩 보임(점수 영향 없음). 관찰 창 캡처는 없음 → 서버 response.log로 대신 확인 |
| R6-06a | 2026-11-23 | 업로드 데몬 차단된 채 재시작 (`R6-06a_upload-restart-restore.png`) ⚠️ 집 IP·NACL ID 가릴 것 | 01:49:57Z `restored=1 next_rule=901` → 0.04초 뒤 `[차단] (60)` 판정 줄 재기록(서버 로그로 확인 — 캡처의 grep 조건엔 안 걸림) → rule 900 `[BLOCK-NACL]`은 전체 1번뿐, 규칙 1개 유지 |
| R6-06b·c | 2026-11-23 | 해제 전 점검 → 해제·재시작 (`R6-06b_check-hold-before-5min.png`, `R6-06c_upload-unblock-restart.png`) ⚠️ 집 IP·NACL ID 가릴 것 | 10:52경 check: `[업로드 5분] 1개 … ← 재시작하면 다시 차단` → **재시작 보류**(업로드 fileinfo 01:48:26.9Z가 아직 5분 안). 5분 지난 뒤 `[업로드 5분] 0개`(kdt-detect 보류만 남음) → `[UNBLOCK-NACL] rule=900`(01:55:07Z) → 재시작 `upload restored=0 next_rule=900` → 규칙 0개, 10:55:24 `GET / → 200`. 재시작 뒤 업로드 판정·차단 줄 다시 안 나옴 |
| R6-07 | 2026-11-23 | C2 즉시격리 (`R6-07_c2-isolation.png`, 텍스트 `R6-07_c2-isolation.txt`) ⚠️ 집 IP·NACL ID 가릴 것 | 10:58:47 마커 200 → 01:58:49Z SID 1000210(SYN 1개) → **2.8초 뒤** `[즉시격리+포렌식] (100)` = 허용목록 외 20 + 고위험 60 + 직전 웹 마커 20 → 공격자 인바운드 rule 500 + C2 아웃바운드 rule 100(0.27초 안에 둘 다) + forensics.log + LOCK-ACCOUNT(자리표시). **같은 사건에서 차단 대상 둘을 방향별로 분리**. 원본 팀 결과(100, rule 500/100)와 같음. 콘솔·관찰 창 캡처 없음 → 서버 로그로 확인 |
| R6-08 | 2026-11-23 | 격리 효과 (`R6-08_isolation-effect.png`) | 격리 뒤 Web에서 11초 간격 3회 재시도(룰의 10초 1회 제한보다 넓게) → 20초 뒤 SID 1000210 **1건 그대로**. 더 강한 근거: Suricata 원본 eve.json(02:02:08Z)에 203.0.113.77 관련 기록이 **3줄뿐** — 첫 연결(src_port 34388, 01:58:49 시작)의 alert 1 + flow 2(DNAT 전·후, SYN 재전송 포함 2패킷, 차단 01:58:52.36 이전). flow 기록은 경보 제한을 받지 않는데도 이후 시도 5회(C 단계 01:58:53·57, 4-3의 3회)는 흐름 자체가 없음 → Web 서브넷 NACL 아웃바운드에서 버려져 Suricata에 닿지 않음. 02:05:51Z 재확인(마지막 시도 뒤 flow 시간 초과가 충분히 지남): 여전히 3줄 → 확정 |
| R6-09a | 2026-11-23 | 네트워크 데몬 차단된 채 재시작 (`R6-09a_network-restart-restore.png`) ⚠️ 집 IP·NACL ID 가릴 것 | 02:02:45Z `net web=1 c2=1 next_in=501 next_out=101` → 다시 채점해 `[즉시격리+포렌식]`이 **120**으로 재기록(첫 판정 100 + `5분 내 동일 목적지 재연결 3건` +20 — 원본 팀의 '처음 100, 재평가 120'과 같은 현상) → 새 `[BLOCK-NACL]`·`OUTBOUND` 없음, 규칙 2개 유지. 단 `[FORENSICS]`·`[LOCK-ACCOUNT]`는 한 번 더 기록됨(forensics.log 2줄) |
| R6-09b·c | 2026-11-23 | 점검 → 양방향 해제·재시작 (`R6-09b_check-c2-gone.png`, `R6-09c_network-unblock-restart.png`) ⚠️ NACL ID 가릴 것 | check: 네트워크 경보 9건 모두 NTP 보류, **203.0.113.77 없음**(7분 창 밖) → `[UNBLOCK-NACL] rule=500`(02:10:04Z) + `[UNBLOCK-NACL-OUTBOUND] rule=100` → 재시작 `net web=0 c2=0 next_in=500 next_out=100` → 규칙 0개, 11:10:21 `GET / → 200`. 재시작 뒤 재격리 없음. **파트 C 완료** |
| R6-10 | 2026-11-23 | 계정 탈취 풀체인 (`R6-10_full-chain-pc.png`, 텍스트 `R6-10_full-chain.txt`) ⚠️ 집 IP 가릴 것 | 재시작 `restored=0` → 11:50:31 admin04 실패 10회 / 11:50:36 로그인 200 / 11:50:42 `GET /api/Users` 200 → 데몬 주기마다 한 단계씩 **기록 20(11:50:33) → 경보 50(11:50:43) → 차단 85(11:50:53)** + `[BLOCK-NACL] rule=100`. 경보의 `관리자로그인+20`은 Suricata SID 1000404(요청 본문의 계정명, 11:50:30.7) — nginx만으론 계정을 모름 → **다중 로그 상관분석 핵심 장면**. 첫 실패부터 차단까지 22초. 관찰 창 캡처 없음 → 서버 로그로 확인 |
| R6-11 | 2026-11-23 | 재공격 이력 +20 (`R6-11_repeat-attacker-plus20.png`) ⚠️ 집 IP 가릴 것 | 13:00:19 `GET /` 200 **한 번**(65분 안의 집 IP nginx 로그는 이것 1건, 로그인 없음) → 7초 뒤 `[기록] (20) | 재공격이력+20`. 근거가 된 65분보다 오래된 집 IP 기록 5건 = 파트 D의 기록·경보·차단 3건 + **점수 하락으로 찍힌 경보·기록 2건**(위 관찰) → 공격이 아닌 하락 기록도 이력이 됨 |
| R6-12 | 2026-11-23 | 허니토큰 1회 (`R6-12a_honeytoken-401.png`, `R6-12b_archive-restart.png`, 텍스트 `R6-12_honeytoken.txt`) ⚠️ 집 IP 가릴 것 | 기록 이동 6건(archive의 집 IP 누적 16) → 재시작 restored=0 → 13:03:03 honey01 틀린 비밀번호 1번 401 → Suricata SID 1000401 → **3.9초 뒤 `[즉시차단+잠금] (100) | 허니토큰+100`** 단독 → `[BLOCK-NACL] rule=100` + `[LOCK-ACCOUNT]`(자리표시). 단위테스트 14와 같음. 관찰 창 캡처 없음 → 서버 로그로 확인 |
| R6-12c·d | 2026-11-23 | 허니토큰 해제·대시보드 (`R6-12c_honeytoken-unblock.png`, `R6-12d_dashboard-honeytoken-1h.webp`) ⚠️ 집 IP 가릴 것 | `[UNBLOCK-NACL] rule=100` → 규칙 0개 → 13:05:23 `GET / → 200`. 대시보드(Last 1 hour): 표적 계정 honey01, 대응 등급 즉시차단+잠금·기록, 공격자 IP × 표적 계정에 집 IP / honey01 / 1. 처음엔 Private 테넌트로 들어가 인덱스 패턴이 비어 보임(R4와 같은 원인) → Global |
| R6-13 | 2026-11-23 | 하루 종합 대시보드 (`R6-13_dashboard-day-summary.webp`) ⚠️ 집 IP 가릴 것 | Last 1 day: 대응 등급 분포에 경보-차단보류·차단·기록·경보·즉시격리+포렌식·즉시차단+잠금 **6종 모두**, 표적 계정 분포에 Brute Force·Admin admin04·Honeytoken honey01·Reverse Shell 시그니처, 공격자 IP × 표적 계정(집 IP 3종 + Web 10.27.20.185 → C2), 업로드 파일명 invoice.pdf.php·report.pdf, 웹 상태코드 401 계단·204·200. 옮긴 기록도 `security-response*` 패턴으로 함께 보임 |

### R6 고친 점
- `kdt-os-archive-ip` 첫 실행이 복사 4건 뒤 jq 오류로 멈춤(삭제 전). jq 객체 키가 한글이면 따옴표가 필요(`{복사: …}` → `{"복사": …}`). 복사 수 확인을 "archive 개수 ≥ 옮길 개수"로 바꿈 — reindex가 문서 ID를 유지해 다시 실행해도 덮어쓸 뿐 중복이 안 생기므로, 중간에 멈춰도 그냥 다시 실행하면 됨

- 파트 D 준비로 기록을 옮기자 대시보드 대응 패널에 `경보-차단보류`만 남음 — 인덱스 패턴 제목이 `security-response`(정확히 그 인덱스)라 `security-response-archive`가 안 보였다. "옮기면 대시보드엔 남는다"는 가이드 설명이 틀렸던 것. 같은 ID(86615e20…)로 제목만 `security-response*`로 바꿈(라이브 + `kdt-os-import-dashboard.sh`). 시각화는 ID로 참조해 그대로 연결됨

### R6 관찰 — 공격이 끝난 뒤 점수가 내려가면서 '새 경보'처럼 기록된다
- 파트 A가 끝나고 1시간쯤 뒤 response.log에 `[경보] 집 IP (40) BF위험+40`(02:30:34Z)과 `[기록] (20) BF의심+20`(02:32:34Z)이 새로 찍힘. 그 사이 집 IP의 로그인 시도는 없었다
- 원인: 실패 24회(01:25:30~01:33:13Z)가 65분 창에서 하나씩 빠지며 점수가 60 → 40 → 20으로 내려감. #1이 빠진 02:30:34에 23회(<24) → 위험, #7까지 빠진 02:32:34에 17회(<18) → 의심 — 시각이 정확히 맞음
- detect.py는 "직전에 보고한 등급과 다르면 기록"만 보므로 **등급이 내려가도 새 판정으로 기록**한다. 대시보드·security-response에는 공격 종료 1시간 뒤에 경보·기록이 다시 생긴 것으로 보인다(재공격 이력 +20의 근거도 늘어남). 20 미만으로 내려갈 때는 기록 안 함
- 개선 후보: 등급이 올라갈 때만 기록, 또는 하락은 `[해소]`처럼 따로 표시

### R6 관찰 — C2 재평가 120점의 '재연결 3건'은 연결 1번이다
- 재시작 뒤 120점의 근거 `5분 내 동일 목적지 재연결 3건`을 eve.json에서 보면, 셋 다 **같은 연결**(src_port 34388, 01:58:49 시작)이다: alert 1 + flow 2(단일 NIC라 DNAT 전 10.27.10.187·후 10.27.20.185로 두 번)
- 즉 반복 연결 +20은 실제 재연결이 아니라 **이벤트 종류(alert·flow) + 단일 NIC 이중 기록**이 쌓인 값. 원본 팀의 '처음 100, 나중 재평가 120'도 같은 원인으로 보임(당시엔 "시간에 따라 반복 연결 보조 점수가 추가"로만 기록)
- 개선 후보: 재연결은 flow_id/src_port 기준 서로 다른 연결 수로 세기, 단일 NIC 중복(10.27.10.187 쪽) 제외
- 재시작하면 차단은 복원되지만 `record_forensics()`·`lock_account()`는 다시 불린다(forensics.log에 같은 사건 2줄) — 판정 줄 재기록과 같은 원인(보고 등급 메모리 초기화)

### R6 관찰 (준비 중)
- `check` 결과 네트워크 보류 경보에 NTP 2건 외에 **IPv6 멀티캐스트 `ff02::2`** 도 C2 후보로 잡힘(40, 차단 보류)
- 코드: `fetch_recent`·`fetch_events`는 `size 2000` + 오래된 순 → 조회 범위 안에 로그가 2000건을 넘으면 최신 공격부터 빠짐(지금 트래픽에선 문제없음)
- 코드: upload `_do_block()`은 `block_nacl()` 실패해도 차단한 것으로 기억

---

## 개선 단계 (2026.11, 원본 탐지 코드 첫 수정) — 커밋 0bbbd24

재구현(R1~R6)에서 원본은 그대로 뒀고, 여기서 처음으로 `detect/`를 고쳤다. R5·R6에서 찾은 문제 중 3개.
증적: `I-01_unit-before-after.txt`(단위테스트 원본 vs 개선), `I-02_improvements-live.txt`(실서버 전/후).

### 개선 증적
| 번호 | 날짜 | 파일 | 확인 |
|---|---|---|---|
| I-01 | 2026-11-23 | `I-01_unit-before-after.txt` | 같은 입력을 원본(084671c)·개선 코드에 넣은 결과. 원본: NTP·ff02::2 40점, 하락 시 `[경보]`·`[기록]` 재기록 / 개선: 12/12 |
| I-02 | 2026-11-23 | `I-02_improvements-live.txt` | 실서버 전/후 — ③ 보류 경보 18 → 0, ① 해제 → 재공격 재차단 → 재시작 restored=0 |
| I-03 | 2026-11-23 | 서버 단위테스트 (`I-03_server-unit-12of12.png`) | 관리 EC2 .venv(Python 3.12)에서 `test_improvements.py` 12/12 |
| I-04 | 2026-11-23 | ③ 보류 경보가 끊기는 그래프 (`I-04_discover-hold-alerts-stop.png`) | Discover `security-response*`, `event_type:"경보-차단보류"`, 14:50~15:15 KST: **18 hits**가 모두 14:55:53~15:00:24(원본 코드 부팅 직후)에 몰려 있고, 개선 코드 배포(15:03:45) 이후 15:15까지 **0건**. 목적지는 NTP 서버들·43.202.71.135·ff02::2 |
| I-05 | 2026-11-23 | 개선 코드로 부팅 (서버 집계, 텍스트) | EC2 시작 후 06:54:58 세 데몬 기동 → 8분간 보류 경보 **0건**, 같은 시간 NTP flow 252건. 개선 전 부팅(05:55:11) 8분 18건과 같은 조건 — 두 번째 '후' 표본 |
| R7-01b | 2026-11-23 | 내보내기 갱신(개선 후, `evidence/export/`) | response.log·대응 기록 558건(개선 전 155), 커스텀 룰 alert 14건, Web NACL deny 0개, 가리지 못한 값 없음. `[해소]`·`UNBLOCK-RECORD`·`UNBLOCK-ACK` 7줄 포함 |
| R7-02 | 2026-11-23 | 공개 전 점검 (`scan-public.sh`, 텍스트) | 72개 커밋 전체 스냅샷 + 현재 파일: 집 IP·EIP·관리 EC2 IP(현재+예전 7개)·NACL ID·계정 ID·액세스 키·비밀 키·리소스 ID·개인 메일·OpenSearch 관리자 비밀번호 모두 0 → **통과**. 첫 실행은 점검 스크립트 자신의 패턴 정의 줄을 잡아 실패 → 자기 파일 제외. 사설 IP를 넣으면 여전히 잡힘(검사 유효) |
| I-08 | 2026-11-23 | ② 실서버 `[해소]` (서버 로그, 텍스트) ⚠️ 집 IP 가릴 것 | 새 요청 없이, 앞선 시험의 실패 기록이 65분 창에서 빠지는 시각에 맞춰 확인: 07:40:47 `[해소] 10.27.30.62 (0) 차단→정상`, 07:45:37 `[해소] 집 IP (0) 기록→정상`. 예측(06:35:47·06:40:33 + 65분)과 일치. 그 뒤 새 `[경보]`·`[기록]` 없음. 단, 이번 하락은 곧바로 0까지라 원본이었다면 아무 줄도 안 남았을 경우 — 원본이 중간 등급에서 `[경보]`·`[기록]`을 재기록하던 경우는 R6 실측(11:30·11:32) + 단위테스트 D1이 근거 |
| I-06 | 2026-11-23 | ① 실서버 로그 (`I-06_unblock-rearm-restart.png`) ⚠️ 집 IP 가릴 것 | 06:04:26 허니토큰 차단 rule 100 → 06:04:45 해제·`[UNBLOCK-RECORD]` → 0.7초 뒤 `[UNBLOCK-ACK]` → 06:05:06 재공격 **rule 101 재차단** → 06:05:38 해제 → 0.75초 뒤 재시작 `restored=0` |
| I-07 | 2026-11-23 | 코드 변경 요약 (`I-07_code-diff-stat.png`) | `git diff --stat 084671c 0bbbd24 -- detect/` — 10개 파일, +458 / -42 (새 파일 3: response_policy·unblock_state·test_improvements) |

### ① 운영자 해제를 데몬이 반영 (`unblock_state.py`, 세 데몬, `kdt_nacl.py`)
- 문제: 운영자가 NACL 차단을 풀어도 데몬이 몰랐다. 재시작하면 조회창 안의 옛 사건으로 곧바로 재차단,
  재시작 안 하면 메모리에 '차단함'이 남아 같은 IP 재공격을 못 막았다. R6에서 계정 시험마다 65분 대기한 원인.
- 개선: `unblock`이 해제 IP·시각을 `logs/unblocked.json`에 남긴다. 세 데몬은 그 IP의 해제 이전 사건을
  채점에서 빼고(재시작해도 재차단 없음), 새 해제를 보면 메모리를 비운다(해제 뒤 새 공격은 다시 차단).
- 실서버(I-02): 허니토큰 차단 rule 100 → 해제 → 재공격 **rule 101로 재차단** → 해제 → 즉시 재시작 `restored=0`.
  원본이면 rule 101을 못 만들고, 재시작 시 옛 사건으로 재차단됐을 것.

### ② 등급 하락은 '해소'로 (`response_policy.py`, `detect.respond`, `enrich`)
- 문제: 공격이 끝나 실패 기록이 65분 창에서 빠지며 점수가 60→40→20으로 내려가면 `[경보]`·`[기록]`이
  새 공격처럼 다시 찍혔고(R6 11:30·11:32 실측), 그 기록이 재공격 이력 근거가 됐다.
- 개선: 등급이 오를 때만 판정, 내려가면 `[해소]` 한 줄. enrich 재공격 이력에서 `event_type=해소` 제외.
- 증적: 단위테스트 D1(개선 `[해소]` 3줄) vs I-01 원본 실측(하락이 `[경보]`·`[기록]` 재기록).
  실서버(I-08): 65분 창에서 기록이 빠지는 시각에 `[해소]` 2줄이 예측대로 찍힘(07:40:47, 07:45:37).

### ③ 허용 포트·IPv6 멀티캐스트를 실제로 적용 (`thresholds.py`, `network_scoring.py`)
- 문제: `OUTBOUND_ALLOWLIST_PORTS={80,443}`가 정의만 되고 `network_scoring`이 포트를 안 봤다.
  NTP(UDP 123)·IPv6 멀티캐스트가 "허용목록 외 신규 아웃바운드 + 재연결"로 40점 보류 경보가 됐다.
- 개선: 허용 포트(+123 NTP)를 적용하고 IPv6 멀티캐스트·링크로컬을 허용. 단, 고위험 alert·셸 시그니처는
  포트와 무관하게 계속 평가(443으로 위장한 C2 대비 — 단위테스트 N4).
- 실서버(I-02): 부팅 후 8분 보류 경보 **18건 → 0건** (같은 시간 NTP flow 322건 들어왔으나 전부 정상 제외).
  진짜 C2(4555, SID 1000210)는 단위테스트 N3로 그대로 100점 즉시격리 확인.

### 이번에 안 고친 것 (한계로 문서화)
- C2 재평가 120점의 '재연결 3건'(이벤트 종류 + 단일 NIC 이중 기록): 연결 단위 묶음이 필요해 범위 밖
- 화이트리스트 IP가 60점 이상이면 매 폴링 `[예외-화이트리스트]` 로그 반복 — 개선 시험 중 실측: 관리 EC2(예외 IP)가 60점이던 06:35:53~07:40:37(65분)에 **327줄**(R5에서 코드로만 본 것을 수치로 확인. response.log·security-response가 155 → 558줄로 늘어난 주원인)
- `fetch_*` size 2000 + 오래된 순(대량 트래픽에서 최신 공격 누락 가능)
- 계정 잠금은 자리표시, C2는 교육용 마커 시뮬레이션
