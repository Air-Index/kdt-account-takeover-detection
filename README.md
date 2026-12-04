# 다중 로그 상관분석 기반 계정 탈취 탐지 · 위험도 기반 NACL 자동 대응

> **2026.11 개인 재구현 + 개선** — 원본: KDT 7조 "럭키세븐" 2차 팀 프로젝트(2026.08~09, 우수상)
>
> 팀 프로젝트로 만든 탐지·자동 대응 시스템을 **개인 AWS 계정에 혼자 처음부터 다시 구축**하고(R1~R6),
> 실제로 공격 시나리오를 돌려 차단·복원·해제까지 증적을 남긴 뒤, 그 과정에서 찾은 문제 3개를 **고쳤다**(개선 단계).
>
> **팀 작성 표기**: 첫 커밋(`1c1ce91`)의 코드는 KDT 7조 5인이 함께 작성한 팀 제출물이다.
> 저장소를 정리하면서 커밋 작성자 이름이 한 사람으로 통일됐을 뿐, 그 커밋의 코드는 팀 공동 작업물이다. 개인 작업은 그 다음 커밋부터다.

Nginx(웹 요청)·Suricata(네트워크·요청 본문)·대응 기록, 세 계층 로그를 공격자 IP 기준으로 묶어 위험도를 매기고,
점수가 경계를 넘으면 AWS Web 서브넷 NACL에 deny 규칙을 자동으로 만든다.

---

## 구성

```mermaid
flowchart TB
    A[공격자 / 시험 IP] -->|HTTP| IGW[인터넷 게이트웨이]

    subgraph VPC["VPC 10.27.0.0/16"]
        subgraph EXT["external 10.27.10.0/24 · IGW 직결"]
            S[Suricata EC2 + EIP<br/>NAT·DNAT 관문 + IDS<br/>Fluent Bit]
        end
        subgraph MGMT["mgmt 10.27.30.0/24 · IGW 직결"]
            M[관리 EC2<br/>탐지 데몬 3개<br/>Fluent Bit]
        end
        subgraph WEB["web 10.27.20.0/24 · 나가는 길은 Suricata 경유"]
            N[Web 서브넷 NACL]
            W[Web EC2<br/>Nginx → Juice Shop<br/>Fluent Bit]
        end
        subgraph SEARCH["search 10.27.40.0/24 · 나가는 길은 Suricata 경유"]
            O[(OpenSearch 2.19<br/>+ Dashboards)]
        end
    end

    IGW --> S
    S -->|DNAT, 출발지 유지| W
    W -->|나가는 트래픽도 관문 경유| S
    S -.->|eve.json| O
    W -.->|access.log JSON| O
    M -.->|response.log| O
    O -->|최근 이벤트 조회| M
    M -->|deny 규칙 생성·삭제<br/>IAM 역할, Web NACL만 허용| N
```

Web·search 서브넷에는 인터넷 게이트웨이로 가는 경로가 없다. 라우팅 테이블 `kdt-rt-via-suricata`가 `0.0.0.0/0`을 Suricata로 보내므로, 들어오는 요청(DNAT)과 나가는 연결 모두 관문에서 검사된다.

| 구성 요소 | 내용 |
|---|---|
| 인프라 | Terraform: VPC 10.27.0.0/16, 서브넷 4, EC2 4(관문·웹·관리·검색), IAM 역할(관리 EC2 → Web NACL 규칙만) |
| 관문 | Suricata 단일 NIC NAT/DNAT, 커스텀 룰(계정층 alert·브루트포스·리버스쉘·비표준 포트) |
| 웹 | OWASP Juice Shop(Docker) + Nginx JSON 로그, 시험 계정 30개(관리자·휴면·허니토큰 포함) |
| 수집·관제 | Fluent Bit 3대 → OpenSearch(수집 전용 최소 권한 사용자), Dashboards 관제 화면 |
| 탐지·대응 | Python 데몬 3개(systemd): 계정 탈취 / 리버스쉘·C2 / 위장 업로드. 점수 60↑ 자동 차단 |

| 데몬 | 보는 로그 | 대응 | NACL 규칙 번호 |
|---|---|---|---|
| `kdt-detect` | nginx + Suricata 계정층 alert + 대응 이력 | 공격 IP 인바운드 차단 | 100~499 |
| `kdt-network-detect` | Suricata flow·alert + nginx | 공격자 인바운드 + C2 목적지 아웃바운드 격리 | 인 500~899 / 아웃 100~499 |
| `kdt-upload-detect` | nginx 업로드 + Suricata fileinfo | 위장 업로드 IP 차단 | 900~1299 |

---

## 원본과 재구현·개선의 경계

| | 원본(팀) | 재구현(R1~R6, 개인) | 개선(개인) |
|---|---|---|---|
| 탐지·대응 코드 | 작성 | **그대로 둠** | 처음 수정(3개) |
| 인프라 | 콘솔 수동 구축 | Terraform으로 재작성 | — |
| 운영 | `pip install --break-system-packages` | 가상환경·버전 기록·사전 점검·최소 권한 수집 계정 | — |
| 테스트 | 19/19 결과만 남음(파일 유실) | 점수표에서 기대값을 다시 계산해 19+6개 재작성 | +12개 |
| 도구 | — | 차단 조회·재시작 점검·해제(`kdt_nacl.py`), 기록 이동, 공개 전 점검 | 해제 상태 공유 |

첫 커밋(`baseline`)이 팀 제출물 원본이고, 이후 모든 변경은 커밋 단위로 남아 있다.

---

## 결과 (R6 시나리오 재현, 2026-11-23)

공격자 역할은 승인된 시험 IP 하나. 모든 시나리오에서 **판정 → NACL 차단 → 차단된 채 재시작(복원, 중복 없음) → 해제**까지 확인했다.

| 시나리오 | 결과 | 걸린 시간 |
|---|---|---|
| 저속 브루트포스(20초 간격 24회) | 60분 창 경계 12·18·24회에서 정확히 기록 → 경보 → 차단 | 판정 지연 6~8초 |
| 위장 업로드 `invoice.pdf.php` | 정상 `report.pdf`는 무반응, 위장은 60점 차단(nginx 수용 + Suricata 파일명 상관) | 13초 |
| 웹 실행 마커 → C2 연결 시도(시뮬레이션) | 공격자 인바운드 + C2 아웃바운드 **양방향** 즉시격리, 격리 뒤 패킷이 관문에 닿지 않음 | 2.8초 |
| 계정 탈취 풀체인(admin04) | 실패 10회 20 → 로그인 성공 50(Suricata가 계정 식별) → 민감 API 85 차단 | 22초 |
| 허니토큰 1회 | 100점 즉시차단 | 3.9초 |

<p>
<img src="evidence/public/R6-01_slow-bf-staircase.png" width="49%" alt="저속 브루트포스 계단">
<img src="evidence/public/R6-13_dashboard-day-summary.png" width="49%" alt="하루 종합 대시보드">
</p>

---

## 재구현 중에 찾은 것

| 발견 | 근거 | 처리 |
|---|---|---|
| 당시 원인을 몰랐던 40점 네트워크 경보 = **NTP(시간 동기화) 오탐** | 목적지 포트 UDP 123 집계 | 개선 ③ |
| 허용 포트 설정 `OUTBOUND_ALLOWLIST_PORTS`가 **정의만 되고 쓰이지 않음** | 코드 검색 | 개선 ③ |
| 해제해도 데몬이 모름 → 재시작하면 재차단, 안 하면 재공격을 못 막음 | R6 실측(시험마다 65분 대기 원인) | 개선 ① |
| 공격 종료 뒤 점수가 내려가면 `[경보]`·`[기록]`이 **새 공격처럼** 다시 찍힘 | R6 실측 11:30·11:32 | 개선 ② |
| C2 재평가 120점의 "재연결 3건"은 실제로 연결 1번(alert + 단일 NIC 이중 flow) | eve.json 원본 3줄 | 한계로 기록 |
| 대시보드 상태코드 패널 오류(팀 미해결) = `status`가 text로 매핑 | 인덱스 매핑 | R4에서 keyword 템플릿으로 수정 |
| 예외 IP가 60점 이상이면 10초마다 같은 로그 | 실측 65분 327줄 | 한계로 기록 |

---

## 개선 단계 (원본 코드 첫 수정)

| 개선 | 전 → 후 | 증적 |
|---|---|---|
| ① 운영자 해제를 데몬이 반영 (`unblock_state.py`) | 해제 뒤 재공격을 못 막음 → **rule 101로 재차단**, 해제 직후 재시작해도 재차단 없음 | [I-06](evidence/public/I-06_unblock-rearm-restart.png) |
| ② 등급 하락은 `[해소]` (`response_policy.py`) | 공격 종료 뒤 가짜 `[경보]`·`[기록]` → `[해소]`만, 재공격 이력에서 제외 | 단위테스트 D1, 실서버 I-08 |
| ③ 허용 포트·IPv6 멀티캐스트 실제 적용 | 부팅 직후 보류 경보 **18건 → 0건**(두 번 측정), 진짜 C2는 그대로 차단 | [I-04](evidence/public/I-04_discover-hold-alerts-stop.png) |

<p>
<img src="evidence/public/I-04_discover-hold-alerts-stop.png" width="60%" alt="보류 경보 18건이 개선 배포 뒤 0건">
</p>

자세한 전/후: [`evidence/I-01_unit-before-after.txt`](evidence/I-01_unit-before-after.txt), [`evidence/I-02_improvements-live.txt`](evidence/I-02_improvements-live.txt)

---

## 한계 (그대로 적는다)

- **계정 잠금은 자리표시**다. `lock_account()`는 로그만 남긴다(원본과 같음).
- **C2 시나리오는 교육용 시뮬레이션**이다. 실제 RCE가 아니라 마커 URI 요청 + Web에서 문서용 주소(TEST-NET)로의 연결 시도다.
- NACL 규칙 수 기본 한도(방향당 20개)와 탐지 번호 대역(100~1299)의 차이를 코드가 다루지 않는다.
- 차단 상태는 데몬 메모리 + 실제 NACL(재시작 복원)로 관리한다. 별도 상태 저장소는 없다.
- `fetch_*`가 `size 2000` + 오래된 순이라 대량 트래픽에서는 최신 공격이 빠질 수 있다.
- C2 반복 연결 이중 집계, 예외 IP 로그 반복은 고치지 않았다.

**실습 계정 메모**: `scripts/web/kdt-seed-accounts.sh`의 계정과 비밀번호는 팀 원본과 같은 실습용 값이다. 실습 환경은 승인된 IP 하나에서만 접속되며, 이 값은 다른 곳에 쓰지 않는다.

---

## 저장소 구조

```
infra/            Terraform (VPC·서브넷·EC2·IAM·NACL). tfvars·state는 올리지 않음
configs/          Suricata 룰·관문 설정, Fluent Bit, OpenSearch, systemd, 대시보드(팀 원본 ndjson)
detect/           탐지·대응 Python (원본 + 개선), 단위테스트 test_scoring.py · test_improvements.py
scripts/          켜기·끄기, 설치, R6 시험 요청, R7 공개 전 점검·내보내기·이미지 가림
evidence/         단계별 증적 목록(README), 가린 사본(public/), 서버 데이터 내보내기(export/)
docs/             팀 제출물 원본 README
```

## 재현 순서 (요약)

1. `infra/`에서 `terraform apply` (tfvars에 내 IP)
2. Suricata 관문(NAT·DNAT·룰) → Web(Juice Shop·Nginx·시험 계정) → OpenSearch·Fluent Bit
3. 관리 EC2에 `detect/` 설치(`scripts/mgmt/kdt-install.sh`) → `.env` 생성 → 사전 점검 → 데몬 3개
4. 단위테스트: `python3 test_scoring.py`, `python3 test_improvements.py`
5. 시나리오: `scripts/r6/r6.sh`, 차단 조회·해제: `detect/kdt_nacl.py`

단계별 상세 절차와 캡처 목록은 [`evidence/README.md`](evidence/README.md)에 있다.

---

## 크레딧

- 원본 설계·구현: KDT 7조 "럭키세븐" 팀 5인(2026.08~09). 첫 커밋 `1c1ce91`이 팀 제출물 원본이며, 그 코드는 팀 공동 작업물이다(커밋 작성자 표시는 저장소 정리 과정에서 통일됨).
- 재구현·개선: 권민준(팀장). 첫 커밋 이후의 변경이며, Claude Code와 함께 작업했다(커밋의 `Co-Authored-By`).
