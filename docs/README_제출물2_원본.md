# KDT 7조 럭키세븐 — 자동화 코드 · 탐지 규칙 (실행 안내)

> 다중 로그 상관분석 기반 침해 탐지 및 위험도 기반 자동 대응
> 대상: AWS 격리 실습 환경 · OWASP Juice Shop · 관리 EC2(10.27.30.62)에서 Python 데몬 상시 운영
> 최종 갱신: 2026-09-02

이 폴더는 제출물 **②(자동화 코드·탐지 규칙)** 의 실행 가능한 원본과 실행 안내다. OpenSearch에 모인 세 계층 로그(Nginx·Suricata·대응)를 `src_ip` 기준으로 상관분석해 위험도를 산출하고, 확정 경계를 넘으면 AWS Custom NACL 규칙을 자동 생성해 공격 IP를 차단한다.

---

## 1. 폴더 구조

```
02_자동화코드_탐지규칙/
├─ README.md                     ← 이 문서(실행 안내)
├─ code/                         ← Python 탐지·자동화 소스(17개 모듈) + 실행 래퍼 + 의존성
│  ├─ config.py paths.py opensearch_client.py
│  ├─ thresholds.py enrich.py scoring.py detect.py responder.py     (계정 데몬)
│  ├─ network_scoring.py network_detect.py                          (리버스쉘/C2 데몬)
│  ├─ upload_scoring.py upload_detect.py                            (업로드 데몬)
│  ├─ recon2.py recon_fields.py verify_account_alerts.py verify_block.py verify_enrich.py  (조사·검증 보조)
│  ├─ log_paths.json  requirements.txt  .env.example
│  └─ run_detect.sh  run_network_detect.sh  run_upload_detect.sh    (systemd 실행 래퍼)
├─ detection-rules/suricata/local.rules      ← Suricata 커스텀 룰(계정층·셸·포트)
├─ collect-config/                           ← 로그 수집 파이프라인 설정
│  ├─ web/fluent-bit.conf                     (Nginx → nginx-access)
│  ├─ suricata/fluent-bit.yaml                (eve.json → suricata-eve)
│  ├─ mgmt/fluent-bit.conf  mgmt/parsers.custom.conf   (response.log → security-response)
│  └─ nginx/log_format.conf                   (JSON 액세스 로그 정의)
└─ systemd/                                   ← 데몬 3종 유닛 파일
   ├─ kdt-detect.service  kdt-network-detect.service  kdt-upload-detect.service
```

> ⚠️ **보안:** 모든 비밀값(OpenSearch 비밀번호·NACL ID 등)은 코드에 없고 `.env`에서 로드된다. 제출물에는 실제 `.env`를 넣지 않으며, `code/.env.example`(플레이스홀더)만 포함한다. Fluent Bit 설정의 OpenSearch 엔드포인트·비밀번호도 `<OPENSEARCH_VPC_ENDPOINT>`·`<MASKED_IN_ENV>`로 마스킹돼 있다 — 운영 시 실제 값으로 치환.

---

## 2. 구성 — 데몬 3종과 NACL 규칙 대역

시나리오별로 독립 데몬 3개가 `POLL_SEC=10`초 주기 배치 폴링으로 상시 운영된다. NACL 규칙 번호대를 분리해 충돌 없이 공존한다.

| 데몬 (systemd) | 탐지 대상 | 실행 파일 | NACL rule 대역 |
|---|---|---|---|
| `kdt-detect` | 계정 탈취(브루트포스·계정식별·민감API·권한변경) | `detect.py` | 인바운드 100–499 |
| `kdt-network-detect` | 리버스쉘 / C2 아웃바운드 | `network_detect.py` | 아웃바운드 100–499 |
| `kdt-upload-detect` | 파일 업로드 검증 우회 | `upload_detect.py` | 인바운드 900–1299 |

> 시연 시나리오는 **계정 탈취 + 파일 업로드** 2종. 리버스쉘/C2 데몬은 구현·검증 완료 상태이나 이번 시연에서는 제외한다.

### 모듈 역할

| 모듈 | 역할 |
|---|---|
| `config.py` | `.env` 로드(OpenSearch·NACL·WHITELIST), 필수값 검증 |
| `paths.py` / `log_paths.json` | 로그 경로·인덱스명을 한 파일로 관리 |
| `opensearch_client.py` | OpenSearch 조회(`fetch_recent`/`fetch_events`) |
| `thresholds.py` | **확정 점수·경계·시간창 상수**(점수표와 1:1 정합) |
| `enrich.py` | 계정층 alert·신규 IP·재공격 이력 보조신호 주입 |
| `scoring.py` | `src_ip`별 다중 신호 결합 → 총점·사유(`reasons`) |
| `detect.py` | 계정 폴링 루프 → 상관 판정 → `respond()` 자동대응 |
| `responder.py` | NACL 차단/해제 + 재기동 시 차단상태 복원(reconcile) |
| `network_scoring.py`/`network_detect.py` | 웹 공격자·C2 목적지 분리 판정·격리 |
| `upload_scoring.py`/`upload_detect.py` | Nginx `request_length` + Suricata `fileinfo` 상관 판정 |
| `recon2.py`·`recon_fields.py`·`verify_*.py` | 필드 조사·정탐 검증용 보조 스크립트 |

---

## 3. 탐지 규칙

### 3.1 Suricata 커스텀 룰 (`detection-rules/suricata/local.rules`)

| SID | 신호 | 비고 |
|---|---|---|
| 1000101 | 로그인 브루트포스 속도 | `POST /rest/user/login`, `count 11 / 60s`. 단독 차단 아님 — Python이 상관·판정 |
| 1000201~1000203 | 리버스 쉘 시그니처(`/bin/sh`·`/bin/bash`·`bash -i`) | 출발지 `10.27.20.0/24` 아웃바운드, priority:1 |
| 1000210 | 비정상 포트 아웃바운드 SYN | 80/443 외 신규 연결(암호화 무관) |
| 1000401~1000406 | 계정층 식별(로그인 본문 이메일 매칭) | 허니토큰1·관리자3·휴면2 — `msg`에 계정 아이디 표출 |

> **업로드 검증 우회는 별도 SID 룰이 없다.** Suricata 내장 `fileinfo`(파일 검사) 이벤트 + Nginx `request_length`를 `src_ip`로 상관해 판정한다. (`fluent-bit.yaml`의 `event_type` 화이트리스트에 `fileinfo` 포함)

### 3.2 위험도 점수·경계 (`code/thresholds.py` 확정본)

**계정 시나리오** — 브루트포스 3단계(시간창별 실패 횟수):

| 시간창 | 의심 +20 | 위험 +40 | 고위험 +60 |
|---|---|---|---|
| 1분 | 10 | 15 | 20 |
| 5분 | 15 | 20 | 25 |
| 30분 | 15 | 20 | 25 |
| 60분 | 12 | 18 | 24 |

신호 가점: 성공전환 +10 · 재공격이력 +20 · 허니토큰 +100 · 관리자 +20 · 휴면 +20 · 신규IP +5 · 비정상시간대 +10 · 민감API +20(+시간감쇠 최대 +15) · **권한변경 +40~+20(시간감쇠)**. 단시간 다중IP(+10)는 계정 식별 제약으로 정의만 되고 미사용.

대응 경계: `0~19` 정상 · `20~39` 의심(기록) · `40~59` 위험(경보) · `60~89` 고위험(자동차단) · `90+` 즉시차단+계정보호 잠금.

**업로드 시나리오:** 비허용 확장자 +40 · 이중확장자 +20 · 크기초과 +20 · 반복 +20 → 경보 40 / 차단 60 / 격리 100.
**네트워크(C2):** 웹실행 +20 · 비정상 아웃바운드 +20 · 고위험 셸 alert +60 · 반복세션 +20 → 경보 40 / 차단 80 / 즉시 100(고위험 신호 필수).

---

## 4. 실행 방법

> 모든 명령은 대상 서버에서 실행. 데몬은 관리 EC2(10.27.30.62)에서 동작.

### 4-1. 관리 EC2 — 탐지 데몬

```bash
# (1) 소스 배치 + 환경파일
cd ~/kdt-detect                       # code/ 내용을 여기에 둔다
cp .env.example .env && nano .env     # OS_HOST/OS_USER/OS_PASS/NACL_ID/WHITELIST_IPS 실제값 입력

# (2) 의존성 (래퍼가 기동 시 자동 설치하기도 함)
pip3 install --user -r requirements.txt --break-system-packages

# (3) systemd 등록·기동
sudo cp <제출물>/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kdt-detect kdt-network-detect kdt-upload-detect

# (4) 상태 확인 (시연 직전 필수 — 3줄 모두 active)
systemctl is-active kdt-detect kdt-network-detect kdt-upload-detect
tail -f ~/kdt-detect/logs/response.log
```

### 4-2. Suricata EC2 — 탐지 규칙

```bash
sudo cp <제출물>/detection-rules/suricata/local.rules /var/lib/suricata/rules/local.rules
sudo suricata -T -c /etc/suricata/suricata.yaml     # 문법 검사
sudo systemctl restart suricata
```

### 4-3. 로그 수집 (Fluent Bit) — 각 서버

```bash
# Web EC2   : collect-config/web/fluent-bit.conf  +  nginx/log_format.conf(nginx.conf에 반영)
# Suricata  : collect-config/suricata/fluent-bit.yaml
# 관리 EC2  : collect-config/mgmt/fluent-bit.conf  +  parsers.custom.conf(response_log 파서를 parsers.conf에 포함)
# → 엔드포인트·HTTP_Passwd를 실제 값으로 치환 후:
sudo systemctl restart fluent-bit
sudo nginx -t && sudo systemctl reload nginx     # Web EC2
```

### 4-4. 재기동 상태 복원 (reconcile)

각 데몬은 `__main__` 진입 시 `reconcile_*_state()`로 **실제 NACL의 deny 규칙을 다시 읽어** 차단 목록·다음 규칙번호를 복원한다. 데몬을 재시작해도 차단이 풀리거나 규칙이 중복되지 않는다(상태의 단일 진실원 = NACL).

---

## 5. 보안 주의

- 실제 `.env`·OpenSearch 마스터 비밀번호·AWS 키/계정번호·OpenSearch 엔드포인트는 **제출물·화면에 노출 금지**. 본 폴더의 설정은 모두 마스킹본이다.
- Nginx는 로그인 본문(이메일·비밀번호=`request_body`)을 로깅하지 않는다(민감정보 보호). 계정 식별은 Suricata 계정층 alert로 수행한다.
- 모든 공격 재현은 통제된 실습 환경의 **행위 패턴 재현**이 목적이다.

---

## 6. 참고 — 중간본 대비 갱신점

- **권한변경 신호: 미구현 → 구현·라이브 검증 완료.** `thresholds.PERM_CHANGE_*`로 `/api/Users` 쓰기(POST/PUT/PATCH/DELETE 2xx)·`/rest/user/change-password`를 성공 후 행위로 채점(+40~+20 시간감쇠). 계정 탈취 전체 체인 실측 총점 125~150.
- 모듈 12개 → **17개**(조사·검증 보조 스크립트 포함).
- Suricata 룰 `count 11/60s`, 업로드는 내장 `fileinfo` 기반(별도 SID 없음)으로 확정.
