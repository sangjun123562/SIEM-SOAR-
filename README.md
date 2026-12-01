# Sentinel — SIEM·SOAR 기반 통합 보안관제 시스템 (캡스톤)

가상 기업 내부망의 **방화벽(게이트웨이)·웹 프록시(Caddy)·ERP(Flask)** 로그를 한곳에 모아 정규화하고,
탐지 규칙으로 사건을 만든 뒤, **담당자가 근거를 확인하고 승인하면** 격리 시험망의 게이트웨이가
해당 시험 단말만 차단하고 해제 후 복구까지 확인하는 보안관제 시스템이다.

```text
ERP 로그인 실패 반복 → 수집·정규화 → 탐지(경보) → 사건 → 담당자 승인 → 시험 단말만 차단 → 해제·복구
                                                                    (대조 단말은 차단 중에도 정상 접속)
```

## 문서 안내

| 알고 싶은 것 | 문서 |
|---|---|
| 최종 상태·검증 결과·알려진 한계 | [PROJECT_STATUS.md](PROJECT_STATUS.md) |
| 누가 언제 무엇을 했는지 | [docs/HISTORY.md](docs/HISTORY.md) |
| 구조·조치 API 계약·보고서 설계 | [DESIGN.md](DESIGN.md) |
| 팀 규칙(역할·안전·Git) | [TEAM_GUIDELINES.md](TEAM_GUIDELINES.md) |
| 차단·잠금·승인 기준 / 로그 형식 | [docs/security_rules.md](docs/security_rules.md) · [docs/log_contract.md](docs/log_contract.md) |
| 시험 근거 / 결정 이유 / 문제 목록 | [docs/test-records.md](docs/test-records.md) · [docs/decisions.md](docs/decisions.md) · [docs/issues.md](docs/issues.md) |
| 새 PC 설치 / 망 구성 | [testbed/NEW_PC_SETUP.md](testbed/NEW_PC_SETUP.md) · [testbed/NETWORKS.md](testbed/NETWORKS.md) |

## 주요 기능

| 영역 | 내용 |
|---|---|
| 수집 | 게이트웨이·Caddy·ERP JSONL 로그를 2초 주기로 읽기 전용 수집. 완성된 줄만 처리하고 원본(`raw_logs`)·정규화 이벤트 저장 후 읽기 위치 갱신. 재시작·재처리 중복 없음, 로그 교체·잘림·깨진 줄 처리 |
| 탐지 | 규칙 11개 — 로그인 실패 3회(관찰)·5회(차단 후보), 같은 IP 여러 계정, 자동 계정 잠금, 비인가 IP, 실패 뒤 성공, 문서 열람 거부(서로 다른 문서 3건), 방화벽 ICMP 차단 등. 기준표: [docs/security_rules.md](docs/security_rules.md) |
| 사건 | 사건 → 경보 → 근거 이벤트 → 원본 로그(`raw_id`)까지 추적. Caddy·ERP는 `request_id`로 연결, 게이트웨이 기록은 주소·포트·시각 기반 후보로 표시 |
| 대응(SOAR) | **live 수집 + 신뢰된 출발지 + 로그인한 담당자 승인**이 모두 있어야 IP 차단. 계정 잠금 해제, 비인가 IP 임시 허용, 문서 임시 권한 부여·회수. 모든 조치에 담당자·사유 기록 |
| 관제 화면 | 개요, 사건(목록·상세·진행 단계·증거), 이벤트, 로그 소스별 화면(Gateway·Caddy·ERP·WAF), 권한, 보고서, CSV·JSON 내보내기 |
| 보고서 | 주간·월간 보고서(요약 1층 + 근거 부록 2층), 후속 조치 장부, 확정본 스냅샷, 인쇄·PDF. AI 초안은 집계 숫자만 전송: [docs/reporting/ai-draft.md](docs/reporting/ai-draft.md) |
| 계정 | `admin`·`approver`·`analyst` 역할, 계정별 비밀번호(pbkdf2-sha256 해시), 출발지 IP 기준 로그인 시도 제한, CSRF 보호 |
| 기타 | Grafana 통계 대시보드(선택 실행), 발표용 시연 모드(`soc_demo` DB, 실제 차단 없음), 연습용 관제 기록 초기화(기본 꺼짐) |

## 시스템 구성

```text
[시험망 · testbed/docker-compose.yml · A]                     [관제 · docker-compose.soc.yml · B]

 client-A(시험) ─┐                                            ┌─ soc-collector (수집·정규화·탐지)
 client-B(대조) ─┼─▶ Gateway ─▶ Caddy(HTTPS·WAF) ─▶ ERP ─▶ ERP DB │       │
 client-X(비인가)┘    │ 방화벽     │                  │        │       ▼
                      │           │   로그 파일(읽기 전용)       ├─ soc-postgres (관제 DB)
                      │           └────────────────────────────┤       │
                      │◀─ 조치망(action_net): 차단·조회·해제 ────┼─ soc-dashboard :8050
                      │                                         │       (승인·조치·보고서)
                ERP ◀─ 제어망(erp_control_net): 잠금 해제·임시 허용 ┘
                                                              └─ soc-grafana :3000 (선택)
 브라우저 입구 :18888 (호스트 Node.js 중계 → client-A)
```

- 시험망은 `internal` 네트워크로 외부와 분리되어 있고, 차단은 게이트웨이 컨테이너 안에서만 일어난다.
- ERP DB와 관제 DB는 별도 컨테이너·계정·볼륨이다. ERP를 초기화해도 관제 증거(`raw_id`)는 남는다.
- 자세한 설계·조치 API 계약: [DESIGN.md](DESIGN.md) · 망 구성: [testbed/NETWORKS.md](testbed/NETWORKS.md)

## 빠른 시작

**필요한 것:** Docker Desktop(WSL2), Git Bash, Python 3.10 이상, Node.js 20 이상(ERP 브라우저 입구용)

### 새 PC에서 처음 설치

```bash
bash testbed/scripts/setup_all.sh --check   # 1) 아무것도 만들지 않고 사전 점검
bash testbed/scripts/setup_all.sh           # 2) .env 생성·시험망·관제 실행·검증
```

설치 중 **대시보드 계정 3개의 비밀번호를 한 번만 보여 준다. 그때 적어 둔다.**
자세한 절차와 문제 해결: [testbed/NEW_PC_SETUP.md](testbed/NEW_PC_SETUP.md)

### 이미 설치된 PC에서 다시 올리기

```bash
# 관제 (코드를 바꿨으면 --build. 탐지 코드는 수집기에서 돌므로 수집기도 함께 빌드)
docker compose -f docker-compose.soc.yml --profile live up -d --build soc-collector soc-dashboard

# 시험망 — ERP를 다시 만들면 route-erp도 다시 올린다
cd testbed
docker compose up -d --build erp && docker compose up -d route-erp
docker compose up -d caddy route-caddy caddy-log client-test client-ref route-test route-ref
cd ..
```

```powershell
# ERP 브라우저 입구 (PowerShell). 시험 단말(client-A)이 먼저 떠 있어야 한다.
.\testbed\browser\stop.ps1 ; .\testbed\browser\start.ps1 -Background
```

| 화면 | 주소 |
|---|---|
| 관제 대시보드 | http://127.0.0.1:8050 |
| ERP (브라우저 입구) | http://127.0.0.1:18888 |
| Grafana (선택) | `docker compose -f docker-compose.soc.yml --profile grafana up -d` 후 http://127.0.0.1:3000 |

> **대시보드 계정:** `eldi`(admin) · `sangjun`(approver) · `mg`(analyst). 비밀번호는 계정마다 다르고
> 루트 `.env`의 `SOC_USERS`에 해시로만 저장된다. 바꿀 때는 `cd src && python -m soc.setup_users`.
> `localhost`보다 `127.0.0.1`이 빠르다(IPv6 지연).

> **시연 모드:** `demo/demo.ps1 seed` → `on` / `off`. 실제 DB와 별도인 `soc_demo`를 쓰며 차단·잠금이 실행되지 않는다.

### 테스트

```bash
python -m unittest discover -s tests -p "test_*.py"   # Python 265건 (7 skip)
node testbed/browser/practice-reset.test.cjs          # Node 8건
node testbed/browser/terminals.test.cjs               # Node 8건
```

실제 시험망 검증(Docker 필요): `cd testbed && bash scripts/verify_day5_e2e.sh`
(ERP 로그인 실패 → 사건 → 승인 → 차단 → 해제·복구)

## 디렉터리 구조

```text
├── README.md                  # 이 파일
├── PROJECT_STATUS.md          # 최종 상태·검증 결과·알려진 한계
├── TEAM_GUIDELINES.md         # 팀 역할·안전 규칙·Git 규칙
├── DESIGN.md                  # 아키텍처, 데이터 흐름, 조치 API 계약, 보고서 설계
├── requirements.txt · pyproject.toml
├── Dockerfile.soc             # 관제 이미지 (수집기·대시보드 공용, python:3.12-alpine)
├── docker-compose.soc.yml     # 관제: PostgreSQL · 수집기 · 대시보드 · Grafana
├── docker-compose.demo.yml    # 시연용 가상 데이터(soc_demo)
│
├── src/soc/                   # [B] 관제 애플리케이션
│   ├── dashboard.py           #   화면·라우팅·로그인·승인
│   ├── assets/                #   대시보드 CSS·JavaScript
│   ├── collector.py · live_collector.py   # 로그 수집 (replay / 실시간)
│   ├── normalizer.py          #   원본 로그 → 공통 이벤트
│   ├── detector.py            #   탐지 규칙
│   ├── incident_service.py    #   경보 묶기 → 사건, 조치 API 호출
│   ├── repository.py · storage.py · models.py   # 관제 DB 읽기·쓰기
│   ├── reports.py · ai_draft.py   # 주간·월간 보고서, AI 초안
│   ├── exports.py · audit.py · source_trends.py
│   ├── login_access.py · access_time.py   # ERP 잠금·임시 허용 연동, 심야·휴일 판정
│   ├── practice_reset.py      #   연습용 기록 초기화
│   └── hashpw.py · setup_users.py   # 계정 해시 생성·설정
├── tests/                     # [B] Python 테스트
├── db/init/                   # [B] 관제 DB 스키마
├── grafana/                   # [B] Grafana 대시보드·데이터소스
├── rules/sigma · rules/wazuh  # Sigma·Wazuh 형식 규칙 (Python 규칙과 비교용)
├── samples/                   # 오프라인 시험용 로그 샘플
├── demo/                      # 시연 데이터 투입 (demo.ps1, seed_demo.py)
│
├── erp/                       # [A] 가상 ERP (Flask) — 로그인·자료실·권한·로그
├── testbed/                   # [A] 시험망 (Docker)
│   ├── gateway/               #   방화벽 + 조치 API
│   ├── caddy/                 #   HTTPS 프록시 + Coraza WAF
│   ├── client/ · web/         #   시험 단말, 임시 HTTP 서버
│   ├── browser/               #   ERP 브라우저 입구 (127.0.0.1:18888)
│   ├── scripts/               #   설치·검증 스크립트 (setup_all.sh, verify_*.sh)
│   └── NEW_PC_SETUP.md · NETWORKS.md
│
└── docs/
    ├── security_rules.md      #   차단·잠금·승인 기준 (한 장 요약)
    ├── log_contract.md        #   A ↔ B 공통 로그 형식
    ├── access-time-policy.md  #   심야·휴일 로그인 판정 정책
    ├── reporting/             #   보고서 AI 초안 설정·작성 기준
    ├── test-records.md        #   시험·검증 근거
    ├── decisions.md           #   결정 기록 (왜 그렇게 정했는지)
    ├── issues.md              #   문제 목록 P01~P19
    └── HISTORY.md             #   날짜별·역할별 작업 이력 (커밋 기준)
```

## 팀

| 담당 | 브랜치 | 범위 |
|---|---|---|
| A | `eldi` | 시험망·게이트웨이·Caddy/WAF·ERP, 실제 요청·로그, 차단·해제 |
| B | `sangjun` | 수집기·관제 DB·탐지·사건·승인·대시보드·Grafana |
| C | `Mg` | 탐지 확장(로그인 검토 규칙, 수집기 재시작 분류) |

## 안전 원칙

- 시험은 격리된 Docker 시험망 안에서만 한다. 호스트 방화벽·라우팅·외부 대상은 건드리지 않는다.
- 합성·파일 재생·미신뢰 이벤트로는 실제 차단을 요청하지 않는다. AI는 차단 승인을 대신하지 않는다.
- 로그에 비밀번호·토큰·쿠키·요청 본문을 남기지 않는다. `.env`와 실제 로그는 저장소에 올리지 않는다.
