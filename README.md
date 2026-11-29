# 네트워크 보안관제 캡스톤 (담당: B · 관제 대시보드 구현)

**작업 시작:** [공통 지침](TEAM_GUIDELINES.md) → [현재 현황·담당별 할 일](PROJECT_STATUS.md) → 담당 설계·시험 근거 순서로 읽는다. Notion과 GitHub의 오전10시 동기화 절차도 현황 파일에 정의한다.

가상 기업 내부망의 방화벽(게이트웨이)·웹(Caddy)·ERP(Flask) 로그를 통합 수집·정규화·상관분석하고, 담당자 승인에 따라 시험망에서 실제 차단과 복구를 검증하는 관제 시스템의 **B(관제 대시보드·수집·탐지·승인)** 구현 저장소입니다.

## 디렉터리 구조

```text
├── README.md                  # 이 파일 (프로젝트 개요·실행·검증)
├── TEAM_GUIDELINES.md         # A·B·C 팀 및 AI 공통 지침 (필독)
├── PROJECT_STATUS.md          # 담당별 현재 상태·다음 행동 (짧게 유지)
├── DESIGN.md                  # 아키텍처, 데이터 흐름, DB·조치 API 설계
├── requirements.txt           # 외부 패키지 (psycopg). Python 3.10 이상 필요
├── pyproject.toml             # 최소 파이썬 버전·도구 설정
├── Dockerfile.soc             # 관제 이미지 (수집기·대시보드 공용, python:3.12-alpine)
├── docker-compose.soc.yml     # B 관제: PostgreSQL · 수집기 · 대시보드 · Grafana
├── docker-compose.demo.yml    # 발표용 가상 데이터(soc_demo) 전용
│
├── src/soc/                   # [B] 관제 애플리케이션 (파이썬)
│   ├── dashboard.py           #   화면·라우팅·로그인·승인 (가장 큰 파일)
│   ├── assets/                #   대시보드 CSS·JavaScript (dashboard.py에서 분리)
│   ├── collector.py           #   로그 파일 읽기 (replay)
│   ├── live_collector.py      #   실시간 수집 (2초 주기)
│   ├── normalizer.py          #   원본 로그 → 공통 이벤트 형식
│   ├── detector.py            #   탐지 규칙 (ERP 로그인·문서열람, 방화벽 ICMP)
│   ├── incident_service.py    #   경보 묶기 → 사건 생성
│   ├── repository.py          #   관제 DB 읽기·쓰기
│   ├── storage.py             #   원본 로그 저장·수집 위치 기록
│   ├── audit.py               #   감사 기록 (승인·해제)
│   ├── reports.py             #   주간 보고서
│   ├── ai_draft.py            #   보고서 AI 초안 (집계 숫자만 전송)
│   ├── exports.py             #   CSV·JSON 내보내기
│   ├── login_access.py        #   ERP 계정 잠금·임시 허용 연동
│   ├── access_time.py         #   근무시간 외 접속 판정
│   ├── practice_reset.py      #   연습용 기록 초기화
│   ├── hashpw.py              #   비밀번호 해시 1건 만들기
│   └── setup_users.py         #   계정 3개 설정 + .env 정리
│
├── tests/                     # [B] 파이썬 테스트 (약 260건)
├── db/init/001_schema.sql     # [B] 관제 DB 스키마 (raw_logs ~ action_approvals)
├── grafana/                   # [B] Grafana 대시보드·데이터소스 설정
├── rules/
│   ├── sigma/                 #   Sigma 형식 탐지 규칙
│   └── wazuh/                 #   Wazuh 형식 탐지 규칙
├── samples/                   # 오프라인 시험용 로그 샘플
├── demo/                      # 발표용 가상 데이터 투입 (demo.ps1, seed_demo.py)
│
├── erp/                       # [A] 가상 ERP (Flask) — 로그인·자료실·로그 생성
├── testbed/                   # [A] 시험망 (Docker)
│   ├── docker-compose.yml     #   방화벽·Caddy·ERP·단말
│   ├── gateway/               #   방화벽 + 조치 API (실제 차단·해제)
│   ├── caddy/                 #   웹 서버·WAF
│   ├── client/                #   시험용 단말
│   ├── browser/               #   ERP 브라우저 입구 (127.0.0.1:18888)
│   ├── scripts/               #   설치·검증 스크립트 (setup_all.sh, verify_*.sh)
│   ├── NEW_PC_SETUP.md        #   새 PC 설치 안내
│   └── DAY*_STATUS.md         #   일차별 시험 기록
│
├── docs/                      # 공통 문서
│   ├── test-records.md        #   시험·검증 근거 (무엇을 어떻게 확인했는지)
│   ├── decisions.md           #   결정 기록 (왜 그렇게 정했는지)
│   ├── issues.md              #   문제 목록 P01~ (번호 고정)
│   ├── log_contract.md        #   A ↔ B 공통 로그 형식 합의서
│   ├── dashboard_spec.md      #   관제 앱·Grafana 표시 항목, 조치 API 계약
│   ├── test_answer_sheet.md   #   일차별 시험 정답표
│   └── handoffs/              #   작업 인수 기록
└── presentation/              # 발표 자료
```

> **담당:** `[A]`는 시험망·게이트웨이·ERP, `[B]`는 수집·탐지·관제 대시보드·DB,
> `[C]`는 확장(고정 브랜치 `Mg`). 표시가 없는 파일은 공통이다.
> 소유자가 아닌 디렉터리는 협의 없이 수정하지 않는다([공통 지침](TEAM_GUIDELINES.md) 참고).

> **대시보드 계정:** 아이디마다 비밀번호가 다르고, 루트 `.env`의 `SOC_USERS`에
> 해시로만 저장된다. 처음 설치하면 `testbed/scripts/setup_all.sh`가 계정 3개를
> 만들어 비밀번호를 한 번 보여 준다. 나중에 바꿀 때는
> `cd src && python -m soc.setup_users`를 쓴다.

> **화면 수정:** CSS·JavaScript는 `src/soc/assets/`에 있다. 고친 뒤 대시보드를
> 다시 빌드한다. 발표용 가상 데이터 화면은 `demo/demo.ps1`(`seed`·`on`·`off`)로
> 전환하며, 실제 DB와 별도인 `soc_demo`를 쓰고 시연 모드에서는 차단·잠금이
> 실행되지 않는다.

## 빠른 시작

**필요한 것:** Docker Desktop, Python 3.10 이상(테스트를 호스트에서 돌릴 때만)

**새 PC에서 처음 설치**할 때는 아래 한 줄이면 `.env`·시험망·관제가 모두 올라간다.
설치 중 **대시보드 계정 3개의 비밀번호를 한 번 보여 주므로 그때 적어 둬야 한다.**

```bash
bash testbed/scripts/setup_all.sh --check   # 1) 아무것도 만들지 않고 사전 점검
bash testbed/scripts/setup_all.sh           # 2) 설치·실행·검증
```

자세한 절차와 문제 해결은 [testbed/NEW_PC_SETUP.md](testbed/NEW_PC_SETUP.md)를 본다.

**이미 설치된 PC에서 다시 올릴 때:**

```bash
docker compose -f docker-compose.soc.yml --profile live up -d --build soc-collector soc-dashboard
# 탐지 코드는 수집기에서 돈다. 대시보드만 빌드하면 새 규칙이 적용되지 않는다.
```

대시보드 http://127.0.0.1:8050 · ERP 입구 http://127.0.0.1:18888

**테스트:**

```bash
python -m unittest discover -s tests -p "test_*.py"   # 파이썬, 약 260건
node testbed/browser/practice-reset.test.cjs          # Node, 6건
```

**먼저 읽을 문서:** [TEAM_GUIDELINES.md](TEAM_GUIDELINES.md)(공통 지침) ·
[PROJECT_STATUS.md](PROJECT_STATUS.md)(현재 상태) ·
[docs/issues.md](docs/issues.md)(열린 문제) · [docs/decisions.md](docs/decisions.md)(결정 기록) ·
[docs/log_contract.md](docs/log_contract.md)(로그 계약) ·
[db/init/001_schema.sql](db/init/001_schema.sql)(DB 스키마)


## A 현재 시연 범위 (2026-11-20)

ERP는 구매·결재 기능을 제거한 기관 통합 로그인 화면이다.
일반 Chrome에서 계정을 선택해 정상/실패 인증, 세션 확인, 로그아웃을 수행한다.

- [A 망 구성](testbed/NETWORKS.md)
- [일반 브라우저 접속 실행 방법](testbed/browser/README.md)
- [4일 차 완료/미완료 점검](testbed/DAY4_STATUS.md)
- [5일 차 점검](testbed/DAY5_STATUS.md)
- **[새 PC에서 처음부터 실행하기](testbed/NEW_PC_SETUP.md)** — `bash testbed/scripts/setup_all.sh`

브라우저 입구 실행: `node testbed/browser/server.cjs` (Docker CLI가 PATH에 있어야 함).
Windows에서는 `testbed/browser/start.ps1`로 실행할 수 있다.
A·B 통합 로그인 실패→사건→인증 승인→대상 차단→해제·복구는 A PC에서 3회 연속 통과했다(각 pass=20, fail=0, 요청14, 종료0). [10일 차 결과와 잔여 인수](testbed/DAY10_STATUS.md)를 참고한다. README 상호 재현·Grafana 런타임·구성도·발표 리허설까지 완료된 것은 아니다.


## 보고서 탭 확인 방법 (실행 순서)

관제 화면 `http://127.0.0.1:8050`(보고서 탭), ERP `http://127.0.0.1:18888`.
**시험 단말(`client-A`)을 먼저 올려야 ERP 입구(18888)가 열린다.** 입구 중계가 단말의 네트워크 네임스페이스에 붙는 구조라 순서가 바뀌면 연결되지 않는다.

```bash
# 관제 (코드를 바꿨으면 --build)
docker compose -f docker-compose.soc.yml --profile live up -d --build
# ERP 경로(시험망)
cd testbed
docker compose up -d --build erp && docker compose up -d route-erp
docker compose up -d caddy route-caddy caddy-log client-test client-ref route-test route-ref
# 브라우저 입구 (PowerShell)
.\testbed\browser\stop.ps1 ; .\testbed\browser\start.ps1 -Background
```

보고서 설계는 [DESIGN.md](DESIGN.md)의 "보고서 탭 설계", AI 초안 설정은 [docs/reporting/ai-draft.md](docs/reporting/ai-draft.md)를 본다.
