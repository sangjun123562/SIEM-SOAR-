# 프로젝트 현황 — 사람과 AI의 공통 시작점

갱신일: 2026-11-29(KST). 확인한 main: `4c1a935`. A 브랜치 `eldi`에 2026-11-29 커밋 6건(계정·버전·탐지·문서) 미푸시.
문서가 main에 있다고 해서 팀원 PC 적용·시험 통과가 완료되는 것은 아니다.

**이 문서는 짧게 유지한다.** 길어지는 내용은 아래 세 파일로 옮긴다.

| 파일 | 담는 것 |
|---|---|
| [docs/test-records.md](docs/test-records.md) | 무엇을 어떻게 확인했는지 (시험 근거) |
| [docs/decisions.md](docs/decisions.md) | 왜 그렇게 정했는지 (날짜·이유·영향) |
| [docs/issues.md](docs/issues.md) | 번호가 붙은 문제 목록 (P01~) |

## 1. 한눈에 보는 현재 상태

한 줄 상태만 둔다. **무엇을 어떻게 확인했는지는 [시험·검증 기록](docs/test-records.md)에**,
**왜 그렇게 정했는지는 [결정 기록](docs/decisions.md)에** 적는다.

| 항목 | 상태 | 다음 행동 | 근거 |
|---|---|---|---|
| 핵심 흐름 (로그인실패→사건→승인→차단→복구) | A PC 실제 E2E 3회 통과 | 최신 화면 변경 후 인수 여부 확인 | [core-e2e](docs/test-records.md#core-e2e) |
| B 16건 수정 | main 병합, 오프라인 6/7통과·실제 E2E 1회 통과 | A 합동 실환경 시험, #4 합의 | [b-16-fixes](docs/test-records.md#b-16-fixes) |
| C 탐지·수집기 보강 (PR #35·#40) | main 병합. PR #35는 실환경 통과, PR #40은 **실환경 미실행** | A·C 합동 실환경 시험. B는 수정 범위 확인 | [c-work](docs/test-records.md#c-work) |
| ERP 자료실·권한 판정 | 구현 완료(요청·승인 화면 없음). **B PC 미확인** | B: 컬렉터·대시보드 `--build` 재빌드 | [erp-documents](docs/test-records.md#erp-documents) |
| ERP 로그인 자동 잠금 + 화면 정리 | 단위 94건 통과, 일부 화면 미확인 | B: `dashboard.py` 충돌·화면 방향 확인 | [erp-auto-lock-and-ui](docs/test-records.md#erp-auto-lock-and-ui) |
| `dashboard.py` 분리 (CSS·JS → `assets/`) | 화면 27개 바이트 일치, 단위 255건 통과. **B PC 미확인** | B: `assets/`로 작업 합치기, 재빌드 | [dashboard-split](docs/test-records.md#dashboard-split) |
| 계정·버전 정리 (2026-11-29) | 계정별 비밀번호, IP 기준 시도 제한, Python 3.10 지원, 문서거부 집계. 262건 통과 | **B·C에게 `SOC_USERS` 전달** | [account-hardening](docs/test-records.md#account-hardening) |
| 보안 남은 항목 | DB 계정 분리(P12) 미착수, Caddy/WAF 탐지 규칙 0개 | 위 두 건 착수 | [issues.md](docs/issues.md) |
| 실환경 검증 (logrotate·DB 재시작·응답 유실) | **전부 미실행** (오프라인만 통과) | A·B 합동, 범위·복구 합의 후 | [P01·P03·P06·P07](docs/issues.md) |
| 문서·최종 인수 | README 상호 재현·Grafana 화면·구성도·리허설 미확인 | 완료 근거가 생길 때만 갱신 | [docs-acceptance](docs/test-records.md#docs-acceptance) |

**원칙: PR 생성 ≠ 병합 ≠ 배포 ≠ 시험 통과 ≠ 인수 완료.** 과거 버전 시험을 새 커밋 시험으로 바꾸어 쓰지 않는다. 이 문서의 미확인은 불합격 확정과 다르다.

## 2. 지금 담당별 할 일

| 담당·브랜치 | 지금 할 일 | 시작 전 확인·완료 조건 |
|---|---|---|
| 사용자(문서 정리 담당) | 매일10시 변경 대조·현황 확정·Notion 동기화 | 아래 점검 순서 수행, 기준 커밋과 마지막 동기화 기록 |
| A · eldi | B 수정 인수, 시험망·게이트웨이·ERP 영향 확인. **ERP 자료실·열람 차단·기록 구현 완료(요청·승인 화면 없음, 임시 권한은 대시보드). 차단·잠금 기준은 [docs/security_rules.md](docs/security_rules.md)** | [A 인수표](testbed/REVIEW16_A_STATUS.md). 실제 시험 전 안전 게이트·증거 보존 |
| B · sangjun | 16건 수정이 PR #31로 main 병합됨. #4·#14 미해결분 수정과 A 합동 실환경 시험 | 수정 파일·PR·시험 명령/결과·남은 작업 보고. A 인수시험 충족 확인 |
| C · Mg | ERP 부서·역할 권한과 접근 로그 설계; 기존 Mg 탐지 코드 범위부터 확인. 탐지·수집기 한계 4건(PR #35·#40)은 main 병합 완료, 실환경 시험만 남음 | TEAM 기준 현재 설계만. 소유 경로·A/B 변경 협의·구현 지시 전 임의 확대 금지 |

### A — 강의실 PC에서 이어서 하기 (2026-11-23 기준, 비밀값 없음)

**먼저 맞출 것 (강의실 PC는 `.env`가 따로 있다)**
1. `git checkout eldi && git pull origin main`(최신 main을 eldi에 merge) 후 Docker Desktop을 켠다. PowerShell에서는 `C:\Program Files\Docker\Docker\resources\bin`을 PATH에 추가한다.
2. `cd testbed && bash scripts/init_env.sh` — 새 데모 계정 비밀번호(`DEMO_PW_DAVE·ERIN·FRANK`)가 없으면 **덧붙인다**(기존 값은 유지, 값은 출력하지 않음).
3. 루트 `.env`: `SOC_USERS`에 계정 세 개를 넣는다(형식 `아이디:역할:해시`를 쉼표로 이어 붙인 **한 줄**). 해시는 `python -m soc.hashpw <아이디> <역할>`로 만들며 비밀번호는 화면에 보이지 않는다. `SOC_USERS`가 비면 대시보드가 뜨지 않는다. 초기화 버튼이 필요하면 `SOC_ENABLE_PRACTICE_RESET=1`(관제 기록을 **백업 없이** 지움).
4. ERP: `cd testbed && docker compose up -d --build erp && docker compose up -d route-erp` — ERP를 다시 만들면 라우팅이 사라지므로 `route-erp`를 꼭 다시 올린다. 이어서 `.\testbed\browser\stop.ps1` → `.\testbed\browser\start.ps1 -Background`(입구 재시작, 새 계정 비밀번호·허용 주소 반영). 새 표(`documents`, `access_requests`)와 계정은 시작할 때 자동으로 만들어진다.
5. 관제: `docker compose -f docker-compose.soc.yml --profile live up -d --build soc-collector soc-dashboard` — **탐지 코드는 컬렉터에서 돈다. 대시보드만 빌드하면 새 룰이 안 돈다.**
6. 확인: ERP 입구 http://127.0.0.1:18888 (계정 선택 시 비밀번호 자동 입력), 대시보드 http://127.0.0.1:8050 (`eldi`=admin·`sangjun`=approver·`mg`=analyst, **계정마다 비밀번호가 다르다**). 측정·접속은 `localhost`보다 `127.0.0.1`이 빠르다(IPv6 지연).
7. 시험: `python -I -m unittest discover -s tests -p "test_*.py"`(74건, 1 skip), `node testbed/browser/practice-reset.test.cjs`(6건).

**주의**
- **2026-11-29 완료:** 대시보드 계정을 `SOC_USERS=아이디:역할:해시`(계정별 비밀번호, pbkdf2-sha256 20만 회)로 바꿨다. 공용 비밀번호(`SOC_OPERATOR_PASSWORD`), 기본 계정 자동 생성(`analyst1`·`approver1`·`admin1`), 운영자 계정(`soc-operator`), 안 쓰이던 `SOC_ADMIN_USERS`는 제거했다. 계정은 `eldi`(admin)·`sangjun`(approver)·`mg`(analyst) 세 개다. 자동 보안 점검이 HIGH로 두 번 지적한 항목을 해소했다. **각 PC에서 `.env`의 `SOC_USERS`를 새로 넣어야 대시보드가 뜬다.**
- ERP 동시 요청·DB 중지 시험은 18888 입구가 약하다. 컨테이너 안에서 `docker exec -i capstone-a-erp python -`로 `127.0.0.1:8000`에 직접 보낸다(`-d`는 표준입력을 못 받으니 호스트에서 `&`).
- ERP 구매 업무는 2026-11-18에 의도적으로 제거했다(복원 금지). ERP에 가짜 통계·가짜 경보를 넣지 않는다.

**이어서 할 일 (우선순위 순)**
1. 브라우저로 직접 시험: ERP 자료실 → 열람 요청 → 팀장 승인 → 회수·반려 사유 입력 화면(코드만 넣고 화면 클릭 시험은 미실행), 라이트 테마·모바일 폭·글자 확대.
2. 대시보드 분석가가 차단을 **요청**하고 승인자가 **승인**하는 2단계 구조와 해제자 기록(`action_approvals`에 `requested_by`·`released_by` 컬럼, 관제 DB 스키마 변경 → B와 협의).
3. 탐지 룰 개선: 문서 열람 거부를 건수가 아니라 **서로 다른 문서 수**로 세기, 한 번 경보 뒤 3건씩 끊기는 폭주 완화.
4. 개요 `로그인 성공 0건`의 500건 기준 표기, 용어 통일(해제 3종 이름, `open`·`DROP` 같은 영어 상태값).
5. B 응답 반영(`dashboard.py` 충돌·CPU 제한 변경 확인), C 설계와 이번 ERP 구현 정합.
6. 알려진 한계 정리는 `erp/README.md`의 "자료실 보강 기록"을 따른다(팀장 1명, 담합, 문서 번호 계산 가능, 403/404 구분 등).

C의 실제 원격 변경은 최신 TEAM에 적힌 설계 범위와 일치한다고 아직 확인하지 않았다. 어느 쪽을 자동으로 확정하지 말고 팀 결정과 근거를 기록한다. A/B가 고칠 결함을 C에게 임의 전가하지 않는다.

## 3. 문제 목록

번호가 붙은 문제 19건은 [docs/issues.md](docs/issues.md)에서 관리한다.
**열린 문제 18건 · 해결 1건**(P10 관제 로그인 무제한 시도, 2026-11-29).

번호(P01~)를 바꾸지 않는다. 수정 중이라는 이유로 완료 체크하지 않는다.
세부 재현·인수 조건: [REVIEW16_A_STATUS](testbed/REVIEW16_A_STATUS.md).

가장 급한 것: **P12 DB 권한 과다**(수집기·대시보드가 DB 최고 관리자 `soc_admin`을
공유해, 대시보드가 뚫리면 감사 기록까지 지울 수 있다) · **P01·P03·P06·P07 실환경 미검증**.

## 4. 매일 오전10시 점검 순서(Asia/Seoul)

이 절은 사용자의 수동 점검 루틴이다. 자동 예약은 아직 등록되지 않았다. 정기 점검 자체로 시험망 요청·서비스 재시작·코드 수정·PR 병합을 실행하지 않는다.

1. main 최신 커밋, 열린/병합 PR, 전날 A/B/C 인수기록을 확인한다. 작업 트리 보존 후 본인 브랜치에서 fetch·merge하며 main에 직접 쓰지 않는다.
2. 전날 각 담당의 변경·시험·미확인·다음 행동을 대조한다. 근거가 없으면 담당에게 확인할 항목으로 남긴다.
3. 이 문서의 현재 상태·담당·다음 행동·근거 링크를 갱신하는 PR을 준비한다. 문서 외 코드를 자동 변경하지 않는다.
4. **main 병합 전은 검토안**으로 표시한다. 병합 권한·검증 조건은 TEAM 규칙을 따른다. 사용자의 별도 병합 지시 없이 AI가 병합하지 않는다.
5. 확정된 GitHub 현황을 Notion 메인·당일 할 일에 요약하고, 아래 동기화 표에 같은 기준 커밋을 기록한다. 미병합 문서를 공유할 때는 eldi 링크·검토중 표시를 함께 쓴다.
6. 차이가 있으면 바뀐 내용을 읽고 수정할 쪽을 결정한다. 새 사용자 결정은 기록·합의 후 MD에 먼저 반영하며 GitHub가 항상 옳다고 덮어쓰지 않는다.
7. B/C는 Notion에서 할 일을 읽고, 각 AI에게 아래 시작 지시문을 전달한다. 각 PC의 지침 연결·읽기 여부는 별도 확인한다.

## 5. B/C AI 작업 시작 지시문

```text
TEAM_GUIDELINES.md 전체를 먼저 읽고 PROJECT_STATUS.md를 읽어라.
main과 현재 고정 브랜치의 커밋·git status·관련 diff를 확인하고 내 담당 행을 요약하라.
현황 문서의 기준 버전 이후 관련 변경이 있으면 옛 시험 결과를 그대로 적용하지 마라.
필요한 DESIGN.md·로그 계약·내 담당 인수표를 읽고, 담당 파일과 통과 기준을 밝힌 뒤 작업하라.
다른 담당 파일·공유 계약은 협의 없이 수정하지 마라.
작업 후 PR 또는 공유 인수기록에 변경 파일/시험 환경·버전·명령·결과·종료코드/
미확인 항목/다음 행동을 남겨라. 완료 근거 없이 PROJECT_STATUS의 상태를 올리지 마라.
개인 로컬 지침·실제 로그·비밀값·덤프를 게시하지 마라.
```

## 6. 상태·문서 기준과 마감 보고

| 상태 | 필요한 근거 |
|---|---|
| 미착수·수정중 | 담당과 다음 행동. 미착수→수정중은 담당의 실제 착수 확인 |
| PR검토중 | PR링크·head 커밋. 구현·검증·병합 상태는 별도로 기록 |
| 병합됨 | merge 커밋. 실행 환경 반영 완료를 뜻하지 않음 |
| 배포됨 | 대상 환경·적용 버전·적용 결과 |
| 검증완료 | 대상 버전·실제/재생/합성·시험 명령·기대/실제·종료코드 |
| 해결완료 | 문제 재시험 및 영향 회귀 통과, 필요한 환경 반영·인수 확인 |
| 막힘·확인필요 | 조건과 확인할 담당. 추측으로 완료하지 않음 |

- PROJECT_STATUS.md: 현재 상태·담당·다음 행동의 기준. 사용자 정리 담당, 각 담당은 변경안을 PR로 제안.
- Notion: 같은 기준 버전의 사람용 요약·당일 할 일·결정 요청. 시험 출력 전체를 중복 복사하지 않음.
- DESIGN.md/로그 계약: 구조·API·필드·권한 의미. 실행 현황 장부로 쓰지 않음.
- README: 설치·사용·복구 절차. 현황은 이 파일로 링크.
- DAY*_STATUS/인수기록: 당시 버전 시험 근거. 옛 기록은 보존하고 새 결과를 구분.
- 로컬 WORKLOG: 개인/AI 인수인계 전용, 팀 공유 근거의 유일한 위치로 쓰지 않음.

매일 작업 종료 시 각 담당은 문제ID / 브랜치·커밋 / PR·병합 여부 / 수정파일 / 시험·결과·종료코드 / 미확인 / 다음 행동을 남긴다. 10시 이후 긴급 변경은 그때도 반영하고 다음날까지 숨기지 않는다.

## 7. Notion 동기화 기록

| 날짜 | 확인한 코드 main | 현황 문서 배포 상태 | Notion 일치 여부 |
|---|---|---|---|
| 2026-11-20 | 666214d | 도입안 eldi / PR27, main 미반영 | Notion에 동일 기준의 검토안과 병합 대기를 표시. 최종 일치는 이 문서의 main 병합 후 확인 필요 |
| 2026-11-20 | 1c63f08 | PR27 main 병합 완료. 기준 커밋 갱신분은 eldi 후속 PR | Notion은 아직 갱신하지 않음(미확인). 다음 10시 점검에서 대조 |

Notion: [프로젝트 메인](https://www.notion.so/41a57082929f80abb807d2be2d2af2aa), [역할·협업 운영](https://www.notion.so/41b57082929f81f7b4f0fa601a065ab6).
