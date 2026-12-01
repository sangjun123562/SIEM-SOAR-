# 시험·검증 기록

항목별로 무엇을 어떻게 확인했는지 남긴 파일이다. 최종 요약은 [PROJECT_STATUS.md](../PROJECT_STATUS.md) §2에 있다.

**원칙: PR 생성 ≠ 병합 ≠ 배포 ≠ 시험 통과 ≠ 인수 완료.**
과거 버전 시험을 새 커밋 시험으로 바꾸어 쓰지 않는다. "미확인"은 불합격 확정과 다르다.

각 항목은 **적힌 시점·커밋 기준 기록**이다. 항목 안의 "다음 행동"은 당시 계획이며, 프로젝트 종료(2026-12-01) 시점에
남은 일은 [PROJECT_STATUS.md](../PROJECT_STATUS.md) §3 "알려진 한계"로 정리했다. 일차별 원본 기록은 [archive/](archive/)에 있다.

---

## final-unit-tests

**프로젝트 종료 시점 단위 시험 (2026-12-01)**

**코드·PR:** main `c6f288a`(PR #70까지 병합: 연습 초기화 관리자 목록을 `SOC_USERS` admin에서 읽기, AI 초안 두 칸 채우기 포함).

**검증:** 호스트 Python에서 `python -m unittest discover -s tests -p "test_*.py"` 265건 통과(7 skip), 종료 0.
`node testbed/browser/practice-reset.test.cjs` 8건, `node testbed/browser/terminals.test.cjs` 8건 통과. 합성·메모리 DB·가짜 조치 API 기준이며 실제 시험망 E2E는 이 시점에 다시 돌리지 않았다.

## dashboard-split

**A 2026-11-29 `dashboard.py` 분리 (B 소유 파일 — B 확인 필요)**

**코드·PR:** A 브랜치 `eldi`. **`src/soc/dashboard.py`의 큰 CSS·JavaScript를 `src/soc/assets/`로 옮겼다**(`dashboard.css`, `shell.js`, `charts.js`, `login_failures.js`, `incident_board.js`, `permissions.js`, `permission_form.js`). 8,829줄 → 6,442줄. **앞으로 화면 스타일·스크립트는 `assets/` 파일을 고친다**(CSS의 `{{ }}` 겹괄호는 필요 없다). 파일은 시작할 때 읽어 HTML에 그대로 넣으며, 값이 필요한 곳은 `__이름__`을 `_fill()`로 채운다. 같이 반영: IP 차단 시 ERP 로그인 세션 폐기와 차단 안내 화면, 이벤트 흐름 묶음 표시(방화벽 연결은 시각 기반 추정), 보고서 인쇄·사건 제목, 미사용 CSS·코드 정리, 시연 모드(`demo/`, `docker-compose.demo.yml`).

**검증:** 분리 전후 예시 데이터 화면 27개의 HTML 전체가 바이트 단위 일치. Python 255건 실패 없음(7 skip), 입구 Node 15건 통과. 실제 인쇄 PDF·브라우저 클릭 동작은 미확인. B PC 적용 미확인.

**다음 행동 (B):** `dashboard.py`의 CSS·JS를 고치던 작업이 있으면 `assets/`로 옮겨 합친다. 대시보드는 `--build`로 다시 빌드. ERP에 `ip_session_revocations` 표가 추가되어 ERP도 다시 빌드.

## core-e2e

**기존 로그인→사건→승인→차단→복구**

**코드·PR:** 기존 main 구현.

**검증:** A PC `abb755f`에서 실제 E2E 3회 각각 20/0·14요청·exit0. [Day10](../testbed/DAY10_STATUS.md).

**다음 행동:** 최신 화면 변경 후 인수 여부 확인.

## b-new-ui

**B 새 화면**

**코드·PR:** [PR #28](https://github.com/sangjun123562/SIEM-SOAR-/pull/28), main `666214d` 병합.

**검증:** 문서 작업 당시 새 버전 실행·사용자 화면 재검증 안 함.

**다음 행동:** B 변경 요약·시험 근거 확인, A 영향 인수.

## b-16-fixes

**B 16건 수정**

**코드·PR:** [PR #31](https://github.com/sangjun123562/SIEM-SOAR-/pull/31) main 병합(`4fb91f8`) + [PR #34](https://github.com/sangjun123562/SIEM-SOAR-/pull/34)(`fd4f5f0`, #14·#6 보강).

**검증:** A 오프라인 재실행(최신 main, 합성·메모리DB·네트워크 0): 7건 중 6통과·1 OPEN(#4 게이트웨이 계약). B 단위 35건 OK·1건 건너뜀. **A PC 실제 E2E 1회 통과**(UTC 03:45:45~03:46:29, 21 pass/0 fail, 요청 15건, 43초, exit 0, 사건 INC-AA4BFC509F, 해제·복구·대조 단말 정상). 이미지는 기존 이미지 위에 최신 src만 덮은 오프라인 빌드. **C PR #35(`4c1a935`) 포함 최신 main으로도 E2E 1회 통과**(UTC 03:55:20~03:56:03, 21/0, 요청 15건, 42초, exit 0, 사건 INC-E5BFF68913). logrotate·DB 재시작·응답 유실 실환경 시험은 미실행.

**다음 행동:** A 합동 실환경 시험(항목별 범위·복구 합의 후), #4 층 합의, E2E 3회 연속은 별도.

## a-regression-tool

**A 결함 재검증 도구**

**코드·PR:** `92cfcf6`, [PR #27](https://github.com/sangjun123562/SIEM-SOAR-/pull/27) main 병합.

**검증:** 게이트웨이 단위 13통과. 6b(운영 경로 run_live) 시험 추가.

**다음 행동:** 같은 도구로 B 수정 재검증(위 b-16-fixes 결과). 실환경 시험은 별도.

## c-work

**C 작업**

**코드·PR:** [PR #35](https://github.com/sangjun123562/SIEM-SOAR-/pull/35) main 병합(`4c1a935`): 탐지 규칙 2개 추가(조사용·차단 불가), 400 제외·성공이 실패 묶음을 끊는 집계 변경. **[PR #40](https://github.com/sangjun123562/SIEM-SOAR-/pull/40) main 병합(`cfa6ae2`)**: 실패 3~4회 뒤 같은 IP·다른 IP 로그인 성공을 주의 사건 2종으로 표시(조사용·차단 불가, 5회 경보 근거 재사용 안 함), 수집기 재시작 시 줄 단위 replay/live 분류(시작 전 줄 replay, 시작 후·시작 때 없던 파일 줄 live), 사건 상세 근거 표 "결과" 칸. [인수 기록](archive/handoffs/2026-11-23-C-login-review-and-restart_Claude.md).

**검증:** PR #35: 최신 main 단위 41건 중 40통과·1건 건너뜀, E2E 1회 통과(위 b-16-fixes 참고). **새 규칙 2개를 A PC 실환경(실제 로그인 실패 트래픽)에서 시험해 통과**(UTC 04:11~04:12, `testbed/scripts/verify_mg_rules.sh` spray·multi-ip 각 11 pass/0 fail, 요청 9건): 조사용 사건 생성, 승인 시도는 거부, 게이트웨이 조치 기록 증가 0, 차단 규칙 0, 대조 단말 정상. PR #40: 병합 후 main 단위 89건 중 88통과·1건 건너뜀(Python 3.12·3.14), 오프라인 재검증 6통과·1 OPEN(#4, 기존과 동일). **실환경 시험은 미실행.** B 소유 파일 수정 범위는 PR #40 본문과 인수 기록에 기록, B 확인 대기.

**다음 행동:** A·C 합동: 새 볼륨 설치 직후 첫 실패 5회 live·승인 가능, 수집기 재시작 후 replay/live 분류, 주의 사건 2종 화면·승인 거부를 실환경에서 확인. B: PR #40 수정 범위 확인.

## practice-reset

**로컬 연습·단말 구분**

**코드·PR:** [PR #33](https://github.com/sangjun123562/SIEM-SOAR-/pull/33): client-A/B 명칭, 기본 비활성 관제 기록 초기화.

**검증:** Python 48건 중 47통과/1 skip, Node 6통과. 별도 PostgreSQL 시험 DB에서 3.534초/HTTP200·시험행 0·기존 DB 보존. 운영 DB를 자동 초기화한 측정과 구분.

**다음 행동:** 병합 상태는 PR에서 확인하며 다른 PC 적용·README 재현은 별도 확인. [인수](archive/handoffs/2026-11-20-practice-reset-and-client-names.md).

## erp-documents

**A 2026-11-22 변경 (B 소유 파일 포함 — B 확인 필요)**

**코드·PR:** A 브랜치 `eldi` PR. ERP: 자료실(일반·부서·기밀)·부서/직급별 열람 판정(`erp/documents.py`, `erp/app.py`). **2026-11-25 변경: ERP 안의 권한 요청·승인 기능은 제거(PR #44)했고, 권한 밖 문서는 막고 `document_read` 실패로 기록한다. 임시 권한은 대시보드에서 부여한다**, 계정 6명(영업·인사·보안, carol은 개발→보안). **B 소유 파일 수정:** `src/soc/dashboard.py`(개요 로그인 실패 추이 그래프, 이벤트 탭 request_id 색 띠, 사건 제목 한글 병기, 개요 자동 새로고침, 아이디별 역할 분리), `src/soc/detector.py`·`incident_service.py`(새 탐지 규칙 `RULE-ERP-DOC-DENIED-001`), `src/soc/repository.py`(`fetch_login_events` 추가), `tests/test_detector.py`·`test_dashboard_roles.py`·`test_erp_documents_access.py`, `rules/sigma/erp_document_access_denied.yml`, `docker-compose.soc.yml`(환경변수 `SOC_USERS`·`SOC_ADMIN_USERS`). 공유 계약: `docs/log_contract.md` C-1에 ERP 이벤트 추가(`document_read`; 요청·승인 이벤트는 이후 삭제, 임시 권한은 `doc_permission_*`).

**검증:** Python 74건 중 73통과·1 skip, Node 6통과. A PC 실제 ERP에서 자료실·요청·승인·회수·동시 요청·강등·DB 중지 시나리오 58건과 탐지 사건 생성을 확인. **B PC 적용·시험은 미확인.** DB 스키마 변경 없음(ERP DB만 표 2개 추가, 관제 DB 변경 없음).

**후속(2026-11-22 저녁, PR 별도):** ERP 열람 권한 회수 API(`/revoke`)·열린 요청 중복 방지·매 요청 DB 재검사·승인 로그 `expires_at`/반려 사유·DB 오류 시 401(로그인은 503), 대시보드 `/refresh`에 승인 권한 요구, **대시보드 컨테이너 CPU 제한 0.08→0.25**(0.08이면 제한에 걸려 화면마다 약 90ms 지연, 개요 100ms→15ms; 전체 합계 1.85→2.02), 쓰이지 않던 함수 5개(315줄) 제거.

**다음 행동 (B):** ① `dashboard.py` 병합 충돌·화면 확인 ② 컬렉터·대시보드 컨테이너를 `--build`로 다시 빌드(탐지 코드가 컬렉터에 있음) ③ 로그인 계정 변경 반영 — 2026-11-29부터 계정별 비밀번호다([결정 기록](decisions.md#2026-11-29-대시보드-계정별-비밀번호) 참고).

## erp-auto-lock-and-ui

**A 2026-11-24 변경 (B 소유 파일 — B 확인 필요)**

**코드·PR:** A 브랜치 `eldi`. ① `0534a04`: ERP 로그인 5회 실패 자동 잠금(`erp/account_lock.py`), 탐지 규칙 `RULE-ERP-LOGIN-AUTO-LOCK-001`·`RULE-ERP-LOGIN-IP-TOTAL-001`(`src/soc/detector.py`). ② **B 소유 `src/soc/dashboard.py` 화면 정리**: 개요 '우선 확인할 사건' 옆 '최근 처리한 사건' 2단, 로그 표 조밀화·연속 같은 로그 묶음(개요만 기본, 로그 소스 화면은 '반복 묶어 보기' 선택), 테마(중립 회색·4~6px 모서리·심각도 4단계 색), 글자 체계(크기 6·굵기 3, 기계값 고정폭 12.5px), 색 원칙(출처=ERP 파랑·Gateway 청록·Caddy 연보라, 빨강·노랑은 상태 전용, 정상은 무채색), 이벤트 추이 곡선→꺾은선. 기존 테마 규칙 위에 덮는 CSS 층이라 되돌리기 쉬움.

**검증:** 전체 단위시험 94건 통과(7 skip). 헤드리스 Edge 스크린샷으로 개요·사건·이벤트·방화벽 화면 확인. 라이트 테마·사건 상세·ERP 인증·Caddy 화면은 화면 미확인. 자동 잠금은 사용자가 실제 5회 실패 시험함(이 문서 작성자는 미확인).

**다음 행동 (B):** `dashboard.py` 병합 충돌 여부와 화면 방향 확인. 겹치는 규칙(동일 IP 3계정 규칙과 새 IP 5회 규칙) 심각도 구분은 미결.

## security-rules-doc

**A 2026-11-26 정리**

**코드·PR:** A 브랜치 `eldi`. 새 문서 [docs/security_rules.md](security_rules.md)(IP·계정 차단/잠금/해제 기준 한 장), 로그 계약 정리. `src/soc/dashboard.py`: 보안 헤더·글꼴 자체 제공(CDN 제거)·밝은 다크 테마·모바일 레이아웃(PR #49). WAF(Coraza) 작업은 A가 별도로 진행 중이며 아직 커밋 전.

**검증:** 단위 119건 통과(7 skip). 실환경·화면 재검증은 미실행.

**다음 행동 (B):** PR #49 "B에게 넘기는 일" 처리. 규칙 기준 문서 확인.

## account-hardening

**A 2026-11-29 계정·버전 정리**

**코드·PR:** A 브랜치 `eldi`. 커밋 `063552f`(계정별 비밀번호 해시), `92a8866`(설정 도구 파일 권한·시험 계정 권한 하향), `4e1381a`(Python 3.10 호환·requirements·pyproject), `9681e47`(로그인 시도 제한 IP 기준), `ac340a5`(README 구조), `f72fbc1`(문서 열람 거부를 서로 다른 문서 수로). 상세는 [결정 기록](decisions.md) 참고.

**검증:** Python 262건 통과(7 skip). **Python 3.10 컨테이너에서도 257건 통과**(고치기 전에는 93건 중 24건 오류). 실제 대시보드에서 세 계정 로그인 303, 교차 비밀번호 401, 삭제된 계정 401, 분석가 승인 403, 아이디 번갈아 5회 실패 뒤 429 확인. 사용자가 브라우저에서 세 계정 로그인 확인. **B·C PC 적용은 미확인(각 PC의 `.env` 갱신 필요).** 실제 인쇄 PDF·모바일 화면은 여전히 미확인.

**다음 행동:** B·C에게 `SOC_USERS` 전달. 남은 보안 항목은 DB 계정 분리(P12)와 Caddy/WAF 탐지 규칙.

## docs-acceptance

**문서·최종 인수**

**코드·PR:** Day10 일부 기록됨.

**검증:** README 새 환경 상호 재현·Grafana 화면·구성도·수동 발표 리허설은 미확인. 현재 실행 한도 합계 1.85이며 Grafana·일회용 도우미·action-probe를 모두 더해도 약 2.1로 상한 이내(계산만, 실행 미확인). 과거 시험 기록의 "2.0 초과" 서술은 당시 기준이라 보존.

**다음 행동:** 완료 근거가 생길 때만 갱신. B·C PC가 CPU 4개 예산을 감당하는지는 각자 확인.
