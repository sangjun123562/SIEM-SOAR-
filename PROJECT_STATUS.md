# 프로젝트 최종 상태

기준일: 2026-12-01(KST) · 기준 main: `c6f288a` (PR #70까지 병합)

이 문서는 프로젝트 종료 시점의 상태를 한 장으로 정리한다.
시험의 자세한 근거는 [docs/test-records.md](docs/test-records.md), 결정 이유는 [docs/decisions.md](docs/decisions.md),
문제별 내용은 [docs/issues.md](docs/issues.md)에 있다.

> **원칙:** 병합 ≠ 시험 통과 ≠ 인수 완료. 아래 "검증"은 적힌 버전·환경에서 실제로 확인한 것만 적었다.
> 미확인은 불합격이라는 뜻이 아니라 확인하지 않았다는 뜻이다.

## 1. 완성된 기능

| 영역 | 상태 | 근거 |
|---|---|---|
| 핵심 흐름 (ERP 로그인 실패 → 사건 → 승인 → 시험 단말만 차단 → 해제·복구) | 구현·실제 통합 시험 통과 | [DAY10_STATUS](testbed/DAY10_STATUS.md), [core-e2e](docs/test-records.md#core-e2e) |
| 시험망 (게이트웨이·Caddy HTTPS·ERP·분리된 ERP DB, internal 망) | 구현·실제 시험 통과 | [NETWORKS](testbed/NETWORKS.md), [archive/day-status](docs/archive/day-status/) |
| 수집·정규화 (replay/live 구분, 중복 방지, 로그 교체·깨진 줄 처리, 수집 오류 기록) | 구현·오프라인 시험 통과 | [b-16-fixes](docs/test-records.md#b-16-fixes) |
| 탐지 규칙 11개 (로그인 3회·5회, 같은 IP 다계정, 자동 잠금, 비인가 IP, 실패 뒤 성공, 문서 열람 거부, ICMP 등) | 구현. 차단 가능 규칙은 BRUTE·IP-TOTAL 2개 | [security_rules](docs/security_rules.md), [c-work](docs/test-records.md#c-work) |
| 조치 (IP 차단·해제, 계정 잠금 해제, 비인가 IP 임시 허용, 문서 임시 권한, 해제 감사) | 구현 | [DESIGN §3](DESIGN.md), [security_rules §2](docs/security_rules.md) |
| ERP 자료실·부서/직급별 열람 권한·열람 요청(검토는 대시보드) | 구현 | [erp/README](erp/README.md), [erp-documents](docs/test-records.md#erp-documents) |
| 관제 대시보드 (개요·사건·이벤트·로그 소스·WAF·권한·보고서·내보내기) | 구현 | [DESIGN](DESIGN.md) |
| 주간·월간 보고서, 후속 조치 장부, AI 초안(핵심 판단·판단 근거) | 구현 | [DESIGN 보고서 탭](DESIGN.md#보고서-탭-설계-2026-11-28), [ai-draft](docs/reporting/ai-draft.md) |
| 계정·보안 (계정별 비밀번호 해시, IP 기준 시도 제한, CSRF, 보안 헤더) | 구현·실제 대시보드 확인 | [account-hardening](docs/test-records.md#account-hardening) |
| Caddy Coraza WAF (기본 DetectionOnly) | 구현 | [WAF.md](testbed/caddy/WAF.md) |
| Grafana 통계 대시보드 | 구성 완료(선택 실행) | [grafana/](grafana/) |
| 시연 모드·연습용 초기화 | 구현 | [DESIGN 연습 모드](DESIGN.md), [browser/README](testbed/browser/README.md) |

## 2. 검증 결과 요약

| 시험 | 환경·버전 | 결과 |
|---|---|---|
| 핵심 시연 실제 E2E 3회 연속 | A PC, eldi `abb755f`, 2026-11-20 | 각 20 pass / 0 fail, 요청 14건, 종료 0 |
| 새 환경 재현 (`setup_all.sh`, 새 볼륨) | B PC, 2026-11-19 | Day3 29/0 · Day4 19/0 · Day5 26/0 · E2E 20/0 |
| B 16건 수정 후 실제 E2E | A PC, main `4c1a935` 포함 | 21 pass / 0 fail, 종료 0 |
| C 조사용 규칙 2개 실환경 | A PC, `verify_mg_rules.sh` | spray·multi-ip 각 11 pass / 0 fail, 차단 0건 |
| 만료·재시작·금지 대상 거부 | A PC, 2026-11-19 | 통과 ([DAY6_7](docs/archive/day-status/DAY6_7_STATUS.md)) |
| ERP 초기화 후 관제 증거 보존 | A PC, 2026-11-19 | 같은 `raw_id`·해시 조회 통과 ([DAY8](docs/archive/day-status/DAY8_STATUS.md)) |
| 단위 시험 | main `c6f288a`, 2026-12-01 | Python 265건 통과(7 skip), Node 16건 통과 |

## 3. 알려진 한계 (프로젝트 종료 시점)

문제 번호와 자세한 상태는 [docs/issues.md](docs/issues.md)를 본다.

- **실환경 미검증:** logrotate 실제 교체(P01), 응답 유실 시 승인 기록(P03), 깨진 로그 줄(P06), DB 재시작 후 복구(P07),
  수집기 재시작 중 부분 줄(P14). 모두 오프라인·단위 시험만 통과했다.
- **DB 권한 분리 미완(P12):** 수집기와 대시보드가 관제 DB 관리자 계정을 함께 쓴다. Grafana만 읽기 전용 계정이다.
- **최신 main 기준 통합 재시험 없음:** 3회 연속 E2E는 `abb755f`, 최신 E2E 1회는 `4c1a935` 기준이다. 이후 화면·보고서·계정 변경은
  단위 시험과 개별 실제 확인만 했다. 사람이 화면을 직접 누르는 발표 리허설 기록도 저장소에 없다.
- **화면 확인 미완:** 인쇄 PDF 실물, 모바일 폭(P18), 라이트 테마, 심각도 색 대비(P17), 한글 로그인 입력(P09)은 브라우저에서 확인하지 않았다.
- **설계상 한계:** 로그인 시도 제한 기록이 프로세스 메모리에만 있다(재시작 시 초기화). 같은 IP를 공유하면 한 사람의 실패로 모두 60초 막힌다.
  게이트웨이 후보 연결은 시각·포트 기반 추정이다(P15). Wazuh는 같은 입력으로 경보 시점을 비교만 했고 상시 운영하지 않는다.

## 4. 문서 안내

| 문서 | 내용 |
|---|---|
| [README.md](README.md) | 개요·실행·테스트 |
| [TEAM_GUIDELINES.md](TEAM_GUIDELINES.md) | 팀 역할·안전 규칙·Git 규칙 |
| [DESIGN.md](DESIGN.md) | 아키텍처·조치 API 계약·보고서 설계 |
| [docs/security_rules.md](docs/security_rules.md) | 차단·잠금·승인 기준 |
| [docs/log_contract.md](docs/log_contract.md) | 공통 로그 형식 |
| [docs/test-records.md](docs/test-records.md) | 시험 근거 |
| [docs/decisions.md](docs/decisions.md) | 결정 기록 |
| [docs/issues.md](docs/issues.md) | 문제 목록 |
| [docs/archive/](docs/archive/) | 일차별 시험 기록·작업 인수 기록·시험 정답표 (보존용, 갱신하지 않음) |

Notion: [프로젝트 메인](https://www.notion.so/41a57082929f80abb807d2be2d2af2aa)
