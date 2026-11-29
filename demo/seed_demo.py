"""발표용 가상 데이터를 시연 전용 DB(soc_demo)에 넣는다. 실제 DB(soc_db)에는 쓰지 않는다.

로그만 만들어 넣고, 경보와 사건은 실제 탐지 코드(build_incidents)가 만든다.
일간·주간·월간 화면이 채워지도록 2026-10-01부터 실행 시각까지의 기록을 만든다.
수집 방식은 live로 저장한다(ICMP 탐지와 보고서 집계가 live만 보기 때문). 대신 파일 경로를
demo-seed/ 로 남기고, 시연 모드 화면에는 '시연용 가상 데이터' 띠를 띄운다.
"""
from __future__ import annotations

import json
import random
import sys
import uuid
from datetime import date, datetime, timedelta, timezone

from soc.dashboard import DbDashboardStore, _report_snapshot
from soc.incident_service import ApprovalRecord, IncidentReview, build_incidents, group_login_incidents
from soc.normalizer import normalize_log_line
from soc.reports import ReportRepository, calculated_draft, followup_freeze, report_key
from soc.storage import PostgresSocStorage

KST = timezone(timedelta(hours=9))
START = date(2026, 10, 1)
rng = random.Random(20261129)

A, B, X = "172.28.10.11", "172.28.10.12", "172.28.10.13"
CADDY, ERP = "172.28.20.5", "172.28.20.20"
USERS = {"alice": ("영업", "member", A), "bob": ("영업", "manager", A), "carol": ("보안", "member", B),
         "dave": ("인사", "manager", B), "erin": ("인사", "member", B), "frank": ("보안", "manager", A)}
_NS = uuid.UUID("6f1d7c0e-3c1a-4d57-9b5e-0a6f1d7c0e31")  # erp/documents.py 와 같은 문서 번호
DOCS = [(str(uuid.uuid5(_NS, t)), d, lv) for t, d, lv in (
    ("포털 이용 안내", "", "public"), ("정보 보호 기본 수칙", "", "public"), ("문서 등급 분류 기준", "", "public"),
    ("영업 업무 절차 안내", "영업", "dept"), ("영업팀 거래처 응대 지침", "영업", "secret"),
    ("인사 업무 절차 안내", "인사", "dept"), ("급여 지급 규정", "인사", "secret"), ("인사 평가 기준", "인사", "secret"),
    ("보안 업무 절차 안내", "보안", "dept"), ("계정 발급 및 회수 절차", "보안", "secret"))]

NOW = datetime.now(timezone.utc)
LIMIT = NOW - timedelta(minutes=2)
lines: list[tuple[datetime, str, dict]] = []


def allowed(user, doc):
    dept, role, _ = USERS[user]
    return doc[2] == "public" or (doc[1] == dept and (doc[2] == "dept" or role == "manager"))


def rid():
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def emit(at, source, event_type, outcome, **fields):
    if at > LIMIT:
        return
    payload = {"timestamp_utc": at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
               "source": source, "event_type": event_type, "outcome": outcome, "ingest_mode": "live", **fields}
    lines.append((at, source, payload))


def gateway(at, src, dst, port, kind="fw_allow", rule=None):
    action = "allow" if kind == "fw_allow" else "deny"
    extra = {"rule_id": rule} if rule else {}
    emit(at, "gateway", kind, action, src_ip=src, dst_ip=dst, protocol="TCP", action=action,
         src_port=rng.randint(32800, 60900), dst_port=port, **extra)


def icmp(at, src, dst="172.28.10.255", rule="POLICY-ICMP-BROADCAST"):
    emit(at, "gateway", "fw_deny", "deny", src_ip=src, dst_ip=dst, protocol="ICMP", action="deny", rule_id=rule)


def web(at, ip, method, path, status, request_id=None):
    """단말 → 방화벽 → 웹 프록시 → (방화벽) → ERP 한 번의 요청."""
    request_id = request_id or rid()
    gateway(at - timedelta(milliseconds=40), ip, CADDY, 8443)
    if path.startswith("/api"):
        gateway(at - timedelta(milliseconds=10), CADDY, ERP, 8000)
    emit(at + timedelta(milliseconds=2), "caddy", "http_request", "success" if status < 400 else "failure",
         request_id=request_id, client_ip=ip, peer_ip=ip, http_method=method, http_path=path, status_code=status)
    return request_id


def erp(at, ip, event_type, outcome, user, method, path, status, **extra):
    request_id = web(at, ip, method, path, status)
    emit(at, "erp", event_type, outcome, request_id=request_id, client_ip=ip, peer_ip=CADDY,
         client_ip_trusted=True, http_method=method, http_path=path, status_code=status,
         **({"username": user} if user else {}), **extra)
    return request_id


def login_ok(at, user, ip=None):
    dept, role, home = USERS[user]
    erp(at, ip or home, "login_success", "success", user, "POST", "/api/login", 200, department=dept, role=role)


def login_fail(at, user, ip):
    erp(at, ip, "login_failed", "failure", user, "POST", "/api/login", 401)


def logout(at, user, ip=None):
    erp(at, ip or USERS[user][2], "logout", "success", user, "POST", "/api/logout", 200)


def read(at, user, doc, ip=None):
    ok = allowed(user, doc)
    dept, role, home = USERS[user]
    extra = {"document_id": doc[0], "doc_level": doc[2], "doc_department": doc[1],
             "user_department": dept, "user_role": role}
    if not ok:
        extra["reason"] = "forbidden"
    erp(at, ip or home, "document_read", "success" if ok else "failure", user, "GET",
        f"/api/documents/{doc[0]}", 200 if ok else 403, **extra)


def at_kst(day, hour, minute=0, second=0):
    return datetime(day.year, day.month, day.day, hour, minute, second, rng.randrange(1_000_000), tzinfo=KST)


def sec(value):
    return timedelta(seconds=value)


# ── 평상시 ─────────────────────────────────────────────
def background(day):
    weekend = day.weekday() >= 5 or day in (date(2026, 10, 3), date(2026, 10, 9))
    # 매시간 상태 확인 트래픽: 수집이 끊기지 않았다는 근거.
    for hour in range(24):
        for _ in range(rng.randint(1, 2)):
            moment = at_kst(day, hour, rng.randrange(60), rng.randrange(60))
            web(moment, rng.choice((A, B)), "GET", "/", 200)
            web(moment + sec(1), rng.choice((A, B)), "GET", "/api/session", 401)
    for hour in range(0, 24, 2):  # 만료된 화면의 자동 요청(로그인 전 401). ERP 수집이 이어졌다는 근거.
        erp(at_kst(day, hour, rng.randrange(5, 55)), rng.choice((A, B)), "document_read", "failure", None, "GET",
            f"/api/documents/{DOCS[0][0]}", 401, reason="unauthenticated")
    staff = rng.sample(list(USERS), rng.randint(0, 1) if weekend else rng.randint(4, 6))
    for user in staff:
        start = at_kst(day, rng.choice((8, 9, 9, 9, 10)), rng.randrange(60), rng.randrange(60))
        if rng.random() < 0.09:  # 가끔 오타 1~2번 뒤 성공 (사건이 아니다)
            for i in range(rng.randint(1, 2)):
                login_fail(start - sec(40 - i * 12), user, USERS[user][2])
        login_ok(start, user)
        mine = [d for d in DOCS if allowed(user, d)]
        for _ in range(rng.randint(2, 6)):
            moment = start + timedelta(minutes=rng.randint(3, 520))
            read(moment, user, rng.choice(mine))
        if rng.random() < 0.07:  # 실수로 권한 없는 문서 한 번
            read(start + timedelta(minutes=rng.randint(20, 400)), user,
                 rng.choice([d for d in DOCS if not allowed(user, d)]))
        logout(start + timedelta(hours=rng.uniform(7.5, 9.5)), user)
    if not weekend and rng.random() < 0.10:  # 야근 접속
        user = rng.choice(list(USERS))
        moment = at_kst(day, 22, rng.randrange(60))
        login_ok(moment, user)
        logout(moment + timedelta(minutes=25), user)
    if rng.random() < 0.30:
        gateway(at_kst(day, rng.randrange(8, 20), rng.randrange(60)), rng.choice((A, B)), ERP, 8000,
                "fw_deny", "POLICY-CLIENT-CADDY-ONLY")
    if rng.random() < 0.20:  # 점검용 핑 몇 번 (기준 미만)
        base = at_kst(day, rng.randrange(8, 20), rng.randrange(55))
        for i in range(rng.randint(1, 4)):
            icmp(base + sec(i * 3), rng.choice((A, B)))


# ── 공격 상황 ──────────────────────────────────────────
def brute_force(moment, user, ip):
    """5회 실패 → 자동 잠금."""
    for i in range(4):
        login_fail(moment + sec(i * 11), user, ip)
    last = moment + sec(47)
    request_id = web(last, ip, "POST", "/api/login", 403)
    common = dict(request_id=request_id, client_ip=ip, peer_ip=CADDY, client_ip_trusted=True,
                  http_method="POST", http_path="/api/login", status_code=403, username=user)
    emit(last, "erp", "login_blocked", "failure", reason="account_locked", password_valid=False, **common)
    emit(last + timedelta(milliseconds=1), "erp", "account_locked", "success", operator="system",
         reason="automatic_login_failure_limit",
         incident_id="INC-" + uuid.uuid5(_NS, request_id).hex[:10].upper(), **common)


def three_failures(moment, user, ip):
    for i in range(3):
        login_fail(moment + sec(i * 15), user, ip)


def spray(moment, ip):
    for i, user in enumerate(("alice", "bob", "erin", "dave")):
        login_fail(moment + sec(i * 9), user, ip)


def snoop(moment, user):
    forbidden = [d for d in DOCS if not allowed(user, d)]
    for i, doc in enumerate(rng.sample(forbidden, 3)):
        read(moment + sec(i * 35), user, doc)


def ping_flood(moment, ip):
    for i in range(14):
        icmp(moment + sec(i * 3), ip)


def x_terminal(moment, user):
    erp(moment, X, "login_source_denied", "failure", user, "POST", "/api/login", 403,
        reason="source_not_allowed", access_requested=True)


def bypass(moment, ip):
    for i in range(rng.randint(4, 8)):
        gateway(moment + sec(i * 2), ip, rng.choice((ERP, CADDY)), rng.choice((8000, 443)),
                "fw_deny", "POLICY-CLIENT-CADDY-ONLY")


def waf(moment, ip, count):
    for i in range(count):
        blocked = rng.random() < 0.65
        rule = rng.choice(("942100", "942100, 942190", "941100, 941110, 941160", "941110"))
        path = rng.choice(("/api/documents", "/api/login", "/"))
        when = moment + sec(i * 7)
        request_id = web(when, ip, "GET" if path != "/api/login" else "POST", path, 403 if blocked else 200)
        extra = {"status_code": 403} if blocked else {}
        emit(when + timedelta(milliseconds=3), "caddy", "waf_blocked" if blocked else "waf_detected",
             "blocked" if blocked else "detected", request_id=request_id, client_ip=ip, rule_id=rule,
             anomaly_score=rng.choice((5, 10, 15)), **extra)


# (날짜, 시, 분, 함수, 인자). 10월은 잔잔하고, 11월 둘째·셋째 주에 몰렸다가 대응 뒤 줄어든다.
def d(month, day):
    return date(2026, month, day)


STORY = [
    (d(10, 6), 14, 12, three_failures, ("erin", B)), (d(10, 8), 10, 40, waf, (A, 3)),
    (d(10, 13), 11, 5, brute_force, ("alice", A)), (d(10, 15), 15, 22, snoop, ("alice",)),
    (d(10, 20), 9, 48, bypass, (B,)), (d(10, 22), 23, 41, brute_force, ("bob", B)),
    (d(10, 27), 13, 30, waf, (B, 4)), (d(10, 29), 16, 2, ping_flood, (B,)),
    (d(11, 2), 10, 14, brute_force, ("carol", B)), (d(11, 4), 14, 50, waf, (A, 6)),
    (d(11, 5), 11, 18, snoop, ("erin",)),
    (d(11, 9), 2, 13, brute_force, ("dave", A)), (d(11, 10), 2, 31, spray, (A,)),
    (d(11, 10), 9, 55, waf, (A, 11)), (d(11, 11), 3, 4, brute_force, ("alice", A)),
    (d(11, 12), 16, 40, ping_flood, (A,)), (d(11, 13), 1, 22, brute_force, ("frank", B)),
    (d(11, 14), 13, 8, bypass, (A,)), (d(11, 16), 2, 47, brute_force, ("bob", A)),
    (d(11, 17), 10, 3, waf, (B, 14)), (d(11, 18), 15, 36, snoop, ("alice",)),
    (d(11, 18), 23, 12, x_terminal, ("alice",)), (d(11, 19), 3, 25, brute_force, ("erin", B)),
    (d(11, 20), 11, 44, ping_flood, (B,)),
    (d(11, 23), 14, 21, brute_force, ("alice", B)), (d(11, 24), 10, 12, waf, (A, 5)),
    (d(11, 25), 16, 5, snoop, ("carol",)), (d(11, 26), 9, 33, three_failures, ("frank", A)),
    (d(11, 27), 13, 57, bypass, (B,)), (d(11, 28), 11, 16, brute_force, ("carol", B)),
    (d(11, 28), 16, 2, snoop, ("bob",)), (d(11, 28), 21, 40, x_terminal, ("erin",)),
]
PENDING_SINCE = d(11, 28)  # 이 날 이후 사건은 미결로 남겨 '지금 해야 할 일'을 보여 준다.


def respond(incidents):
    """탐지된 사건에 사람의 대응(차단 승인·거부·검토 종결)을 붙인다."""
    approvals, reviews = [], []
    count = 0
    for inc in sorted(incidents, key=lambda item: item.created_at_utc):
        created = datetime.fromisoformat(inc.created_at_utc.replace("Z", "+00:00"))
        if created.astimezone(KST).date() >= PENDING_SINCE or created > LIMIT - timedelta(hours=24):
            continue
        count += 1
        if inc.block_rule_eligible:
            approved = created + timedelta(minutes=rng.randint(3, 40))
            approval_id = f"APR-{approved:%Y%m%d%H%M%S}-{uuid.uuid5(_NS, inc.incident_id).hex[:6].upper()}"
            minutes = rng.choice((10, 30, 60))
            expires = approved + timedelta(minutes=minutes)
            fmt = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
            roll = count % 7
            status = "rejected" if roll == 3 else "released" if roll in (1, 5) else "expired"
            released = approved + timedelta(minutes=max(2, minutes // 2))
            response = {"approval_id": approval_id, "status": status, "rule_present": False}
            if status == "released":
                response["released_at_utc"] = fmt(released)
            if status != "rejected":
                end = released if status == "released" else expires
                for i in range(rng.randint(3, 14)):  # 차단 중 같은 단말의 접속 시도는 APR 규칙으로 막힌다
                    moment = approved + (end - approved) * ((i + 1) / 16)
                    gateway(moment, inc.target_ip, CADDY, 8443, "fw_deny", approval_id)
            record = ApprovalRecord(approval_id, inc.incident_id, inc.target_ip, "block",
                                    "approver1", fmt(approved), fmt(expires), status, response)
            approvals.append((inc, record, {"rejected": "open", "released": "released", "expired": "released"}[status],
                              fmt(released if status == "released" else expires)))
        if True:
            rejected = inc.block_rule_eligible and approvals[-1][1].status == "rejected"
            decision = "benign" if rejected else "threat" if inc.block_rule_eligible else                 ("benign", "threat", "threat", "insufficient")[count % 4]
            reason = {"benign": "업무 중 발생한 실수로 확인", "threat": "반복 시도 확인, 계정 점검 완료",
                      "insufficient": "추가 근거 없음, 재발 시 재검토"}[decision]
            when = (created + timedelta(hours=rng.randint(1, 20))).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
            reviews.append(({a.alert_id: "" for a in inc.alerts},
                            IncidentReview(uuid.uuid5(_NS, "r" + inc.incident_id).hex, "closed",
                                           "approver1", decision, reason, when)))
    return approvals, reviews


def normalize_all(batch):
    out = []
    for offset, (_, source, payload) in enumerate(batch):
        out.append(normalize_log_line(json.dumps(payload, ensure_ascii=False), source=source,
                                      file_path=f"demo-seed/{source}.jsonl", line_offset=offset,
                                      collection_mode="live"))
    return out


NOTES = {
    "2026-10-26": ("로그인 반복 실패와 ICMP 반복이 한 건씩 있었고 침해 흔적은 없습니다.", "차단 중 로그인 성공이 없어 계정 탈취 가능성은 낮게 봅니다.", ""),
    "2026-11-02": ("11월 첫 주는 평소 수준입니다. 웹 공격 판정이 조금 늘었습니다.", "WAF가 대부분 차단했습니다.", ""),
    "2026-11-09": ("새벽 시간대 로그인 공격이 집중됐습니다. 대응을 강화해야 합니다.", "같은 시간대에 여러 계정 대상 시도와 웹 공격이 함께 늘었습니다.", "업무 시간 외 로그인 제한 검토를 요청합니다."),
    "2026-11-16": ("공격 시도가 이어졌고 승인 차단으로 대응했습니다.", "웹 공격 판정이 가장 많은 주였습니다.", "WAF 차단 모드 적용 범위 확대를 요청합니다."),
}
OCTOBER = ("10월은 대체로 안정적이었습니다. 로그인 반복 실패와 우회 접속 시도가 드물게 있었습니다.",
           "월말 ICMP 반복 1건을 포함해 모두 시험 단말 범위에서 발생했습니다.", "")


def main() -> int:
    import os
    storage = PostgresSocStorage(os.environ["SOC_DB_DSN"])
    with storage._conn.cursor() as cur:
        cur.execute("SELECT current_database()")
        name = cur.fetchone()[0]
        if name != "soc_demo":
            print(f"중단: 시연 DB(soc_demo)가 아닙니다: {name}")
            return 1
        cur.execute("SELECT count(*) FROM raw_logs")
        if cur.fetchone()[0]:
            print("중단: 이미 데이터가 있습니다. DB를 새로 만든 뒤 실행하세요.")
            return 1

    day = START
    today = NOW.astimezone(KST).date()
    while day <= today:
        background(day)
        day += timedelta(days=1)
    for when, hour, minute, scenario, args in STORY:
        if when <= today:
            scenario(at_kst(when, hour, minute), *args)
    # 발표 직전에도 화면에 최근 기록이 보이도록 방금 전 활동을 조금 넣는다.
    for i, user in enumerate(("alice", "dave", "carol")):
        moment = LIMIT - timedelta(minutes=25 - i * 8)
        login_ok(moment, user)
        read(moment + sec(50), user, next(x for x in DOCS if allowed(user, x)))
    ago = lambda **kw: LIMIT - timedelta(**kw)
    ping_flood(ago(hours=6, minutes=10), B)
    waf(ago(hours=4, minutes=30), B, 7)
    three_failures(ago(hours=3, minutes=20), "erin", B)
    bypass(ago(hours=2, minutes=5), A)
    brute_force(ago(minutes=48), "bob", A)
    waf(ago(minutes=7), A, 3)

    lines.sort(key=lambda item: item[0])
    detected = build_incidents(*map(list, zip(*normalize_all(lines))))
    approvals, reviews = respond(group_login_incidents(detected))  # 여기서 APR 차단 기록이 추가된다

    # 차단 기록까지 포함해 최종 저장. 앞서 만든 줄의 순서를 유지해야 사건 번호가 같다.
    count = len(lines)
    records = normalize_all(lines)
    storage.save_batch_and_advance_offset("gateway", "demo-seed/all", records, count)
    store = DbDashboardStore(storage)
    raws, events = map(list, zip(*records))
    incidents = build_incidents(raws, events)
    store.repo.sync_incidents(incidents)
    known = {item.incident_id for item in incidents}
    missing = [inc.incident_id for inc, *_ in approvals if inc.incident_id not in known]
    if missing:
        raise RuntimeError(f"대응을 붙일 사건이 없습니다: {missing[:3]}")
    for inc, record, status, updated in approvals:
        store.repo.save_approval(record, status, updated)
    for expected, review in reviews:
        store.record_incident_review(expected, review)
    with storage._conn.cursor() as cur:
        cur.execute("UPDATE raw_logs r SET received_at_utc = e.event_ts_utc + interval '1 second' "
                    "FROM normalized_events e WHERE e.raw_id = r.raw_id")
        cur.execute("UPDATE alerts SET created_at_utc = window_end_utc")

    # 지난 기간 확정 보고서: 지난 기간 비교와 추이를 보여 주려면 확정본이 필요하다.
    reports = ReportRepository(storage)
    reports.add_followup("weekly", report_key(d(11, 9), "weekly"), "업무 시간 외 로그인 제한 정책 검토", "frank",
                         "2026-11-20", "approver1")
    reports.add_followup("weekly", report_key(d(11, 16), "weekly"), "WAF 차단 규칙 적용 범위 점검", "carol",
                         "2026-12-04", "approver1")
    periods = [("monthly", d(10, 1), OCTOBER)]
    week = d(10, 5)
    while week + timedelta(days=7) <= today and week < d(11, 23):
        periods.append(("weekly", week, NOTES.get(str(week), (
            "특이 사항 없이 운영했습니다. 탐지된 항목은 모두 확인했습니다.", "탐지 건수가 적고 차단 중 로그인 성공이 없습니다.", ""))))
        week += timedelta(days=7)
    for kind, start, (summary, assessment, opinion) in periods:
        snapshot = _report_snapshot(store, start, kind)
        key = report_key(start, kind)
        snapshot["followups"] = followup_freeze(reports.visible_followups(kind, key))
        notes = dict(calculated_draft(snapshot), summary=summary, assessment=assessment, opinion=opinion)
        reports.save(key, "approver1", True, {"notes": notes, "snapshot": snapshot, "ai": {}})

    with storage._conn.cursor() as cur:
        for label, query in (
            ("로그", "SELECT source, count(*) FROM raw_logs GROUP BY 1 ORDER BY 1"),
            ("WAF·ICMP", "SELECT CASE WHEN protocol='ICMP' THEN 'ICMP' ELSE 'WAF' END, count(*) FROM normalized_events "
                         "WHERE protocol='ICMP' OR event_type LIKE 'waf%%' GROUP BY 1 ORDER BY 1"),
            ("경보", "SELECT rule_id, count(*) FROM alerts GROUP BY 1 ORDER BY 1"),
            ("사건 상태", "SELECT status, count(*) FROM incidents GROUP BY 1 ORDER BY 1"),
            ("차단 승인", "SELECT status, count(*) FROM action_approvals GROUP BY 1 ORDER BY 1"),
            ("확정 보고서", "SELECT 'final', count(*) FROM weekly_reports WHERE finalized=1")):
            cur.execute(query)
            print(label, dict(cur.fetchall()))
    storage.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
