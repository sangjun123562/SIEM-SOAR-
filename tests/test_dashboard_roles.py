"""대시보드 아이디별 역할(분석가·승인자·관리자) 시험. 비밀번호는 모두 같고 아이디로 권한을 나눈다."""
from __future__ import annotations

import http.cookiejar
import json
import os
import re
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc.dashboard import (  # noqa: E402
    ROLE_PERMISSIONS, AuthConfig, DashboardStore, hash_password, make_handler, parse_users, role_can, role_of,
)
from soc.incident_service import build_incidents  # noqa: E402
from soc.models import NormalizedEvent  # noqa: E402
from soc.normalizer import normalize_log_line  # noqa: E402


def _live_incident():
    events: list[NormalizedEvent] = []
    for i in range(5):
        raw = json.dumps({
            "timestamp_utc": f"2026-11-22T03:00:0{i}Z", "source": "erp", "event_type": "login_failed",
            "outcome": "failure", "username": "alice", "client_ip": "172.28.10.11", "peer_ip": "172.28.20.5",
            "client_ip_trusted": True, "request_id": f"r{i}", "http_method": "POST", "http_path": "/api/login",
            "status_code": 401, "ingest_mode": "live",
        })
        events.append(normalize_log_line(raw, source="erp", file_path="e.jsonl", line_offset=i * 100,
                                         collection_mode="live")[1])
    return build_incidents([], events)[0]


class RoleTableTests(unittest.TestCase):
    def test_parse_users_reads_id_role_hash(self):
        h1, h2 = hash_password("pw-one"), hash_password("pw-two")
        users = parse_users(f"kim:analyst:{h1}, lee:approver:{h2}")
        self.assertEqual({"kim": ("analyst", h1), "lee": ("approver", h2)}, users)

    def test_parse_users_refuses_empty_unknown_role_and_missing_hash(self):
        with self.assertRaises(ValueError):
            parse_users("")
        with self.assertRaises(ValueError):
            parse_users("   ,  ")
        with self.assertRaises(ValueError):
            parse_users(f"bad:superuser:{hash_password('pw')}")
        with self.assertRaises(ValueError):
            parse_users("kim:analyst:plaintext-not-a-hash")

    def test_hash_is_salted_and_verifies_only_the_right_password(self):
        from soc.dashboard import verify_password
        a, b = hash_password("same-pw"), hash_password("same-pw")
        self.assertNotEqual(a, b)                       # 소금이 달라 같은 비밀번호도 다른 해시
        self.assertNotIn("same-pw", a)                  # 평문이 그대로 들어가지 않는다
        self.assertTrue(verify_password("same-pw", a))
        self.assertFalse(verify_password("other-pw", a))
        self.assertFalse(verify_password("same-pw", None))

    def test_permissions_per_role(self):
        AuthConfig(username="ops", password="pw", roles={"ops": "admin", "analyst1": "analyst", "approver1": "approver", "admin1": "admin"})
        self.assertTrue(role_can("analyst1", "view"))
        self.assertFalse(role_can("analyst1", "approve"))
        self.assertFalse(role_can("analyst1", "release"))
        self.assertTrue(role_can("approver1", "approve") and role_can("approver1", "release"))
        self.assertFalse(role_can("approver1", "reset"))
        self.assertTrue(role_can("admin1", "reset") and role_can("ops", "reset"))
        self.assertFalse(role_can("nobody", "view"))
        self.assertFalse(role_can(None, "view"))
        self.assertEqual(role_of("approver1"), "approver")
        self.assertEqual(set(ROLE_PERMISSIONS), {"analyst", "approver", "admin"})

    def test_each_account_has_its_own_password(self):
        auth = AuthConfig(users={
            "eldi": ("admin", hash_password("admin-pw-1234")),
            "sangjun": ("approver", hash_password("approver-pw-1234")),
            "mg": ("analyst", hash_password("analyst-pw-1234")),
        })
        self.assertTrue(auth.verify_credentials("eldi", "admin-pw-1234"))
        self.assertTrue(auth.verify_credentials("mg", "analyst-pw-1234"))
        # 분석가 비밀번호로 관리자 아이디에 들어갈 수 없다(역할 상승 차단).
        self.assertFalse(auth.verify_credentials("eldi", "analyst-pw-1234"))
        self.assertFalse(auth.verify_credentials("sangjun", "admin-pw-1234"))
        self.assertFalse(auth.verify_credentials("hacker", "admin-pw-1234"))
        self.assertFalse(auth.verify_credentials("", "admin-pw-1234"))
        self.assertFalse(auth.verify_credentials("eldi", ""))

    def test_account_without_a_password_cannot_log_in(self):
        auth = AuthConfig(username="ops", password="")
        self.assertFalse(auth.verify_credentials("ops", ""))
        self.assertFalse(auth.verify_credentials("ops", "anything"))

    def test_single_operator_keeps_working_without_a_role_table(self):
        auth = AuthConfig(username="sangjun", password="pw")
        self.assertTrue(auth.verify_credentials("sangjun", "pw"))
        self.assertTrue(role_can("sangjun", "approve") and role_can("sangjun", "reset"))
        self.assertFalse(auth.verify_credentials("analyst1", "pw"))


class RoleEnforcementOverHttpTests(unittest.TestCase):
    def setUp(self):
        self.inc = _live_incident()
        self.store = DashboardStore(incidents=[self.inc])
        self.auth = AuthConfig(username="ops", password="shared-pw", secret="sec", roles={"ops": "admin", "analyst1": "analyst", "approver1": "approver", "admin1": "admin"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.store, auth_config=self.auth))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _login(self, user):
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        op.open(urllib.request.Request(self.base + "/login", method="POST",
                                       data=urllib.parse.urlencode({"username": user, "password": "shared-pw"}).encode())).close()
        return op

    def _csrf(self, op):
        html = op.open(f"{self.base}/incidents/{self.inc.incident_id}").read().decode("utf-8")
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1), html

    def _approve(self, op, token):
        req = urllib.request.Request(
            f"{self.base}/incidents/{self.inc.incident_id}/approve", method="POST",
            data=urllib.parse.urlencode({"duration_minutes": "10", "csrf_token": token}).encode())
        try:
            with op.open(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_incident_review_closes_verified_alerts_without_changing_response(self):
        approver = self._login("approver1")
        analyst = self._login("analyst1")
        path = f"{self.base}/incidents/{self.inc.incident_id}"

        def submit(op, token, snapshot, intent, **fields):
            request = urllib.request.Request(
                path + "/review", method="POST",
                data=urllib.parse.urlencode({
                    "csrf_token": token, "snapshot": snapshot, "intent": intent, **fields,
                }).encode(),
            )
            with op.open(request) as response:
                return response.read().decode()

        token, page = self._csrf(approver)
        snapshot = re.search(r'name="snapshot" value="([^"]+)"', page).group(1)
        analyst_token, _ = self._csrf(analyst)
        with self.assertRaises(urllib.error.HTTPError) as denied:
            submit(analyst, analyst_token, snapshot, "start")
        self.assertEqual(denied.exception.code, 403)

        page = submit(approver, token, snapshot, "start")
        self.assertEqual(self.store.get_incident(self.inc.incident_id).review_state, "reviewing")
        submit(approver, token, snapshot, "close", decision="benign", reason="Confirmed")
        self.assertEqual(self.store.get_incident(self.inc.incident_id).review_state, "reviewing")
        current_snapshot = re.search(r'name="snapshot" value="([^"]+)"', page).group(1)
        submit(approver, token, current_snapshot, "close", decision="benign", reason="Confirmed")
        incident = self.store.get_incident(self.inc.incident_id)
        self.assertEqual(incident.review_state, "closed")
        self.assertEqual(incident.status, self.inc.status)
        self.assertEqual(incident.approvals, self.inc.approvals)

    def test_analyst_cannot_approve_or_release_and_sees_role_label(self):
        op = self._login("analyst1")
        token, html = self._csrf(op)
        self.assertIn("분석가", html)
        self.assertNotIn('value="reset-practice-logs"', html)
        self.assertEqual(self._approve(op, token), 403)
        self.assertEqual(self.inc.approvals, [])
        rel = urllib.request.Request(f"{self.base}/incidents/{self.inc.incident_id}/release", method="POST",
                                     data=urllib.parse.urlencode({"approval_id": "x", "csrf_token": token}).encode())
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            op.open(rel)
        self.assertEqual(ctx.exception.code, 403)
        for suffix in ("lock-account", "unlock-account"):
            req = urllib.request.Request(
                f"{self.base}/incidents/{self.inc.incident_id}/{suffix}", method="POST",
                data=urllib.parse.urlencode({"csrf_token": token, "duration": "1", "reason": "test"}).encode(),
            )
            with self.assertRaises(urllib.error.HTTPError) as account_error:
                op.open(req)
            self.assertEqual(account_error.exception.code, 403)

    def test_status_refresh_needs_approve_permission(self):
        # 분석가는 /refresh도 호출할 수 없다(게이트웨이 확인 결과를 DB에 저장하는 동작이므로).
        token, _ = self._csrf(self._login("analyst1"))
        analyst = self._login("analyst1")
        token, _ = self._csrf(analyst)
        req = urllib.request.Request(f"{self.base}/incidents/{self.inc.incident_id}/refresh", method="POST",
                                     data=urllib.parse.urlencode({"approval_id": "x", "csrf_token": token}).encode())
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            analyst.open(req)
        self.assertEqual(ctx.exception.code, 403)
        approver = self._login("approver1")
        token, _ = self._csrf(approver)
        req = urllib.request.Request(f"{self.base}/incidents/{self.inc.incident_id}/refresh", method="POST",
                                     data=urllib.parse.urlencode({"approval_id": "x", "csrf_token": token}).encode())
        with approver.open(req) as ok:
            self.assertEqual(ok.status, 200)

    def test_approver_passes_the_role_check_and_sees_role_label(self):
        op = self._login("approver1")
        token, html = self._csrf(op)
        self.assertIn("승인자", html)
        # 역할 검사는 통과한다. 게이트웨이가 없으므로 이후 단계에서 정책 오류로 되돌아오지만 403은 아니다.
        self.assertNotEqual(self._approve(op, token), 403)

    def test_reset_button_is_visible_to_admin_only(self):
        with mock.patch.dict(os.environ, {"SOC_ENABLE_PRACTICE_RESET": "1"}):
            seen = {}
            for user in ("analyst1", "approver1", "admin1", "ops"):
                _, html = self._csrf(self._login(user))
                seen[user] = 'value="reset-practice-logs"' in html
        self.assertEqual(seen, {"analyst1": False, "approver1": False, "admin1": True, "ops": True})

    def test_login_with_unknown_id_is_rejected(self):
        req = urllib.request.Request(self.base + "/login", method="POST",
                                     data=urllib.parse.urlencode({"username": "stranger", "password": "shared-pw"}).encode())
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 401)


class LoginRateLimitTests(unittest.TestCase):
    """로그인 시도 제한은 아이디와 무관하게 출발지 IP 기준이어야 한다."""

    def setUp(self):
        self.auth = AuthConfig(
            users={
                "eldi": ("admin", hash_password("admin-pw-1234")),
                "sangjun": ("approver", hash_password("approver-pw-1234")),
                "mg": ("analyst", hash_password("analyst-pw-1234")),
            },
            secret="sec", max_login_failures=3, lockout_seconds=30,
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(DashboardStore(), auth_config=self.auth))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _try(self, user, pw="wrong-password"):
        req = urllib.request.Request(
            self.base + "/login", method="POST",
            data=urllib.parse.urlencode({"username": user, "password": pw}).encode())
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            return code

    def test_rotating_usernames_cannot_dodge_the_lockout(self):
        # 아이디를 번갈아 써도 세 번 틀리면 네 번째는 막혀야 한다.
        self.assertEqual(401, self._try("eldi"))
        self.assertEqual(401, self._try("sangjun"))
        self.assertEqual(401, self._try("mg"))
        self.assertEqual(429, self._try("eldi"))
        # 아직 쓰지 않은 아이디, 없는 아이디도 똑같이 막힌다.
        self.assertEqual(429, self._try("hacker"))
        # 잠긴 동안에는 올바른 비밀번호도 통과하지 못한다.
        self.assertEqual(429, self._try("eldi", "admin-pw-1234"))

    def test_successful_login_clears_the_counter(self):
        self.assertEqual(401, self._try("eldi"))
        self.assertEqual(401, self._try("mg"))
        # urlopen이 redirect를 따라가므로 성공은 200으로 보인다(303 → 개요 화면).
        self.assertEqual(200, self._try("eldi", "admin-pw-1234"))
        # 성공 후에는 다시 세 번까지 틀릴 수 있다.
        self.assertEqual(401, self._try("sangjun"))
        self.assertEqual(401, self._try("mg"))
        self.assertEqual(401, self._try("eldi"))
        self.assertEqual(429, self._try("mg"))


if __name__ == "__main__":
    unittest.main()
