from __future__ import annotations

import json
import hashlib
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc.dashboard import DashboardStore, render_incident_detail, render_incident_list
from soc.detector import (
    DOC_DENIED_RULE_ID, LOGIN_FAILURE_RULE_ID, LOGIN_FAILURE_REVIEW_RULE_ID, LOGIN_SOURCE_CHANGE_RULE_ID, LOGIN_SUCCESS_REVIEW_RULE_ID,
    MULTI_ACCOUNT_RULE_ID, MULTI_SOURCE_RULE_ID, detect_document_access_denials,
    detect_login_failure_reviews, detect_login_failures, detect_multi_account_failures, detect_multi_source_failures,
)
from soc.incident_service import ActionPolicyError, build_incidents as all_incidents, request_human_approval
from soc.models import NormalizedEvent, RawLogRecord
from soc.normalizer import normalize_log_line
from soc.repository import SocRepository
from soc.storage import SQLiteSocStorage


def build_incidents(raws, events):
    # These cases test the older rules in isolation. The observation rule has its own cases below.
    return [inc for inc in all_incidents(raws, events) if inc.alerts[0].rule_id != LOGIN_FAILURE_REVIEW_RULE_ID]


def _make_login_failure(
    idx: int,
    ts_utc: str,
    *,
    username: str = "alice",
    client_ip: str = "172.28.10.11",
    trusted: bool = True,
    ingest_mode: str = "synthetic",
) -> NormalizedEvent:
    raw_line = json.dumps(
        {
            "timestamp_utc": ts_utc,
            "source": "erp",
            "event_type": "login_failed",
            "outcome": "failure",
            "username": username,
            "client_ip": client_ip,
            "peer_ip": "172.28.20.5",
            "client_ip_trusted": trusted,
            "request_id": f"req-{idx}",
            "http_method": "POST",
            "http_path": "/api/login",
            "status_code": 401,
            "ingest_mode": ingest_mode,
        }
    )
    _, norm = normalize_log_line(raw_line, source="erp", file_path="erp.jsonl", line_offset=idx * 100)
    return norm


def _make_doc_read(
    idx: int,
    ts_utc: str,
    *,
    username: str = "erin",
    client_ip: str = "172.28.10.11",
    status: int = 403,
    trusted: bool = True,
    document_id: str | None = None,
) -> NormalizedEvent:
    raw_line = json.dumps(
        {
            "timestamp_utc": ts_utc, "source": "erp", "event_type": "document_read",
            "outcome": "success" if status == 200 else "failure",
            "username": username, "client_ip": client_ip, "peer_ip": "172.28.20.5",
            "client_ip_trusted": trusted, "request_id": f"doc-req-{idx}", "http_method": "GET",
            "http_path": f"/api/documents/{idx}", "status_code": status, "ingest_mode": "synthetic",
            **({"document_id": document_id} if document_id else {}),
        }
    )
    _, norm = normalize_log_line(raw_line, source="erp", file_path="erp.jsonl", line_offset=idx * 100)
    return norm


class DocumentAccessDenialDetectorTests(unittest.TestCase):
    def test_three_denials_in_window_raise_one_alert(self) -> None:
        events = [_make_doc_read(i, f"2026-11-22T02:00:0{i}Z") for i in range(3)]
        alerts = detect_document_access_denials(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, DOC_DENIED_RULE_ID)
        self.assertEqual((alerts[0].username, alerts[0].client_ip, alerts[0].failure_count), ("erin", "172.28.10.11", 3))
        self.assertEqual(alerts, detect_document_access_denials(list(reversed(events))))

    def test_two_denials_or_slow_attempts_do_not_alert(self) -> None:
        self.assertEqual(detect_document_access_denials([_make_doc_read(i, f"2026-11-22T02:00:0{i}Z") for i in range(2)]), [])
        slow = [_make_doc_read(i, f"2026-11-22T02:{i * 6:02d}:00Z") for i in range(3)]
        self.assertEqual(detect_document_access_denials(slow), [])

    def test_not_found_counts_but_success_unauthenticated_and_untrusted_do_not(self) -> None:
        mixed = [_make_doc_read(0, "2026-11-22T02:00:00Z", status=403), _make_doc_read(1, "2026-11-22T02:00:01Z", status=404),
                 _make_doc_read(2, "2026-11-22T02:00:02Z", status=404)]
        self.assertEqual(len(detect_document_access_denials(mixed)), 1)
        noise = [_make_doc_read(0, "2026-11-22T02:00:00Z", status=200), _make_doc_read(1, "2026-11-22T02:00:01Z", status=200),
                 _make_doc_read(2, "2026-11-22T02:00:02Z", trusted=False), _make_doc_read(3, "2026-11-22T02:00:03Z", trusted=False),
                 _make_doc_read(4, "2026-11-22T02:00:04Z", status=401)]
        self.assertEqual(detect_document_access_denials(noise), [])

    def test_users_are_counted_separately_and_incident_is_not_block_eligible(self) -> None:
        events = [_make_doc_read(0, "2026-11-22T02:00:00Z", username="erin"), _make_doc_read(1, "2026-11-22T02:00:01Z", username="alice"),
                  _make_doc_read(2, "2026-11-22T02:00:02Z", username="erin")]
        self.assertEqual(detect_document_access_denials(events), [])
        events.append(_make_doc_read(3, "2026-11-22T02:00:03Z", username="erin"))
        incidents = build_incidents([], events)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].title, "Repeated document access denials: erin from 172.28.10.11")
        self.assertFalse(incidents[0].block_rule_eligible)

    def test_same_document_refreshed_many_times_is_one_document(self) -> None:
        # 권한 없는 문서 하나를 다섯 번 새로고침한 것은 탐색이 아니므로 경보가 없다.
        same = "11111111-1111-1111-1111-111111111111"
        events = [_make_doc_read(i, f"2026-11-22T02:00:0{i}Z", document_id=same) for i in range(5)]
        self.assertEqual(detect_document_access_denials(events), [])

    def test_three_different_documents_raise_one_alert_even_with_repeats(self) -> None:
        # 문서 A를 두 번, 그 뒤 B·C를 한 번씩 → 서로 다른 문서 3건이므로 경보 1건.
        ids = ["aaaa", "aaaa", "bbbb", "cccc"]
        events = [
            _make_doc_read(i, f"2026-11-22T02:00:0{i}Z", document_id=doc)
            for i, doc in enumerate(ids)
        ]
        alerts = detect_document_access_denials(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failure_count, 3)
        # 근거는 문서마다 한 건씩만 들어간다(A의 두 번째 기록은 빠진다).
        self.assertEqual(len(alerts[0].evidence_event_ids), 3)
        self.assertEqual(alerts[0].evidence_event_ids[0], events[0].event_id)
        self.assertEqual(alerts[0].evidence_event_ids[1], events[2].event_id)
        # 로그 순서를 바꿔 읽어도 같은 경보가 나온다.
        self.assertEqual(alerts, detect_document_access_denials(list(reversed(events))))

    def test_document_id_wins_over_request_path(self) -> None:
        # 경로가 달라도 같은 문서 번호면 한 건이다(경로에 군더더기가 붙는 경우).
        same = "22222222-2222-2222-2222-222222222222"
        events = [_make_doc_read(i, f"2026-11-22T02:00:0{i}Z", document_id=same) for i in range(3)]
        self.assertNotEqual(events[0].http_path, events[1].http_path)
        self.assertEqual(detect_document_access_denials(events), [])


class LoginFailureDetectorTests(unittest.TestCase):
    def test_three_failures_are_observed_once_and_lock_requires_real_evidence(self) -> None:
        failures = [replace(_make_login_failure(i, f"2026-11-17T02:00:0{i}Z"), ingest_mode="live") for i in range(5)]
        self.assertEqual(detect_login_failure_reviews(failures[:2]), [])
        # 팀 합의: 같은 계정이면 IP가 달라도 합산한다(A 2회 + B 1회 = 3회).
        mixed, = detect_login_failure_reviews(failures[:2] + [replace(failures[2], client_ip="172.28.10.12")])
        self.assertEqual((mixed.username, mixed.client_ip, mixed.failure_count), ("alice", "", 3))
        same_ip, = detect_login_failure_reviews(failures[:3])
        self.assertEqual(same_ip.client_ip, "172.28.10.11")
        # 다른 계정의 실패는 합산하지 않는다.
        self.assertEqual(detect_login_failure_reviews(failures[:2] + [replace(failures[2], username="bob")]), [])
        success = replace(failures[2], event_type="login_success", status_code=200, outcome="success")
        self.assertEqual(detect_login_failure_reviews(failures[:2] + [success] + failures[3:]), [])
        # 다른 IP에서 성공해도 연속 실패는 끊긴다.
        self.assertEqual(detect_login_failure_reviews(
            failures[:2] + [replace(success, client_ip="172.28.10.12")] + failures[3:]), [])
        mixed_case, = all_incidents([], failures[:2] + [replace(failures[2], client_ip="172.28.10.12")])
        self.assertEqual(mixed_case.lockable_account, "alice")
        self.assertFalse(mixed_case.block_rule_eligible)
        self.assertEqual(detect_login_failure_reviews(failures[:2] + [replace(failures[2], event_type="login_blocked")]), [])
        self.assertEqual(detect_login_failure_reviews(failures[:2] + [replace(failures[2], event_ts_utc="2026-11-17T02:05:02Z")]), [])
        three, = all_incidents([], failures[:3] + failures[2:3])
        self.assertEqual(three.alerts[0].rule_id, LOGIN_FAILURE_REVIEW_RULE_ID)
        self.assertEqual(three.lockable_account, "alice")
        self.assertFalse(three.block_rule_eligible)
        replay, = all_incidents([], [replace(event, ingest_mode="replay") for event in failures[:3]])
        self.assertIsNone(replay.lockable_account)
        incidents = all_incidents([], failures)
        self.assertEqual({inc.alerts[0].rule_id for inc in incidents}, {LOGIN_FAILURE_RULE_ID, LOGIN_FAILURE_REVIEW_RULE_ID})

    def test_wrong_passwords_on_locked_account_still_count_as_failures(self) -> None:
        failures = [replace(_make_login_failure(i, f"2026-11-17T02:00:0{i}Z"), ingest_mode="live") for i in range(5)]

        def blocked(event, password_valid):
            return replace(event, event_type="login_blocked", status_code=403,
                           details={**event.details, "reason": "account_locked", "password_valid": password_valid})

        guesses = [blocked(event, False) for event in failures]
        self.assertEqual(len(detect_login_failure_reviews(guesses[:3])), 1)
        self.assertEqual(len(detect_login_failures(guesses)), 1)
        # 올바른 비밀번호로 잠금 안내를 받은 기록은 공격 시도로 세지 않는다.
        self.assertEqual(detect_login_failures(guesses[:4] + [blocked(failures[4], True)]), [])
        self.assertEqual(detect_login_failure_reviews(guesses[:2] + [blocked(failures[2], True)]), [])

    def test_input_format_errors_do_not_count_as_credential_failures(self) -> None:
        failures = [_make_login_failure(i, f"2026-11-17T02:00:0{i}Z") for i in range(5)]
        malformed = replace(failures[-1], status_code=400)
        self.assertEqual(detect_login_failures(failures[:-1] + [malformed]), [])
        self.assertEqual(len(detect_login_failures(failures)), 1)

    def test_verified_success_separates_failure_groups_below_threshold(self) -> None:
        failures = [_make_login_failure(i, f"2026-11-17T02:00:0{i * 2}Z") for i in range(5)]
        success = replace(
            _make_login_failure(8, "2026-11-17T02:00:03Z"),
            event_type="login_success", status_code=200, outcome="success",
        )
        self.assertEqual(detect_login_failures(failures + [success]), [])
        self.assertEqual(build_incidents([], failures + [success]), [])
        self.assertEqual(len(build_incidents([], failures)), 1)
        for unrelated_success in (
            replace(success, username="bob"),
            replace(success, client_ip="172.28.10.12"),
            replace(success, client_ip_trusted=False),
            replace(success, ingest_mode="replay"),
            replace(success, status_code=401),
        ):
            with self.subTest(success=unrelated_success):
                self.assertEqual(len(detect_login_failures(failures + [unrelated_success])), 1)

    def test_success_at_or_after_alert_threshold_does_not_remove_alert(self) -> None:
        failures = [_make_login_failure(i, f"2026-11-17T02:00:0{i}Z") for i in range(5)]
        expected = detect_login_failures(failures)
        for timestamp in ("2026-11-17T02:00:04Z", "2026-11-17T02:00:05Z"):
            with self.subTest(timestamp=timestamp):
                success = replace(
                    _make_login_failure(8, timestamp),
                    event_type="login_success", status_code=200, outcome="success",
                )
                self.assertEqual(detect_login_failures(failures + [success]), expected)

    def test_n_minus_1_has_no_alert_and_n_triggers_first_alert(self) -> None:
        events = [
            _make_login_failure(i, f"2026-11-17T02:00:0{i}Z")
            for i in range(4)
        ]
        self.assertEqual(detect_login_failures(events, threshold=5, window_seconds=300), [])

        events.append(_make_login_failure(4, "2026-11-17T02:00:04Z"))
        alerts = detect_login_failures(events, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failure_count, 5)
        self.assertEqual(len(alerts[0].evidence_event_ids), 5)
        self.assertEqual(len(alerts[0].evidence_raw_ids), 5)

    def test_untrusted_client_ip_never_triggers_alert(self) -> None:
        events = [
            _make_login_failure(i, f"2026-11-17T02:00:0{i}Z", trusted=False)
            for i in range(6)
        ]
        self.assertEqual(detect_login_failures(events, threshold=5, window_seconds=300), [])

    def test_separates_two_clients_and_shared_ip_different_users(self) -> None:
        # 3 failures from client .11, 3 from client .12 -> neither hits 5
        events = [
            _make_login_failure(i, f"2026-11-17T02:00:0{i}Z", client_ip="172.28.10.11")
            for i in range(3)
        ] + [
            _make_login_failure(10 + i, f"2026-11-17T02:00:0{i}Z", client_ip="172.28.10.12")
            for i in range(3)
        ]
        self.assertEqual(detect_login_failures(events, threshold=5, window_seconds=300), [])

        # Shared IP, different users (3 for alice, 3 for bob) -> neither hits 5
        shared_ip_events = [
            _make_login_failure(20 + i, f"2026-11-17T02:01:0{i}Z", username="alice", client_ip="172.28.10.11")
            for i in range(3)
        ] + [
            _make_login_failure(30 + i, f"2026-11-17T02:01:0{i}Z", username="bob", client_ip="172.28.10.11")
            for i in range(3)
        ]
        self.assertEqual(detect_login_failures(shared_ip_events, threshold=5, window_seconds=300), [])

    def test_midnight_utc_boundary_and_deduplication(self) -> None:
        sample_path = ROOT / "samples" / "erp_login_failures.jsonl"
        events: list[NormalizedEvent] = []
        offset = 0
        for line in sample_path.read_bytes().splitlines(keepends=True):
            _, norm = normalize_log_line(
                line.decode("utf-8"), source="erp", file_path="erp_login_failures.jsonl", line_offset=offset
            )
            offset += len(line)
            events.append(norm)

        alerts = detect_login_failures(events, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].username, "alice")
        self.assertEqual(alerts[0].client_ip, "172.28.10.11")
        self.assertEqual(alerts[0].window_start_utc, "2026-11-17T23:58:10.000000Z")
        self.assertEqual(alerts[0].window_end_utc, "2026-11-18T00:00:20.000000Z")

        # Re-running with existing dedup_keys produces 0 duplicate alerts.
        existing = {a.dedup_key for a in alerts}
        self.assertEqual(
            detect_login_failures(events, threshold=5, window_seconds=300, existing_dedup_keys=existing),
            [],
        )


class InvestigationDetectorTests(unittest.TestCase):
    def test_same_ip_five_failures_across_accounts_can_be_approved_for_ip_block(self):
        failures = [
            replace(_make_login_failure(i, f"2026-11-24T00:00:{i:02}Z",
                                        username="alice" if i < 2 else "bob"), ingest_mode="live")
            for i in range(5)
        ]
        self.assertFalse(any(case.block_rule_eligible for case in all_incidents([], failures[:4])))
        ip_case, = [case for case in all_incidents([], [*failures, failures[-1]]) if case.block_rule_eligible]
        self.assertEqual(ip_case.target_ip, "172.28.10.11")
        self.assertEqual(len(ip_case.evidence_events), 5)
        self.assertTrue(ip_case.live_and_trusted_eligible)
        self.assertIsNone(ip_case.lockable_account)
        split = [*failures[:2], *(replace(event, client_ip="172.28.10.12") for event in failures[2:])]
        self.assertFalse(any(case.block_rule_eligible for case in all_incidents([], split)))
        replay = [replace(event, ingest_mode="replay") for event in failures]
        replay_case, = [case for case in all_incidents([], replay) if case.block_rule_eligible]
        self.assertFalse(replay_case.live_and_trusted_eligible)

    def test_automatic_lock_opens_an_unlockable_incident_only_for_live_evidence(self):
        request_id = "6c178832-ccd9-45f1-a854-6c899080c2ef"
        event = replace(
            _make_login_failure(1, "2026-11-24T00:00:00Z", ingest_mode="live"),
            request_id=request_id, event_type="account_locked", outcome="success",
            status_code=403, http_method="POST", http_path="/api/login", ingest_mode="live",
            details={"reason": "automatic_login_failure_limit"},
        )
        expected_id = "INC-" + hashlib.sha256(
            f"RULE-ERP-LOGIN-AUTO-LOCK-001:{request_id}".encode()
        ).hexdigest()[:10].upper()
        incident, = all_incidents([], [event, event])
        self.assertEqual(incident.incident_id, expected_id)
        self.assertEqual(incident.lockable_account, "alice")
        self.assertFalse(incident.block_rule_eligible)
        replay, = all_incidents([], [replace(event, ingest_mode="replay")])
        self.assertIsNone(replay.lockable_account)

        failures = [
            replace(_make_login_failure(i, f"2026-11-23T23:59:{i:02}Z"), ingest_mode="live")
            for i in range(5)
        ]
        failures[-1] = replace(failures[-1], request_id=request_id)
        observation, = DashboardStore(all_incidents([], failures[:3])).list_incidents()
        store = DashboardStore(all_incidents([], [*failures, event]))
        listed = store.list_incidents()
        self.assertEqual(len(listed), 2)
        combined, = [case for case in listed if case.has_account_lock_rule]
        self.assertEqual(combined.incident_id, expected_id)
        self.assertEqual(combined.lockable_account, "alice")
        self.assertEqual({alert.failure_count for alert in combined.alerts}, {3, 5})
        self.assertIsNotNone(store.get_incident(observation.incident_id))
        ip_case, = [case for case in listed if case.block_rule_eligible]
        self.assertNotEqual(ip_case.incident_id, combined.incident_id)

    def setUp(self) -> None:
        self.events = [
            replace(_make_login_failure(i, ts, username=name), ingest_mode="live")
            for i, (name, ts) in enumerate([
                ("alice", "2026-11-17T23:59:00Z"),
                ("bob", "2026-11-18T00:00:00Z"),
                ("charlie", "2026-11-18T00:04:00Z"),
            ])
        ]

    def test_needs_three_distinct_names_from_one_trusted_ip_and_valid_erp_failures(self) -> None:
        first, second, third = self.events
        for ineligible in (
            replace(third, username="alice"),
            replace(third, client_ip="172.28.10.12"),
            replace(third, client_ip_trusted=False),
            replace(third, status_code=400),
            replace(third, source="caddy"),
            replace(third, event_ts_utc="2026-11-18T00:04:01Z"),
        ):
            with self.subTest(event=ineligible):
                self.assertEqual(detect_multi_account_failures([first, second, ineligible]), [])

        alerts = detect_multi_account_failures([third, first, second, third])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, MULTI_ACCOUNT_RULE_ID)
        self.assertEqual(alerts[0].evidence_event_ids, tuple(ev.event_id for ev in self.events))
        self.assertEqual(alerts, detect_multi_account_failures(self.events))
        self.assertEqual(detect_login_failures(self.events), [])

    def test_persisted_live_incident_is_visible_but_cannot_request_block(self) -> None:
        self.assert_persisted_investigation(self.events, "3개 계정명 실패", "charlie")

    def test_success_after_three_or_four_failures_creates_one_review(self) -> None:
        failures = [
            replace(_make_login_failure(i, f"2026-11-17T02:00:0{i}Z"), ingest_mode="live")
            for i in range(8)
        ]
        success = replace(
            _make_login_failure(9, "2026-11-17T02:05:00Z"),
            event_type="login_success", status_code=200, outcome="success", ingest_mode="live",
        )
        self.assertEqual(build_incidents([], failures[:2] + [success]), [])
        self.assertEqual(build_incidents([], failures[:4]), [])

        for count in (3, 4):
            with self.subTest(count=count):
                events = failures[:count] + [success]
                incident, = build_incidents([], list(reversed(events)) + [success])
                alert, = incident.alerts
                self.assertEqual(alert.rule_id, LOGIN_SUCCESS_REVIEW_RULE_ID)
                self.assertEqual(alert.failure_count, count)
                self.assertEqual(alert.evidence_event_ids, tuple(event.event_id for event in events))
                self.assert_persisted_investigation(events, f"{count}회 실패 뒤 성공", success.raw_id)

        # 8회 실패에서 첫 5회로 이미 경보가 난 경우에도 남은 3회로 주의 사건을 또 만들지 않는다.
        for count in (5, 8):
            with self.subTest(count=count):
                incident, = build_incidents([], failures[:count] + [success])
                self.assertEqual(incident.alerts[0].rule_id, LOGIN_FAILURE_RULE_ID)

    def test_success_review_respects_account_ip_time_and_ingest_mode(self) -> None:
        failures = [_make_login_failure(i, f"2026-11-17T02:00:0{i}Z") for i in range(3)]
        success = replace(
            _make_login_failure(9, "2026-11-17T02:00:10Z"),
            event_type="login_success", status_code=200, outcome="success",
        )
        for mismatched_success in (
            replace(success, username="bob"),
            replace(success, client_ip_trusted=False),
            replace(success, ingest_mode="replay"),
            replace(success, event_ts_utc="2026-11-17T02:05:01Z"),
            replace(success, event_ts_utc="2026-11-17T02:00:02Z"),
        ):
            with self.subTest(success=mismatched_success):
                self.assertEqual(build_incidents([], failures + [mismatched_success]), [])

    def test_success_from_different_ip_tracks_both_sources_without_adding_a_block(self) -> None:
        failures = [
            replace(_make_login_failure(i, f"2026-11-17T02:00:0{i}Z"), ingest_mode="live")
            for i in range(5)
        ]
        success = replace(
            _make_login_failure(9, "2026-11-17T02:05:00Z", client_ip="192.0.2.2"),
            event_type="login_success", status_code=200, outcome="success", ingest_mode="live",
        )
        for count in (3, 4):
            with self.subTest(count=count):
                events = failures[:count] + [success]
                incident, = build_incidents([], list(reversed(events)) + [success])
                alert, = incident.alerts
                self.assertEqual(alert.rule_id, LOGIN_SOURCE_CHANGE_RULE_ID)
                self.assertEqual(alert.failure_count, count)
                self.assertEqual(alert.evidence_event_ids, tuple(event.event_id for event in events))
                self.assertEqual(incident.target_ip, "")
                self.assert_persisted_investigation(events, f"{count}회 실패 뒤 다른 IP에서 성공", "192.0.2.2")

        incident, = build_incidents([], failures + [success])
        self.assertEqual(incident.alerts[0].rule_id, LOGIN_FAILURE_RULE_ID)

    def test_different_ip_review_keeps_unrelated_events_out(self) -> None:
        failures = [_make_login_failure(i, f"2026-11-17T02:00:0{i}Z") for i in range(3)]
        success = replace(
            _make_login_failure(9, "2026-11-17T02:00:10Z", client_ip="192.0.2.2"),
            event_type="login_success", status_code=200, outcome="success",
        )
        self.assertEqual(build_incidents([], failures[:2] + [success]), [])
        self.assertEqual(build_incidents([], failures), [])
        for unrelated in (
            replace(success, username="bob"),
            replace(success, client_ip_trusted=False),
            replace(success, ingest_mode="replay"),
            replace(success, event_ts_utc="2026-11-17T02:05:01Z"),
            replace(success, event_ts_utc="2026-11-17T02:00:02Z"),
        ):
            with self.subTest(success=unrelated):
                self.assertEqual(build_incidents([], failures + [unrelated]), [])

        same_ip = replace(success, client_ip=failures[0].client_ip)
        incident, = build_incidents([], failures + [same_ip])
        self.assertEqual(incident.alerts[0].rule_id, LOGIN_SUCCESS_REVIEW_RULE_ID)

    def test_failures_already_in_a_five_failure_alert_are_not_reused_for_review(self) -> None:
        # 5회 경보가 난 뒤 첫 실패가 5분을 넘기면 남은 실패가 4회로 보인다. 그래도 주의 사건을 더 만들지 않는다.
        times = ("02:00:00", "02:01:40", "02:03:20", "02:04:10", "02:04:50")
        failures = [_make_login_failure(i, f"2026-11-17T{t}Z") for i, t in enumerate(times)]
        for success_ip in ("192.0.2.2", failures[0].client_ip):
            with self.subTest(success_ip=success_ip):
                success = replace(
                    _make_login_failure(9, "2026-11-17T02:05:20Z", client_ip=success_ip),
                    event_type="login_success", status_code=200, outcome="success",
                )
                incident, = build_incidents([], failures + [success])
                self.assertEqual([alert.rule_id for alert in incident.alerts], [LOGIN_FAILURE_RULE_ID])

    def test_multiple_sources_need_the_same_account_and_distinct_trusted_ips(self) -> None:
        first, second, third = [
            replace(event, username="alice", client_ip=f"192.0.2.{i}")
            for i, event in enumerate(self.events, start=1)
        ]
        for ineligible in (
            replace(third, client_ip=first.client_ip),
            replace(third, username="bob"),
            replace(third, client_ip_trusted=False),
            replace(third, status_code=400),
            replace(third, event_ts_utc="2026-11-18T00:04:01Z"),
        ):
            with self.subTest(event=ineligible):
                self.assertEqual(detect_multi_source_failures([first, second, ineligible]), [])

        alerts = detect_multi_source_failures([third, first, second, third])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, MULTI_SOURCE_RULE_ID)
        self.assertEqual(alerts[0].username, "alice")
        self.assertEqual(alerts[0].client_ip, "")
        self.assertEqual(alerts[0].evidence_event_ids, (first.event_id, second.event_id, third.event_id))
        self.assertEqual(alerts, detect_multi_source_failures([first, second, third]))
        self.assert_persisted_investigation([first, second, third], "3개 출발지 실패", "192.0.2.3")

    def test_detail_evidence_table_headers_match_row_cells(self) -> None:
        # 근거 행에 '결과' 칸이 있으므로 머리글도 같은 칸 수여야 한다. 다르면 칸이 한 칸씩 밀려 보인다.
        failures = [_make_login_failure(i, f"2026-11-17T02:00:0{i}Z") for i in range(5)]
        success = replace(
            _make_login_failure(9, "2026-11-17T02:00:09Z", client_ip="192.0.2.2"),
            event_type="login_success", status_code=200, outcome="success",
        )
        for events in (failures, failures[:3] + [success]):
            incident, = build_incidents([], events)
            page = render_incident_detail(incident).decode()
            table = page.split("<h2>근거 이벤트</h2>", 1)[1].split("</table>", 1)[0]
            head, body = table.split("</thead>", 1)
            first_row = body.split("</tr>", 1)[0]
            with self.subTest(rule=incident.alerts[0].rule_id):
                self.assertIn("<th>결과</th>", head)
                self.assertEqual(head.count("<th>"), first_row.count("<td"))

    def assert_persisted_investigation(
        self, events: list[NormalizedEvent], summary: str, evidence_text: str,
    ) -> None:
        storage = SQLiteSocStorage()
        self.addCleanup(storage.close)
        raws = [
            RawLogRecord(ev.raw_id, "erp", "erp.jsonl", i, "{}", "live")
            for i, ev in enumerate(events)
        ]
        storage.save_batch_and_advance_offset("erp", "erp.jsonl", list(zip(raws, events)), len(events))
        repo = SocRepository(storage)
        for _ in range(2):
            repo.sync_incidents(build_incidents(*repo.fetch_raw_and_events()))

        incident, = [inc for inc in repo.load_incidents() if inc.alerts[0].rule_id != LOGIN_FAILURE_REVIEW_RULE_ID]
        self.assertTrue(incident.live_and_trusted_eligible)
        self.assertFalse(incident.block_rule_eligible)
        self.assertEqual(set(incident.raw_logs_by_id), {ev.raw_id for ev in events})
        page = render_incident_detail(incident, current_user="operator", auth_enabled=True).decode()
        self.assertIn(summary, page)
        self.assertIn(evidence_text, page)
        disabled_approve = r'<button type="submit"[^>]*disabled[^>]*>IP 차단 승인'

        overview = render_incident_list(
            DashboardStore([incident]), current_user="operator", auth_enabled=True,
        ).decode()
        self.assertIn("우선 확인할 사건", overview)
        self.assertIn(f"href='/incidents/{incident.incident_id}'", overview)
        self.assertIn("사건 타임라인", page)
        self.assertNotIn("사건 타임라인", overview)
        if incident.has_account_lock_rule:
            self.assertEqual(incident.lockable_account, "alice")
            self.assertIn("ERP 계정 잠금", page)
            self.assertIn("계정 잠금", overview)
            self.assertNotIn("IP 차단 승인", page)
        else:
            self.assertIn("조사용 사건입니다", page)
            self.assertIn("탐지 검토", overview)
            self.assertRegex(page, disabled_approve)
            self.assertNotIn("IP 차단 승인", overview)
        if incident.alerts[0].rule_id == LOGIN_SUCCESS_REVIEW_RULE_ID:
            self.assertIn("주의 · 반복 실패 후 로그인 성공", page)
            self.assertIn("로그인 성공", page)
        elif incident.alerts[0].rule_id == LOGIN_SOURCE_CHANGE_RULE_ID:
            self.assertIn("주의 · 반복 실패 후 다른 출발지에서 로그인 성공", page)
            self.assertIn("172.28.10.11", page)
            self.assertIn("로그인 성공", page)
        self.assertNotIn("T1110.001", overview)
        self.assertNotIn("10분 즉시 차단 승인", overview)

        action_client = Mock()
        with self.assertRaisesRegex(ActionPolicyError, "조사용"):
            request_human_approval(incident, approved_by="operator", action_client=action_client)
        action_client.block.assert_not_called()


if __name__ == "__main__":
    unittest.main()
