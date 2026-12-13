import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from database.store import Store
from reports.generator import completion_report, report_html
from psaiac98.service import HubService
from security.auth import AdminAccountManager
from streamlit.testing.v1 import AppTest
from telemetry.adapters import LogHubAdapter, SyslogAdapter, WazuhAdapter, WindowsEventLogAdapter
from telemetry.injector import TelemetryInjector
from telemetry.synthetic import attack_scenarios, generate_raw_scenario


def test_local_syslog_listener_routes_event_through_service(tmp_path):
    store = Store(str(tmp_path / "syslog.db"))
    service = HubService(store)
    adapter = SyslogAdapter(service=service)
    port_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    port_probe.bind(("127.0.0.1", 0))
    port = port_probe.getsockname()[1]
    port_probe.close()
    ready = threading.Event()
    received = []
    listener = threading.Thread(
        target=lambda: received.extend(
            adapter.listen("127.0.0.1", port, max_messages=3, ready=ready, test_mode=True)
        ),
        daemon=True,
    )
    listener.start()
    assert ready.wait(3)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for sequence in range(3):
            sender.sendto(
                f"<34>Sep 27 11:14:1{sequence} localhost sshd[1234]: Failed password for invalid user soc-test".encode(),
                ("127.0.0.1", port),
            )
    listener.join(3)

    assert not listener.is_alive()
    assert len(received) == 3
    assert received[0]["event"]["source_type"] == "Syslog"
    assert received[0]["event"]["source_name"] == "authentication"
    assert received[0]["event"]["user_id"] == "soc-test"
    assert received[0]["event"]["validation_status"] == "valid"
    assert store.count("normalized_events") == 3
    assert store.count("correlated_groups") > 0
    assert any(incident["rule_id"] == "RULE-001" for incident in store.list("incidents"))
    persisted_ids = {event["event_id"] for event in store.list("normalized_events")}
    assert persisted_ids == {item["event"]["event_id"] for item in received}


def test_wazuh_json_uses_existing_ingestion_service(tmp_path):
    store = Store(str(tmp_path / "wazuh.db"))
    service = HubService(store)
    adapter = WazuhAdapter(service=service)
    payload = {
        "timestamp": "2026-09-27T12:00:00Z",
        "id": "wazuh-test-001",
        "rule": {"id": "100100", "level": 7, "description": "User login failed"},
        "agent": {"id": "001", "name": "local-test-agent"},
        "data": {"src_ip": "10.0.0.7", "srcuser": "alice"},
    }

    result = adapter.ingest_event(payload, test_mode=True)

    assert result["event"]["source_type"] == "Wazuh"
    assert result["event"]["source_name"] == "authentication"
    assert result["event"]["validation_status"] == "valid"
    assert store.count("normalized_events") == 1
    assert json.loads(json.dumps(result["event"]))["event_id"] == "wazuh-test-001"
    duplicate = adapter.ingest_event(payload, test_mode=True)
    assert duplicate["duplicate"]
    assert store.count("normalized_events") == 1


def test_raw_scenarios_normalize_and_reach_expected_decisions(tmp_path):
    expected = {
        "brute_force": ("INCIDENT", {"RULE-BRUTE-01"}),
        "sqli": ("INCIDENT", {"RULE-WEB-01"}),
        "port_scan_process": ("INCIDENT", {"RULE-PORT-02"}),
        "novel_behavior": ("RULE_GAP", set()),
        "benign_typo": ("NOT_ESCALATED", set()),
    }

    for scenario_key, (verdict, matched_rules) in expected.items():
        store = Store(str(tmp_path / f"{scenario_key}.db"))
        service = HubService(store)
        run_id = f"RUN-{scenario_key.upper()}"
        raw_records = generate_raw_scenario(scenario_key, run_id)

        result = service.ingest_raw_batch(raw_records, scenario_run_id=run_id)
        run = service.get_scenario_run(run_id)
        processing = result["processing_result"]

        assert processing["verdict"] == verdict
        assert matched_rules.issubset(set(processing["matched_rule_ids"]))
        assert len(run["raw_events"]) == len(raw_records)
        assert len(run["normalized_events"]) == len(raw_records)
        raw_by_id = {event["event_id"]: event for event in run["raw_events"]}
        normalized_by_id = {
            event["event_id"]: event for event in run["normalized_events"]
        }
        assert raw_by_id.keys() == normalized_by_id.keys()
        assert all(
            raw_by_id[event_id]["integrity"]["sha256"]
            == normalized_by_id[event_id]["integrity"]["sha256"]
            for event_id in raw_by_id
        )
        assert len(run["rule_gaps"]) == (1 if verdict == "RULE_GAP" else 0)
        store.close()


def test_benign_scenario_does_not_inherit_brute_force_identity(tmp_path):
    store = Store(str(tmp_path / "scenario-identities.db"))
    service = HubService(store)
    brute_force = generate_raw_scenario("brute_force", "RUN-BRUTE-IDENTITY")
    benign = generate_raw_scenario("benign_typo", "RUN-BENIGN-IDENTITY")

    assert {record["user_id"] for record in brute_force}.isdisjoint(
        record["user_id"] for record in benign
    )
    assert {record["source_ip"] for record in brute_force}.isdisjoint(
        record["source_ip"] for record in benign
    )
    service.ingest_raw_batch(brute_force, scenario_run_id="RUN-BRUTE-IDENTITY")
    benign_result = service.ingest_raw_batch(
        benign,
        scenario_run_id="RUN-BENIGN-IDENTITY",
    )

    assert benign_result["processing_result"]["verdict"] == "NOT_ESCALATED"
    assert benign_result["processing_result"]["matched_rule_ids"] == []
    assert not benign_result["incidents"]
    assert not benign_result["rule_gaps"]
    store.close()


def test_windows_adapter_normalizes_without_claiming_live_access():
    adapter = WindowsEventLogAdapter()
    event = adapter.normalize({
        "event_id": "windows-test-1",
        "timestamp": "2026-09-27T12:00:00Z",
        "event_type": "windows_4625",
        "hostname": "local-test-host",
    })

    assert event.source_type == "Wazuh"
    assert event.validation_status == "valid"
    assert adapter.status() in {"CONNECTED", "UNAVAILABLE", "DISCONNECTED"}


def _ingest_suspicious_pair(service, prefix="gap", event_type="unusual_api"):
    base = datetime.now(timezone.utc).replace(microsecond=0)
    results = []
    for index in range(2):
        results.append(service.ingest({
            "event_id": f"{prefix}-{index}",
            "timestamp": (base + timedelta(seconds=index)).isoformat(),
            "event_type": event_type,
            "user_id": f"user-{prefix}",
            "device_id": "local-test-host",
            "target_resource": "billing-api",
            "severity": "high",
            "result": "observed",
            "raw_payload": {"case": prefix, "sequence": index},
        }, "syslog", "Syslog"))
    return [result["event"]["event_id"] for result in results]


def test_admin_authentication_and_source_status_are_truthful(tmp_path, monkeypatch):
    store = Store(str(tmp_path / "admin.db"))
    manager = AdminAccountManager(store)
    manager.create_admin(
        name="Local Admin",
        username="local-admin",
        email="admin@example.test",
        password="StrongPass!2026",
        organization="Local Lab",
    )

    assert manager.verify_login("local-admin", "StrongPass!2026")
    assert not manager.verify_login("local-admin", "IncorrectPass!2026")
    monkeypatch.delenv("WAZUH_API_HOST", raising=False)
    monkeypatch.delenv("WAZUH_API_KEY", raising=False)
    monkeypatch.delenv("PSAIAC_SYSLOG_ENABLED", raising=False)
    monkeypatch.delenv("WAZUH_ALERTS_PATH", raising=False)
    monkeypatch.delenv("PSAIAC_SYSLOG_DATASET_PATH", raising=False)
    monkeypatch.delenv("SURICATA_EVE_PATH", raising=False)
    assert WazuhAdapter().status() == "AVAILABLE"
    assert SyslogAdapter().status() == "AVAILABLE"
    assert WindowsEventLogAdapter().status() in {"CONNECTED", "UNAVAILABLE", "DISCONNECTED"}


def test_known_incident_deduplicates_and_prevents_rule_gap(tmp_path):
    store = Store(str(tmp_path / "known.db"))
    service = HubService(store)
    base = datetime.now(timezone.utc).replace(microsecond=0)
    event_ids = []
    for index in range(3):
        result = service.ingest({
            "event_id": f"known-{index}",
            "timestamp": (base + timedelta(seconds=index)).isoformat(),
            "event_type": "login",
            "user_id": "alice",
            "source_ip": "10.0.0.20",
            "result": "failed",
            "severity": "high",
        }, "wazuh", "Wazuh")
        event_ids.append(result["event"]["event_id"])

    assert any(item["rule_id"] == "RULE-001" for item in result["incidents"])
    assert store.count("incidents") == 1
    assert result["event"]["integrity"]["status"] == "HASHED"
    duplicate = service.ingest({
        "event_id": "known-2",
        "timestamp": (base + timedelta(seconds=2)).isoformat(),
        "event_type": "login",
        "user_id": "alice",
        "source_ip": "10.0.0.20",
        "result": "failed",
        "severity": "high",
    }, "wazuh", "Wazuh")
    assert duplicate["duplicate"]
    assert store.count("normalized_events") == 3
    assert store.count("incidents") == 1
    try:
        service.create_rule_gap(event_ids)
        assert False, "known-rule activity must not produce a Rule Gap"
    except ValueError as error:
        assert "cover" in str(error)


def test_active_deterministic_rule_suppresses_overlapping_statistical_incident(tmp_path):
    store = Store(str(tmp_path / "active-rule-anomaly-overlap.db"))
    service = HubService(store)
    events = attack_scenarios()["Novel post-login file-access velocity"]
    proposal_id = "PROP-NOVEL-RECURRENCE"
    store.add("rules", {
        "proposal_id": proposal_id,
        "rule_id": proposal_id,
        "status": "ACTIVE",
        "name": "Evolved novel recurrence",
        "derived_conditions": ["LOGIN_SUCCESS", "MASS_FILE_READ"],
        "match_constraints": {
            "user_id": "novel-analyst",
            "source_ip": "203.0.113.121",
        },
        "threshold": 2,
        "activated_at": (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat(),
        "explanation": "Approved deterministic recurrence rule.",
    })

    result = service.ingest_batch(events)
    processing = result["processing_result"]

    assert processing["matched_rule_ids"] == [proposal_id]
    assert processing["verdict"] == "INCIDENT"
    assert processing["rule_gap_id"] is None
    assert [item["rule_id"] for item in result["incidents"]] == [proposal_id]
    assert not result["anomalies"]
    assert store.count("rule_gaps") == 0
    assert store.count("incidents") == 1
    store.close()


def test_dashboard_cleanup_preserves_persisted_incident_with_reused_number(tmp_path):
    store = Store(str(tmp_path / "incident-number-cleanup.db"))
    store.add("incidents", {
        "incident_number": "INC-105",
        "rule_id": "RULE-BRUTE-01",
        "risk_score": 85,
        "event_ids": ["persisted-attack-event"],
    })

    store.purge_demo_artifacts()

    assert store.find("incidents", {"incident_number": "INC-105"}) is not None
    store.close()


def test_existing_rule_gap_is_reused_after_detection_rule_becomes_active(tmp_path):
    store = Store(str(tmp_path / "existing-gap.db"))
    service = HubService(store)
    event_ids = _ingest_suspicious_pair(service, prefix="existing-gap")
    gap = service.create_rule_gap(event_ids)
    store.add("rules", {
        "rule_id": "ACTIVE-TEST-RULE",
        "status": "ACTIVE",
        "derived_conditions": ["unusual_api"],
        "threshold": 2,
        "match_constraints": {},
    })

    reused = service.create_rule_gap(event_ids, {"host": "review-host"})

    assert reused["gap_id"] == gap["gap_id"]
    assert reused["evidence_status"] == "COMPLETE"
    assert store.count("rule_gaps") == 1


def test_missing_rule_gap_evidence_and_decisions_are_rejected(tmp_path):
    store = Store(str(tmp_path / "missing-gap.db"))
    service = HubService(store)

    with pytest.raises(ValueError, match="Rule Gap not found"):
        service.attach_gap_evidence(
            "GAP-RESTORED-EVIDENCE",
            {"host": "workstation-restore-01"},
            "analyst",
        )
    with pytest.raises(ValueError, match="Rule Gap not found"):
        service.decide_gap(
            "GAP-RESTORED-DECISION",
            "MALICIOUS",
            "analyst",
        )
    assert store.find("rule_gaps", {"gap_id": "GAP-RESTORED-EVIDENCE"}) is None
    assert store.find("rule_gaps", {"gap_id": "GAP-RESTORED-DECISION"}) is None

    direct = store.save_gap_decision(
        {
            "gap_id": "GAP-STORE-UPSERT",
            "event_ids": [],
            "admin_status": "BENIGN",
        },
        "BENIGN",
        "analyst",
    )
    assert direct["admin_status"] == "BENIGN"
    assert store.find("rule_gaps", {"gap_id": "GAP-STORE-UPSERT"}) is not None
    store.close()


def test_correlated_benign_activity_does_not_create_rule_gap(tmp_path):
    service = HubService(Store(str(tmp_path / "benign.db")))
    base = datetime.now(timezone.utc).replace(microsecond=0)
    event_ids = []
    for index in range(2):
        result = service.ingest({
            "event_id": f"benign-{index}",
            "timestamp": (base + timedelta(seconds=index)).isoformat(),
            "event_type": "heartbeat",
            "user_id": "routine-user",
            "severity": "low",
            "result": "success",
        }, "syslog", "Syslog")
        event_ids.append(result["event"]["event_id"])

    try:
        service.create_rule_gap(event_ids)
        assert False, "benign correlated activity must not create a Rule Gap"
    except ValueError as error:
        assert "requires related, correlated telemetry events" in str(error)


def test_strict_three_sigma_anomaly_creates_gap_without_incident(tmp_path):
    store = Store(str(tmp_path / "statistical-gap.db"))
    service = HubService(store)

    result = service.ingest_batch(
        attack_scenarios()["Novel post-login file-access velocity"]
    )

    processing = result["processing_result"]
    assert processing["anomaly_status"] == "EXCEEDED_3_SIGMA"
    assert processing["observed_rate"] > processing["statistical_threshold"]
    assert processing["matched_rule_ids"] == []
    assert result["incidents"] == []
    assert len(result["rule_gaps"]) == 1
    gap = result["rule_gaps"][0]
    assert gap["R"] == processing["observed_rate"]
    assert gap["mu"] == processing["baseline_mean"]
    assert gap["sigma"] == processing["baseline_sigma"]
    assert gap["threshold"] == processing["statistical_threshold"]
    assert store.count("incidents") == 0
    assert store.count("rule_gaps") == 1
    store.close()


def test_velocity_below_three_sigma_does_not_create_gap(tmp_path):
    store = Store(str(tmp_path / "below-threshold.db"))
    service = HubService(store)
    events = attack_scenarios()["Novel post-login file-access velocity"]
    events[-1].raw_payload["files_accessed"] = 1

    result = service.ingest_batch(events)

    assert result["rule_gaps"] == []
    assert result["incidents"] == []
    assert result["processing_result"]["verdict"] == "NOT_ESCALATED"
    assert store.count("incidents") == 0
    assert store.count("rule_gaps") == 0
    store.close()


def test_batch_processing_failure_rolls_back_events_and_memory(tmp_path, monkeypatch):
    store = Store(str(tmp_path / "batch-rollback.db"))
    service = HubService(store)

    def fail_evaluation(event, event_data):
        raise RuntimeError("simulated evaluation failure")

    monkeypatch.setattr(service, "_evaluate_event", fail_evaluation)
    with pytest.raises(RuntimeError, match="simulated evaluation failure"):
        service.ingest_batch(
            attack_scenarios()["Novel post-login file-access velocity"]
        )

    assert service.events == []
    assert store.count("normalized_events") == 0
    assert store.count("incidents") == 0
    assert store.count("rule_gaps") == 0
    store.close()


def test_governance_replay_activation_detection_rollback_and_reports(tmp_path):
    store = Store(str(tmp_path / "governance.db"))
    service = HubService(store)
    event_ids = _ingest_suspicious_pair(service)
    gap = service.create_rule_gap(event_ids)
    assert gap["evidence_status"] == "INCOMPLETE"
    service.decide_gap(gap["gap_id"], "MALICIOUS", "local-admin")
    blocked_candidate = service.create_candidate(gap["gap_id"])
    assert blocked_candidate["status"] == "BLOCKED"
    assert store.count("rule_proposals") == 0

    gap = service.attach_gap_evidence(gap["gap_id"], {"firewall": "FW-CASE-42"}, "local-admin")
    assert gap["evidence_status"] == "COMPLETE"
    candidate = service.create_candidate(gap["gap_id"])
    assert candidate["status"] == "PENDING"
    try:
        service.activate_candidate(candidate["proposal_id"], "local-admin")
        assert False, "pending candidate must not activate"
    except ValueError:
        pass

    incidents_before_replay = store.count("incidents")
    replay_result = service.replay_candidate(candidate["proposal_id"])
    assert replay_result["result_type"] == "HISTORICAL_REPLAY"
    assert replay_result["records_checked"] == 2
    assert store.count("incidents") == incidents_before_replay
    candidate = service.review_candidate(candidate["proposal_id"], "APPROVED", "local-admin")
    assert candidate["status"] == "APPROVED"
    active = service.activate_candidate(candidate["proposal_id"], "local-admin")
    assert active["status"] == "ACTIVE"
    assert active["version"] == 1
    assert active["approved_by"] == "local-admin"
    assert active["activated_at"]

    base = datetime.fromisoformat(active["activated_at"]) + timedelta(seconds=1)
    matching_results = []
    for index in range(2):
        matching_results.append(service.ingest({
            "event_id": f"active-match-{index}",
            "timestamp": (base + timedelta(seconds=index)).isoformat(),
            "event_type": "unusual_api",
            "user_id": "user-gap",
            "device_id": "local-test-host",
            "target_resource": "billing-api",
            "severity": "medium",
            "result": "observed",
        }, "syslog", "Syslog"))
    active_incidents = [
        incident
        for result in matching_results
        for incident in result["incidents"]
        if incident.get("proposal_id") == candidate["proposal_id"]
    ]
    assert active_incidents
    assert active_incidents[-1]["rule_version"] == 1
    assert store.count("incidents") == 1

    inactive = service.deactivate_candidate(candidate["proposal_id"], "local-admin")
    assert inactive["status"] == "ROLLED_BACK"
    previous_incident_count = store.count("incidents")
    for index in range(2):
        result = service.ingest({
            "event_id": f"inactive-match-{index}",
            "timestamp": (base + timedelta(seconds=10 + index)).isoformat(),
            "event_type": "unusual_api",
            "user_id": "user-gap",
            "device_id": "local-test-host",
            "target_resource": "billing-api",
            "severity": "medium",
            "result": "observed",
        }, "syslog", "Syslog")
        assert not any(item.get("proposal_id") == candidate["proposal_id"] for item in result["incidents"])
    assert store.count("incidents") == previous_incident_count
    assert store.find("rules", {"proposal_id": candidate["proposal_id"]})["status"] == "ROLLED_BACK"

    audit_actions = {item["action"] for item in store.list("audit_log", 100)}
    assert {"rule_gap_decision", "rule_gap_evidence_attached", "historical_replay", "candidate_approved", "rule_activation", "rule_deactivation"}.issubset(audit_actions)
    report = completion_report(store)
    assert report["events"] == store.count("normalized_events")
    assert report["incidents"] == 1
    assert report["gaps"] == 1
    assert report["rules"] == 1
    assert report["replays"] == 1


def test_candidate_rejection_is_persisted_and_audited(tmp_path):
    store = Store(str(tmp_path / "rejection.db"))
    service = HubService(store)
    event_ids = _ingest_suspicious_pair(service, prefix="reject", event_type="unusual_admin_api")
    gap = service.create_rule_gap(event_ids, {"host": "host-evidence-9"})
    service.decide_gap(gap["gap_id"], "MALICIOUS", "local-admin")
    candidate = service.create_candidate(gap["gap_id"])
    service.replay_candidate(candidate["proposal_id"])
    rejected = service.review_candidate(candidate["proposal_id"], "REJECTED", "local-admin")

    assert rejected["status"] == "REJECTED"
    assert store.find("rule_proposals", {"proposal_id": candidate["proposal_id"]})["status"] == "REJECTED"
    assert any(item["action"] == "candidate_rejected" for item in store.list("audit_log", 100))
    assert not store.find("rules", {"proposal_id": candidate["proposal_id"]})


def test_dashboard_summary_snapshot_counts_database_totals_and_limits_rows(tmp_path):
    from dashboard.app import dashboard_summary_snapshot

    store = Store(str(tmp_path / "dashboard_summary.db"))
    for index in range(3):
        store.add("normalized_events", {
            "event_id": f"evt-{index}",
            "source_type": "Syslog",
            "event_type": "auth_failure",
            "validation_status": "valid",
        })
    store.add("incidents", {
        "incident_number": "INC-101",
        "status": "OPEN",
        "classification_tag": "[Rule-Based Signature Match]",
        "event_ids": ["evt-0"],
    })
    store.add("correlated_groups", {"correlation_id": "CORR-1", "event_ids": ["evt-0", "evt-1"]})
    store.add("rule_gaps", {"gap_id": "GAP-1", "event_ids": ["evt-1"], "status": "OPEN"})
    snapshot = dashboard_summary_snapshot(str(store.path), limit=2)

    assert snapshot["event_count"] == 3
    assert len(snapshot["events"]) == 2
    assert len(snapshot["incidents"]) == 1
    assert snapshot["open_incidents"] == 1
    assert snapshot["rule_match_count"] == 1


def test_store_dashboard_aggregates_and_sql_pagination_match_persisted_records(tmp_path):
    store = Store(str(tmp_path / "dashboard_aggregates.db"))
    for index in range(55):
        store.add("normalized_events", {
            "event_id": f"page-event-{index:03d}",
            "timestamp": f"2026-11-{1 + index // 30:02d}T12:00:00+00:00",
            "source_type": "Syslog",
            "event_type": "ssh_login_failed" if index == 0 else "normal_access",
            "result": "failed" if index == 0 else "observed",
            "severity": "low" if index != 1 else "high",
            "source_ip": None,
            "target_resource": None,
            "raw_payload": {"large": "detail"},
        })
    store.add("incidents", {
        "incident_number": "INC-DASH",
        "status": "OPEN",
        "classification_tag": "[Rule-Based Signature Match]",
        "event_ids": ["page-event-000"],
    })
    store.add("incidents", {
        "incident_number": "INC-DASH-ANOMALY",
        "status": "RESOLVED",
        "classification_tag": "[Behavioral Statistical Anomaly]",
        "event_ids": ["page-event-001"],
    })

    summary = store.dashboard_summary()
    first_page = store.list_page("normalized_events", 25, 0)
    second_page = store.list_page("normalized_events", 25, 25)
    filtered_page = store.list_page(
        "normalized_events",
        25,
        0,
        {"severity": ["high"]},
    )
    event_summaries = store.event_summaries_by_ids(["page-event-000"])

    assert summary["event_count"] == 55
    assert summary["incident_count"] == 2
    assert summary["open_incidents"] == 1
    assert summary["rule_match_count"] == 1
    assert summary["source_counts"] == {"Syslog": 55}
    categories = {
        item["Category"]: item["Events"]
        for item in summary["source_breakdown"]
    }
    assert categories == {
        "Confirmed Incident-associated": 2,
        "Normal": 53,
    }
    assert len(summary["recent_trend"]) == 2
    assert len(first_page) == 25
    assert len(second_page) == 25
    assert not {row["event_id"] for row in first_page}.intersection(
        row["event_id"] for row in second_page
    )
    assert store.count_filtered("normalized_events", {"severity": ["high"]}) == 1
    assert len(filtered_page) == 1
    assert event_summaries[0]["event_id"] == "page-event-000"
    assert "raw_payload" not in event_summaries[0]
    store.close()


def test_dashboard_aggregates_and_pages_handle_empty_tables(tmp_path):
    store = Store(str(tmp_path / "empty_dashboard.db"))

    summary = store.dashboard_summary()

    assert summary["event_count"] == 0
    assert summary["incident_count"] == 0
    assert summary["gap_count"] == 0
    assert summary["source_breakdown"] == []
    assert summary["recent_trend"] == []
    assert store.list_page("rule_gaps", 25) == []
    assert store.count_filtered("incidents", {"severity": []}) == 0
    store.close()


def test_deactivate_candidate_handles_active_rule_record_keyed_by_rule_id(tmp_path):
    store = Store(str(tmp_path / "rule_lookup.db"))
    service = HubService(store)
    active_rule = {
        "proposal_id": "PROP-LOOKUP",
        "rule_id": "PROP-LOOKUP",
        "status": "ACTIVE",
        "version": 1,
        "approved_by": "local-admin",
        "activated_at": datetime.now(timezone.utc).isoformat(),
    }
    store.add("rules", active_rule)
    store.add("rule_proposals", {"proposal_id": "PROP-LOOKUP", "status": "ACTIVE", "rule_id": "PROP-LOOKUP"})

    inactive = service.deactivate_candidate("PROP-LOOKUP", "local-admin")

    assert inactive["status"] == "ROLLED_BACK"
    assert store.find("rules", {"proposal_id": "PROP-LOOKUP"})["status"] == "ROLLED_BACK"
    assert store.find("rule_proposals", {"proposal_id": "PROP-LOOKUP"})["status"] == "ROLLED_BACK"


def test_reports_use_stored_counts_and_escape_telemetry_values(tmp_path):
    store = Store(str(tmp_path / "reports.db"))
    store.add("normalized_events", {"event_id": "report-event", "source_type": "syslog"})
    store.add("incidents", {"rule_id": "RULE-001"})
    store.add("rule_gaps", {"gap_id": "GAP-REPORT"})
    store.add("rules", {"proposal_id": "PROP-REPORT", "status": "ACTIVE"})
    store.add("replay_results", {"result_type": "HISTORICAL_REPLAY"})
    store.add("audit_log", {"action": "administrator_login"})

    report = completion_report(store)
    html = report_html("Telemetry", [{"event_type": "<script>alert(1)</script>"}])

    assert report == {"events": 1, "incidents": 1, "gaps": 1, "rules": 1, "replays": 1, "audit_records": 1}
    assert "&lt;script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def _sign_in_dashboard(app, email="admin@example.test"):
    app.text_input(key="signup_name").set_value("Local Admin")
    app.text_input(key="signup_email").set_value(email)
    app.text_input(key="signup_organization").set_value("Local Lab")
    app.text_input(key="signup_department").set_value("Security")
    app.text_input(key="signup_password").set_value("StrongPass!2026")
    app.text_input(key="signup_confirm").set_value("StrongPass!2026")
    app.button(key="signup_submit").click().run()
    assert not app.exception
    app.text_input(key="signin_email").set_value(email)
    app.text_input(key="signin_password").set_value("StrongPass!2026")
    app.button(key="signin_submit").click().run()
    assert not app.exception


def test_dashboard_requires_administrator_sign_in(tmp_path, monkeypatch):
    database = tmp_path / "dashboard-auth.db"
    monkeypatch.setenv("PSAIAC_DB", str(database))
    app_file = Path(__file__).parents[1] / "dashboard" / "app.py"
    app = AppTest.from_file(str(app_file), default_timeout=15).run()
    assert not app.exception
    store = Store(str(database))
    assert store.count("normalized_events") == 0
    assert store.count("correlated_groups") == 0
    assert store.count("incidents") == 0
    assert store.count("rule_gaps") == 0
    store.close()
    assert not app.radio
    assert app.button(key="signup_submit")
    _sign_in_dashboard(app)
    assert len(app.radio) == 1
    assert app.button(key="admin_logout")
    expected_workspaces = [
        "1. Telemetry & Normalization",
        "2. Attack Simulation Lab",
        "3. Correlation & Risk Scoring",
        "4. Rule Library & Rule Gaps",
        "5. SOC Dashboard & DB Vault",
    ]
    assert list(app.radio[0].options) == expected_workspaces
    assert not any("SOC Operator ID Card" in item.value for item in app.markdown)
    source_modes = [item.value for item in app.metric if item.label == "Mode"]
    assert source_modes == ["SIMULATED"] * 3
    source_card_text = " ".join(item.value for item in app.caption)
    assert "Generated/received:" in source_card_text
    assert "Latest event:" in source_card_text
    for page_index in range(5):
        app.radio[0].set_value(app.radio[0].options[page_index]).run()
        assert not app.exception
        visible_text = " ".join(
            str(element.value)
            for collection in (
                app.markdown, app.caption, app.info, app.warning, app.error, app.success
            )
            for element in collection
            if hasattr(element, "value")
        )
        assert "TEST MODE" not in visible_text
        assert "NOT CONFIGURED" not in visible_text
        assert "LOCAL FIXTURE" not in visible_text.upper()
        assert "SQLite local fallback" not in visible_text

    app.radio[0].set_value(app.radio[0].options[4]).run()
    assert not app.exception
    assert any("Normalized Events Table" in item.label for item in app.tabs)
    app.radio[0].set_value(app.radio[0].options[2]).run()
    assert not app.exception
    assert len(app.tabs) >= 2
    app.radio[0].set_value(app.radio[0].options[0]).run()
    assert not app.exception
    assert any("Normalized events are persisted" in item.value for item in app.caption)
    app.button(key="admin_logout").click().run()
    assert not app.exception
    assert not app.radio
    audit_store = Store(str(database))
    assert any(row["action"] == "administrator_logout" for row in audit_store.list("audit_log", 100))
    audit_store.close()


def test_background_injector_persists_local_loghub_and_periodic_attack_data(tmp_path):
    database = tmp_path / "injector.db"
    dataset = tmp_path / "loghub.csv"
    observed_at = datetime.now(timezone.utc).isoformat()
    dataset.write_text(
        "event_id,timestamp,event_type,user,source_ip,device_id\n"
        f"loghub-1,{observed_at},LOGHUB_RECORD,local-user,192.0.2.9,host-a\n",
        encoding="utf-8",
    )
    store = Store(str(database))
    injector = TelemetryInjector(
        HubService(store),
        LogHubAdapter(dataset),
        poll_seconds=0.01,
        attack_interval_seconds=0.05,
        batch_size=1,
    )
    injector.start()
    deadline = time.monotonic() + 3
    while injector.status()["attack_sequences_injected"] < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    injector.stop()

    status = injector.status()
    persisted_events = store.list("normalized_events", 100)
    persisted_incidents = store.list("incidents", 100)
    assert status["state"] == "IDLE"
    assert status["attack_sequences_injected"] >= 1
    assert any(event["source_type"] == "Syslog" for event in persisted_events)
    assert any(item["rule_id"] == "RULE-BRUTE-01" for item in persisted_incidents)
    store.close()


def test_dashboard_generates_a_persisted_raw_telemetry_batch(tmp_path, monkeypatch):
    database = tmp_path / "dashboard-stream.db"
    monkeypatch.setenv("PSAIAC_DB", str(database))
    app_file = Path(__file__).parents[1] / "dashboard" / "app.py"
    app = AppTest.from_file(str(app_file), default_timeout=15).run()
    _sign_in_dashboard(app)
    app.radio[0].set_value(app.radio[0].options[0]).run()
    app.button(key="baseline_telemetry_batch").click().run()
    assert not app.exception

    store = Store(str(database))
    raw_events = store.list("raw_events", 20)
    normalized_events = store.list("normalized_events", 20)
    assert raw_events
    assert {event["source_type"] for event in raw_events} == {
        "Wazuh",
        "Syslog",
        "Suricata",
    }
    assert normalized_events
    assert store.count("processing_runs") == 1
    store.close()


def test_attack_lab_dashboard_uses_persisted_distributed_provenance(tmp_path, monkeypatch):
    database = tmp_path / "dashboard-distributed-run.db"
    monkeypatch.setenv("PSAIAC_DB", str(database))
    run_id = "RUN-DASHBOARD-DISTRIBUTED"
    event_id = "dashboard-distributed-event"
    store = Store(str(database))
    store.add("raw_events", {
        "raw_event_id": event_id,
        "event_id": event_id,
        "scenario_run_id": run_id,
        "source_type": "Syslog",
        "source_name": "Syslog",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "processing_status": "NORMALIZED",
        "kafka_receipt": {
            "topic": "syslog-firewall",
            "partition": 0,
            "offset": 1,
        },
        "raw_payload": {"telemetry_origin": "SIMULATED"},
    })
    store.add("normalized_events", {
        "event_id": event_id,
        "raw_event_id": event_id,
        "scenario_run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_type": "Syslog",
        "source_name": "Syslog",
        "event_type": "LOGIN_SUCCESS",
        "validation_status": "valid",
        "raw_payload": {"telemetry_origin": "SIMULATED"},
        "ingested_via": "spark_structured_streaming",
    })
    store.add("processing_runs", {
        "run_id": run_id,
        "backend": "POSTGRESQL",
        "pipeline_status": "POSTGRES_PERSISTED",
        "raw_event_count": 1,
        "normalized_event_count": 1,
        "normalized_event_ids": [event_id],
        "processing_result": {
            "run_id": run_id,
            "event_count": 1,
            "normalized_event_ids": [event_id],
            "correlation_window_ids": [],
            "matched_rule_ids": [],
            "risk_score": 0,
            "risk_score_max": 12,
            "risk_components": [],
            "detection_scores": [],
            "incident_ids": [],
            "verdict": "NOT_ESCALATED",
        },
    })
    store.close()

    app_file = Path(__file__).parents[1] / "dashboard" / "app.py"
    app = AppTest.from_file(str(app_file), default_timeout=20).run()
    _sign_in_dashboard(app)
    app.session_state["attack_lab_result"] = {
        "run_id": run_id,
        "name": "Distributed verification",
        "pipeline_status": "POSTGRES_PERSISTED",
    }
    app.radio[0].set_value("2. Attack Simulation Lab").run()
    assert not app.exception

    stage_table = next(
        table.value
        for table in app.dataframe
        if hasattr(table.value, "columns")
        and {"Stage", "Actual result"}.issubset(table.value.columns)
    )
    stage_results = dict(zip(stage_table["Stage"], stage_table["Actual result"]))
    assert stage_results["KAFKA"] == "1 acknowledged"
    assert stage_results["SPARK NORMALIZATION"] == "1 normalized"
    assert stage_results["DECISION & PERSISTENCE"].startswith("NOT_ESCALATED")


def test_dashboard_drives_verified_rule_candidate_lifecycle(tmp_path, monkeypatch):
    database = tmp_path / "dashboard-workflow.db"
    monkeypatch.setenv("PSAIAC_DB", str(database))
    app_file = Path(__file__).parents[1] / "dashboard" / "app.py"
    app = AppTest.from_file(str(app_file), default_timeout=20).run()
    assert not app.exception
    _sign_in_dashboard(app)

    def table_rows(table):
        current = Store(str(database))
        try:
            return current.list(table, 100)
        finally:
            current.close()

    app.radio[0].set_value(app.radio[0].options[1]).run()
    app.selectbox(key="attack_lab_scenario").set_value(
        "Unknown behavior · Novel mass file access"
    ).run()
    app.button(key="attack_lab_execute").click().run()
    assert not app.exception

    gaps = table_rows("rule_gaps")
    gap = next(item for item in gaps if item.get("evidence_status") == "INCOMPLETE")
    gap_widget = f"{gap['gap_id']}_{gap['id']}"

    app.radio[0].set_value(app.radio[0].options[3]).run()
    app.selectbox(key=f"decision_{gap_widget}").select("MALICIOUS").run()
    app.button(key=f"save_{gap_widget}").click().run()
    assert any(
        item.value == "Administrator decision saved successfully!"
        for item in app.success
    )
    app.text_input(key=f"evidence_ref_{gap['gap_id']}").set_value("FW-WORKFLOW-1").run()
    app.button(key=f"evidence_save_{gap['gap_id']}").click().run()
    assert not app.exception
    app.button(key="create_candidate_selected").click().run()
    assert not app.exception

    proposal = next(
        item for item in table_rows("rule_proposals")
        if item.get("gap_id") == gap["gap_id"]
    )
    proposal_id = proposal["proposal_id"]
    app.button(key=f"replay_{proposal_id}").click().run()
    assert not app.exception
    app.button(key=f"approve_{proposal_id}").click().run()
    assert not app.exception
    app.button(key=f"activate_{proposal_id}").click().run()
    assert not app.exception
    active_rule = next(
        item for item in table_rows("rules")
        if item.get("proposal_id") == proposal_id and item.get("status") == "ACTIVE"
    )
    assert active_rule["rule_id"] == proposal_id

    app.radio[0].set_value(app.radio[0].options[1]).run()
    app.button(key="attack_lab_recurrence").click().run()
    assert not app.exception
    assert any(
        item.get("proposal_id") == proposal_id
        for item in table_rows("incidents")
    )

    app.radio[0].set_value(app.radio[0].options[3]).run()
    app.button(key=f"deactivate_{proposal_id}").click().run()
    assert not app.exception
    assert next(
        item for item in table_rows("rules")
        if item.get("proposal_id") == proposal_id
    )["status"] == "ROLLED_BACK"
    actions = {item["action"] for item in table_rows("audit_log")}
    assert {
        "rule_gap_decision",
        "rule_gap_evidence_attached",
        "historical_replay",
        "candidate_approved",
        "rule_activation",
        "rule_deactivation",
    }.issubset(actions)
