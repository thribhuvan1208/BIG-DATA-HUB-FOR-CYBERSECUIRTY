from datetime import datetime, timedelta, timezone

from correlation.engine import correlate, detect_mathematical_incidents
from psaiac98.models import NormalizedEvent
from risk.scoring import assess
from rule_gap.workflow import create_gap, propose, verify_gap
from rules.engine import detect
from telemetry.adapters import normalize
from telemetry.synthetic import attack_scenarios
from database.store import Store
from psaiac98.service import HubService


def _failed_login_events():
    base = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    return [
        normalize({
            "event_id": "evt-1",
            "timestamp": (base + timedelta(seconds=0)).isoformat(),
            "source_type": "syslog",
            "source_name": "Syslog",
            "host": "web-01",
            "user": "alice",
            "source_ip": "203.0.113.44",
            "target_resource": "login",
            "event_type": "login",
            "result": "failed",
            "severity": "high",
            "raw_payload": {"message": "failed login"},
        }, "syslog", "Syslog"),
        normalize({
            "event_id": "evt-2",
            "timestamp": (base + timedelta(seconds=10)).isoformat(),
            "source_type": "syslog",
            "source_name": "Syslog",
            "host": "web-01",
            "user": "alice",
            "source_ip": "203.0.113.44",
            "target_resource": "login",
            "event_type": "login",
            "result": "failed",
            "severity": "high",
            "raw_payload": {"message": "failed login"},
        }, "syslog", "Syslog"),
        normalize({
            "event_id": "evt-3",
            "timestamp": (base + timedelta(seconds=20)).isoformat(),
            "source_type": "syslog",
            "source_name": "Syslog",
            "host": "web-01",
            "user": "alice",
            "source_ip": "203.0.113.44",
            "target_resource": "login",
            "event_type": "login",
            "result": "failed",
            "severity": "high",
            "raw_payload": {"message": "failed login"},
        }, "syslog", "Syslog"),
    ]


def test_phase2_normalization_keeps_raw_evidence_and_marks_invalid_events():
    valid = normalize({
        "event_id": "evt-valid",
        "timestamp": "2025-01-01T12:00:00Z",
        "source_type": "wazuh",
        "source_name": "Wazuh",
        "host": "node-7",
        "user": "alice",
        "source_ip": "10.0.0.7",
        "destination_ip": "10.0.0.8",
        "event_type": "login",
        "severity": "medium",
        "raw_payload": {"rule": "failed login"},
    }, "wazuh", "Wazuh")
    invalid = normalize({
        "timestamp": "not-a-date",
        "source_type": "syslog",
        "source_name": "Syslog",
        "event_type": "login",
    }, "syslog", "Syslog")

    assert valid.validation_status == "valid"
    assert valid.raw_payload == {"rule": "failed login"}
    assert invalid.validation_status == "invalid"
    assert invalid.validation_errors


def test_phase2_repeated_failures_correlate_and_trigger_detection():
    events = _failed_login_events()
    groups = correlate(events, window_seconds=120)
    matches = detect(events)

    assert groups
    assert any(group["reason"].startswith("Same source IP") or "Same user" in group["reason"] for group in groups)
    assert any(rule["rule_id"] == "RULE-001" for rule in matches)


def test_phase2_rule_gap_requires_evidence_and_approval():
    events = _failed_login_events()
    gap = create_gap(events, "Repeated failed authentication activity", {})
    assert gap["evidence_status"] == "INCOMPLETE"

    verified = verify_gap(gap, "MALICIOUS")
    assert verified["admin_status"] == "MALICIOUS"

    assert propose(gap, events)["status"] == "BLOCKED"

    complete_gap = create_gap(events, "Repeated failed authentication activity", {"firewall": "FW-01", "host": "web-01"})
    verify_gap(complete_gap, "MALICIOUS")
    proposal = propose(complete_gap, events)

    assert proposal["status"] == "PENDING"
    assert proposal["proposal_id"].startswith("PROP-")


def test_phase2_risk_scoring_is_explainable_and_deterministic():
    events = _failed_login_events()
    score = assess(events)

    assert score["score"] > 0
    assert score["severity"] in {"low", "medium", "high", "critical"}
    assert score["breakdown"]


def test_ingest_batch_evaluates_every_new_event_in_a_batch(tmp_path, monkeypatch):
    store = Store(str(tmp_path / "batch-eval.db"))
    service = HubService(store)
    base = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    calls: list[str] = []
    original = service._evaluate_event

    def tracked(event, event_data):
        calls.append(event.event_id)
        return original(event, event_data)

    monkeypatch.setattr(service, "_evaluate_event", tracked)
    events = [
        normalize({
            "event_id": "batch-1",
            "timestamp": (base + timedelta(seconds=0)).isoformat(),
            "source_type": "syslog",
            "source_name": "Syslog",
            "host": "web-01",
            "user": "alice",
            "source_ip": "203.0.113.44",
            "target_resource": "login",
            "event_type": "login",
            "result": "failed",
            "severity": "high",
            "raw_payload": {"message": "failed login"},
        }, "syslog", "Syslog"),
        normalize({
            "event_id": "batch-2",
            "timestamp": (base + timedelta(seconds=10)).isoformat(),
            "source_type": "syslog",
            "source_name": "Syslog",
            "host": "web-01",
            "user": "alice",
            "source_ip": "203.0.113.44",
            "target_resource": "login",
            "event_type": "login",
            "result": "failed",
            "severity": "high",
            "raw_payload": {"message": "failed login"},
        }, "syslog", "Syslog"),
        normalize({
            "event_id": "batch-3",
            "timestamp": (base + timedelta(seconds=20)).isoformat(),
            "source_type": "syslog",
            "source_name": "Syslog",
            "host": "web-01",
            "user": "alice",
            "source_ip": "203.0.113.44",
            "target_resource": "login",
            "event_type": "login",
            "result": "failed",
            "severity": "high",
            "raw_payload": {"message": "failed login"},
        }, "syslog", "Syslog"),
    ]

    result = service.ingest_batch(events)

    assert set(calls) == {"batch-1", "batch-2", "batch-3"}
    assert any(item["rule_id"] == "RULE-001" for item in result["incidents"])


def test_context_aware_attack_scenarios_and_benign_typo(tmp_path):
    scenarios = attack_scenarios()
    event_types = {event.event_type for batch in scenarios.values() for event in batch}
    source_types = {event.source_type for batch in scenarios.values() for event in batch}
    assert {
        "LOGIN_FAILED", "LOGIN_SUCCESS", "FIREWALL_BLOCK", "PORT_SCAN",
        "UNAUTHORIZED_REQUEST", "SERVER_ERROR", "MASS_FILE_DOWNLOAD",
        "SUSPICIOUS_PROCESS", "ACCESS_DENIED_PAYROLL", "RESTRICTED_FOLDER_OPEN",
    }.issubset(event_types)
    assert source_types == {"Wazuh", "Syslog", "Suricata"}
    expected = {
        "Normal employee typo": None,
        "Network brute force + firewall block": ("RULE-BRUTE-01", "high"),
        "Spoofed IP/device rapid authentication": ("RULE-006", "medium"),
        "Stolen laptop post-login anomaly": ("ANOMALY-VELOCITY-02", "high"),
    }
    for index, (scenario_name, expected_incident) in enumerate(expected.items()):
        store = Store(str(tmp_path / f"scenario-{index}.db"))
        batch = scenarios[scenario_name]
        service = HubService(store)
        result = service.ingest_batch(batch)
        if expected_incident is None:
            assert not result["incidents"]
            assert store.count("incidents") == 0
            continue
        incident = next(item for item in result["incidents"] if item["rule_id"] == expected_incident[0])
        assert incident["severity"] == expected_incident[1]
        assert incident["incident_number"] == "INC-101"
        assert incident["why_dangerous"]
        assert incident["corroborated_sources"]
        assert set(incident["corroborated_sources"]).issubset({"Wazuh", "Syslog", "Suricata"})
        if scenario_name != "Spoofed IP/device rapid authentication":
            assert len(incident["corroborated_sources"]) >= 2
        assert incident["evidence_checklist"]
        assert incident["timeline"] == sorted(incident["timeline"], key=lambda event: event["timestamp"])
        assert store.count("incidents") == 1
        assert store.count("normalized_events") == len(batch)


def _math_event(
    event_id: str,
    second: int,
    event_type: str,
    *,
    user: str = "analyst",
    source_ip: str = "203.0.113.90",
    target: str | None = None,
    destination_port: int | None = None,
    result: str | None = None,
    files_accessed: int | None = None,
) -> NormalizedEvent:
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    return normalize({
        "event_id": event_id,
        "timestamp": (base + timedelta(seconds=second)).isoformat(),
        "event_type": event_type,
        "user": user,
        "source_ip": source_ip,
        "device_id": "device-math",
        "target_resource": target,
        "destination_port": destination_port,
        "result": result,
        "action": "access" if target else None,
        "files_accessed": files_accessed,
        "raw_payload": {"files_accessed": files_accessed} if files_accessed is not None else {},
    }, "test", "Math test")


def test_rule_brute_01_has_exact_count_and_300_second_boundaries():
    four_failures = [
        _math_event(f"fail-{index}", index * 10, "LOGIN_FAILED", result="failed")
        for index in range(4)
    ]
    block = _math_event("block", 40, "FIREWALL_BLOCK", result="blocked")
    assert not any(
        item["rule_id"] == "RULE-BRUTE-01"
        for item in detect_mathematical_incidents([*four_failures, block])
    )

    five_failures = [
        _math_event(f"threshold-fail-{index}", index * 20, "LOGIN_FAILED", result="failed")
        for index in range(5)
    ]
    exact_boundary_block = _math_event("boundary-block", 300, "FIREWALL_BLOCK", result="blocked")
    incident = next(
        item for item in detect_mathematical_incidents([*five_failures, exact_boundary_block])
        if item["rule_id"] == "RULE-BRUTE-01"
    )
    assert incident["risk_score"] == 85
    assert incident["configured_window_seconds"] == 300
    assert incident["calculated_metrics"]["failed_login_count"] == 5
    assert incident["calculated_metrics"]["firewall_block_count"] == 1


def test_rule_brute_01_does_not_merge_different_source_ips_on_a_shared_device():
    attack_events = [
        _math_event(
            f"attack-fail-{index}",
            index * 10,
            "LOGIN_FAILED",
            user="attacker",
            source_ip="203.0.113.90",
            result="failed",
        )
        for index in range(5)
    ]
    attack_events.append(
        _math_event(
            "attack-block",
            50,
            "FIREWALL_BLOCK",
            user="attacker",
            source_ip="203.0.113.90",
            result="blocked",
        )
    )
    benign_events = [
        _math_event(
            "benign-fail-1",
            15,
            "LOGIN_FAILED",
            user="employee",
            source_ip="198.51.100.24",
            result="failed",
        ),
        _math_event(
            "benign-fail-2",
            25,
            "LOGIN_FAILED",
            user="employee",
            source_ip="198.51.100.24",
            result="failed",
        ),
        _math_event(
            "benign-success",
            40,
            "SSH_LOGIN_SUCCESS",
            user="employee",
            source_ip="198.51.100.24",
            result="success",
        ),
    ]

    incident = next(
        item for item in detect_mathematical_incidents([*attack_events, *benign_events])
        if item["rule_id"] == "RULE-BRUTE-01"
    )

    assert set(event.event_id for event in attack_events).issubset(incident["event_ids"])
    assert not set(event.event_id for event in benign_events).intersection(incident["event_ids"])


def test_rule_port_02_uses_unique_destination_port_threshold_and_window():
    ten_ports = [
        _math_event(f"scan-{index}", index, "PORT_SCAN", destination_port=1000 + index)
        for index in range(10)
    ]
    assert not any(item["rule_id"] == "RULE-PORT-02" for item in detect_mathematical_incidents(ten_ports))
    eleven_ports = [
        _math_event(f"scan-eleven-{index}", index * 5, "PORT_SCAN", destination_port=2000 + index)
        for index in range(11)
    ]
    incident = next(
        item for item in detect_mathematical_incidents(eleven_ports)
        if item["rule_id"] == "RULE-PORT-02"
    )
    assert incident["risk_score"] == 75
    assert incident["calculated_metrics"]["unique_destination_port_count"] == 11
    outside_window = [
        _math_event(f"scan-outside-{index}", index * 7, "PORT_SCAN", destination_port=3000 + index)
        for index in range(11)
    ]
    assert not any(
        item["rule_id"] == "RULE-PORT-02"
        for item in detect_mathematical_incidents(outside_window)
    )


def test_velocity_anomaly_calculates_historical_three_sigma_baseline():
    login_second = 100
    events = [
        _math_event("history-1", 55, "FILE_ACCESS", target="/Documents", files_accessed=1),
        _math_event("history-2", 75, "FILE_ACCESS", target="/Documents", files_accessed=1),
        _math_event("login", login_second, "LOGIN_SUCCESS", result="success"),
        _math_event("access-1", 101, "FILE_ACCESS", target="/Documents", files_accessed=1),
        _math_event("access-2", 102, "FILE_ACCESS", target="/Documents", files_accessed=1),
        _math_event("access-3", 103, "FILE_ACCESS", target="/Documents", files_accessed=1),
    ]
    incident = next(
        item for item in detect_mathematical_incidents(events)
        if item["rule_id"] == "ANOMALY-VELOCITY-02"
    )
    metrics = incident["calculated_metrics"]
    assert incident["risk_score"] == 90
    assert incident["classification_tag"] == "[Behavioral Statistical Anomaly]"
    assert metrics["historical_baseline_windows"] >= 3
    assert metrics["three_sigma_triggered"]
    assert metrics["deviation_score_z"] > 3


def test_single_sensitive_payroll_request_after_login_triggers_behavioral_detection():
    events = [
        _math_event("login-sensitive", 10, "LOGIN_SUCCESS", result="success"),
        _math_event("payroll-sensitive", 11, "ACCESS_DENIED_PAYROLL", target="/Admin/Payroll", result="denied"),
    ]
    incident = next(
        item for item in detect_mathematical_incidents(events)
        if item["rule_id"] == "ANOMALY-VELOCITY-02"
    )
    assert incident["risk_score"] == 90
    assert incident["calculated_metrics"]["sensitive_payroll_triggered"]
    assert incident["configured_window_seconds"] == 10


def test_incremental_post_login_detection_updates_one_incident_with_full_evidence(tmp_path):
    store = Store(str(tmp_path / "incremental-anomaly.db"))
    service = HubService(store)
    sequence = attack_scenarios()["Stolen laptop post-login anomaly"]
    for event in sequence:
        service.ingest_event(event)

    incidents = store.list("incidents", 10)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["rule_id"] == "ANOMALY-VELOCITY-02"
    assert incident["risk_score"] == 90
    assert len(incident["event_ids"]) >= 3
    assert incident["timeline"] == sorted(incident["timeline"], key=lambda item: item["timestamp"])
