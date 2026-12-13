from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

from correlation.engine import correlate
from database.store import Store
from rules.engine import detect
from telemetry.adapters import SuricataAdapter, SyslogAdapter, WazuhAdapter, normalize
from telemetry.injector import MultiSourceTelemetrySource
from telemetry.synthetic import attack_scenarios


HYBRID_MODE = "Hybrid Multi-Source Stream (Wazuh + Syslog + Suricata + Host Telemetry)"


def test_normalized_source_fields_are_specific_and_non_null():
    timestamp = datetime.now(timezone.utc).isoformat()
    events = [
        SyslogAdapter().parse_message(
            f"<34>1 {timestamp} sme-web-02 sshd 1234 ID47 - "
            "Failed password for emp_rahul from 203.0.113.88 port 22"
        ),
        WazuhAdapter().parse_event({
            "timestamp": timestamp,
            "id": "wazuh-test",
            "rule": {"level": 10, "description": "Privilege escalation detected"},
            "agent": {"name": "sme-db-01", "ip": "10.20.1.18"},
            "data": {"srcip": "198.51.100.42", "srcuser": "admin_kiran"},
            "location": "/etc/shadow",
        }),
        SuricataAdapter().parse_event({
            "timestamp": timestamp,
            "flow_id": 1,
            "event_type": "alert",
            "src_ip": "203.0.113.88",
            "dest_ip": "10.20.1.12",
            "proto": "TCP",
            "sensor": "sme-fw-01",
            "alert": {"signature": "ET SCAN Port scan", "severity": 2, "action": "allowed"},
        }),
        normalize({"event_type": "AUTHENTICATION_EVENT", "timestamp": timestamp}, "syslog", "Syslog"),
    ]
    allowed_sources = {"Wazuh", "Syslog", "Suricata"}
    allowed_results = {"failed", "blocked", "success", "denied", "alert", "allowed"}
    allowed_devices = {
        "sme-fw-01", "sme-web-02", "sme-db-01",
        "workstation-fin-04", "edge-gateway-01",
    }
    for event in events:
        assert event.source_type in allowed_sources
        assert event.user_id and event.user_id.casefold() != "none"
        assert event.device_id in allowed_devices
        assert ipaddress.ip_address(event.source_ip).version == 4
        assert event.event_type and event.event_type != "syslog_event"
        assert event.action
        assert event.result in allowed_results
        assert event.target_resource


def test_security_correlation_excludes_background_and_retains_auth_sequence():
    timestamp = datetime.now(timezone.utc)
    events = [
        normalize({
            "event_id": "routine-process",
            "timestamp": timestamp.isoformat(),
            "event_type": "PROCESS_OBSERVED",
            "device_id": "sme-web-02",
            "severity": "low",
            "result": "success",
        }, "wazuh", "endpoint_process"),
        normalize({
            "event_id": "routine-logrotate",
            "timestamp": timestamp.isoformat(),
            "event_type": "LOGROTATE",
            "process_name": "logrotate",
            "device_id": "sme-web-02",
            "severity": "low",
            "result": "success",
        }, "syslog", "Syslog"),
        normalize({
            "event_id": "background-info",
            "timestamp": timestamp.isoformat(),
            "event_type": "HEARTBEAT",
            "severity": "info",
            "result": "success",
        }, "suricata", "Suricata"),
        normalize({
            "event_id": "auth-failed",
            "timestamp": timestamp.isoformat(),
            "event_type": "SSH_LOGIN_FAILED",
            "severity": "low",
            "user_id": "emp_rahul",
            "source_ip": "198.51.100.42",
            "result": "failed",
        }, "syslog", "Syslog"),
        normalize({
            "event_id": "auth-success",
            "timestamp": timestamp.isoformat(),
            "event_type": "SSH_LOGIN_SUCCESS",
            "severity": "low",
            "user_id": "emp_rahul",
            "source_ip": "198.51.100.42",
            "result": "success",
        }, "wazuh", "Wazuh"),
    ]
    groups = correlate(events)
    assert groups
    assert all(
        event_id not in group["event_ids"]
        for group in groups
        for event_id in ("routine-process", "routine-logrotate", "background-info")
    )
    assert any({"auth-failed", "auth-success"}.issubset(group["event_ids"]) for group in groups)
    assert all(group["time_window_seconds"] <= 300 for group in groups)


def test_four_structured_sequences_match_the_expected_outcomes():
    scenarios = attack_scenarios()
    expected_rules = {
        "Auto-mix · brute force and network intrusion": "RULE-BRUTE-01",
        "Auto-mix · web exploit and privilege escalation": "RULE-WEB-01",
        "Auto-mix · insider exfiltration anomaly": "ANOMALY-VELOCITY-02",
    }
    for name, rule_id in expected_rules.items():
        events = scenarios[name]
        incident = next(item for item in detect(events) if item["rule_id"] == rule_id)
        assert incident["severity"] == "high"
        assert set(incident["corroborated_sources"]) == {"Wazuh", "Syslog", "Suricata"}
    assert not detect(scenarios["Auto-mix · benign employee password typo"])


def test_stream_source_rotates_balanced_current_batches(tmp_path):
    wazuh_path = tmp_path / "wazuh.jsonl"
    syslog_path = tmp_path / "syslog.log"
    suricata_path = tmp_path / "suricata.jsonl"
    now = datetime.now(timezone.utc).isoformat()
    wazuh_path.write_text(json.dumps({
        "timestamp": now,
        "id": "wazuh-one",
        "rule": {"level": 5, "description": "SSH authentication failed"},
        "agent": {"name": "sme-web-02", "ip": "10.20.1.12"},
        "data": {"srcip": "203.0.113.88", "srcuser": "emp_rahul"},
    }) + "\n", encoding="utf-8")
    syslog_path.write_text(
        f"<34>1 {now} sme-web-02 sshd 1234 ID47 - Failed password for emp_rahul from 203.0.113.88 port 22\n",
        encoding="utf-8",
    )
    suricata_path.write_text(json.dumps({
        "timestamp": now,
        "flow_id": 1,
        "event_type": "alert",
        "src_ip": "203.0.113.88",
        "dest_ip": "10.20.1.12",
        "proto": "TCP",
        "sensor": "sme-fw-01",
        "alert": {"signature": "ET SCAN Port scan", "severity": 2},
    }) + "\n", encoding="utf-8")
    source = MultiSourceTelemetrySource(
        HYBRID_MODE,
        {"wazuh": str(wazuh_path), "syslog": (str(syslog_path),), "suricata": str(suricata_path)},
        include_host_telemetry=False,
    )
    first = source.read_stream_batch()
    second = source.read_stream_batch()
    assert len(first) == len(second) == 18
    assert {event.source_type for event in first} == {"Wazuh", "Syslog", "Suricata"}
    assert len({event.event_id for event in first}) == 18
    assert (max(event.timestamp for event in first) - min(event.timestamp for event in first)).total_seconds() < 3
    assert {event.source_type for event in second} == {"Wazuh", "Syslog", "Suricata"}


def test_store_purge_removes_all_requested_legacy_markers(tmp_path):
    store = Store(str(tmp_path / "cleanup.db"))
    store.add("normalized_events", {"event_id": "bad-none", "user_id": "None"})
    store.add("normalized_events", {"event_id": "bad-process", "event_type": "PROCESS_OBSERVED"})
    store.add("normalized_events", {"event_id": "good", "event_type": "SSH_LOGIN_FAILED"})
    store.add("correlated_groups", {"correlation_id": "CORR-0018", "event_ids": ["good"]})
    store.add("rule_proposals", {"proposal_id": "combo"})
    summary = store.purge_legacy_telemetry()
    assert summary["events_removed"] == 2
    assert [row["event_id"] for row in store.list("normalized_events", 20)] == ["good"]
    assert store.count("correlated_groups") == 0
    assert store.count("rule_proposals") == 0
    store.close()
