import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from database.store import Store
from psaiac98.service import HubService
from streaming.spark_job import normalize_kafka_envelope
from telemetry.adapters import SuricataAdapter, SyslogAdapter, WazuhAdapter, normalize
from telemetry.injector import DEFAULT_BENCHMARK_PATHS, MultiSourceTelemetrySource


def test_normalized_events_use_architecture_sources_and_real_metadata():
    event = normalize(
        {
            "event_id": "architecture-event",
            "timestamp": "2026-10-21T12:00:00Z",
            "event_type": "LOGIN_FAILED",
            "user_id": "attacker",
            "device_id": "edge-host-03",
            "raw_payload": {"user_id": "attacker", "is_synthetic": True},
        },
        "authentication",
        "Authentication Logs",
    )

    payload = event.to_dict()
    assert event.source_type == "Syslog"
    assert event.source_name == "authentication"
    assert event.user_id == "emp_rahul"
    assert event.device_id == "sme-fw-01"
    assert payload["schema_validated"] is True
    assert payload["ingested_via"] == "local_normalizer"
    assert "is_synthetic" not in payload
    assert '"user_id": "attacker"' not in json.dumps(payload)
    assert "is_synthetic" not in json.dumps(payload)


def test_spark_normalizer_adds_structured_streaming_provenance():
    event = json.loads(normalize_kafka_envelope(json.dumps({
        "event_id": "spark-event",
        "source_type": "suricata",
        "source_name": "Suricata",
        "payload": {
            "event_id": "spark-event",
            "timestamp": "2026-10-21T12:00:00Z",
            "event_type": "alert",
        },
    })))

    assert event["source_type"] == "Suricata"
    assert event["source_name"] == "network_ids"
    assert event["ingested_via"] == "spark_structured_streaming"
    assert event["schema_validated"] is True
    assert "is_synthetic" not in event


def test_syslog_adapter_accepts_rfc5424_messages():
    event = SyslogAdapter().parse_message(
        "<34>1 2026-10-21T12:00:00Z sme-web-02 sshd 1234 ID47 - "
        "Failed password for emp_rahul from 192.0.2.15"
    )

    assert event.source_type == "Syslog"
    assert event.source_name == "authentication"
    assert event.user_id == "emp_rahul"
    assert event.validation_status == "valid"


def test_bundled_benchmark_files_and_collectors_are_available():
    benchmark_dir = Path(__file__).resolve().parents[1] / "data" / "benchmarks"
    assert (benchmark_dir / "LOGHUB_LICENSE.txt").is_file()
    for filename in ("OpenSSH_2k.log", "Linux_2k.log", "Apache_2k.log"):
        assert sum(
            bool(line.strip())
            for line in (benchmark_dir / filename).read_text(encoding="utf-8").splitlines()
        ) == 2000
    assert WazuhAdapter().status() == "AVAILABLE"
    assert SyslogAdapter().status() == "AVAILABLE"
    assert SuricataAdapter().status() == "AVAILABLE"


def test_default_collection_replays_all_three_benchmark_sources():
    source = MultiSourceTelemetrySource(
        "🔬 Research Benchmark Dataset (IEEE Loghub OpenSSH/Linux/Apache + Suricata EVE + Wazuh JSONL) + 💻 Live Host Telemetry (psutil)",
        DEFAULT_BENCHMARK_PATHS,
        dataset_limit=2,
        include_host_telemetry=False,
    )

    events = source.read_batch()
    counts = {
        source_type: sum(event.source_type == source_type for event in events)
        for source_type in ("Wazuh", "Syslog", "Suricata")
    }
    assert counts == {"Wazuh": 2, "Syslog": 6, "Suricata": 2}
    assert all(event.validation_status == "valid" for event in events)
    assert not any("TEST MODE" in json.dumps(event.to_dict()) for event in events)


def test_syslog_adapter_accepts_loghub_apache_records():
    event = SyslogAdapter().parse_message(
        "[Sun Dec 04 04:47:44 2005] [error] workerEnv.init() failed",
        source_host="sme-web-02",
        record_id="loghub-apache-test",
    )
    assert event.event_id == "loghub-apache-test"
    assert event.source_type == "Syslog"
    assert event.source_name == "web_server"
    assert event.device_id == "sme-web-02"
    assert event.timestamp.year == 2005


def test_legacy_cleanup_removes_only_bad_telemetry_and_deduplicates_windows(tmp_path):
    store = Store(str(tmp_path / "legacy.db"))
    store.add("normalized_events", {
        "event_id": "good",
        "source_type": "synthetic",
        "is_synthetic": True,
        "event_type": "LOGIN_SUCCESS",
        "event_ids": [],
        "raw_log": "Possible attacker activity was investigated.",
        "raw_payload": {
            "ingestion_mode": "TEST MODE",
            "details": {"is_synthetic": True},
        },
    })
    store.add("normalized_events", {
        "event_id": "socket",
        "source_type": "psutil_socket",
    })
    store.add("normalized_events", {
        "event_id": "attacker-row",
        "source_type": "syslog",
        "user_id": "attacker",
    })
    for legacy_source in ("authentication", "firewall", "web_server"):
        store.add("normalized_events", {
            "event_id": f"legacy-{legacy_source}",
            "source_type": legacy_source,
        })
    for event_ids in (["good"], ["socket"]):
        store.add("correlated_groups", {
            "group_id": "CORR-0006",
            "correlation_id": "CORR-0006",
            "event_ids": event_ids,
        })
    store.add("correlated_groups", {
        "group_id": "CORR-0006",
        "correlation_id": "CORR-0006",
        "event_ids": ["good"],
        "event_count": 4,
    })

    summary = store.purge_legacy_telemetry()
    events = store.list("normalized_events")
    groups = store.list("correlated_groups")

    assert summary["events_removed"] == 5
    assert summary["correlations_deduplicated"] == 1
    assert [event["event_id"] for event in events] == ["good"]
    assert events[0]["source_type"] == "Syslog"
    assert events[0]["ingested_via"] == "legacy_migration"
    assert events[0]["schema_validated"] is True
    assert "is_synthetic" not in events[0]
    assert "TEST MODE" not in json.dumps(events[0])
    assert len(groups) == 1
    assert groups[0]["event_count"] == 4


def test_correlation_rows_upsert_by_correlation_id(tmp_path):
    service = HubService(Store(str(tmp_path / "correlation.db")))
    timestamp = datetime.now(timezone.utc)
    for index in range(3):
        service.ingest({
            "event_id": f"corr-{index}",
            "timestamp": (timestamp + timedelta(seconds=index)).isoformat(),
            "event_type": "SSH_LOGIN_FAILED",
            "user_id": "emp_rahul",
            "result": "failed",
        }, "syslog", "authentication")

    groups = service.store.list("correlated_groups", 100)
    assert len(groups) == 1
    assert groups[0]["correlation_id"].startswith("CORR-")
    assert groups[0]["correlation_id"] != "CORR-0001"
    assert len(groups[0]["event_ids"]) == 3
