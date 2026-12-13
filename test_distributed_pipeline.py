import json
import sqlite3
import sys
import types
from datetime import datetime, timezone

import pytest

from database.store import PostgreSQLStore, ResilientStore, Store, create_store
from psaiac98.models import NormalizedEvent
from psaiac98.service import HubService
from streaming.consumer import KafkaNormalizedEventConsumer
from streaming.kafka import KafkaEventPublisher, ensure_kafka_topics, kafka_status
from streaming.spark_job import normalize_kafka_envelope
from telemetry.adapters import SuricataAdapter
from telemetry.collector import follow_json_lines
from fastapi.testclient import TestClient


def test_suricata_eve_alert_maps_to_canonical_event():
    event = SuricataAdapter().parse_event(
        {
            "timestamp": "2026-10-18T06:30:00Z",
            "event_type": "alert",
            "src_ip": "203.0.113.9",
            "dest_ip": "10.0.0.8",
            "src_port": 44218,
            "dest_port": 443,
            "proto": "TCP",
            "flow_id": 918273,
            "alert": {
                "signature": "Suspicious inbound connection",
                "severity": 2,
                "action": "allowed",
            },
        }
    )

    assert event.source_type == "Suricata"
    assert event.event_type == "SUSPICIOUS_INBOUND_CONNECTION"
    assert event.source_ip == "203.0.113.9"
    assert event.destination_port == 443
    assert event.severity == "medium"
    assert event.validation_status == "valid"


def test_suricata_highest_signature_severity_is_mapped_to_high():
    event = SuricataAdapter().parse_event({
        "timestamp": "2026-10-18T06:30:00Z",
        "event_type": "alert",
        "alert": {"severity": 1},
    })

    assert event.severity == "high"


def test_suricata_reader_requires_a_configured_path(monkeypatch):
    monkeypatch.delenv("SURICATA_EVE_PATH", raising=False)

    with pytest.raises(ValueError, match="SURICATA_EVE_PATH"):
        next(iter(SuricataAdapter().read()))


def test_suricata_file_reader_reports_invalid_lines(tmp_path):
    eve_file = tmp_path / "eve.json"
    eve_file.write_text('{"event_type":"flow"}\nnot-json\n', encoding="utf-8")

    reader = iter(SuricataAdapter().read(eve_file))
    assert next(reader).event_type == "FLOW"
    with pytest.raises(ValueError, match="line 2"):
        next(reader)


def test_jsonl_collector_replays_existing_source_records(tmp_path):
    source = tmp_path / "wazuh-alerts.json"
    source.write_text('{"event_type":"LOGIN_FAILED"}\n', encoding="utf-8")
    records = follow_json_lines(source, poll_seconds=0.01)
    try:
        assert next(records) == {"event_type": "LOGIN_FAILED"}
    finally:
        records.close()


def test_jsonl_collector_fails_explicitly_for_missing_source(tmp_path):
    with pytest.raises(FileNotFoundError, match="not found"):
        next(follow_json_lines(tmp_path / "missing.jsonl"))


def test_suricata_api_route_uses_shared_ingestion_pipeline(tmp_path, monkeypatch):
    monkeypatch.setenv("PSAIAC_DB", str(tmp_path / "api-module.db"))
    import api.main as api_main

    service = HubService(Store(str(tmp_path / "suricata-api.db")))
    monkeypatch.setattr(api_main, "service", service)
    response = TestClient(api_main.app).post(
        "/ingest/suricata",
        json={
            "timestamp": "2026-10-18T06:30:00Z",
            "event_type": "alert",
            "src_ip": "203.0.113.10",
            "alert": {"signature": "test alert", "severity": 1},
        },
    )

    assert response.status_code == 200
    assert response.json()["event"]["source_type"] == "Suricata"
    assert service.store.count("normalized_events") == 1
    pipeline_response = TestClient(api_main.app).get("/telemetry/status")
    assert pipeline_response.status_code == 200
    assert {
        "Apache Kafka",
        "Spark Structured Streaming",
        "SQLite",
    }.issubset({layer["name"] for layer in pipeline_response.json()["pipeline"]})


def test_telemetry_status_counts_acknowledged_events_after_normalization(tmp_path, monkeypatch):
    monkeypatch.setenv("PSAIAC_DB", str(tmp_path / "api-status.db"))
    import api.main as api_main

    store = Store(str(tmp_path / "api-status-store.db"))
    service = HubService(store)
    published_at = datetime.now(timezone.utc).isoformat()
    store.add("raw_events", {
        "raw_event_id": "status-event-1",
        "event_id": "status-event-1",
        "source_type": "Syslog",
        "processing_status": "NORMALIZED",
        "kafka_published_at": published_at,
        "kafka_receipt": {"topic": "syslog-firewall", "partition": 0, "offset": 1},
    })
    store.add("normalized_events", {
        "event_id": "status-event-1",
        "source_type": "Syslog",
        "raw_payload": {"telemetry_origin": "SIMULATED"},
        "ingested_via": "spark_structured_streaming",
    })
    store.add("telemetry_health", {
        "component": "spark_structured_streaming",
        "status": "RUNNING",
        "last_processed_at": published_at,
    })
    monkeypatch.setattr(api_main, "service", service)
    monkeypatch.setattr(api_main, "kafka_status", lambda: "CONNECTED")
    monkeypatch.setattr(api_main, "distributed_ingress_enabled", lambda: True)

    response = TestClient(api_main.app).get("/telemetry/status")

    assert response.status_code == 200
    pipeline = {item["name"]: item for item in response.json()["pipeline"]}
    assert pipeline["Apache Kafka"]["status"] == "RUNNING"
    assert pipeline["Apache Kafka"]["published_events"] == 1
    assert pipeline["Spark Structured Streaming"]["status"] == "RUNNING"
    database_layer = next(
        (
            pipeline[name]
            for name in ("PostgreSQL", "SQLite")
            if name in pipeline
        ),
        None,
    )
    assert database_layer is not None
    assert database_layer["status"] == "CONNECTED"
    assert {item["name"]: item["status"] for item in response.json()["sources"]}["Syslog"] == "SIMULATED"
    store.close()


def test_spark_normalizer_outputs_canonical_event_json():
    result = json.loads(normalize_kafka_envelope(json.dumps({
        "event_id": "kafka-event-1",
        "source_type": "wazuh",
        "source_name": "Wazuh",
        "integrity": {
            "algorithm": "SHA-256",
            "sha256": "a" * 64,
        },
        "payload": {
            "event_id": "kafka-event-1",
            "timestamp": "2026-10-18T06:30:00Z",
            "event_type": "LOGIN_FAILED",
            "user_id": "analyst-test",
            "result": "failed",
        },
    })))

    assert result["event_id"] == "kafka-event-1"
    assert result["source_type"] == "Wazuh"
    assert result["user_id"] == "analyst-test"
    assert result["validation_status"] == "valid"
    assert result["raw_event_id"] == "kafka-event-1"
    assert result["raw_event_reference"] == "kafka-event-1"
    assert result["integrity"] == {
        "status": "HASHED",
        "algorithm": "SHA-256",
        "sha256": "a" * 64,
    }
    assert result["ingested_via"] == "spark_structured_streaming"


def test_kafka_publisher_uses_durable_ack_and_event_key(monkeypatch):
    sent = {}

    class Future:
        def get(self, timeout):
            assert timeout == 30
            return types.SimpleNamespace(topic="raw-events", partition=2, offset=7)

    class Producer:
        def __init__(self, **kwargs):
            sent["configuration"] = kwargs

        def send(self, topic, *, key, value):
            sent.update({"topic": topic, "key": key, "value": value})
            return Future()

        def flush(self, timeout):
            pass

        def close(self, timeout):
            pass

    monkeypatch.setitem(sys.modules, "kafka", types.SimpleNamespace(KafkaProducer=Producer))
    publisher = KafkaEventPublisher("localhost:9092", topic="raw-events")
    receipt = publisher.publish(
        {"event_id": "stable-event", "event_type": "LOGIN_FAILED"},
        "wazuh",
        "Wazuh",
        integrity={"algorithm": "SHA-256", "sha256": "b" * 64},
    )

    assert sent["configuration"]["acks"] == "all"
    assert sent["configuration"]["retries"] == 20
    assert sent["configuration"]["retry_backoff_ms"] == 500
    assert sent["topic"] == "raw-events"
    assert sent["key"] == "stable-event"
    assert sent["value"]["payload"]["event_type"] == "LOGIN_FAILED"
    assert sent["value"]["integrity"]["sha256"] == "b" * 64
    assert receipt == {
        "event_id": "stable-event",
        "topic": "raw-events",
        "partition": 2,
        "offset": 7,
        "event_timestamp": None,
        "kafka_timestamp": None,
    }


def test_kafka_status_uses_supported_admin_client_configuration(monkeypatch):
    configuration = {}

    class AdminClient:
        def __init__(self, **kwargs):
            configuration.update(kwargs)

        def describe_cluster(self):
            configuration["described_cluster"] = True
            return {"brokers": [{"node_id": 1}]}

        def close(self):
            pass

    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    monkeypatch.setitem(sys.modules, "kafka", types.SimpleNamespace(KafkaAdminClient=AdminClient))

    assert kafka_status() == "CONNECTED"
    assert configuration["bootstrap_servers"] == ["localhost:9092"]
    assert "api_version_auto_timeout_ms" not in configuration
    assert configuration["described_cluster"] is True


def test_kafka_status_rejects_empty_cluster(monkeypatch):
    class AdminClient:
        def __init__(self, **kwargs):
            pass

        def describe_cluster(self):
            return {"brokers": []}

        def close(self):
            pass

    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    monkeypatch.setitem(sys.modules, "kafka", types.SimpleNamespace(KafkaAdminClient=AdminClient))

    assert kafka_status() == "DISCONNECTED · no brokers reported"


def test_spark_topic_initialization_creates_declared_topics(monkeypatch):
    class TopicAlreadyExistsError(Exception):
        pass

    admin_module = types.ModuleType("kafka.admin")
    errors_module = types.ModuleType("kafka.errors")
    created = {}

    class NewTopic:
        def __init__(self, name, num_partitions, replication_factor):
            self.name = name
            self.num_partitions = num_partitions
            self.replication_factor = replication_factor

    class AdminClient:
        def __init__(self, **kwargs):
            created["configuration"] = kwargs

        def create_topics(self, topics, **kwargs):
            created["topics"] = topics
            created["options"] = kwargs
            return {
                "topics": [
                    {
                        "name": topic.name,
                        "error_code": 36 if topic.name == "existing-topic" else 0,
                    }
                    for topic in topics
                ]
            }

        def close(self):
            created["closed"] = True

    admin_module.KafkaAdminClient = AdminClient
    admin_module.NewTopic = NewTopic
    errors_module.TopicAlreadyExistsError = TopicAlreadyExistsError
    errors_module.for_code = lambda error_code: (
        TopicAlreadyExistsError if error_code == 36 else RuntimeError
    )
    monkeypatch.setitem(sys.modules, "kafka.admin", admin_module)
    monkeypatch.setitem(sys.modules, "kafka.errors", errors_module)

    ensure_kafka_topics("broker:29092", ["new-topic", "existing-topic", "new-topic"])

    assert created["configuration"]["bootstrap_servers"] == ["broker:29092"]
    assert [topic.name for topic in created["topics"]] == ["existing-topic", "new-topic"]
    assert all(topic.num_partitions == 1 and topic.replication_factor == 1 for topic in created["topics"])
    assert created["options"]["wait_for_metadata"] is True
    assert created["closed"] is True


def test_distributed_ingress_queues_source_event_without_local_persistence(tmp_path, monkeypatch):
    monkeypatch.setenv("PSAIAC_PIPELINE_MODE", "distributed")
    store = Store(str(tmp_path / "distributed-ingress.db"))
    service = HubService(store)
    receipts = []

    class Publisher:
        def __init__(self):
            pass

        def publish(self, payload, source_type, source_name, synthetic, integrity):
            receipts.append((payload, source_type, source_name, synthetic))
            receipts[-1] += (integrity,)
            return {"topic": "raw-events", "partition": 0, "offset": 1}

    monkeypatch.setattr("psaiac98.service.KafkaEventPublisher", Publisher)
    event = NormalizedEvent(
        event_id="queued-event",
        timestamp=datetime.now(timezone.utc),
        source_type="syslog",
        source_name="Syslog",
        event_type="LOGIN_FAILED",
    )

    result = service.ingest_source_event(event)

    assert result["queued"] is True
    assert result["stream"]["offset"] == 1
    assert receipts[0][0]["event_id"] == "queued-event"
    assert receipts[0][4]["sha256"]
    assert store.count("normalized_events") == 0


def test_distributed_raw_run_is_registered_before_kafka_publish(tmp_path, monkeypatch):
    monkeypatch.setenv("PSAIAC_PIPELINE_MODE", "distributed")
    store = Store(str(tmp_path / "distributed-raw-run.db"))
    service = HubService(store)
    published = []

    class Publisher:
        def __init__(self):
            pass

        def publish(self, payload, source_type, source_name, synthetic=False, integrity=None):
            run = store.find("processing_runs", {"run_id": "RUN-READY"})
            assert run["pipeline_status"] == "PUBLISHING_TO_KAFKA"
            assert run["raw_event_count"] == 2
            published.append(payload["event_id"])
            return {
                "event_id": payload["event_id"],
                "topic": "syslog-firewall",
                "partition": 0,
                "offset": len(published) - 1,
            }

    monkeypatch.setattr("psaiac98.service.KafkaEventPublisher", Publisher)
    records = [
        {
            "event_id": f"raw-{index}",
            "raw_event_id": f"raw-{index}",
            "timestamp": "2026-10-18T06:30:00Z",
            "source_type": "syslog",
            "source_name": "Syslog",
            "telemetry_origin": "SIMULATED",
            "event_type": "LOGIN_FAILED",
        }
        for index in range(2)
    ]

    result = service.ingest_raw_batch(records, scenario_run_id="RUN-READY")

    assert published == ["raw-0", "raw-1"]
    assert result["raw_event_count"] == 2
    assert result["processing_run"]["pipeline_status"] == "WAITING_FOR_SPARK_NORMALIZATION"
    assert len(result["processing_run"]["kafka_receipts"]) == 2
    store.close()


def test_normalized_event_consumer_commits_only_after_success():
    ingested = []
    raw_status_updates = []

    class Service:
        def ingest_batch(self, events):
            ingested.extend(events)
            return {}

        def mark_raw_event_processed(self, event):
            raw_status_updates.append(event)

    class Consumer:
        committed = False

        def commit(self):
            self.committed = True

    consumer = KafkaNormalizedEventConsumer.__new__(KafkaNormalizedEventConsumer)
    consumer.service = Service()
    consumer._consumer = Consumer()
    event = NormalizedEvent(
        event_id="normalized-1",
        timestamp=datetime.now(timezone.utc),
        source_type="suricata",
        source_name="Suricata",
        event_type="SURICATA_ALERT",
        ingested_via="spark_structured_streaming",
    )

    processed = consumer.process_batch({"partition": [types.SimpleNamespace(value=event.to_dict())]})

    assert processed == 1
    assert ingested[0].event_id == "normalized-1"
    assert raw_status_updates[0].event_id == "normalized-1"
    assert consumer._consumer.committed


def test_normalized_consumer_waits_for_complete_run_before_processing():
    events = []
    persisted_run = {
        "run_id": "run-1",
        "raw_event_count": 2,
        "pipeline_status": "WAITING_FOR_SPARK_NORMALIZATION",
    }
    updates = []

    class Store:
        def find(self, table, criteria):
            return persisted_run if table == "processing_runs" else None

        def replace_latest(self, table, criteria, value):
            updates.append((table, value))

    class Service:
        store = Store()

        def ingest_batch(self, batch):
            events.extend(batch)
            return {
                "processing_result": {
                    "event_count": len(batch),
                    "normalized_event_ids": [event.event_id for event in batch],
                    "correlation_window_ids": [],
                    "matched_rule_ids": [],
                    "risk_score": 0,
                    "verdict": "NOT_ESCALATED",
                    "incident_ids": [],
                    "rule_gap_id": None,
                }
            }

        def mark_raw_event_processed(self, event):
            pass

    class Consumer:
        committed = False

        def commit(self):
            self.committed = True

    consumer = KafkaNormalizedEventConsumer.__new__(KafkaNormalizedEventConsumer)
    consumer.service = Service()
    consumer._consumer = Consumer()
    consumer._pending_events_by_run = {}

    def message(event_id):
        event = NormalizedEvent(
            event_id=event_id,
            timestamp=datetime.now(timezone.utc),
            source_type="syslog",
            source_name="Syslog",
            event_type="LOGIN_FAILED",
            scenario_run_id="run-1",
            ingested_via="spark_structured_streaming",
        )
        return types.SimpleNamespace(value=event.to_dict())

    assert consumer.process_batch({"partition": [message("event-1")]}) == 0
    assert events == []
    assert not consumer._consumer.committed

    assert consumer.process_batch({"partition": [message("event-2")]}) == 2
    assert [event.event_id for event in events] == ["event-1", "event-2"]
    assert consumer._consumer.committed
    assert updates[-1][1]["pipeline_status"] == "POSTGRES_PERSISTED"


def test_normalized_event_consumer_rejects_records_without_spark_provenance():
    class Service:
        def ingest_batch(self, events):
            raise AssertionError("non-Spark events must not reach security processing")

    class Consumer:
        def commit(self):
            raise AssertionError("failed messages must not be committed")

    consumer = KafkaNormalizedEventConsumer.__new__(KafkaNormalizedEventConsumer)
    consumer.service = Service()
    consumer._consumer = Consumer()
    event = NormalizedEvent(
        event_id="local-only",
        timestamp=datetime.now(timezone.utc),
        source_type="suricata",
        source_name="Suricata",
        event_type="SURICATA_ALERT",
    )

    with pytest.raises(ValueError, match="lacks Spark Structured Streaming provenance"):
        consumer.process_batch({"partition": [types.SimpleNamespace(value=event.to_dict())]})


def test_raw_scenario_records_are_labeled_simulated_and_preserve_time():
    from telemetry.synthetic import generate_raw_scenario

    record = generate_raw_scenario("brute_force", "SIMULATED-RUN")[0]

    assert record["telemetry_origin"] == "SIMULATED"
    assert record["source_type"] in {"wazuh", "syslog", "suricata"}
    assert record["timestamp"]
    assert record["event_id"] == record["raw_event_id"]


def test_postgres_store_preserves_exact_array_identities_and_uses_jsonb_lookup():
    store = PostgreSQLStore.__new__(PostgreSQLStore)
    store._Jsonb = lambda value: ("jsonb", value)

    clause, parameters = store._identity_clause({
        "rule_id": "RULE-001",
        "event_ids": ["event-b", "event-a"],
    })

    assert clause == "payload @> %s AND payload -> %s = %s"
    assert parameters == (
        ("jsonb", {"rule_id": "RULE-001"}),
        "event_ids",
        ("jsonb", ["event-b", "event-a"]),
    )


def test_resilient_store_falls_back_to_sqlite_when_primary_database_is_unavailable(
    tmp_path,
    monkeypatch,
):
    import database.store as database_store

    def unavailable_primary(path):
        raise sqlite3.OperationalError("database connection dropped")

    monkeypatch.setattr(database_store, "create_store", unavailable_primary)
    fallback_path = tmp_path / "fallback.db"
    store = ResilientStore("postgresql://localhost/soc", fallback_path)
    try:
        assert store.using_fallback
        store.add("audit_log", {"action": "fallback-check"})
        assert store.find("audit_log", {"action": "fallback-check"})
        assert fallback_path.exists()
    finally:
        store.close()


def test_store_factory_selects_postgres_for_configured_dsn(monkeypatch):
    import database.store as database_store

    created = []

    class FakePostgreSQLStore:
        def __init__(self, dsn):
            created.append(dsn)

    monkeypatch.setattr(database_store, "PostgreSQLStore", FakePostgreSQLStore)
    store = create_store("postgresql://user:pass@localhost/db")

    assert isinstance(store, FakePostgreSQLStore)
    assert created == ["postgresql://user:pass@localhost/db"]
