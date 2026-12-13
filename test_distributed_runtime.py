import json
import os
import time
from uuid import uuid4

import pytest

from database.store import PostgreSQLStore, operational_database_path
from psaiac98.service import HubService
from rules.engine import ensure_baseline_rules
from streaming.kafka import NORMALIZED_EVENTS_TOPIC
from telemetry.synthetic import generate_raw_baseline_batch, generate_raw_scenario


pytestmark = pytest.mark.skipif(
    os.getenv("PSAIAC_RUN_DISTRIBUTED_INTEGRATION") != "1",
    reason="Set PSAIAC_RUN_DISTRIBUTED_INTEGRATION=1 to exercise live Kafka, Spark, and PostgreSQL.",
)


def _wait_for_persisted_run(store: PostgreSQLStore, run_id: str, expected_count: int) -> dict:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        run = store.find("processing_runs", {"run_id": run_id})
        raw_events = [
            item for item in store.list("raw_events", 10000)
            if item.get("scenario_run_id") == run_id
        ]
        normalized_events = [
            item for item in store.list("normalized_events", 10000)
            if item.get("scenario_run_id") == run_id
        ]
        if (
            run
            and run.get("pipeline_status") == "POSTGRES_PERSISTED"
            and len(raw_events) == expected_count
            and len(normalized_events) == expected_count
        ):
            return {
                "run": run,
                "raw_events": raw_events,
                "normalized_events": normalized_events,
                "incidents": [
                    item for item in store.list("incidents", 10000)
                    if set(item.get("event_ids", [])).intersection(
                        event.get("event_id") for event in normalized_events
                    )
                ],
                "rule_gaps": [
                    item for item in store.list("rule_gaps", 10000)
                    if set(item.get("event_ids", [])).intersection(
                        event.get("event_id") for event in normalized_events
                    )
                ],
                "groups": [
                    item for item in store.list("correlated_groups", 10000)
                    if set(item.get("event_ids", [])).intersection(
                        event.get("event_id") for event in normalized_events
                    )
                ],
            }
        time.sleep(0.5)
    raise AssertionError(
        f"Run {run_id} did not reach PostgreSQL persistence. "
        f"Latest run={run!r}, raw={len(raw_events)}, normalized={len(normalized_events)}."
    )


def _verify_raw_kafka_messages(bootstrap_servers: str, receipts: list[dict]) -> dict[str, dict]:
    from kafka import KafkaConsumer
    from kafka.structs import TopicPartition

    consumer = KafkaConsumer(
        bootstrap_servers=[server.strip() for server in bootstrap_servers.split(",") if server.strip()],
        group_id=None,
        enable_auto_commit=False,
        value_deserializer=lambda value: json.loads(value.decode("utf-8")),
    )
    partitions = {
        TopicPartition(receipt["topic"], receipt["partition"])
        for receipt in receipts
    }
    consumer.assign(list(partitions))
    for receipt in receipts:
        consumer.seek(
            TopicPartition(receipt["topic"], receipt["partition"]),
            receipt["offset"],
        )
    expected_ids = {receipt["event_id"] for receipt in receipts}
    observed: dict[str, dict] = {}
    deadline = time.monotonic() + 30
    try:
        while expected_ids - observed.keys() and time.monotonic() < deadline:
            for messages in consumer.poll(timeout_ms=1000).values():
                for message in messages:
                    envelope = message.value
                    observed[str(envelope.get("event_id"))] = envelope
    finally:
        consumer.close()
    assert expected_ids.issubset(observed)
    return observed


def _verify_normalized_kafka_messages(
    bootstrap_servers: str,
    expected_ids: set[str],
) -> dict[str, dict]:
    from kafka import KafkaConsumer
    from kafka.structs import TopicPartition

    consumer = KafkaConsumer(
        bootstrap_servers=[
            server.strip() for server in bootstrap_servers.split(",") if server.strip()
        ],
        group_id=None,
        enable_auto_commit=False,
        value_deserializer=lambda value: json.loads(value.decode("utf-8")),
    )
    partitions = consumer.partitions_for_topic(NORMALIZED_EVENTS_TOPIC)
    assert partitions, "Spark has not created the normalized Kafka topic."
    topic_partitions = {
        TopicPartition(NORMALIZED_EVENTS_TOPIC, partition)
        for partition in partitions
    }
    consumer.assign(list(topic_partitions))
    consumer.seek_to_beginning(*topic_partitions)
    observed: dict[str, dict] = {}
    deadline = time.monotonic() + 30
    try:
        while expected_ids - observed.keys() and time.monotonic() < deadline:
            for messages in consumer.poll(timeout_ms=1000).values():
                for message in messages:
                    value = message.value
                    observed[str(value.get("event_id"))] = value
    finally:
        consumer.close()
    assert expected_ids.issubset(observed)
    return observed


def test_real_raw_kafka_spark_security_engine_postgres_path():
    assert os.getenv("PSAIAC_PIPELINE_MODE", "").lower() == "distributed"
    database_url = operational_database_path()
    assert database_url.startswith(("postgresql://", "postgres://"))
    bootstrap_servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "")
    assert bootstrap_servers

    store = PostgreSQLStore(database_url)
    ensure_baseline_rules(store)
    service = HubService(store)

    def submit(records: list[dict], label: str) -> dict:
        run_id = f"RUN-DIST-{label}-{uuid4().hex[:10].upper()}"
        result = service.ingest_raw_batch(records, scenario_run_id=run_id)
        assert result["queued"] is True
        assert len(result["kafka_receipts"]) == len(records)
        persisted = _wait_for_persisted_run(store, run_id, len(records))
        assert len(persisted["raw_events"]) == len(records)
        assert len(persisted["normalized_events"]) == len(records)
        assert all(
            event.get("ingested_via") == "spark_structured_streaming"
            for event in persisted["normalized_events"]
        )
        raw_by_id = {event["raw_event_id"]: event for event in persisted["raw_events"]}
        normalized_by_raw_id = {
            event["raw_event_id"]: event for event in persisted["normalized_events"]
        }
        assert raw_by_id.keys() == normalized_by_raw_id.keys()
        normalized_kafka = _verify_normalized_kafka_messages(
            bootstrap_servers,
            set(normalized_by_raw_id),
        )
        for raw_id, raw_event in raw_by_id.items():
            normalized_event = normalized_by_raw_id[raw_id]
            assert normalized_event["raw_payload"] == raw_event["raw_payload"]
            assert normalized_event["integrity"]["sha256"] == raw_event["integrity"]["sha256"]
            kafka_event = normalized_kafka[raw_id]
            assert kafka_event["raw_event_id"] == raw_id
            assert kafka_event["raw_payload"] == raw_event["raw_payload"]
            assert kafka_event["integrity"]["sha256"] == raw_event["integrity"]["sha256"]
            assert kafka_event["ingested_via"] == "spark_structured_streaming"
            assert raw_event["processing_status"] == "NORMALIZED"
            assert raw_event["spark_consumed"] is True
        return {
            "run_id": run_id,
            "queued": result,
            "normalized_kafka": normalized_kafka,
            **persisted,
        }

    one_event = generate_raw_scenario("brute_force", "unused")[:1]
    one = submit(one_event, "SMOKE")
    envelopes = _verify_raw_kafka_messages(
        bootstrap_servers,
        one["queued"]["kafka_receipts"],
    )
    raw = one_event[0]
    envelope = envelopes[raw["event_id"]]
    assert envelope["source_type"] == raw["source_type"]
    assert envelope["payload"]["timestamp"] == raw["timestamp"]
    assert envelope["payload"]["telemetry_origin"] == "SIMULATED"
    assert envelope["synthetic"] is True
    assert envelope["published_at"]
    assert envelope["integrity"]["sha256"] == one["raw_events"][0]["integrity"]["sha256"]

    attack_records = generate_raw_scenario("brute_force", "unused")
    attack = submit(attack_records, "BRUTE")
    attack_result = attack["run"]["processing_result"]
    assert attack_result["verdict"] == "INCIDENT"
    assert attack_result["matched_rule_ids"]
    assert attack["groups"]
    assert attack["incidents"]
    print(json.dumps({
        "known_attack": {
            "raw_events": len(attack_records),
            "kafka_published_events": len(attack["queued"]["kafka_receipts"]),
            "spark_normalized_events": len(attack["normalized_events"]),
            "correlation_result": {
                "window_ids": attack_result["correlation_window_ids"],
                "groups": len(attack["groups"]),
            },
            "matched_rules": attack_result["matched_rule_ids"],
            "risk_score": attack_result["risk_score"],
            "decision": attack_result["verdict"],
            "persisted_incident_ids": attack_result["incident_ids"],
        },
    }, sort_keys=True))

    baseline_records = generate_raw_baseline_batch("unused")
    submit(baseline_records, "BASELINE")
    active_evolved_rules = {
        str(rule.get("rule_id"))
        for rule in store.list("rules", 10000)
        if rule.get("status") == "ACTIVE" and rule.get("proposal_id")
    }
    novel_records = generate_raw_scenario("novel_behavior", "unused")
    novel = submit(novel_records, "NOVEL")
    novel_result = novel["run"]["processing_result"]
    if active_evolved_rules:
        assert novel_result["matched_rule_ids"]
        assert set(novel_result["matched_rule_ids"]) <= active_evolved_rules
        assert novel["incidents"]
    else:
        assert novel_result["matched_rule_ids"] == []
        assert novel_result["observed_rate"] > novel_result["statistical_threshold"]
        assert novel_result["rule_gap_id"]
        assert novel["rule_gaps"]
    print(json.dumps({
        "novel_behavior": {
            "raw_events": len(novel_records),
            "kafka_published_events": len(novel["queued"]["kafka_receipts"]),
            "spark_normalized_events": len(novel["normalized_events"]),
            "matched_rules": novel_result["matched_rule_ids"],
            "R": novel_result["observed_rate"],
            "mu": novel_result["baseline_mean"],
            "sigma": novel_result["baseline_sigma"],
            "threshold": novel_result["statistical_threshold"],
            "automatic_rule_gap_id": novel_result["rule_gap_id"],
            "active_evolved_rule_recurrence": bool(active_evolved_rules),
        },
    }, sort_keys=True))

    benign_records = generate_raw_scenario("benign_typo", "unused")
    benign = submit(benign_records, "BENIGN")
    benign_result = benign["run"]["processing_result"]
    assert benign_result["verdict"] == "NOT_ESCALATED"
    assert benign_result["matched_rule_ids"] == []
    assert not benign["incidents"]
    assert not benign["rule_gaps"]
    print(json.dumps({
        "benign": {
            "raw_events": len(benign_records),
            "kafka_published_events": len(benign["queued"]["kafka_receipts"]),
            "spark_normalized_events": len(benign["normalized_events"]),
            "decision": benign_result["verdict"],
            "incidents": len(benign["incidents"]),
            "rule_gaps": len(benign["rule_gaps"]),
        },
    }, sort_keys=True))

    spark_health = store.find(
        "telemetry_health",
        {"component": "spark_structured_streaming"},
    )
    assert spark_health and spark_health["status"] == "RUNNING"
    store.close()
