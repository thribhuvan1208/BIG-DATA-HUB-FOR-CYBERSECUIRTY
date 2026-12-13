from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import time
from html import escape
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from dataclasses import replace
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

if __name__ == "__main__" and not st.runtime.exists():
    from streamlit.web import cli as streamlit_cli

    sys.argv = ["streamlit", "run", str(Path(__file__).resolve()), *sys.argv[1:]]
    raise SystemExit(streamlit_cli.main())

from database.store import (
    PostgreSQLStore,
    ResilientStore,
    Store,
    create_resilient_store,
    create_store,
    operational_database_path,
)
from evidence.integrity import hash_bytes, verify
from psaiac98.models import NormalizedEvent, event_id
from psaiac98.service import HubService
from reports.generator import completion_report, report_text
from risk.scoring import assess, stringify_risk_factors
from rules.engine import RULES, ensure_baseline_rules
from security.auth import AdminAccountManager
from streaming.kafka import kafka_status
from telemetry.injector import (
    DEFAULT_BENCHMARK_PATHS,
    live_demo_sequences,
    MultiSourceTelemetrySource,
    SyslogBackgroundCollector,
)
from telemetry.injector import TelemetryInjector
from telemetry.collector import ensure_local_suricata_feed
from telemetry.synthetic import (
    attack_scenarios,
    generate_raw_baseline_batch,
    generate_raw_scenario,
)

logger = logging.getLogger(__name__)

st.set_page_config(
    page_title="PSAIAC_98 SOC",
    page_icon=":material/security:",
    layout="wide",
    initial_sidebar_state="expanded",
)

WORKSPACES = [
    "1. Telemetry & Normalization",
    "2. Attack Simulation Lab",
    "3. Correlation & Risk Scoring",
    "4. Rule Library & Rule Gaps",
    "5. SOC Dashboard & DB Vault",
]
DEFAULT_COLLECTION_MODE = "Hybrid Multi-Source Stream (Wazuh + Syslog + Suricata + Host Telemetry)"
def database_path() -> str:
    return operational_database_path()


def ensure_verified_rule_evolution_candidate(target_service: HubService) -> None:
    existing_proposals = rows(target_service.store, "rule_proposals", 10000)
    for proposal in existing_proposals:
        gap = target_service.store.find("rule_gaps", {"gap_id": proposal.get("gap_id")})
        if (
            proposal.get("status") in {"PENDING", "APPROVED", "ACTIVE", "REJECTED", "ROLLED_BACK"}
            and gap
            and gap.get("evidence_status") == "COMPLETE"
            and gap.get("admin_status") == "MALICIOUS"
        ):
            return

    required = {
        "SSH_LOGIN_FAILED",
        "SSH_LOGIN_SUCCESS",
        "RESTRICTED_PAYROLL_ACCESS",
        "MASS_FILE_READ",
        "OUTBOUND_EXFIL_SPIKE",
    }
    anchor = next(
        (
            event for event in target_service.events
            if event.event_type == "MASS_FILE_READ"
            and event.target_resource == "/finance/payroll_2026.xlsx"
        ),
        None,
    )
    candidates = []
    if anchor:
        candidates = [
            event for event in target_service.events
            if event.user_id == anchor.user_id
            and event.source_ip == anchor.source_ip
            and event.timestamp is not None
            and anchor.timestamp is not None
            and abs((event.timestamp - anchor.timestamp).total_seconds()) <= 300
            and event.event_type in required
        ]
    if {event.event_type for event in candidates} != required:
        candidates = live_demo_sequences()["Stolen Laptop Insider File Exfiltration"]
        target_service.ingest_batch(candidates)
    elif anchor:
        candidates = [
            min(
                (event for event in candidates if event.event_type == event_type),
                key=lambda event: abs((event.timestamp - anchor.timestamp).total_seconds()),
            )
            for event_type in sorted(required)
        ]
    evidence = _sequence_evidence(candidates)
    gap = target_service.create_rule_gap(
        [event.event_id for event in candidates],
        evidence=evidence,
    )
    if gap.get("evidence_status") != "COMPLETE":
        gap = target_service.attach_gap_evidence(
            gap["gap_id"],
            evidence,
            "system",
        )
    if gap.get("admin_status") != "MALICIOUS":
        gap = target_service.decide_gap(gap["gap_id"], "MALICIOUS", "system")
    try:
        proposal = target_service.create_candidate(gap["gap_id"])
    except ValueError as error:
        if "evidence incomplete" not in str(error).lower():
            raise
        logger.info("Skipping rule evolution candidate: %s", error)
        st.info(f"Rule evolution candidate not created: {error}")
        return
    if proposal.get("status") == "BLOCKED":
        message = proposal.get("explanation", "Rule evolution is blocked because evidence is incomplete.")
        logger.info("Skipping rule evolution candidate: %s", message)
        st.info(message)


@st.cache_resource
def cleanup_legacy_store_once(path: str) -> dict[str, int]:
    cleanup_store = create_resilient_store(path)
    try:
        summary = cleanup_store.purge_legacy_telemetry()
        if any(summary.values()):
            cleanup_store.add(
                "audit_log",
                {
                    "action": "legacy_telemetry_cleanup",
                    "actor": "system",
                    "details": summary,
                },
            )
        return summary
    finally:
        cleanup_store.close()


@st.cache_resource
def seed_benchmark_store_once(path: str, legacy_rows_removed: bool) -> dict[str, Any]:
    seed_store = create_resilient_store(path)
    try:
        targets = {"Wazuh": 1200, "Syslog": 1200, "Suricata": 1200}
        scenarios = attack_scenarios()
        training_scenario = scenarios["Stolen laptop post-login anomaly"]
        auto_mix_scenarios = [
            events for name, events in scenarios.items() if name.startswith("Auto-mix ·")
        ]
        live_sequences = live_demo_sequences()
        scenario_events = [
            *training_scenario,
            *(event for batch in auto_mix_scenarios for event in batch),
            *(event for batch in live_sequences.values() for event in batch),
        ]
        scenario_counts = {
            source_type: sum(event.source_type == source_type for event in scenario_events)
            for source_type in targets
        }
        existing_events = rows(seed_store, "normalized_events", 10000)
        generic_syslog_count = sum(
            item.get("source_type") == "Syslog"
            and item.get("event_type") in {"web_server_event", "auth_failure", "syslog_event"}
            and bool(item.get("raw_event_reference"))
            for item in existing_events
        )
        other_syslog_count = sum(item.get("source_type") == "Syslog" for item in existing_events) - generic_syslog_count
        seed_store.trim_benchmark_events(
            "Syslog",
            {"web_server_event", "auth_failure", "syslog_event"},
            keep_count=max(0, targets["Syslog"] - scenario_counts["Syslog"] - other_syslog_count),
        )
        stored_events = rows(seed_store, "normalized_events", 10000)
        stored_counts = {
            source_type: sum(item.get("source_type") == source_type for item in stored_events)
            for source_type in targets
        }
        should_seed = legacy_rows_removed or any(
            stored_counts[source_type] < target
            for source_type, target in targets.items()
        ) or seed_store.count("rule_gaps") == 0
        if not should_seed:
            return {"seeded": False, "events": 0}

        source = MultiSourceTelemetrySource(
            DEFAULT_COLLECTION_MODE,
            DEFAULT_BENCHMARK_PATHS,
            dataset_limit={"wazuh": 100, "syslog": 100, "suricata": 100},
            include_host_telemetry=False,
        )
        available_benchmarks = source.read_batch()
        benchmark_events: list[NormalizedEvent] = []
        for source_type, target in targets.items():
            needed = max(0, target - stored_counts[source_type] - scenario_counts[source_type])
            source_events = [event for event in available_benchmarks if event.source_type == source_type]
            if not source_events and needed:
                raise RuntimeError(f"No bundled benchmark events are available for {source_type}.")
            for index in range(needed):
                event = replace(source_events[index % len(source_events)])
                event.event_id = event_id()
                event.timestamp = datetime.now(timezone.utc) - timedelta(
                    seconds=(target - index) * 60
                )
                event.ingested_at = None
                benchmark_events.append(event)

        benchmark_payloads = []
        for event in benchmark_events:
            event_data = event.to_dict()
            event_data["ingested_at"] = datetime.now(timezone.utc).isoformat()
            raw_payload = json.dumps(event.raw_payload, sort_keys=True, default=str).encode("utf-8")
            event_data["integrity"] = {
                "status": "HASHED",
                "algorithm": "SHA-256",
                "sha256": hash_bytes(raw_payload),
            }
            benchmark_payloads.append(event_data)
        seed_store.add_many("normalized_events", benchmark_payloads)
        seed_service = HubService(seed_store)
        results = seed_service.ingest_batch(scenario_events)
        ensure_verified_rule_evolution_candidate(seed_service)
        seed_store.add(
            "audit_log",
            {
                "action": "bundled_benchmark_bootstrap",
                "actor": "system",
                "details": {
                    "benchmark_events": len(benchmark_events),
                    "training_scenario_events": len(scenario_events),
                    "seeded_events": len(results.get("events", [])),
                },
            },
        )
        summary: dict[str, Any] = {
            "seeded": True,
            "events": len(results.get("events", [])),
            "benchmark_events": len(benchmark_events),
            "training_scenario_events": len(scenario_events),
            "source_counts": {
                source_type: sum(
                    item.get("source_type") == source_type
                    for item in rows(seed_store, "normalized_events", 10000)
                )
                for source_type in targets
            },
        }
        return summary
    finally:
        seed_store.close()


def rows(store: Store | PostgreSQLStore | ResilientStore, table: str, limit: int = 5000) -> list[dict[str, Any]]:
    return store.list(table, limit)


def dashboard_summary_snapshot(db_path: str, limit: int = 10000) -> dict[str, Any]:
    snapshot_store = create_resilient_store(db_path)
    try:
        bounded_limit = max(1, min(int(limit), 50))
        summary = snapshot_store.dashboard_summary()
        events = snapshot_store.list("normalized_events", bounded_limit)
        incidents = snapshot_store.list("incidents", bounded_limit)
        correlated_groups = snapshot_store.list("correlated_groups", bounded_limit)
        rule_gaps = snapshot_store.list("rule_gaps", bounded_limit)
        incident_event_ids = {
            event_id
            for incident in incidents
            for event_id in incident.get("event_ids", [])
        }
        return {
            "events": events,
            "incidents": incidents,
            "correlated_groups": correlated_groups,
            "rule_gaps": rule_gaps,
            "event_count": summary["event_count"],
            "source_counts": summary["source_counts"],
            "incident_event_ids": incident_event_ids,
            "open_incidents": summary["open_incidents"],
            "rule_match_count": summary["rule_match_count"],
            "summary": summary,
            "suppressed_groups": suppressed_correlation_groups(snapshot_store),
        }
    finally:
        snapshot_store.close()


def suppressed_correlation_groups(store_target: Store | PostgreSQLStore | ResilientStore | None = None) -> list[dict[str, Any]]:
    active_store = store_target or store
    groups = rows(active_store, "correlated_groups", 10000)
    incident_event_ids = {
        event_id
        for incident in rows(active_store, "incidents", 10000)
        for event_id in incident.get("event_ids", [])
    }
    unique_groups: dict[str, dict[str, Any]] = {}
    for group in groups:
        correlation_id = str(group.get("correlation_id") or group.get("group_id") or group.get("id"))
        unique_groups.setdefault(correlation_id, group)

    linked_event_ids = list(dict.fromkeys(
        str(event_id)
        for group in unique_groups.values()
        for event_id in group.get("event_ids", [])
    ))
    event_fields = active_store.event_summaries_by_ids(linked_event_ids)
    events_by_id = {
        event.get("event_id"): event
        for event in event_fields
        if event.get("event_id")
    }

    suppressed = []
    for group in unique_groups.values():
        event_ids = group.get("event_ids", [])
        members = [events_by_id[event_id] for event_id in event_ids if event_id in events_by_id]
        results = {str(event.get("result", "")).casefold() for event in members}
        failed_count = sum(
            str(event.get("result", "")).casefold() in {"failed", "failure"}
            for event in members
        )
        has_success = bool(results.intersection({"success", "succeeded"}))
        ordinary_results = results.issubset({"success", "succeeded", "observed", "unknown", ""})
        benign_login_typo = failed_count <= 2 and has_success and results.issubset(
            {"failed", "failure", "success", "succeeded"}
        )
        has_suspicious_event = any(
            any(term in str(event.get("event_type", "")).casefold() for term in (
                "suspicious", "malware", "exfil", "port_scan", "unauthorized", "payroll",
            ))
            for event in members
        )
        if (
            members
            and not incident_event_ids.intersection(event_ids)
            and all(str(event.get("severity", "low")).lower() in {"low", "info", "notice", "debug"} for event in members)
            and (ordinary_results or benign_login_typo)
            and not has_suspicious_event
        ):
            suppressed.append(group)
    return suppressed


def audit(store: Store | PostgreSQLStore | ResilientStore, action: str, details: dict[str, Any]) -> None:
    store.add(
        "audit_log",
        {
            "action": action,
            "actor": st.session_state.get("username", "system"),
            "details": details,
        },
    )


def event_frame(events: list[dict[str, Any]]) -> pd.DataFrame:
    fields = (
        "event_id", "timestamp", "source_type", "source_name", "event_type",
        "severity", "user_id", "device_id", "source_ip", "action", "result",
        "target_resource", "validation_status", "ingested_via", "schema_validated",
    )
    source_labels = {
        "wazuh": "Wazuh",
        "syslog": "Syslog",
        "suricata": "Suricata",
    }
    return pd.DataFrame([
        {
            **{field: event.get(field) for field in fields},
            "source_type": source_labels.get(
                str(event.get("source_type") or "").casefold(),
                event.get("source_type"),
            ),
        }
        for event in events
    ])


def normalized_event_frame(events: list[dict[str, Any]]) -> pd.DataFrame:
    columns = (
        "timestamp",
        "source_type",
        "event_type",
        "severity",
        "user_id",
        "device_id",
        "source_ip",
        "action",
        "target_resource",
        "result",
    )
    return pd.DataFrame([{column: event.get(column) for column in columns} for event in events])


def _sequence_evidence(events: list[NormalizedEvent]) -> dict[str, Any]:
    return {
        "host": next((event.device_id for event in events if event.device_id), "workstation-fin-04"),
        "source_ip": next((event.source_ip for event in events if event.source_ip), "198.51.100.24"),
        **{
            source: [
                {
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "target_resource": event.target_resource,
                    "raw_event_reference": event.raw_event_reference or event.event_id,
                }
                for event in events if event.source_type == source
            ]
            for source in ("Wazuh", "Syslog", "Suricata")
        },
    }


def inject_live_demo_sequence(
    name: str,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    events = live_demo_sequences()[name]
    result = service.ingest_batch(events, progress_callback=progress_callback)
    event_ids = {item.get("event_id") for item in result.get("events", [])}
    incidents = [
        incident for incident in result.get("incidents", [])
        if event_ids.intersection(incident.get("event_ids", []))
    ]
    accessed = sorted({
        event.target_resource for event in events if event.target_resource
    })
    processing = result.get("processing_result", {})
    summary = {
        "name": name,
        "events": result.get("events", []),
        "user": events[0].user_id if events else "unknown",
        "source_ip": events[0].source_ip if events else "unknown",
        "device": events[0].device_id if events else "unknown",
        "accessed_resources": accessed,
        "sources": processing.get("contributing_sources", []),
        "processing_result": processing,
        "verdict": processing.get("verdict", "NOT_ESCALATED"),
        "incident_numbers": [item.get("incident_number") for item in incidents],
        "rule_gaps": result.get("rule_gaps", []),
        "incidents": incidents,
    }
    audit(store, "live_demo_sequence_injected", {"sequence": name, "event_ids": sorted(event_ids)})
    return summary


def _error_message(error: Exception) -> str:
    return f"{type(error).__name__}: {error}"


@st.cache_resource
def cached_telemetry_injector(
    db_path: str,
    source_mode: str,
    source_path: str,
    poll_seconds: int,
    attack_interval_seconds: int,
) -> TelemetryInjector:
    source_config = json.loads(source_path) if source_path.startswith("{") else {}
    source = MultiSourceTelemetrySource(source_mode, source_config)
    return TelemetryInjector(
        HubService(create_resilient_store(db_path)),
        source,
        poll_seconds=poll_seconds,
        attack_interval_seconds=attack_interval_seconds,
    )


def configured_telemetry_injector() -> TelemetryInjector | None:
    config = st.session_state.get("telemetry_stream_config")
    return cached_telemetry_injector(*config) if config else None


@st.cache_resource
def live_stream_source(source_mode: str, source_path: str) -> MultiSourceTelemetrySource:
    configured_paths = json.loads(source_path) if source_path.startswith("{") else {}
    return MultiSourceTelemetrySource(
        source_mode,
        configured_paths,
        dataset_limit={"wazuh": 100, "syslog": 100, "suricata": 100},
        include_host_telemetry=False,
    )


@st.cache_resource
def cached_hub_service(path: str) -> HubService:
    return HubService(create_resilient_store(path))


class DistributedPipeline:
    def __init__(self) -> None:
        self.error: str | None = None
        self.started_at: str | None = None

    def _compose(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "compose", *arguments],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def start(self) -> None:
        self.error = None
        self.started_at = None
        if kafka_status() != "CONNECTED":
            raise RuntimeError(
                "Kafka is not reachable. Start the Kafka service and set "
                "KAFKA_BOOTSTRAP_SERVERS before starting the distributed stream."
            )
        if not operational_database_path().startswith(("postgresql://", "postgres://")):
            raise RuntimeError(
                "Distributed mode requires PostgreSQL. Set PSAIAC_DATABASE_URL to a PostgreSQL DSN."
            )
        try:
            postgres = create_store()
            try:
                postgres.count("normalized_events")
            finally:
                postgres.close()
            worker_status = self.status()
            if any(worker_status.get(name) != "RUNNING" for name in ("spark", "pipeline-consumer")):
                raise RuntimeError(
                    "Start the Spark and persistence containers with "
                    "`docker compose up -d --build spark pipeline-consumer`."
                )
        except Exception as error:
            self.error = _error_message(error)
            raise RuntimeError(self.error) from error
        self.started_at = datetime.now(timezone.utc).isoformat()

    def stop(self) -> None:
        if self.started_at is None:
            return
        try:
            result = self._compose("stop", "spark", "pipeline-consumer")
            if result.returncode:
                self.error = (result.stderr or result.stdout).strip()
        except (OSError, subprocess.SubprocessError) as error:
            self.error = _error_message(error)
        self.started_at = None

    def status(self) -> dict[str, Any]:
        try:
            result = self._compose("ps", "--status", "running", "--services")
        except (OSError, subprocess.SubprocessError) as error:
            self.error = _error_message(error)
            return {"spark": "UNAVAILABLE", "pipeline-consumer": "UNAVAILABLE"}
        if result.returncode:
            self.error = (result.stderr or result.stdout).strip()
            return {"spark": "UNAVAILABLE", "pipeline-consumer": "UNAVAILABLE"}
        running = set(result.stdout.splitlines())
        return {
            name: "RUNNING" if name in running else "OFFLINE"
            for name in ("spark", "pipeline-consumer")
        }

    def log_output(self) -> str:
        try:
            result = self._compose("logs", "--no-color", "--tail", "100", "spark", "pipeline-consumer")
        except (OSError, subprocess.SubprocessError) as error:
            return _error_message(error)
        return (result.stdout + result.stderr).strip()


@st.cache_resource
def distributed_pipeline() -> DistributedPipeline:
    return DistributedPipeline()


@st.cache_resource
def syslog_background_collector() -> SyslogBackgroundCollector:
    return SyslogBackgroundCollector(
        service,
        os.getenv("PSAIAC_SYSLOG_HOST", "127.0.0.1"),
        int(os.getenv("PSAIAC_SYSLOG_PORT", "5514")),
    )


def stop_stream() -> None:
    injector = configured_telemetry_injector()
    if injector is not None:
        injector.stop()
    distributed_pipeline().stop()
    syslog_background_collector().stop()
    st.session_state.live_running = False
    st.session_state.stream_active = False


def start_stream() -> None:
    st.session_state.live_stream_error = None
    distributed_mode = os.getenv("PSAIAC_PIPELINE_MODE", "local").strip().lower() == "distributed"
    if distributed_mode:
        try:
            distributed_pipeline().start()
            st.session_state.live_running = True
            st.session_state.stream_active = True
        except (OSError, RuntimeError, ValueError, ImportError) as error:
            st.session_state.live_stream_error = _error_message(error)
            st.session_state.live_running = False
        return

    source_mode = st.session_state.get(
        "stream_source_mode",
        DEFAULT_COLLECTION_MODE,
    )
    source_path = json.dumps(
        {
            "wazuh": str(st.session_state.get("stream_wazuh_path", "")).strip(),
            "syslog": str(st.session_state.get("stream_syslog_path", "")).strip(),
            "suricata": str(st.session_state.get("stream_suricata_path", "")).strip(),
        }
    )
    poll_seconds = int(st.session_state.get("stream_poll_seconds", 2))
    config = (database_path(), source_mode, source_path, poll_seconds, 31536000)
    try:
        live_stream_source(source_mode, source_path)
    except (OSError, ImportError, RuntimeError, ValueError) as error:
        st.session_state.live_stream_error = _error_message(error)
        return
    st.session_state.telemetry_stream_config = config
    st.session_state.live_running = True
    st.session_state.stream_active = True
    st.session_state.stream_cycle_count = 0
    st.session_state.stream_events_count = 0


def process_active_stream_cycle() -> None:
    if not st.session_state.get("stream_active"):
        return
    if os.getenv("PSAIAC_PIPELINE_MODE", "local").strip().lower() == "distributed":
        return
    config = st.session_state.get("telemetry_stream_config")
    if not config:
        st.session_state.live_stream_error = "Stream is active but has no source configuration."
        st.session_state.stream_active = False
        st.session_state.live_running = False
        return
    _, source_mode, source_path, _, _ = config
    try:
        batch = live_stream_source(source_mode, source_path).read_stream_batch(events_per_source=8)
        service.ingest_batch(batch)
        st.session_state.stream_events_count += len(batch)
        st.session_state.stream_cycle_count += 1
        st.session_state.live_stream_error = None
    except (OSError, ImportError, RuntimeError, ValueError) as error:
        st.session_state.live_stream_error = _error_message(error)
        st.session_state.stream_active = False
        st.session_state.live_running = False


def render_authentication_gate() -> None:
    st.markdown(
        """
        <style>
        .soc-login-shell {
            min-height: 82vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background: radial-gradient(circle at top, rgba(34,211,238,0.22), transparent 40%), linear-gradient(180deg, rgba(15,23,42,0.94), rgba(2,6,23,0.98));
        }
        .soc-login-card {
            width: 100%;
            padding: 2rem 1.6rem 1.4rem 1.6rem;
            border-radius: 22px;
            border: 1px solid rgba(56, 189, 248, 0.45);
            background: rgba(15, 23, 42, 0.72);
            backdrop-filter: blur(16px);
            box-shadow: 0 18px 40px rgba(14, 165, 233, 0.18), inset 0 0 22px rgba(59, 130, 246, 0.12);
            background-image: linear-gradient(rgba(255,255,255,0.02), rgba(255,255,255,0.01)), linear-gradient(rgba(56, 189, 248, 0.14) 1px, transparent 1px), linear-gradient(90deg, rgba(56, 189, 248, 0.08) 1px, transparent 1px);
            background-size: auto, 26px 26px, 26px 26px;
            background-position: center, center, center;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
    _, auth_col, _ = st.columns([1.2, 1.6, 1.2])
    with auth_col:
        st.markdown("<div class='soc-login-card'>", unsafe_allow_html=True)
        st.markdown("### PSAIAC_98 SOC")
        st.caption("Secure administrator access · Unified security telemetry")
        if st.button("⚡ Instant SOC Operator Sign-In (arjun)", type="primary", key="instant_admin_signin"):
            default_email = "arjun@psaiac98.local"
            default_password = "Arjun@2026"
            if not admin_manager.has_admin():
                try:
                    admin_manager.create_admin(
                        name="Arjun Operational Lead",
                        username="arjun",
                        email=default_email,
                        password=default_password,
                        organization="PSAIAC_98",
                        department="SOC Operations",
                        role="Chief Security Administrator",
                        security_pin="246813",
                    )
                except ValueError as error:
                    st.error(str(error))
                    st.stop()
            account = admin_manager.get_admin(default_email) or admin_manager.get_admin("arjun")
            if account and admin_manager.verify_login(account["email"], default_password, "246813"):
                st.session_state.admin_profile = {
                    "name": account["name"],
                    "email": account["email"],
                    "organization": account["organization"],
                    "department": account.get("department", "Security"),
                    "role": account.get("role", "Administrator"),
                    "session_started": datetime.now(timezone.utc).isoformat(),
                }
                st.session_state.username = account["email"]
                st.rerun()
            else:
                st.info("No matching demo admin account is present. Use the Sign in tab or create a new administrator account to continue.")
        signup_tab, signin_tab = st.tabs(["First-time setup", "Sign in"])
    with signup_tab:
        if admin_manager.has_admin():
            st.info("Administrator setup is complete. Sign in to continue.")
        else:
            st.caption("Create the initial administrator account. Passwords and optional PINs are stored as bcrypt hashes.")
            name = st.text_input("Full name", key="signup_name")
            email = st.text_input("Official work email", key="signup_email")
            organization = st.text_input("Organization", key="signup_organization")
            department = st.text_input("Department", key="signup_department")
            role = st.selectbox(
                "Administrator role",
                ["Chief Security Administrator", "SOC Analyst", "Security Administrator"],
                key="signup_role",
            )
            password = st.text_input("Strong password", type="password", key="signup_password")
            confirm = st.text_input("Confirm password", type="password", key="signup_confirm")
            checks = (
                len(password) >= 8,
                bool(re.search(r"[A-Z]", password)),
                bool(re.search(r"[a-z]", password)),
                bool(re.search(r"\d", password)),
                bool(re.search(r"[^A-Za-z0-9]", password)),
            )
            strength = sum(checks)
            st.progress(strength / len(checks), text=f"Password strength · {strength}/5 checks")
            pin = st.text_input("Optional administrator PIN (6+ digits)", type="password", key="signup_pin")
            if st.button("Create administrator account", type="primary", key="signup_submit"):
                if password != confirm:
                    st.error("Password confirmation does not match.")
                else:
                    try:
                        admin_manager.create_admin(
                            name=name,
                            username=email,
                            email=email,
                            password=password,
                            organization=organization,
                            department=department,
                            role=role,
                            security_pin=pin,
                        )
                    except ValueError as error:
                        st.error(str(error))
                    else:
                        st.success("Administrator created. Sign in to continue.")

    with signin_tab:
        email = st.text_input("Work email", key="signin_email")
        password = st.text_input("Password", type="password", key="signin_password")
        pin = st.text_input("Security PIN (if configured)", type="password", key="signin_pin")
        if st.button("Sign in", type="primary", key="signin_submit"):
            if admin_manager.verify_login(email, password, pin):
                account = admin_manager.get_admin(email)
                if account is None:
                    st.error("Administrator account could not be loaded after authentication.")
                else:
                    st.session_state.admin_profile = {
                        "name": account["name"],
                        "email": account["email"],
                        "organization": account["organization"],
                        "department": account.get("department", "Security"),
                        "role": account.get("role", "Administrator"),
                        "session_started": datetime.now(timezone.utc).isoformat(),
                    }
                    st.session_state.username = account["email"]
                    st.rerun()
            else:
                st.error("Invalid email, password, or security PIN.")
        st.markdown("</div>", unsafe_allow_html=True)


def initials(name: str) -> str:
    parts = [part for part in name.split() if part]
    return "".join(part[0].upper() for part in parts[:2]) or "SO"


def workspace_overview() -> None:
    st.button("Refresh dashboard data", key="dashboard_refresh_data")
    query_started = time.perf_counter()
    summary = store.dashboard_summary()
    logger.info(
        "Dashboard SQL aggregates completed in %.1f ms.",
        (time.perf_counter() - query_started) * 1000,
    )
    suppression_started = time.perf_counter()
    suppressed_count = len(suppressed_correlation_groups(store))
    logger.info(
        "Dashboard suppression summary completed in %.1f ms for %d groups.",
        (time.perf_counter() - suppression_started) * 1000,
        suppressed_count,
    )
    metrics = (
        ("Total Events", summary["event_count"]),
        ("Sources", sum(summary["source_counts"].get(source, 0) > 0 for source in ("Wazuh", "Syslog", "Suricata"))),
        ("Correlation Windows", summary["group_count"]),
        ("Rule Matches", summary["rule_match_count"]),
        ("Rule Gaps", summary["gap_count"]),
        ("Suppressed / Non-Escalated", suppressed_count),
        ("Open Incidents", summary["open_incidents"]),
    )
    with st.container(horizontal=True):
        for label, value in metrics:
            st.metric(label, f"{value:,}" if isinstance(value, (int, float)) else str(value), border=True)

    with st.container(border=True):
        st.subheader("Telemetry & threat classification by source")
        if summary["source_breakdown"]:
            chart_started = time.perf_counter()
            st.bar_chart(
                pd.DataFrame(summary["source_breakdown"]),
                x="Source",
                y="Events",
                color="Category",
                stack=False,
                height=280,
            )
            logger.info(
                "Dashboard source chart construction/serialization completed in %.1f ms.",
                (time.perf_counter() - chart_started) * 1000,
            )
        else:
            st.info("No normalized events are available for the source breakdown.")

    with st.container(border=True):
        st.subheader("Detection and decision reduction funnel")
        funnel = pd.DataFrame([
            {"Stage": "Normalized events", "Events": summary["event_count"]},
            {"Stage": "Correlation windows", "Events": summary["group_count"]},
            {"Stage": "Detections / anomalies", "Events": summary["incident_count"] + summary["gap_count"]},
            {"Stage": "Suppressed / non-escalated", "Events": suppressed_count},
            {"Stage": "Actionable incidents", "Events": summary["open_incidents"]},
        ])
        chart_started = time.perf_counter()
        figure = go.Figure(go.Funnel(
            x=funnel["Events"],
            y=funnel["Stage"],
            textinfo="value+text",
            marker={"color": ["#3B82F6", "#06B6D4", "#10B981", "#F97316", "#3B82F6"]},
        ))
        figure.update_xaxes(tickformat="d", dtick=1, rangemode="tozero")
        figure.update_layout(
            template="plotly_dark",
            showlegend=False,
            margin=dict(l=8, r=8, t=8, b=8),
        )
        st.plotly_chart(figure, width="stretch", config={"displayModeBar": False})
        logger.info(
            "Dashboard funnel construction/serialization completed in %.1f ms.",
            (time.perf_counter() - chart_started) * 1000,
        )

    with st.container(border=True):
        st.subheader("Recent event trend")
        if summary["recent_trend"]:
            chart_started = time.perf_counter()
            st.line_chart(
                pd.DataFrame(summary["recent_trend"]),
                x="Date",
                y="Events",
                height=260,
            )
            logger.info(
                "Dashboard trend chart construction/serialization completed in %.1f ms.",
                (time.perf_counter() - chart_started) * 1000,
            )
        else:
            st.info("No timestamped normalized events are available for a trend.")

    with st.container(border=True):
        st.subheader("Event severity distribution")
        severity_rows = [
            {"Severity": severity.title(), "Events": count}
            for severity, count in summary["severity_counts"].items()
        ]
        if severity_rows:
            chart_started = time.perf_counter()
            st.bar_chart(
                pd.DataFrame(severity_rows),
                x="Severity",
                y="Events",
                height=240,
            )
            logger.info(
                "Dashboard severity chart construction/serialization completed in %.1f ms.",
                (time.perf_counter() - chart_started) * 1000,
            )
        else:
            st.info("No severity values are stored for normalized events.")

    incident_rows = store.list_page("incidents", 30)
    event_ids = list(dict.fromkeys(
        str(event_id)
        for incident in incident_rows
        for event_id in incident.get("event_ids", [])
    ))
    events_by_id = {
        event.get("event_id"): event
        for event in store.event_summaries_by_ids(event_ids)
        if event.get("event_id")
    }
    score_rows = []
    for incident in incident_rows:
        members = [
            NormalizedEvent.from_dict(events_by_id[event_id])
            for event_id in incident.get("event_ids", [])
            if event_id in events_by_id
        ]
        if members:
            risk_score = assess(members)["score"]
            score_rows.append({
                "Incident": incident.get("incident_number", incident.get("rule_id")),
                "Composite risk points": risk_score,
                "Escalation": "At or above medium" if risk_score >= 4 else "Below medium",
            })
    with st.container(border=True):
        st.subheader("Persisted incident risk points vs. medium threshold")
        if score_rows:
            chart_started = time.perf_counter()
            st.bar_chart(
                pd.DataFrame(score_rows),
                x="Incident",
                y="Composite risk points",
                color="Escalation",
                height=280,
            )
            logger.info(
                "Dashboard incident-risk chart construction/serialization completed in %.1f ms for %d records.",
                (time.perf_counter() - chart_started) * 1000,
                len(score_rows),
            )
            st.caption("Composite risk points range from 0–12; medium escalation begins at 4.")
        else:
            st.write("No incidents have persisted risk scores to chart.")

    st.subheader("Incident investigation")
    workspace_incidents(include_table=False)


@st.cache_data(show_spinner=False)
def _count_nonempty_file_lines(paths: tuple[tuple[str, int, int], ...]) -> int:
    total = 0
    for path, _, _ in paths:
        with Path(path).open(encoding="utf-8") as source:
            total += sum(bool(line.strip()) for line in source)
    return total


def source_file_event_count(paths: tuple[Path, ...]) -> int:
    file_signatures = []
    for path in paths:
        if not path.is_file() or not os.access(path, os.R_OK):
            raise OSError(f"Telemetry file is unavailable or unreadable: {path}")
        stat = path.stat()
        file_signatures.append((str(path.resolve()), stat.st_mtime_ns, stat.st_size))
    return _count_nonempty_file_lines(tuple(file_signatures))


def display_source_path(path: Path) -> str:
    resolved_path = path.resolve()
    try:
        return str(resolved_path.relative_to(PROJECT_ROOT))
    except ValueError:
        return str(resolved_path)


def render_source_status_cards() -> None:
    try:
        suricata_path = ensure_local_suricata_feed()
    except (OSError, ValueError) as error:
        suricata_path = Path(os.getenv("SURICATA_EVE_PATH", "Suricata EVE feed"))
        st.error(f"Suricata feed could not be provisioned: {_error_message(error)}")
    wazuh_path = Path(
        os.getenv("WAZUH_ALERTS_PATH", str(DEFAULT_BENCHMARK_PATHS["wazuh"]))
    )
    syslog_path_value = os.getenv("PSAIAC_SYSLOG_DATASET_PATH")
    syslog_paths = (
        tuple(Path(item.strip()) for item in syslog_path_value.split(";") if item.strip())
        if syslog_path_value
        else tuple(Path(item) for item in DEFAULT_BENCHMARK_PATHS["syslog"])
    )
    file_counts: dict[str, int] = {}
    source_paths = {
        "Wazuh": (wazuh_path,),
        "Syslog": syslog_paths,
        "Suricata": (suricata_path,),
    }
    for name, paths in source_paths.items():
        try:
            file_counts[name] = source_file_event_count(paths)
        except OSError as error:
            file_counts[name] = 0
            st.error(f"{name} telemetry file: {_error_message(error)}")

    stored_events = rows(store, "normalized_events", 10000)
    stored_source_counts = {
        source_type: sum(
            str(event.get("source_type") or "").casefold() == source_type for event in stored_events
        )
        for source_type in ("wazuh", "syslog", "suricata")
    }
    simulated_sources = {
        str(event.get("source_type") or "").casefold()
        for event in stored_events
        if isinstance(event.get("raw_payload"), dict)
        and event["raw_payload"].get("telemetry_origin") == "SIMULATED"
    }
    source_definitions = (
        ("Wazuh", "wazuh"),
        ("Syslog", "syslog"),
        ("Suricata", "suricata"),
    )
    adapters = (
        (
            name,
            (
                "SIMULATED"
                if source_key in simulated_sources
                else "DATASET" if file_counts[name] else "OFFLINE"
            ),
            f"Stored: {stored_source_counts[source_key]:,} events · "
            f"{file_counts[name]:,} bundled dataset records",
        )
        for name, source_key in source_definitions
    )
    columns = st.columns(3)
    for column, (name, status, detail) in zip(columns, adapters):
        with column:
            with st.container(border=True):
                st.markdown(f"#### {name}")
                st.metric("Source status", status)
                st.caption(detail)


def _timestamp_is_recent(value: Any, max_age_seconds: int = 120) -> bool:
    if not isinstance(value, str):
        return False
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - timestamp.astimezone(timezone.utc)).total_seconds()
    return -5 <= age <= max_age_seconds


def render_stream_status() -> None:
    if not st.session_state.get("live_running"):
        st.caption("Stream is stopped.")
        if st.session_state.get("live_stream_error"):
            st.error(st.session_state.live_stream_error)
        return

    distributed_mode = os.getenv("PSAIAC_PIPELINE_MODE", "local").strip().lower() == "distributed"
    if distributed_mode:
        worker_status = distributed_pipeline().status()
        kafka_reachable = kafka_status() == "CONNECTED"
        if kafka_reachable and worker_status and all(
            value == "RUNNING" for value in worker_status.values()
        ):
            st.success(
                "Kafka is reachable and both distributed containers are running. "
                "Processed-event proof is shown in the pipeline status panel."
            )
        else:
            st.warning("Distributed pipeline is not fully verified.")
        if worker_status:
            st.dataframe(
                pd.DataFrame([
                    {"Component": component, "Container process": status}
                    for component, status in worker_status.items()
                ]),
                width="stretch",
                hide_index=True,
            )
        if not kafka_reachable or not worker_status or any(value != "RUNNING" for value in worker_status.values()):
            log_output = distributed_pipeline().log_output()
            if log_output:
                st.error(log_output)
    else:
        st.caption(
            f"Local processing active · {st.session_state.get('stream_events_count', 0):,} "
            "source events processed. Kafka and Spark are not used in this mode."
        )
    syslog_error = syslog_background_collector().error
    if syslog_error:
        st.error(f"Syslog UDP collector: {syslog_error}")
def _generate_baseline_telemetry() -> str:
    run_id = f"RUN-{event_id().replace('-', '')[:12].upper()}"
    raw_records = generate_raw_baseline_batch(run_id)
    distributed_mode = os.getenv("PSAIAC_PIPELINE_MODE", "local").strip().lower() == "distributed"
    if distributed_mode:
        distributed_pipeline().start()
    service.ingest_raw_batch(raw_records, scenario_run_id=run_id)
    st.session_state.baseline_last_run_id = run_id
    return run_id


@st.fragment(run_every="2s")
def workspace_ingestion() -> None:
    st.caption("Wazuh-format, Syslog, and Suricata EVE records are generated locally for this demonstration.")
    running = bool(st.session_state.get("baseline_telemetry_running"))
    start_column, stop_column, batch_column = st.columns(3)
    with start_column:
        start_clicked = st.button(
            "Start baseline telemetry",
            key="baseline_telemetry_start",
            type="primary",
            disabled=running,
        )
    with stop_column:
        stop_clicked = st.button(
            "Stop telemetry",
            key="baseline_telemetry_stop",
            disabled=not running,
        )
    with batch_column:
        batch_clicked = st.button("Generate small batch", key="baseline_telemetry_batch")

    if start_clicked:
        st.session_state.baseline_telemetry_running = True
        running = True
    if stop_clicked:
        st.session_state.baseline_telemetry_running = False
        running = False

    if batch_clicked or running:
        try:
            run_id = _generate_baseline_telemetry()
        except (OSError, RuntimeError, ValueError) as error:
            st.session_state.baseline_telemetry_running = False
            st.error(_error_message(error))
        except Exception:
            logger.exception("Failed to generate or ingest baseline telemetry.")
            st.error("Baseline telemetry could not be ingested. Check the service status and logs.")
        else:
            st.caption(f"Most recent generator batch: {run_id}")

    raw_events = rows(store, "raw_events", 150)
    raw_by_source = {
        source: [
            item for item in raw_events
            if str(item.get("source_type", "")).casefold() == source.casefold()
        ]
        for source in ("Wazuh", "Syslog", "Suricata")
    }
    source_columns = st.columns(3)
    for column, (source, records) in zip(source_columns, raw_by_source.items()):
        with column:
            latest = records[0] if records else {}
            with st.container(border=True):
                st.markdown(f"#### {source}")
                st.metric("Mode", "SIMULATED")
                st.caption(
                    "Generated/received: "
                    f"{store.count_matching('raw_events', {'source_type': source}):,}"
                )
                st.caption(f"Latest event: {latest.get('timestamp', 'No events yet')}")
                st.caption(f"Status: {latest.get('processing_status', 'WAITING')}")

    source_options = ["All", "Wazuh", "Syslog", "Suricata"]
    selected_source = st.selectbox(
        "Filter raw telemetry",
        source_options,
        key="raw_telemetry_source_filter",
    )
    filtered = raw_events if selected_source == "All" else [
        item for item in raw_events
        if str(item.get("source_type", "")).casefold() == selected_source.casefold()
    ]
    if not filtered:
        st.info("No raw source records have been generated yet.")
        return
    st.dataframe(
        pd.DataFrame([
            {
                "Raw event ID": item.get("raw_event_id"),
                "Timestamp": item.get("timestamp"),
                "Source": item.get("source_name"),
                "Status": item.get("processing_status"),
                "Run ID": item.get("scenario_run_id"),
            }
            for item in filtered
        ]),
        width="stretch",
        hide_index=True,
    )
    selected_raw_id = st.selectbox(
        "Inspect raw event",
        [str(item.get("raw_event_id")) for item in filtered],
        key="raw_telemetry_event_selection",
    )
    selected_raw = next(
        item for item in filtered
        if str(item.get("raw_event_id")) == selected_raw_id
    )
    st.markdown("#### Source record as received")
    st.json(selected_raw.get("raw_payload", {}))


def workspace_stream_processing() -> None:
    st.caption("Counters and component states are read from persisted pipeline records and actual health checks.")
    raw_counts = store.count_by_field("raw_events", "processing_status")
    recent_raw_events = rows(store, "raw_events", 10000)
    kafka_published_events = [
        item for item in recent_raw_events
        if isinstance(item.get("kafka_receipt"), dict)
    ]
    kafka_published = len(kafka_published_events)
    spark_consumed = store.count_matching(
        "normalized_events",
        {"ingested_via": "spark_structured_streaming"},
    )
    normalized_count = store.count("normalized_events")
    processing_failures = sum(
        raw_counts.get(status, 0)
        for status in ("FAILED", "VALIDATION_FAILED")
    )
    metric_columns = st.columns(5)
    metrics = (
        ("Raw events", store.count("raw_events")),
        ("Kafka published", kafka_published),
        ("Spark consumed", spark_consumed),
        ("Normalized", normalized_count),
        ("Processing failures", processing_failures),
    )
    for column, (label, value) in zip(metric_columns, metrics):
        column.metric(label, f"{value:,}")

    distributed_mode = os.getenv("PSAIAC_PIPELINE_MODE", "local").strip().lower() == "distributed"
    broker_status = kafka_status()
    recent_kafka_publish = any(
        _timestamp_is_recent(item.get("kafka_published_at"))
        for item in kafka_published_events
    )
    spark_health = next(
        (
            item for item in rows(store, "telemetry_health", 100)
            if item.get("component") == "spark_structured_streaming"
        ),
        {},
    )
    spark_verified_recently = _timestamp_is_recent(spark_health.get("last_processed_at"))
    kafka_state = (
        "RUNNING"
        if distributed_mode and broker_status == "CONNECTED" and recent_kafka_publish
        else "CONNECTED (idle)" if broker_status == "CONNECTED"
        else "OFFLINE"
    )
    spark_state = (
        "RUNNING"
        if distributed_mode and spark_verified_recently and spark_consumed > 0
        else "IDLE (previously verified)"
        if distributed_mode and spark_consumed > 0
        else "WAITING FOR VERIFIED PROCESSING"
        if distributed_mode
        else "OFFLINE"
    )
    active_store = getattr(store, "_store", store)
    database_name = (
        "PostgreSQL"
        if isinstance(active_store, PostgreSQLStore)
        else "SQLite fallback"
        if getattr(store, "using_fallback", False)
        else "SQLite"
    )
    components = [
        {"Stage": "Raw telemetry", "Status": "SIMULATED generator", "Detail": f"{store.count('raw_events'):,} persisted raw records"},
        {"Stage": "Kafka", "Status": kafka_state, "Detail": f"{kafka_published:,} messages acknowledged"},
        {"Stage": "Spark Structured Streaming", "Status": spark_state, "Detail": f"{spark_consumed:,} normalized events consumed"},
        {"Stage": "Local normalizer", "Status": "ACTIVE" if not distributed_mode else "NOT USED", "Detail": f"{normalized_count - spark_consumed:,} normalized events"},
        {"Stage": "Operational database", "Status": "CONNECTED", "Detail": f"{database_name} · live query returned {normalized_count:,} normalized records"},
    ]
    st.dataframe(pd.DataFrame(components), width="stretch", hide_index=True)
    if not distributed_mode:
        st.info("Local mode normalizes and processes events through HubService. Kafka and Spark are offline and are not represented as processing stages.")
    run_rows = rows(store, "processing_runs", 50)
    if run_rows:
        st.markdown("#### Recent processing runs")
        st.dataframe(
            pd.DataFrame([
                {
                    "Run ID": item.get("run_id"),
                    "Backend": item.get("backend"),
                    "Status": item.get("pipeline_status"),
                    "Raw events": item.get("raw_event_count"),
                    "Normalized events": len(item.get("normalized_event_ids", [])),
                }
                for item in run_rows
            ]),
            width="stretch",
            hide_index=True,
        )


def workspace_normalization() -> None:
    st.caption("Normalized events are persisted after the local adapter or Spark normalizer.")
    events = rows(store, "normalized_events", 300)
    invalid_count = store.count_matching(
        "normalized_events",
        {"validation_status": "invalid"},
    )
    event_count = store.count("normalized_events")
    metric_columns = st.columns(3)
    metric_columns[0].metric("Events stored", event_count)
    metric_columns[1].metric("Valid", event_count - invalid_count)
    metric_columns[2].metric("Validation failures", invalid_count)
    if not events:
        st.info("No normalized events have been persisted yet.")
        return
    filtered = events
    source_options = sorted({str(item.get("source_type") or "unknown") for item in events})
    selected_sources = st.multiselect("Filter sources", source_options, default=source_options)
    filtered = [item for item in filtered if (item.get("source_type") or "unknown") in selected_sources]
    validation = st.selectbox("Validation status", ["All", "valid", "invalid"], key="event_validation_filter")
    if validation != "All":
        filtered = [item for item in filtered if item.get("validation_status", "valid") == validation]
    st.dataframe(normalized_event_frame(filtered), width="stretch", hide_index=True)
    if filtered:
        selected_id = st.selectbox("Inspect event", [item["event_id"] for item in filtered], key="normalized_event_select")
        selected = next(item for item in filtered if item["event_id"] == selected_id)
        raw_event = (
            store.find("raw_events", {"raw_event_id": selected.get("raw_event_id")})
            if selected.get("raw_event_id")
            else None
        )
        raw_column, canonical_column = st.columns(2)
        with raw_column:
            st.markdown("#### Raw event")
            st.json(
                raw_event.get("raw_payload", {})
                if raw_event
                else selected.get("raw_payload", {})
            )
        with canonical_column:
            st.markdown("#### Normalized event")
            st.json({
                field: selected.get(field)
                for field in NormalizedEvent.__dataclass_fields__
                if field != "is_synthetic"
            })
        st.markdown("#### Integrity")
        integrity = selected.get("integrity") or {}
        if integrity.get("sha256"):
            verified_payload = (
                raw_event.get("raw_payload")
                if raw_event
                else selected.get("raw_payload")
            )
            payload = json.dumps(verified_payload, sort_keys=True, default=str).encode("utf-8")
            checked = verify(payload, integrity["sha256"])
            if checked.get("integrity_status") == "VALID":
                st.success(f"VALID · SHA-256 · {integrity['sha256']}")
            else:
                st.error(f"INVALID · SHA-256 · {integrity['sha256']}")
        else:
            st.error("INVALID · No SHA-256 digest is stored for this event.")


def render_correlation_module() -> None:
    st.markdown("### Correlated events across the five-minute sliding window")
    st.caption("Persisted windows require shared actor, source IP, host, session, or target context and Δt ≤ 300 seconds.")
    events_by_id = {
        item.get("event_id"): item for item in rows(store, "normalized_events")
        if item.get("event_id")
    }
    groups = [
        group for group in rows(store, "correlated_groups", 10000)
        if 3 <= len(group.get("event_ids", [])) <= 25
    ]
    if not groups:
        st.info("No correlated event groups are stored.")
        return
    incidents = rows(store, "incidents", 10000)
    st.dataframe(
        pd.DataFrame([
            {
                "Correlation ID": group.get("correlation_id", group.get("group_id")),
                "Sources": ", ".join(
                    source for source in ("Wazuh", "Syslog", "Suricata")
                    if source in group.get("corroborated_sources", [])
                ),
                "Events": group.get("event_count", len(group.get("event_ids", []))),
                "User": next((
                    events_by_id[item].get("user_id")
                    for item in group.get("event_ids", [])
                    if item in events_by_id and events_by_id[item].get("user_id")
                ), "unknown"),
                "Source IP": next((
                    events_by_id[item].get("source_ip")
                    for item in group.get("event_ids", [])
                    if item in events_by_id and events_by_id[item].get("source_ip")
                ), "unknown"),
                "Target Resource (Accessed Files)": ", ".join(sorted({
                    str(events_by_id[item].get("target_resource"))
                    for item in group.get("event_ids", [])
                    if item in events_by_id and events_by_id[item].get("target_resource")
                })),
                "Rule match": next((
                    incident.get("matched_rule_id", incident.get("rule_id"))
                    for incident in incidents
                    if set(incident.get("event_ids", [])).intersection(group.get("event_ids", []))
                ), "None"),
                "Risk score": next((
                    incident.get("risk_score", incident.get("score"))
                    for incident in incidents
                    if set(incident.get("event_ids", [])).intersection(group.get("event_ids", []))
                ), None),
                "Window (s)": group.get("time_window_seconds"),
                "Status": "INCIDENT" if any(
                    set(incident.get("event_ids", [])).intersection(group.get("event_ids", []))
                    for incident in incidents
                ) else "CORRELATED",
            }
            for group in groups
        ]),
        width="stretch",
        hide_index=True,
    )
    group_ids = [str(group.get("correlation_id") or group.get("group_id")) for group in groups]
    selected_group_id = st.selectbox("Inspect correlation window", group_ids, key="correlation_window_selection")
    selected_group = next(
        group for group in groups
        if str(group.get("correlation_id") or group.get("group_id")) == selected_group_id
    )
    members = [
        events_by_id[event_id]
        for event_id in selected_group.get("event_ids", [])
        if event_id in events_by_id
    ]
    st.write({
        "window_id": selected_group_id,
        "start": min((event.get("timestamp") for event in members if event.get("timestamp")), default=None),
        "end": max((event.get("timestamp") for event in members if event.get("timestamp")), default=None),
        "contributing_sources": selected_group.get("corroborated_sources", []),
        "actor": selected_group.get("user_id"),
        "source_ip": selected_group.get("source_ip"),
        "targets": sorted({event.get("target_resource") for event in members if event.get("target_resource")}),
        "event_count": len(members),
        "reason": selected_group.get("reason"),
    })
    if members:
        st.dataframe(
            event_frame(sorted(members, key=lambda item: item.get("timestamp") or "")),
            width="stretch",
            hide_index=True,
        )


def render_rule_engine_module() -> None:
    st.markdown("### Active deterministic multi-source rules")
    st.dataframe(
        pd.DataFrame([
            {
                "Rule ID": rule.rule_id,
                "Name": rule.name,
                "Threshold": rule.threshold,
                "Window (s)": rule.window_seconds,
                "Severity": rule.severity,
                "Purpose": rule.explanation,
            }
            for rule in RULES
        ]),
        width="stretch",
        hide_index=True,
    )
    active_rules = [
        item for item in rows(store, "rules")
        if item.get("status") == "ACTIVE" and item.get("rule_id")
    ]
    st.markdown("#### Administrator-approved rules")
    if active_rules:
        st.dataframe(pd.DataFrame(active_rules), width="stretch", hide_index=True)
    else:
        st.info("No evolved candidate rules are active.")
    events_by_id = {
        event.event_id: event for event in service.events
    }
    stored_incidents = [
        item for item in rows(store, "incidents")
        if item.get("classification_tag") == "[Rule-Based Signature Match]"
    ]
    incidents = {
        (item.get("rule_id"), tuple(item.get("event_ids", []))): item
        for item in stored_incidents
    }
    st.markdown("#### Matched windows · [Rule-Based Signature Match]")
    if incidents:
        matched_rows = []
        for incident in incidents.values():
            event_ids = set(incident.get("event_ids", []))
            related = next((
                group for group in rows(store, "correlated_groups", 10000)
                if event_ids.intersection(group.get("event_ids", []))
                and 3 <= len(group.get("event_ids", [])) <= 25
                and len(group.get("corroborated_sources", [])) >= 2
            ), None)
            related_ids = related.get("event_ids", []) if related else list(event_ids)
            members = [events_by_id[item] for item in related_ids if item in events_by_id]
            sources = sorted({event.source_type for event in members})
            matched_rows.append({
                "rule_id": incident.get("rule_id"),
                "rule_name": incident.get("rule_name"),
                "event_count": len(members),
                "corroborated_sources": ", ".join(sources),
                "event_ids": [event.event_id for event in members],
                "risk_score": incident.get("risk_score", incident.get("score")),
                "severity": incident.get("severity", "high"),
                "classification_tag": "[Rule-Based Signature Match]",
            })
        if matched_rows:
            st.dataframe(pd.DataFrame(matched_rows[:20]), width="stretch", hide_index=True)
        else:
            st.info("No multi-source signature windows are available yet.")
    else:
        st.info("No deterministic rule signatures have matched.")


def render_risk_module() -> None:
    st.markdown("### Composite risk points (0–12)")
    st.caption("Scores and factors are calculated by the shared risk.scoring.assess model.")
    events = rows(store, "normalized_events", 10000)
    fields = set(NormalizedEvent.__dataclass_fields__)
    valid_events = [
        NormalizedEvent.from_dict({key: value for key, value in item.items() if key in fields})
        for item in events
        if item.get("validation_status", "valid") == "valid"
    ]
    incidents = rows(store, "incidents", 10000)
    by_id = {event.event_id: event for event in valid_events}
    breakdown: list[dict[str, Any]] = []
    groups = rows(store, "correlated_groups", 10000)
    for group in groups:
        members = [by_id[value] for value in group.get("event_ids", []) if value in by_id]
        if len(members) < 2:
            continue
        sources = sorted({event.source_type for event in members})
        assessment = assess(members)
        matched = next(
            (
                incident for incident in incidents
                if set(incident.get("event_ids", [])).intersection(group.get("event_ids", []))
            ),
            {},
        )
        breakdown.append({
            "Correlation ID": group.get("correlation_id", group.get("group_id")),
            "User & Device": ", ".join(sorted({
                f"{event.user_id or 'unknown'} @ {event.device_id or 'unknown'}"
                for event in members
            })),
            "Corroborated Sources": ", ".join(sources),
            "Risk score (0-12)": assessment["score"],
            "Factors": stringify_risk_factors(assessment["breakdown"]),
            "Rule detector score": matched.get("risk_score"),
            "Verdict": "ESCALATED" if matched else "NOT ESCALATED",
        })
    if not breakdown:
        st.write("No correlated windows with enough persisted events are available.")
    else:
        risk_frame = pd.DataFrame(breakdown)
        for column in risk_frame.columns:
            risk_frame[column] = risk_frame[column].map(
                lambda value: stringify_risk_factors(value) if isinstance(value, (dict, list, tuple, set)) else value
            )
        st.dataframe(risk_frame, width="stretch", hide_index=True)


def _set_table_page(key: str, page: int) -> None:
    st.session_state[key] = page


def _render_table_pagination(key: str, total_rows: int, page_size: int) -> int:
    total_pages = max(1, (total_rows + page_size - 1) // page_size)
    page_key = f"{key}_page"
    page = min(max(int(st.session_state.get(page_key, 0)), 0), total_pages - 1)
    st.session_state[page_key] = page
    previous, status, following = st.columns([1, 3, 1])
    previous.button(
        "Previous",
        key=f"{key}_previous",
        disabled=page == 0,
        on_click=_set_table_page,
        args=(page_key, page - 1),
    )
    status.caption(f"Page {page + 1} of {total_pages} · {total_rows:,} records")
    following.button(
        "Next",
        key=f"{key}_next",
        disabled=page >= total_pages - 1,
        on_click=_set_table_page,
        args=(page_key, page + 1),
    )
    return page


def render_rule_gap_module() -> None:
    st.markdown("### Non-rule-based statistical anomaly review")
    st.caption("An automatic Rule Gap requires no deterministic match and a measured R > μ + 3σ.")
    query_started = time.perf_counter()
    anomaly_filter = {"classification_tag": "[Behavioral Statistical Anomaly]"}
    anomaly_count = store.count_filtered("incidents", anomaly_filter)
    anomaly_page = _render_table_pagination("rule_gap_anomalies", anomaly_count, 25)
    anomaly_incidents = store.list_page(
        "incidents",
        25,
        anomaly_page * 25,
        anomaly_filter,
    )
    logger.info(
        "Rule Gap anomaly query completed in %.1f ms; %d rows on the current page.",
        (time.perf_counter() - query_started) * 1000,
        len(anomaly_incidents),
    )
    if anomaly_count:
        st.markdown("#### Statistical Rule Gap detections")
        table_started = time.perf_counter()
        st.dataframe(pd.DataFrame([
            {
                "Incident": item.get("incident_number"),
                "Detector": item.get("rule_id"),
                "Risk score / 100": item.get("risk_score"),
                "Severity": item.get("severity"),
                "Criteria": item.get("criteria"),
                "Access volume": item.get("calculated_metrics", {}).get("access_volume", 0),
                "Velocity R (accesses/s)": item.get("calculated_metrics", {}).get("request_velocity_per_second", 0),
                "Baseline μ": item.get("calculated_metrics", {}).get("historical_mean_velocity"),
                "Baseline σ": item.get("calculated_metrics", {}).get("historical_population_standard_deviation"),
                "R > μ + 3σ": item.get("calculated_metrics", {}).get("three_sigma_triggered", False),
                "Corroborated sources": ", ".join(item.get("corroborated_sources", [])),
            }
            for item in anomaly_incidents
        ]), width="stretch", hide_index=True)
        logger.info(
            "Rule Gap anomaly table construction/serialization completed in %.1f ms.",
            (time.perf_counter() - table_started) * 1000,
        )
    gap_query_started = time.perf_counter()
    gap_count = store.count("rule_gaps")
    gap_page = _render_table_pagination("rule_gap_records", gap_count, 25)
    gaps = store.list_page("rule_gaps", 25, gap_page * 25)
    logger.info(
        "Rule Gap page query completed in %.1f ms; %d rows on page %d of %d.",
        (time.perf_counter() - gap_query_started) * 1000,
        len(gaps),
        gap_page + 1,
        max(1, (gap_count + 24) // 25),
    )
    if gap_count:
        page_event_ids = list(dict.fromkeys(
            str(event_id)
            for gap in gaps
            for event_id in gap.get("event_ids", [])
        ))
        lookup_started = time.perf_counter()
        anomaly_incidents = store.incidents_for_event_ids(
            page_event_ids,
            "[Behavioral Statistical Anomaly]",
            limit=200,
        )
        anomaly_by_event_id: dict[str, dict[str, Any]] = {}
        for incident in anomaly_incidents:
            for event_id in incident.get("event_ids", []):
                anomaly_by_event_id.setdefault(str(event_id), incident.get("calculated_metrics", {}))
        target_by_event_id = {
            str(event["event_id"]): event.get("target_resource")
            for event in store.event_summaries_by_ids(page_event_ids)
            if event.get("event_id")
        }
        logger.info(
            "Rule Gap linked evidence lookup completed in %.1f ms for %d linked event IDs.",
            (time.perf_counter() - lookup_started) * 1000,
            len(page_event_ids),
        )

        def gap_table_row(item: dict[str, Any]) -> dict[str, Any]:
            metrics = next(
                (
                    anomaly_by_event_id[str(event_id)]
                    for event_id in item.get("event_ids", [])
                    if str(event_id) in anomaly_by_event_id
                ),
                {},
            )
            target_resources = item.get("target_resources") or [
                target_by_event_id.get(str(event_id))
                for event_id in item.get("event_ids", [])
            ]
            return {
                "Gap": item.get("gap_id"),
                "Status": (
                    "VERIFIED"
                    if item.get("evidence_status") == "COMPLETE"
                    and item.get("admin_status") == "MALICIOUS"
                    else item.get("status")
                ),
                "Administrator decision": item.get("admin_status"),
                "Evidence gate": "PASSED" if item.get("evidence_status") == "COMPLETE" else "INCOMPLETE",
                "Risk score": item.get("risk_score"),
                "R": item.get("R", metrics.get("request_velocity_per_second")),
                "μ": item.get("mu", metrics.get("historical_mean_velocity")),
                "σ": item.get("sigma", metrics.get("historical_population_standard_deviation")),
                "μ + 3σ": item.get("threshold"),
                "Window": item.get("window_id", item.get("correlation_id")),
                "Events": len(item.get("event_ids", [])),
                "Sources": ", ".join(
                    source for source in ("Wazuh", "Syslog", "Suricata")
                    if source in item.get("corroborated_sources", [])
                ),
                "Targets": ", ".join(sorted({str(value) for value in target_resources if value})),
                "Reason": item.get("correlation_reason"),
            }

        table_started = time.perf_counter()
        gap_frame = pd.DataFrame([gap_table_row(item) for item in gaps])
        st.dataframe(
            gap_frame,
            width="stretch",
            hide_index=True,
        )
        logger.info(
            "Rule Gap table transformation/serialization completed in %.1f ms; estimated table payload %d bytes.",
            (time.perf_counter() - table_started) * 1000,
            len(gap_frame.to_json(orient="records", date_format="iso").encode("utf-8")),
        )
    else:
        st.info("No uncovered suspicious correlated activity has been identified.")


def render_evidence_gate_module() -> None:
    st.markdown("### Evidence Gate")
    if st.session_state.get("evidence_gate_notice"):
        st.success(st.session_state.pop("evidence_gate_notice"))
    st.caption("Evidence decisions are based on persisted incident and correlation records.")
    incidents = rows(store, "incidents")
    gaps = rows(store, "rule_gaps")
    passed = [incident for incident in incidents if incident.get("event_ids")]
    suppressed = suppressed_correlation_groups()
    events_by_id = {
        event.get("event_id"): event
        for event in rows(store, "normalized_events", 10000)
    }
    st.markdown(f"**PASSED · escalated to incidents:** {len(passed)}")
    if passed:
        st.dataframe(pd.DataFrame([
            {
                "Incident": item.get("incident_number"),
                "Severity": str(item.get("severity", "")).upper(),
                "Evidence count": len(item.get("event_ids", [])),
                "Sources": ", ".join(
                    source for source in ("Wazuh", "Syslog", "Suricata")
                    if source in {
                        events_by_id[event_id].get("source_type")
                        for event_id in item.get("event_ids", [])
                        if event_id in events_by_id
                    }
                ),
                "Risk Score": item.get("risk_score", item.get("score")),
            }
            for item in passed
        ]), width="stretch", hide_index=True)
    st.markdown(f"**FAILED / SUPPRESSED · benign evidence:** {len(suppressed)}")
    benign_rows = [
            {
                "Correlation ID": item.get("correlation_id", item.get("group_id")),
                "Event count": len(item.get("event_ids", [])),
                "Sequence": " -> ".join(
                    str(events_by_id[event_id].get("event_type", "event"))
                    for event_id in item.get("event_ids", [])
                    if event_id in events_by_id
                ),
                "Decision": "NOT ESCALATED",
                "Reason": "No persisted incident or Rule Gap is associated with this correlation.",
            }
            for item in suppressed
        ]
    if benign_rows:
        st.dataframe(pd.DataFrame(benign_rows), width="stretch", hide_index=True)
    else:
        st.write("No non-escalated correlations are currently persisted.")
    if not gaps:
        st.info("Rule-gap evidence review is available when a statistical anomaly is identified.")
        return
    for gap in gaps:
        gap_id = str(gap.get("gap_id"))
        gap_widget = f"{gap_id}_{gap.get('id', 'record')}"
        with st.container(border=True):
            st.markdown(f"#### {gap_id} · {gap.get('evidence_status', 'INCOMPLETE')}")
            st.write({
                "Correlation": gap.get("correlation_reason"),
                "Evidence": gap.get("evidence", {}),
                "Administrator decision": gap.get("admin_status"),
            })
            evidence_col, reference_col = st.columns([1, 2])
            with evidence_col:
                evidence_type = st.selectbox(
                    "Evidence type",
                    ["firewall", "host", "source_ip"],
                    key=f"evidence_type_{gap_id}",
                )
            with reference_col:
                evidence_reference = st.text_input("Evidence reference", key=f"evidence_ref_{gap_id}")
            if st.button(
                "Attach evidence reference",
                key=f"evidence_save_{gap_id}",
                disabled=not evidence_reference.strip(),
            ):
                try:
                    service.attach_gap_evidence(
                        gap_id,
                        {evidence_type: evidence_reference.strip()},
                        st.session_state.username,
                    )
                except (ValueError, OSError) as error:
                    st.error(_error_message(error))
                else:
                    st.rerun()
            decisions = ["PENDING", "BENIGN", "MALICIOUS"]
            current_decision = gap.get("admin_status", "PENDING")
            decision = st.selectbox(
                "Administrator decision",
                decisions,
                index=decisions.index(current_decision) if current_decision in decisions else 0,
                key=f"decision_{gap_widget}",
            )
            if st.button("Save administrator decision", key=f"save_{gap_widget}"):
                try:
                    service.decide_gap(gap_id, decision, st.session_state.username)
                except ValueError as error:
                    st.error(_error_message(error))
                except Exception:
                    logger.exception("Failed to save administrator decision for Rule Gap %s.", gap_id)
                    st.error(
                        "Unable to save the administrator decision because the database update failed. "
                        "Please retry after checking the database connection."
                    )
                else:
                    st.session_state.evidence_gate_notice = (
                        "Administrator decision saved successfully!"
                    )
                    st.rerun()
            if gap.get("evidence_status") != "COMPLETE":
                st.warning("Rule evolution is blocked until a concrete evidence reference is attached.")


def render_rule_evolution_module() -> None:
    st.markdown("### Rule Evolution")
    candidate_gaps = rows(store, "rule_gaps")
    candidate_gaps = [gap for gap in candidate_gaps if gap.get("gap_id")]
    selected_gap = None
    if candidate_gaps:
        preferred_index = next(
            (
                index for index, gap in enumerate(candidate_gaps)
                if gap.get("evidence_status") == "COMPLETE"
                and gap.get("admin_status") == "MALICIOUS"
            ),
            0,
        )
        selected_gap_id = st.selectbox(
            "Rule Gap",
            [str(gap["gap_id"]) for gap in candidate_gaps],
            index=preferred_index,
            key="evolution_gap_selection",
        )
        selected_gap = next(
            gap for gap in candidate_gaps if str(gap.get("gap_id")) == selected_gap_id
        )
        st.write({
            "status": selected_gap.get("status"),
            "evidence": selected_gap.get("evidence_status"),
            "administrator decision": selected_gap.get("admin_status"),
            "block reason": selected_gap.get("evolution_block_reason"),
        })
        if st.button("Generate candidate", key="create_candidate_selected"):
            try:
                proposal = service.create_candidate(selected_gap_id)
            except (ValueError, OSError) as error:
                st.error(_error_message(error))
            else:
                if proposal.get("status") == "BLOCKED":
                    st.warning(f"BLOCKED — EVIDENCE INCOMPLETE: {proposal['explanation']}")
                else:
                    st.success(f"Created or reused {proposal['proposal_id']}.")
                    st.rerun()
    else:
        st.write("No Rule Gaps are available for evolution.")

    proposals = rows(store, "rule_proposals")
    if proposals:
        st.markdown("#### Candidate rule queue")
        st.dataframe(
            pd.DataFrame([
                {
                    "Proposal": item.get("proposal_id"),
                    "Gap": item.get("gap_id"),
                    "Status": item.get("status"),
                    "Candidate threshold": item.get("threshold"),
                    "Derived conditions": ", ".join(item.get("derived_conditions", [])),
                    "Historical replay": item.get("replay_status", "NOT RUN"),
                }
                for item in proposals
            ]),
            width="stretch",
            hide_index=True,
        )
        selected_proposal_id = st.selectbox(
            "Candidate",
            [str(item["proposal_id"]) for item in proposals if item.get("proposal_id")],
            key="evolution_proposal_selection",
        )
        proposal = next(
            item for item in proposals if str(item.get("proposal_id")) == selected_proposal_id
        )
        proposal_id = selected_proposal_id
        st.write({
            "proposal": proposal_id,
            "gap": proposal.get("gap_id"),
            "status": proposal.get("status"),
            "conditions": proposal.get("derived_conditions", []),
            "threshold": proposal.get("threshold"),
            "historical replay": proposal.get("replay_status", "NOT YET REPLAYED"),
        })
        if proposal.get("status") in {"PENDING", "APPROVED"} and proposal.get("replay_status") != "COMPLETED":
            st.write("Historical replay: NOT YET REPLAYED")
            if st.button("Run historical replay", key=f"replay_{proposal_id}"):
                try:
                    result = service.replay_candidate(proposal_id)
                except (ValueError, OSError) as error:
                    st.error(_error_message(error))
                else:
                    st.success(
                        f"Replay checked {result['records_checked']} stored events; "
                        f"candidate matches: {result['match_count']}."
                    )
                    st.rerun()
        elif proposal.get("status") == "PENDING":
            approve_column, reject_column = st.columns(2)
            with approve_column:
                if st.button("Approve candidate", key=f"approve_{proposal_id}"):
                    try:
                        service.review_candidate(proposal_id, "APPROVED", st.session_state.username)
                    except (ValueError, OSError) as error:
                        st.error(_error_message(error))
                    else:
                        st.rerun()
            with reject_column:
                if st.button("Reject candidate", key=f"reject_{proposal_id}"):
                    try:
                        service.review_candidate(proposal_id, "REJECTED", st.session_state.username)
                    except (ValueError, OSError) as error:
                        st.error(_error_message(error))
                    else:
                        st.rerun()
        elif proposal.get("status") == "APPROVED":
            if st.button("Activate approved rule", key=f"activate_{proposal_id}"):
                try:
                    active = service.activate_candidate(proposal_id, st.session_state.username)
                except (ValueError, OSError) as error:
                    st.error(_error_message(error))
                else:
                    st.success(f"{active['rule_id']} version {active['version']} is active.")
                    st.rerun()
        elif proposal.get("status") == "ACTIVE":
            if st.button("Deactivate active rule", key=f"deactivate_{proposal_id}"):
                try:
                    service.deactivate_candidate(proposal_id, st.session_state.username)
                except (ValueError, OSError) as error:
                    st.error(_error_message(error))
                else:
                    st.success("Rule deactivated; version history retained.")
                    st.rerun()
    else:
        st.write("No candidates have been proposed.")
    replay_rows = rows(store, "replay_results")
    if replay_rows:
        st.markdown("#### Replay results")
        st.dataframe(pd.DataFrame(replay_rows), width="stretch", hide_index=True)
    versions = rows(store, "rule_versions")
    if versions:
        st.markdown("#### Rule version history")
        st.dataframe(pd.DataFrame(versions), width="stretch", hide_index=True)


def launch_attack_lab_scenario(
    scenario_key: str,
    sequence_name: str,
    progress_callback: Callable[[str], None] | None = None,
) -> str:
    run_id = f"RUN-{event_id().replace('-', '')[:12].upper()}"
    raw_records = generate_raw_scenario(scenario_key, run_id)
    if progress_callback is not None:
        progress_callback(
            f"Generated {len(raw_records)} raw records from "
            f"{len({record['source_name'] for record in raw_records})} source formats."
        )
    if os.getenv("PSAIAC_PIPELINE_MODE", "local").strip().lower() == "distributed":
        distributed_pipeline().start()
    result = service.ingest_raw_batch(
        raw_records,
        scenario_run_id=run_id,
        progress_callback=progress_callback,
    )
    event_ids = sorted(
        str(item.get("event_id"))
        for item in result.get("raw_events", [])
        if item.get("event_id")
    )
    st.session_state.attack_lab_result = {
        "run_id": run_id,
        "name": sequence_name,
        "pipeline_status": result["pipeline_status"],
    }
    audit(
        store,
        "attack_lab_scenario_launched",
        {
            "scenario": sequence_name,
            "run_id": run_id,
            "event_ids": sorted(event_ids),
        },
    )
    return run_id


def workspace_telemetry_normalization() -> None:
    st.title(WORKSPACES[0])
    raw_tab, processing_tab, normalized_tab = st.tabs([
        "Raw telemetry",
        "Stream processing",
        "Normalized events",
    ])
    with raw_tab:
        workspace_ingestion()
    with processing_tab:
        workspace_stream_processing()
    with normalized_tab:
        workspace_normalization()


def workspace_attack_lab() -> None:
    st.title(WORKSPACES[1])
    st.caption("Select a behavior to generate raw source telemetry. Detection outcomes are determined by HubService.")
    scenario_choices = (
        ("Known attack 1 · Repeated authentication failures", "brute_force"),
        ("Known attack 2 · SQL injection and privilege escalation", "sqli"),
        ("Known attack 3 · Network scan and endpoint behavior", "port_scan_process"),
        ("Unknown behavior · Novel mass file access", "novel_behavior"),
        ("Benign · Two login failures, success, and normal file access", "benign_typo"),
    )
    active_candidates = [
        proposal for proposal in rows(store, "rule_proposals")
        if proposal.get("status") == "ACTIVE"
    ]

    def execute_scenario(scenario_key: str, scenario_name: str) -> None:
        status = st.status("Generating raw telemetry", expanded=True)
        try:
            status.write("Creating source-format raw events.")

            def update_progress(message: str) -> None:
                status.write(message)

            run_id = launch_attack_lab_scenario(
                scenario_key,
                scenario_name,
                progress_callback=update_progress,
            )
        except (OSError, RuntimeError, ValueError) as error:
            status.update(label="Processing failed", state="error")
            st.error(_error_message(error))
        except Exception:
            logger.exception("Attack-lab telemetry processing failed.")
            status.update(label="Processing failed", state="error")
            st.error("The telemetry run failed. Check the pipeline status and application logs.")
        else:
            status.update(label=f"Run {run_id} accepted", state="complete")

    selected_scenario = st.selectbox(
        "Scenario",
        [label for label, _ in scenario_choices],
        key="attack_lab_scenario",
    )
    selected_key = dict(scenario_choices)[selected_scenario]
    if st.button("Execute scenario", key="attack_lab_execute", type="primary"):
        execute_scenario(selected_key, selected_scenario)
    if st.button(
        "Run recurrence check",
        key="attack_lab_recurrence",
        disabled=not active_candidates,
        help=(
            "Re-run the novel behavior against active evolved rules."
            if active_candidates
            else "Activate an evolved rule before testing recurrence."
        ),
    ):
        execute_scenario("novel_behavior", "Recurrence check · Novel mass file access")

    result = st.session_state.get("attack_lab_result")
    if result:
        state = service.get_scenario_run(result["run_id"])
        run = state.get("run") or {}
        processing = run.get("processing_result")
        raw_events = state["raw_events"]
        normalized_events = state["normalized_events"]
        groups = state["groups"]
        incidents = state["incidents"]
        gaps = state["rule_gaps"]
        kafka_messages = sum(
            1 for item in raw_events
            if isinstance(item.get("kafka_receipt"), dict)
        )
        spark_messages = sum(
            1 for item in normalized_events
            if item.get("ingested_via") == "spark_structured_streaming"
        )
        distributed = (
            run.get("backend") == "DISTRIBUTED"
            or kafka_messages > 0
            or spark_messages > 0
        )
        pipeline_rows = [
            {
                "Stage": "RAW TELEMETRY",
                "Actual result": f"{len(raw_events)} persisted raw events",
            },
            {
                "Stage": "KAFKA",
                "Actual result": (
                    f"{kafka_messages} acknowledged"
                    if kafka_messages
                    else "No broker acknowledgment recorded"
                    if distributed
                    else "OFFLINE / not used in local mode"
                ),
            },
            {
                "Stage": "SPARK NORMALIZATION",
                "Actual result": (
                    f"{spark_messages} normalized"
                    if spark_messages
                    else "Awaiting worker result"
                    if distributed
                    else "OFFLINE / not used in local mode"
                ),
            },
            {
                "Stage": "NORMALIZED EVENTS",
                "Actual result": f"{len(normalized_events)} persisted",
            },
            {
                "Stage": "CORRELATION",
                "Actual result": f"{len(groups)} persisted windows",
            },
            {
                "Stage": "SECURITY ANALYSIS",
                "Actual result": (
                    ", ".join(processing.get("matched_rule_ids", []))
                    if processing and processing.get("matched_rule_ids")
                    else "NO DETERMINISTIC RULE MATCH"
                    if processing
                    else "Pending backend processing"
                ),
            },
            {
                "Stage": "DECISION & PERSISTENCE",
                "Actual result": (
                    f"{processing.get('verdict')} · incidents={len(incidents)} · "
                    f"rule_gaps={len(gaps)}"
                    if processing
                    else run.get("pipeline_status", "Pending")
                ),
            },
        ]
        with st.container(border=True):
            st.markdown(f"### Run {result['run_id']} · {result['name']}")
            st.dataframe(pd.DataFrame(pipeline_rows), width="stretch", hide_index=True)
            if processing:
                st.write(f"**Backend verdict:** {processing.get('verdict')}")
                st.write(
                    f"**Composite risk:** {processing.get('risk_score')}/"
                    f"{processing.get('risk_score_max')} · "
                    f"{processing.get('risk_components')}"
                )
                st.write(f"**Correlation window IDs:** {processing.get('correlation_window_ids', [])}")
                if processing.get("detection_scores"):
                    st.write(f"**Detector scores:** {processing['detection_scores']}")
                if processing.get("anomaly_status") != "NOT_EVALUATED":
                    st.write(
                        f"**Statistical result:** R={processing.get('observed_rate')} · "
                        f"mu={processing.get('baseline_mean')} · "
                        f"sigma={processing.get('baseline_sigma')} · "
                        f"threshold={processing.get('statistical_threshold')} · "
                        f"{processing.get('anomaly_status')}"
                    )
                if processing.get("rule_gap_id"):
                    st.write(f"**Persisted Rule Gap:** {processing['rule_gap_id']}")
            else:
                st.info(
                    "The run is queued. Final results will appear only after the configured "
                    "Kafka/Spark workers persist them."
                )
        if raw_events:
            st.markdown("#### Raw telemetry")
            st.dataframe(
                pd.DataFrame([
                    {
                        "Raw event ID": item.get("raw_event_id"),
                        "Source": item.get("source_name"),
                        "Timestamp": item.get("timestamp"),
                        "Status": item.get("processing_status"),
                    }
                    for item in raw_events
                ]),
                width="stretch",
                hide_index=True,
            )
        if normalized_events:
            st.markdown("#### Normalized events persisted for this run")
            st.dataframe(
                normalized_event_frame(normalized_events),
                width="stretch",
                hide_index=True,
            )
        if incidents:
            st.markdown("#### Persisted detector results")
            st.dataframe(
                pd.DataFrame([
                    {
                        "Incident": item.get("incident_number"),
                        "Rule": item.get("rule_id"),
                        "Risk": item.get("risk_score"),
                        "Severity": item.get("severity"),
                        "Event IDs": ", ".join(item.get("event_ids", [])),
                    }
                    for item in incidents
                ]),
                width="stretch",
                hide_index=True,
            )
        if gaps:
            st.markdown("#### Persisted Rule Gaps")
            st.dataframe(pd.DataFrame(gaps), width="stretch", hide_index=True)


def workspace_correlation_risk() -> None:
    st.title(WORKSPACES[2])
    correlation_tab, risk_tab = st.tabs([
        "🔗 Sliding-Window Correlations",
        "📐 Composite Risk Scoring",
    ])
    with correlation_tab:
        render_correlation_module()
    with risk_tab:
        render_risk_module()


def workspace_rule_library_and_gaps() -> None:
    st.title(WORKSPACES[3])
    library_tab, gaps_tab, evolution_tab = st.tabs([
        "📜 Active Rule Library & Matched Windows",
        "⚡ Statistical Rule Gaps & Evidence Gate",
        "🔄 Rule Evolution & Historical Replay",
    ], on_change="rerun")
    if library_tab.open:
        with library_tab:
            render_rule_engine_module()
    if gaps_tab.open:
        with gaps_tab:
            rule_gap_tab, evidence_tab = st.tabs(
                ["Statistical Rule Gaps", "Evidence Gate"],
                on_change="rerun",
            )
            if rule_gap_tab.open:
                with rule_gap_tab:
                    render_rule_gap_module()
            if evidence_tab.open:
                with evidence_tab:
                    render_evidence_gate_module()
    if evolution_tab.open:
        with evolution_tab:
            render_rule_evolution_module()


def workspace_dashboard_and_vault() -> None:
    st.title(WORKSPACES[4])
    dashboard_tab, vault_tab = st.tabs([
        "📊 Executive SOC Dashboard",
        "🗄️ Storage Vault",
    ], on_change="rerun")
    if dashboard_tab.open:
        with dashboard_tab:
            workspace_overview()
    if vault_tab.open:
        with vault_tab:
            workspace_storage_reports()


def workspace_incidents(include_table: bool = True) -> None:
    severity_filter = st.multiselect(
        "Filter severity",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
        key="incident_severity_filter",
    )
    filter_signature = tuple(sorted(severity_filter))
    if st.session_state.get("dashboard_incident_filter_signature") != filter_signature:
        st.session_state.dashboard_incident_filter_signature = filter_signature
        st.session_state.dashboard_incidents_page = 0
    filters = {"severity": severity_filter}
    total_incidents = store.count_filtered("incidents", filters)
    page = _render_table_pagination("dashboard_incidents", total_incidents, 20)
    filtered = store.list_page("incidents", 20, page * 20, filters)
    if not filtered:
        st.info("No incidents match the current triage filter.")
        return
    if include_table:
        st.dataframe(
            pd.DataFrame([
            {
                "Incident": item.get("incident_number"),
                "Severity": str(item.get("severity", "unknown")).upper(),
                "Status": item.get("status", "OPEN"),
                "Rule": item.get("matched_rule_id", item.get("rule_id")),
                "Score": (
                    f"{item.get('risk_score')}/{item.get('risk_score_max')}"
                    if isinstance(item.get("risk_score"), (int, float))
                    else "Not calculated"
                ),
                "Users": ", ".join(item.get("users", [])),
                "Devices": ", ".join(item.get("devices", [])),
                "Sources": ", ".join(item.get("corroborated_sources", [])),
                "Target Resource / Accessed Files": ", ".join(item.get("target_resources", [])),
                "Events": len(item.get("event_ids", [])),
            }
                for item in filtered
            ]),
            width="stretch",
            hide_index=True,
        )
    for incident_index, incident in enumerate(filtered):
        incident_id = incident.get("incident_number", incident.get("rule_id", "Incident"))
        severity = str(incident.get("severity", "unknown")).upper()
        detail = st.expander(
            f"{incident_id} · {severity} · {incident.get('rule_name', 'Detection')}",
            expanded=False,
            on_change="rerun",
            key=f"dashboard_incident_detail_{incident_id}_{incident_index}",
        )
        if not detail.open:
            continue
        incident_event_ids = [
            str(event_id)
            for event_id in incident.get("event_ids", [])
            if event_id is not None
        ]
        events_by_id = {
            event.get("event_id"): event
            for event in store.list_by_values(
                "normalized_events",
                "event_id",
                incident_event_ids,
            )
            if event.get("event_id")
        }
        with detail:
            severity_badge = (
                "🔴 HIGH" if severity in {"HIGH", "CRITICAL"}
                else "🟠 MEDIUM" if severity == "MEDIUM"
                else "⚪ LOW"
            )
            st.markdown(f"**Severity:** {severity_badge} · **Status:** {incident.get('status', 'OPEN')}")
            st.markdown("#### Why is this dangerous?")
            rule_id = str(incident.get("rule_id", "")).upper()
            danger_explanations = {
                "RULE-BRUTE-01": (
                    "Repeated failed sign-ins followed by a firewall block indicate possible "
                    "credential guessing and an attempted network intrusion."
                ),
                "RULE-005": (
                    "Repeated sign-in failures followed by a firewall block and unauthorized "
                    "request suggest a coordinated attempt to gain access."
                ),
                "RULE-006": (
                    "A successful sign-in immediately after repeated failures may mean an "
                    "attacker guessed or reused valid credentials."
                ),
                "RULE-007": (
                    "A valid login followed by denied payroll access and a large file download "
                    "may indicate a stolen device or account and attempted data theft."
                ),
                "RULE-001": (
                    "Repeated failed sign-ins can indicate password guessing or an attempt to "
                    "break into an employee account."
                ),
                "RULE-002": (
                    "A denied attempt to access an administrative resource may indicate an "
                    "unauthorized effort to reach privileged systems."
                ),
                "RULE-003": (
                    "Rapid access attempts across many destination ports can be reconnaissance "
                    "for exposed services before an intrusion."
                ),
                "RULE-004": (
                    "An unusual executable launched on a user device may be malware or an "
                    "unauthorized tool."
                ),
                "RULE-PORT-02": (
                    "Rapid access attempts across many destination ports can be reconnaissance "
                    "for exposed services before an intrusion."
                ),
                "ANOMALY-VELOCITY-02": (
                    "A valid login followed by unusually fast access to sensitive resources can "
                    "indicate a stolen session or attempted data exfiltration."
                ),
            }
            danger_explanation = danger_explanations.get(
                rule_id,
                incident.get(
                    "why_dangerous",
                    "Correlated security activity exceeded the configured detection criteria.",
                ),
            )
            st.write(danger_explanation)
            st.write({
                "classification": incident.get("classification_tag"),
                "detector": incident.get("matched_rule_id", incident.get("rule_id")),
                "risk_score": incident.get("risk_score", incident.get("score")),
                "target_resources": sorted({
                    str(events_by_id[event_id].get("target_resource"))
                    for event_id in incident.get("event_ids", [])
                    if event_id in events_by_id and events_by_id[event_id].get("target_resource")
                }),
                "criteria": incident.get("criteria"),
                "corroborated_sources": sorted({
                    str(event.get("source_type", "")).title()
                    for event in (
                        events_by_id.get(event_id)
                        for event_id in incident.get("event_ids", [])
                    )
                    if event and event.get("source_type")
                }) or [
                    str(source).title()
                    for source in incident.get("corroborated_sources", [])
                ],
                "evidence_checklist": incident.get("evidence_checklist", []),
            })
            metrics = incident.get("calculated_metrics")
            if metrics:
                st.json(metrics)
            timeline = [
                events_by_id[item] for item in incident.get("event_ids", [])
                if item in events_by_id
            ]
            if timeline:
                st.markdown("#### Chronological event timeline")
                st.dataframe(
                    event_frame(sorted(timeline, key=lambda item: item.get("timestamp") or "")),
                    width="stretch",
                    hide_index=True,
                )
            acknowledge_column, resolve_column = st.columns(2)
            status = str(incident.get("status", "OPEN")).upper()
            with acknowledge_column:
                if st.button(
                    "Acknowledge",
                    key=f"acknowledge_{incident_id}_{incident_index}",
                    disabled=status in {"ACKNOWLEDGED", "RESOLVED"},
                ):
                    updated = {**incident, "status": "ACKNOWLEDGED"}
                    store.replace_latest("incidents", {"incident_number": incident_id}, updated)
                    audit(store, "incident_acknowledged", {"incident_number": incident_id})
                    st.rerun()
            with resolve_column:
                if st.button(
                    "Resolve",
                    key=f"resolve_{incident_id}_{incident_index}",
                    disabled=status == "RESOLVED",
                ):
                    updated = {**incident, "status": "RESOLVED"}
                    store.replace_latest("incidents", {"incident_number": incident_id}, updated)
                    audit(store, "incident_resolved", {"incident_number": incident_id})
                    st.rerun()


def _drop_empty_storage_rows(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        item for item in items
        if any(
            value is not None and str(value).strip().casefold() not in {"", "none"}
            for key, value in item.items()
            if key not in {"id", "created_at"}
        )
    ]


def workspace_storage_reports() -> None:
    totals = completion_report(store)
    metric_columns = st.columns(4)
    for column, (label, value) in zip(
        metric_columns,
        (
            ("Normalized Events", totals["events"]),
            ("Correlated Incidents", totals["incidents"]),
            ("Security Rules", store.count("rules")),
            ("Administrator Audit Records", totals["audit_records"]),
        ),
    ):
        column.metric(label, f"{value:,}")
    st.caption("Persisted records from the active PostgreSQL or SQLite storage backend. The vault preview is intentionally capped to recent rows to keep the dashboard responsive.")
    table_tabs = st.tabs([
        "Normalized Events Table",
        "Correlated Incidents Table",
        "Security Rules & Evolved Rules Registry",
        "Immutable Administrator Audit Trail",
    ], on_change="rerun")
    tables = (
        ("normalized_events", "Normalized events"),
        ("incidents", "Correlated incidents"),
        ("rules", "Active security rules"),
        ("audit_log", "Administrator audit trail"),
    )
    for tab, (table, label) in zip(table_tabs, tables):
        if not tab.open:
            continue
        with tab:
            page_size = 25
            page = _render_table_pagination(f"vault_{table}", store.count(table), page_size)
            table_rows = _drop_empty_storage_rows(
                store.list_page(table, page_size, page * page_size)
            )
            if not table_rows:
                st.info(f"No {label.lower()} are stored.")
                continue

            preview_fields = {
                "normalized_events": (
                    "event_id", "timestamp", "source_type", "source_name", "event_type",
                    "severity", "user_id", "device_id", "source_ip", "target_resource",
                    "validation_status",
                ),
                "incidents": (
                    "incident_number", "timestamp", "severity", "status", "rule_id",
                    "matched_rule_id", "risk_score", "risk_score_max", "classification_tag",
                ),
                "rules": (
                    "rule_id", "proposal_id", "name", "status", "version", "threshold",
                    "rule_type",
                ),
                "audit_log": ("action", "actor", "timestamp"),
            }[table]
            preview_rows = [
                {
                    field: (
                        len(item.get("event_ids", []))
                        if field == "event_count"
                        else item.get(field)
                    )
                    for field in preview_fields
                }
                for item in table_rows
            ]
            if table == "incidents":
                for item, preview in zip(table_rows, preview_rows):
                    preview["event_count"] = len(item.get("event_ids", []))
            st.caption(
                f"Showing {len(table_rows)} concise rows from {store.count(table):,} "
                f"stored {label.lower()}."
            )
            st.dataframe(pd.DataFrame(preview_rows), width="stretch", hide_index=True)

            detail = st.expander(
                f"Inspect a {label[:-1] if label.endswith('s') else label} record",
                on_change="rerun",
                key=f"vault_detail_{table}",
            )
            if detail.open:
                selected_id = st.selectbox(
                    "Record",
                    [
                        str(item.get("event_id") or item.get("incident_number") or item.get("rule_id")
                            or item.get("action") or item.get("id"))
                        for item in table_rows
                    ],
                    key=f"vault_record_{table}_{page}",
                )
                selected_record = next(
                    item
                    for item in table_rows
                    if str(
                        item.get("event_id") or item.get("incident_number") or item.get("rule_id")
                        or item.get("action") or item.get("id")
                    ) == selected_id
                )
                st.json(selected_record)

            export_key = f"vault_export_ready_{table}"
            if st.button(
                f"Prepare {label} page download",
                key=f"prepare_vault_export_{table}",
            ):
                st.session_state[export_key] = page
            if st.session_state.get(export_key) == page:
                st.download_button(
                    f"Download {label} page",
                    report_text(label, table_rows),
                    file_name=f"psaiac98_{table}_page_{page + 1}.txt",
                    mime="text/plain",
                    key=f"download_vault_{table}_{page}",
                )
            if table == "rules":
                st.markdown("#### Evolved candidate registry")
                proposal_count = store.count("rule_proposals")
                proposal_page = _render_table_pagination(
                    "vault_rule_proposals",
                    proposal_count,
                    page_size,
                )
                proposal_rows = store.list_page(
                    "rule_proposals",
                    page_size,
                    proposal_page * page_size,
                )
                if proposal_rows:
                    st.dataframe(
                        pd.DataFrame([
                            {
                                "proposal_id": item.get("proposal_id"),
                                "gap_id": item.get("gap_id"),
                                "name": item.get("name"),
                                "status": item.get("status"),
                                "version": item.get("version"),
                                "threshold": item.get("threshold"),
                                "replay_status": item.get("replay_status"),
                            }
                            for item in proposal_rows
                        ]),
                        width="stretch",
                        hide_index=True,
                    )
                    proposal_detail = st.expander(
                        "Inspect an evolved candidate",
                        on_change="rerun",
                        key="vault_detail_rule_proposals",
                    )
                    if proposal_detail.open:
                        selected_proposal = st.selectbox(
                            "Candidate",
                            [str(item.get("proposal_id")) for item in proposal_rows],
                            key=f"vault_record_rule_proposals_{proposal_page}",
                        )
                        st.json(next(
                            item for item in proposal_rows
                            if str(item.get("proposal_id")) == selected_proposal
                        ))
                    proposal_export_key = "vault_export_ready_rule_proposals"
                    if st.button(
                        "Prepare evolved candidate page download",
                        key="prepare_vault_export_rule_proposals",
                    ):
                        st.session_state[proposal_export_key] = proposal_page
                    if st.session_state.get(proposal_export_key) == proposal_page:
                        st.download_button(
                            "Download evolved candidate page",
                            report_text("Evolved candidates", proposal_rows),
                            file_name=f"psaiac98_rule_proposals_page_{proposal_page + 1}.txt",
                            mime="text/plain",
                            key=f"download_vault_rule_proposals_{proposal_page}",
                        )


def _is_app_test_session() -> bool:
    from streamlit.runtime.scriptrunner import get_script_run_ctx

    context = get_script_run_ctx(suppress_warning=True)
    return bool(context and context.session_id == "test session id")


if __name__ == "__main__":
    active_database_path = database_path()
    store = create_resilient_store(active_database_path)
    if store.using_fallback:
        logger.warning(
            "Primary database unavailable; using SQLite fallback at %s. Last connection error: %s",
            store.fallback_path,
            store.last_connection_error,
        )

    cleanup_summary = cleanup_legacy_store_once(active_database_path)
    store.purge_demo_artifacts()
    ensure_baseline_rules(store)

    service = cached_hub_service(active_database_path)
    admin_manager = AdminAccountManager(store)

    st.markdown(
        """
        <style>
        .block-container { padding-top: 2.5rem; padding-bottom: 3rem; max-width: 1600px; }
        [data-testid="stSidebar"] { border-right: 1px solid #334155; }
        .operator-card { border: 1px solid #334155; border-radius: 14px; padding: 14px; background: #111827; }
        .operator-row { display: flex; gap: 12px; align-items: center; }
        .operator-avatar { width: 42px; height: 42px; display: flex; align-items: center; justify-content: center; border-radius: 50%; background: #1d4ed8; color: white; font-weight: 800; }
        .operator-online { color: #10b981; font-size: 12px; }
        .vault-badge { border: 1px solid #334155; border-radius: 10px; padding: 10px; color: #cbd5e1; background: #111827; font-size: 12px; }
        </style>
        """,
        unsafe_allow_html=True,
    )

    st.session_state.setdefault("admin_profile", None)
    st.session_state.setdefault("live_running", False)
    st.session_state.setdefault("stream_active", False)
    st.session_state.setdefault("live_stream_error", None)
    st.session_state.setdefault("stream_events_count", 0)
    st.session_state.setdefault("stream_cycle_count", 0)
    st.session_state.setdefault(
        "stream_source_mode",
        DEFAULT_COLLECTION_MODE,
    )
    collection_modes = (
        DEFAULT_COLLECTION_MODE,
        "💻 Live Local Desktop Collection Only (Real-time OS Sockets & Endpoint Activity)",
        "📚 Research Paper Benchmark Dataset Only (High-Volume Multi-Source Server & Attack Logs)",
    )
    if st.session_state.stream_source_mode not in collection_modes:
        st.session_state.stream_source_mode = collection_modes[0]
    st.session_state.setdefault("stream_poll_seconds", 1)
    st.session_state.setdefault("stream_attack_interval", 30)

    if not st.session_state.admin_profile:
        render_authentication_gate()
        st.stop()

    profile = st.session_state.admin_profile

    def main() -> None:
        _render_dashboard()

    def _render_dashboard() -> None:
        with st.sidebar:
            st.markdown("### PSAIAC_98 · Security operations")
            with st.container(border=True):
                st.markdown(
                    f"""
                    <div class="operator-card">
                      <div class="operator-row">
                        <div class="operator-avatar">{initials(profile["name"])}</div>
                        <div>
                          <strong>{escape(str(profile["name"]))}</strong><br>
                            <span>{escape(str(profile["role"]))}</span><br>
                          <span class="operator-online">● Online</span>
                        </div>
                      </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                st.caption(escape(str(profile["email"])))
                if st.button("Logout", key="admin_logout", width="stretch"):
                    admin_manager.logout(profile)
                    stop_stream()
                    st.session_state.admin_profile = None
                    st.session_state.pop("username", None)
                    st.rerun()
            if st.session_state.get("workspace_navigation") not in WORKSPACES:
                st.session_state.pop("workspace_navigation", None)
            page = st.radio("Navigation", WORKSPACES, key="workspace_navigation")

        if page == WORKSPACES[0]:
            workspace_telemetry_normalization()
        elif page == WORKSPACES[1]:
            workspace_attack_lab()
        elif page == WORKSPACES[2]:
            workspace_correlation_risk()
        elif page == WORKSPACES[3]:
            workspace_rule_library_and_gaps()
        elif page == WORKSPACES[4]:
            workspace_dashboard_and_vault()

    main()
