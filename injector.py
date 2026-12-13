from __future__ import annotations

import socket
import threading
import time
import hashlib
from collections.abc import Iterable, Iterator
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from typing import Any

from psaiac98.models import NormalizedEvent, event_id
from telemetry.adapters import LogHubAdapter, SuricataAdapter, SyslogAdapter, WazuhAdapter, normalize
from telemetry.synthetic import attack_scenarios

BENCHMARK_DIR = Path(__file__).resolve().parents[1] / "data" / "benchmarks"
DEFAULT_BENCHMARK_PATHS: dict[str, str | tuple[str, ...]] = {
    "wazuh": str(BENCHMARK_DIR / "wazuh_endpoint_alerts.jsonl"),
    "syslog": (
        str(BENCHMARK_DIR / "OpenSSH_2k.log"),
        str(BENCHMARK_DIR / "Linux_2k.log"),
        str(BENCHMARK_DIR / "Apache_2k.log"),
    ),
    "suricata": str(BENCHMARK_DIR / "suricata_eve.jsonl"),
}


class MultiSourceTelemetrySource:
    def __init__(
        self,
        mode: str,
        paths: dict[str, str | list[str] | tuple[str, ...]],
        *,
        dataset_limit: int | dict[str, int] | None = None,
        include_host_telemetry: bool = True,
    ):
        if isinstance(dataset_limit, int) and dataset_limit < 1:
            raise ValueError("Dataset limit must be positive or None.")
        if isinstance(dataset_limit, dict) and any(limit < 1 for limit in dataset_limit.values()):
            raise ValueError("Per-source dataset limits must be positive.")
        self.mode = mode
        self.paths = {
            "wazuh": paths.get("wazuh") or os.getenv("WAZUH_ALERTS_PATH") or DEFAULT_BENCHMARK_PATHS["wazuh"],
            "syslog": paths.get("syslog") or os.getenv("PSAIAC_SYSLOG_DATASET_PATH") or DEFAULT_BENCHMARK_PATHS["syslog"],
            "suricata": paths.get("suricata") or os.getenv("SURICATA_EVE_PATH") or DEFAULT_BENCHMARK_PATHS["suricata"],
        }
        self.dataset_limit = dataset_limit
        self.include_host_telemetry = include_host_telemetry
        self._dataset_loaded = False
        self._local = LocalSocketTelemetrySource()
        self._stream_events: dict[str, list[NormalizedEvent]] | None = None
        self._stream_positions = {"Wazuh": 0, "Syslog": 0, "Suricata": 0}

    def _source_limit(self, source_name: str) -> int | None:
        if isinstance(self.dataset_limit, dict):
            return self.dataset_limit.get(source_name)
        return self.dataset_limit

    def read_batch(self) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        desktop_only = self.mode.startswith("💻 Live Local Desktop Collection Only")
        research_only = self.mode.startswith("📚 Research Paper Benchmark Dataset Only")
        live_mode = not research_only
        dataset_mode = not desktop_only
        if live_mode and self.include_host_telemetry:
            events.extend(self._local.read())
        if dataset_mode and not self._dataset_loaded:
            for source_name, path in self.paths.items():
                if source_name == "wazuh":
                    adapter = WazuhAdapter()
                    source_limit = self._source_limit(source_name)
                    source_path = Path(str(path))
                    if not source_path.is_file():
                        raise FileNotFoundError(f"Configured Wazuh dataset was not found: {source_path}")
                    with source_path.open(encoding="utf-8") as handle:
                        for line_number, line in enumerate(handle, 1):
                            if source_limit is not None and line_number > source_limit:
                                break
                            if line.strip():
                                try:
                                    payload = json.loads(line)
                                except json.JSONDecodeError as error:
                                    raise ValueError(f"Invalid Wazuh JSONL line {line_number}: {error}") from error
                                if not isinstance(payload, dict):
                                    raise ValueError(f"Wazuh JSONL line {line_number} must be an object.")
                                events.append(adapter.parse_event(payload))
                elif source_name == "syslog":
                    adapter = SyslogAdapter()
                    source_limit = self._source_limit(source_name)
                    syslog_paths = path if isinstance(path, (list, tuple)) else str(path).split(";")
                    for path_entry in syslog_paths:
                        source_path = Path(str(path_entry).strip())
                        if not source_path.is_file():
                            raise FileNotFoundError(f"Configured Syslog dataset was not found: {source_path}")
                        source_host = "sme-web-02" if source_path.name.casefold().startswith("apache") else None
                        with source_path.open(encoding="utf-8") as handle:
                            for line_number, line in enumerate(handle, 1):
                                if source_limit is not None and line_number > source_limit:
                                    break
                                if line.strip():
                                    record_id = hashlib.sha256(
                                        f"{source_path.resolve()}:{line_number}:{line}".encode("utf-8")
                                    ).hexdigest()[:24]
                                    try:
                                        events.append(
                                            adapter.parse_message(
                                                line,
                                                source_host=source_host,
                                                record_id=f"loghub-{record_id}",
                                            )
                                        )
                                    except ValueError as error:
                                        raise ValueError(
                                            f"Invalid Syslog dataset line {line_number} in {source_path}: {error}"
                                        ) from error
                else:
                    source_path = Path(str(path))
                    if not source_path.is_file():
                        raise FileNotFoundError(f"Configured Suricata dataset was not found: {source_path}")
                    events.extend(SuricataAdapter().read(source_path, limit=self._source_limit(source_name)))
            self._dataset_loaded = True
        return events

    def read_stream_batch(self, events_per_source: int = 6) -> list[NormalizedEvent]:
        if events_per_source < 1:
            raise ValueError("Stream events per source must be positive.")
        if self.mode.startswith("💻 Live Local Desktop Collection Only"):
            local_events = [
                event for event in self._local.read()
                if event.event_type != "PROCESS_OBSERVED"
            ][:20]
            now = datetime.now(timezone.utc)
            for index, event in enumerate(local_events[:20]):
                event.event_id = event_id()
                event.timestamp = now + timedelta(milliseconds=index * 100)
            return local_events[:20]
        if self._stream_events is None:
            reader = MultiSourceTelemetrySource(
                self.mode,
                self.paths,
                dataset_limit=self.dataset_limit,
                include_host_telemetry=False,
            )
            loaded = reader.read_batch()
            self._stream_events = {
                source: [event for event in loaded if event.source_type == source]
                for source in ("Wazuh", "Syslog", "Suricata")
            }
        now = datetime.now(timezone.utc)
        batch: list[NormalizedEvent] = []
        for source in ("Wazuh", "Syslog", "Suricata"):
            available = self._stream_events[source]
            if not available:
                raise RuntimeError(f"No benchmark events are available for {source}.")
            position = self._stream_positions[source]
            for offset in range(events_per_source):
                event = replace(available[(position + offset) % len(available)])
                event.event_id = event_id()
                event.timestamp = now + timedelta(milliseconds=len(batch) * 100)
                event.ingested_at = None
                batch.append(event)
            self._stream_positions[source] = (position + events_per_source) % len(available)
        if self.include_host_telemetry:
            host_events = [
                event for event in self._local.read()
                if event.event_type != "PROCESS_OBSERVED"
            ][:2]
            for event in host_events:
                event.event_id = event_id()
                event.timestamp = now + timedelta(milliseconds=len(batch) * 100)
                event.ingested_at = None
                batch.append(event)
        return batch


def live_demo_sequences() -> dict[str, list[NormalizedEvent]]:
    """Build deterministic, synthetic sequences for the dashboard's visible demo actions."""
    base = datetime.now(timezone.utc).replace(microsecond=0)
    scenarios: dict[str, list[tuple[str, str, str, str, str, str, dict[str, Any]]]] = {
        "Benign Employee Typo": [
            ("Syslog", "authentication", "SSH_LOGIN_FAILED", "failed", "10.20.1.44", "/login", {}),
            ("Syslog", "authentication", "SSH_LOGIN_FAILED", "failed", "10.20.1.44", "/login", {}),
            ("Syslog", "authentication", "SSH_LOGIN_SUCCESS", "success", "10.20.1.44", "/login", {}),
            ("Wazuh", "endpoint", "DOCUMENT_OPEN", "success", "10.20.1.15", "/home/emp_rahul/Documents/report.docx", {}),
            ("Suricata", "network_ids", "DOCUMENT_OPEN", "success", "10.20.1.44", "/home/emp_rahul/Documents/report.docx", {}),
        ],
        "Brute Force + Port Scan + Admin Probe": [
            *[
                ("Syslog", "authentication", "SSH_LOGIN_FAILED", "failed", "203.0.113.88", "/login", {})
                for _ in range(5)
            ],
            ("Syslog", "firewall", "FIREWALL_DROP", "blocked", "203.0.113.88", "port:22/tcp", {}),
            *[
                ("Suricata", "network_ids", "PORT_SCAN", "alert", "203.0.113.88", f"port:{port}/tcp", {"destination_port": port})
                for port in (22, 80, 443, 8080, 8443)
            ],
            ("Wazuh", "endpoint", "UNAUTHORIZED_ADMIN_ACCESS", "denied", "203.0.113.88", "/admin/config.php", {}),
        ],
        "Stolen Laptop Insider File Exfiltration": [
            ("Syslog", "authentication", "SSH_LOGIN_FAILED", "failed", "198.51.100.24", "/login", {}),
            ("Syslog", "authentication", "SSH_LOGIN_SUCCESS", "success", "198.51.100.24", "/login", {}),
            ("Wazuh", "endpoint", "RESTRICTED_PAYROLL_ACCESS", "denied", "198.51.100.24", "/finance/payroll_2026.xlsx", {}),
            ("Wazuh", "endpoint", "MASS_FILE_READ", "alert", "198.51.100.24", "/finance/payroll_2026.xlsx", {"files_accessed": 500, "duration_seconds": 10}),
            ("Suricata", "network_ids", "OUTBOUND_EXFIL_SPIKE", "alert", "198.51.100.24", "external://198.51.100.200", {"bytes_out": 48_000_000}),
        ],
        "SQLi Web Exploit + Privilege Escalation": [
            ("Suricata", "network_ids", "SQLI_EXPLOIT_ATTEMPT", "alert", "198.51.100.42", "/admin/login", {}),
            ("Syslog", "web_server", "HTTP_UNAUTHORIZED", "denied", "198.51.100.42", "/admin/login", {}),
            ("Wazuh", "endpoint", "PRIVILEGE_ESCALATION", "denied", "198.51.100.42", "/etc/shadow", {}),
        ],
    }
    identities = {
        "Benign Employee Typo": ("emp_rahul", "workstation-fin-04"),
        "Brute Force + Port Scan + Admin Probe": ("emp_rahul", "sme-fw-01"),
        "Stolen Laptop Insider File Exfiltration": ("emp_rahul", "workstation-fin-04"),
        "SQLi Web Exploit + Privilege Escalation": ("admin_kiran", "sme-web-02"),
    }
    result: dict[str, list[NormalizedEvent]] = {}
    for name, entries in scenarios.items():
        user_id, device_id = identities[name]
        result[name] = [
            normalize(
                {
                    "event_id": event_id(),
                    "timestamp": (base + timedelta(seconds=index)).isoformat(),
                    "event_type": event_type,
                    "user_id": user_id,
                    "device_id": device_id,
                    "source_ip": source_ip,
                    "target_resource": target,
                    "action": event_type.casefold(),
                    "result": outcome,
                    "severity": "high" if name != "Benign Employee Typo" else "low",
                    "raw_payload": {
                        "demo_sequence": name,
                        "sequence_index": index,
                        **metadata,
                    },
                    **metadata,
                },
                source_type,
                category,
                True,
            )
            for index, (source_type, category, event_type, outcome, source_ip, target, metadata) in enumerate(entries)
        ]
    return result


class SyslogBackgroundCollector:
    def __init__(self, service: Any, host: str = "127.0.0.1", port: int = 5514):
        self.adapter = SyslogAdapter(service=service)
        self.host = host
        self.port = port
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self.error: str | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and self.error is None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.error = None
        self._stop.clear()
        self._ready.clear()

        def collect() -> None:
            try:
                self.adapter.listen(
                    self.host,
                    self.port,
                    max_messages=None,
                    idle_timeout=0.5,
                    ready=self._ready,
                    stop_event=self._stop,
                )
            except (OSError, RuntimeError, ValueError) as error:
                self.error = f"{type(error).__name__}: {error}"

        self._thread = threading.Thread(
            target=collect,
            name="psaiac98-syslog-udp",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(2):
            raise RuntimeError(
                self.error or f"Syslog listener did not bind to {self.host}:{self.port}."
            )

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)


class LocalSocketTelemetrySource:
    def __init__(self):
        try:
            import psutil
        except ImportError as error:
            raise ImportError(
                "Local socket collection requires psutil. Install the project requirements first."
            ) from error
        self._psutil = psutil
        self._hostname = socket.gethostname()

    def read(self) -> Iterable[NormalizedEvent]:
        observed_at = datetime.now(timezone.utc).isoformat()
        try:
            connections = self._psutil.net_connections(kind="inet")
        except self._psutil.AccessDenied:
            connections = []
        accepted_states = {"ESTABLISHED", "LISTEN", "SYN_SENT", "NONE"}
        for connection_count, connection in enumerate(connections):
            if connection_count >= 100:
                break
            if connection.status not in accepted_states:
                continue
            local = connection.laddr
            remote = connection.raddr
            payload: dict[str, Any] = {
                "event_id": (
                    f"socket-{self._hostname}-{local.ip if local else 'unknown'}-"
                    f"{local.port if local else 0}-{remote.ip if remote else 'unknown'}-"
                    f"{remote.port if remote else 0}-{int(time.time() // 60)}"
                ),
                "timestamp": observed_at,
                "event_type": "SOCKET_CONNECTION",
                "device_id": self._hostname,
                "source_ip": remote.ip if remote else (local.ip if local else None),
                "destination_ip": local.ip if local and remote else None,
                "source_port": remote.port if remote else None,
                "destination_port": local.port if local else None,
                "protocol": "tcp" if connection.type == socket.SOCK_STREAM else "udp",
                "action": connection.status or "observed",
                "raw_log": {
                    "local_address": f"{local.ip}:{local.port}" if local else None,
                    "remote_address": f"{remote.ip}:{remote.port}" if remote else None,
                    "status": connection.status,
                },
            }
            yield normalize(payload, "wazuh", "endpoint_socket")
        for process_count, process in enumerate(
            self._psutil.process_iter(("pid", "name", "username"))
        ):
            if process_count >= 50:
                break
            try:
                process_info = process.info
            except (self._psutil.NoSuchProcess, self._psutil.AccessDenied):
                continue
            yield normalize(
                {
                    "event_id": f"process-{process_info['pid']}-{int(time.time() // 60)}",
                    "timestamp": observed_at,
                    "event_type": "PROCESS_OBSERVED",
                    "device_id": self._hostname,
                    "user_id": process_info.get("username"),
                    "process_name": process_info.get("name"),
                    "action": "observed",
                    "result": "success",
                },
                "wazuh",
                "endpoint_process",
            )


class TelemetryInjector:
    """Opt-in background ingestion with periodic, reproducible attack sequences."""

    def __init__(
        self,
        service,
        source: LogHubAdapter | LocalSocketTelemetrySource | MultiSourceTelemetrySource,
        *,
        poll_seconds: float = 2,
        attack_interval_seconds: float = 300,
        batch_size: int = 250,
    ):
        if poll_seconds <= 0 or attack_interval_seconds <= 0 or batch_size <= 0:
            raise ValueError("Polling interval, attack interval, and batch size must be positive.")
        self.service = service
        self.source = source
        self.poll_seconds = poll_seconds
        self.attack_interval_seconds = attack_interval_seconds
        self.batch_size = batch_size
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._source_iterator: Iterator[NormalizedEvent] | None = None
        self._scenario_index = 0
        self._cycle_count = 0
        source_label = (
            "LogHub local benchmark"
            if isinstance(source, LogHubAdapter)
            else getattr(source, "mode", "Local host socket metadata")
        )
        self._status: dict[str, Any] = {
            "state": "IDLE",
            "source": source_label,
            "events_processed": 0,
            "attack_sequences_injected": 0,
            "last_batch_events": 0,
            "last_batch_duration_seconds": 0.0,
            "last_processing_latency_ms": 0.0,
            "last_error": None,
            "source_exhausted": False,
        }

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._source_iterator = iter(self.source.read()) if isinstance(self.source, LogHubAdapter) else None
            self._status.update({"state": "ACTIVE", "last_error": None, "source_exhausted": False})
            self._thread = threading.Thread(target=self._run, name="psaiac-telemetry-injector", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=max(2.0, self.poll_seconds + 1.0))
        with self._lock:
            if thread is None or not thread.is_alive():
                self._status["state"] = "IDLE"

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def _read_source_batch(self) -> list[NormalizedEvent]:
        read_batch = getattr(self.source, "read_batch", None)
        if read_batch is not None:
            return read_batch()
        if isinstance(self.source, LocalSocketTelemetrySource):
            return list(self.source.read())
        if self._source_iterator is None:
            self._source_iterator = iter(self.source.read())
        events: list[NormalizedEvent] = []
        for _ in range(self.batch_size):
            try:
                events.append(next(self._source_iterator))
            except StopIteration:
                with self._lock:
                    self._status["source_exhausted"] = True
                break
        return events

    def _run(self) -> None:
        next_attack = time.monotonic() + self.attack_interval_seconds
        scenarios = [
            sequence for name, sequence in attack_scenarios().items()
            if name != "Normal employee typo"
        ]
        while not self._stop_event.is_set():
            started = time.monotonic()
            try:
                if isinstance(self.source, MultiSourceTelemetrySource):
                    source_events = self.source.read_stream_batch()
                else:
                    source_events = self._read_source_batch()
                injected_events = 0
                processing_started = time.perf_counter()
                if source_events:
                    self.service.ingest_batch(source_events)
                injected = False
                inject_each_second_cycle = isinstance(self.source, MultiSourceTelemetrySource)
                injection_due = (
                    self.attack_interval_seconds < 86400
                    and self._cycle_count % 2 == 1
                    if inject_each_second_cycle
                    else time.monotonic() >= next_attack
                )
                if injection_due:
                    if inject_each_second_cycle:
                        scenario_names = (
                            "Auto-mix · brute force and network intrusion",
                            "Auto-mix · web exploit and privilege escalation",
                            "Auto-mix · insider exfiltration anomaly",
                            "Auto-mix · benign employee password typo",
                        )
                        sequence = attack_scenarios()[scenario_names[self._scenario_index % len(scenario_names)]]
                    else:
                        sequence = scenarios[self._scenario_index % len(scenarios)]
                    mixed_sequence = list(sequence)
                    sequence_result = self.service.ingest_batch(mixed_sequence)
                    if inject_each_second_cycle:
                        for incident in sequence_result.get("incidents", []):
                            if incident.get("classification_tag") != "[Behavioral Statistical Anomaly]":
                                continue
                            evidence = {
                                "host": incident.get("device_id") or "sme-db-01",
                                "source_ip": incident.get("source_ip") or "10.20.1.44",
                            }
                            gap = self.service.create_rule_gap(incident["event_ids"], evidence=evidence)
                            if gap.get("admin_status") != "MALICIOUS":
                                if gap.get("evidence_status") != "COMPLETE":
                                    self.service.attach_gap_evidence(gap["gap_id"], evidence, "system")
                                self.service.decide_gap(gap["gap_id"], "MALICIOUS", "system")
                            self.service.create_candidate(gap["gap_id"])
                    injected_events = len(mixed_sequence)
                    self._scenario_index += 1
                    next_attack = time.monotonic() + self.attack_interval_seconds
                    injected = True
                processing_duration = time.perf_counter() - processing_started
                with self._lock:
                    processed_count = len(source_events) + injected_events
                    self._status["events_processed"] += processed_count
                    self._status["last_batch_events"] = processed_count
                    self._status["last_batch_duration_seconds"] = processing_duration
                    self._status["last_processing_latency_ms"] = processing_duration * 1000
                    if injected:
                        self._status["attack_sequences_injected"] += 1
                    self._status["last_error"] = None
                self._cycle_count += 1
            except Exception as error:
                with self._lock:
                    self._status.update({"state": "ERROR", "last_error": str(error)})
                return
            self._stop_event.wait(max(0.0, self.poll_seconds - (time.monotonic() - started)))
        with self._lock:
            self._status["state"] = "IDLE"
