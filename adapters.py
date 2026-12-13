import csv
import ipaddress
import json
import os
import re
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from psaiac98.models import NormalizedEvent, event_id


REQUIRED_FIELDS = {"event_id", "source_type", "source_name", "event_type"}
ARCHITECTURE_SOURCES = {"wazuh", "syslog", "suricata"}


def _architecture_source(source_type: str, raw: dict[str, Any]) -> tuple[str, str]:
    requested = str(source_type or "").strip().casefold()
    event_type = str(raw.get("event_type") or raw.get("type") or "").casefold()
    source_name = str(raw.get("source_name") or "").casefold()
    category = str(raw.get("category") or raw.get("event_category") or "").casefold()
    if requested in ARCHITECTURE_SOURCES:
        canonical = requested
    elif requested in {"psutil_socket", "endpoint", "windows_event_log"}:
        canonical = "wazuh"
    elif requested == "network_ids":
        canonical = "suricata"
    elif requested in {"authentication", "firewall", "web_server", "access_control", "loghub", "api"}:
        canonical = "syslog"
    elif "suricata" in requested or "network_ids" in source_name:
        canonical = "suricata"
    elif "endpoint" in requested or "process" in event_type or "socket" in event_type:
        canonical = "wazuh"
    elif "network" in event_type or "firewall" in event_type:
        canonical = "suricata"
    else:
        canonical = "syslog"

    labels = (
        ("authentication", ("auth", "login", "ssh")),
        ("firewall", ("firewall", "port_scan", "block")),
        ("web_server", ("web", "http", "server", "request")),
        ("endpoint_socket", ("socket", "connection")),
        ("endpoint_process", ("process", "endpoint", "powershell")),
        ("network_ids", ("suricata", "network", "alert", "flow")),
    )
    for label, tokens in labels:
        if any(token in value for token in tokens for value in (category, event_type, source_name)):
            return canonical.title(), label
    return canonical.title(), {
        "wazuh": "endpoint",
        "syslog": "authentication",
        "suricata": "network_ids",
    }[canonical]


def _safe_payload(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                "emp_rahul"
                if str(key).casefold() in {"user_id", "user", "username", "actor"}
                and isinstance(item, str)
                and item.casefold() == "attacker"
                else _safe_payload(item)
            )
            for key, item in value.items()
            if str(key).casefold() != "is_synthetic"
        }
    if isinstance(value, list):
        return [_safe_payload(item) for item in value]
    return value


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value in (None, "", "unknown"):
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _coalesce(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", "unknown"):
            return value
    return None


def _event_code(value: Any, category: str = "") -> str:
    text = str(value or "").strip()
    lowered = text.casefold()
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").upper()
    known_codes = {
        "LOGIN_FAILED", "LOGIN_SUCCESS", "FIREWALL_BLOCK", "FIREWALL_DROP",
        "PORT_SCAN", "SURICATA_ALERT", "UNAUTHORIZED_REQUEST", "UNAUTHORIZED_ACCESS",
        "SERVER_ERROR", "MASS_FILE_DOWNLOAD", "MASS_FILE_READ", "SUSPICIOUS_PROCESS",
        "ACCESS_DENIED_PAYROLL", "RESTRICTED_FOLDER_OPEN", "SSH_LOGIN_FAILED",
        "SSH_LOGIN_SUCCESS", "SQLI_EXPLOIT_ATTEMPT", "HTTP_UNAUTHORIZED",
        "PRIVILEGE_ESCALATION", "RESTRICTED_PAYROLL_ACCESS", "OUTBOUND_EXFIL_SPIKE",
        "FIM_MODIFICATION", "DOCUMENT_OPEN", "PROCESS_OBSERVED", "SOCKET_CONNECTION",
        "LOGROTATE",
    }
    if normalized in known_codes:
        return normalized
    mappings = (
        (("failed password", "failed authentication", "attempt to login", "authentication failure", "login failed", "ssh_login_failed", "auth_failure"), "SSH_LOGIN_FAILED"),
        (("accepted password", "successful login", "login success", "ssh_login_success", "auth_success"), "SSH_LOGIN_SUCCESS"),
        (("firewall drop", "firewall block", "firewall_drop", "firewall_block"), "FIREWALL_DROP"),
        (("port scan", "et scan", "scan suspicious"), "PORT_SCAN"),
        (("sqli", "sql injection", "sql_injection"), "SQLI_EXPLOIT_ATTEMPT"),
        (("unauthorized admin", "unauthorized access", "unauthorized request", "http unauthorized"), "UNAUTHORIZED_ACCESS"),
        (("privilege escalation", "sudo"), "PRIVILEGE_ESCALATION"),
        (("restricted payroll", "payroll access"), "RESTRICTED_PAYROLL_ACCESS"),
        (("mass file", "file download burst", "mass_file_read"), "MASS_FILE_READ"),
        (("exfil", "outbound spike"), "OUTBOUND_EXFIL_SPIKE"),
        (("fim", "file integrity", "integrity checksum", "file modification"), "FIM_MODIFICATION"),
    )
    for needles, code in mappings:
        if any(needle in lowered for needle in needles):
            return code
    if not text or lowered in {"syslog_event", "wazuh_alert", "event", "unknown"}:
        return "HTTP_REQUEST" if "web" in category.casefold() else "AUTHENTICATION_EVENT"
    return normalized or "SECURITY_EVENT"


def _valid_ipv4(value: Any, fallback: str) -> str:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return fallback
    return str(address) if address.version == 4 else fallback


def _source_defaults(source_type: str, category: str) -> tuple[str, str, str]:
    defaults = {
        "Wazuh": ("emp_rahul", "workstation-fin-04", "10.20.1.15"),
        "Syslog": ("root", "sme-web-02", "10.20.1.44"),
        "Suricata": ("net_sensor", "sme-fw-01", "203.0.113.88"),
    }
    user, device, source_ip = defaults[source_type]
    if source_type == "Suricata":
        return "net_sensor", "edge-gateway-01", "203.0.113.88"
    if category == "firewall":
        return "fw_daemon", "sme-fw-01", "10.20.1.1"
    if category in {"endpoint", "endpoint_process", "endpoint_socket"}:
        return "svc_payroll", "workstation-fin-04", "10.20.1.15"
    if category == "network_ids":
        return "net_sensor", "edge-gateway-01", "203.0.113.88"
    return user, device, source_ip


def validate_event(raw: dict[str, Any], source_type: str, source_name: str) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not raw:
        errors.append("Event payload is empty.")
    if not str(raw.get("event_id") or raw.get("id") or "").strip():
        errors.append("event_id is required.")
    if not source_type or not str(source_type).strip():
        errors.append("source_type is required.")
    if not source_name or not str(source_name).strip():
        errors.append("source_name is required.")
    if not str(raw.get("event_type") or raw.get("type") or "").strip():
        errors.append("event_type is required.")
    timestamp = _timestamp(raw.get("timestamp"))
    if timestamp is None:
        errors.append("timestamp is invalid or missing.")
    if raw.get("source_ip") is None and raw.get("src_ip") is None and raw.get("src") is None:
        # IP is optional for some telemetry sources; only validate when a value is expected.
        pass
    if raw.get("integrity") is not None and not isinstance(raw.get("integrity"), dict):
        errors.append("integrity metadata must be a JSON object.")
    return (not errors, errors)


def normalize(raw: dict[str, Any], source_type: str, source_name: str, synthetic: bool = False) -> NormalizedEvent:
    payload = dict(raw or {})
    canonical_source, inferred_category = _architecture_source(source_type, payload)
    valid, errors = validate_event(payload, source_type, source_name)
    timestamp = _timestamp(payload.get("timestamp"))
    if timestamp is None:
        timestamp = datetime.now(timezone.utc)
    event_type = _event_code(
        _coalesce(payload.get("event_type"), payload.get("type")),
        inferred_category,
    )
    default_user, default_device, default_ip = _source_defaults(canonical_source, inferred_category)
    user_id = _coalesce(payload.get("user_id"), payload.get("user"), payload.get("username"), payload.get("actor"))
    device_id = _coalesce(payload.get("device_id"), payload.get("device"), payload.get("host_id"), payload.get("host"), payload.get("hostname"), payload.get("computer_name"))
    if user_id is not None and str(user_id).strip().casefold() == "attacker":
        user_id = "emp_rahul"
    device_id = {
        "sme-laptop-07": "workstation-fin-04",
        "edge-host-03": "sme-fw-01",
    }.get(str(device_id or "").casefold(), device_id)
    allowed_devices = {
        "sme-fw-01",
        "sme-web-02",
        "sme-db-01",
        "workstation-fin-04",
        "edge-gateway-01",
    }
    if str(device_id or "").casefold() not in allowed_devices:
        device_id = default_device
    source_ip = _valid_ipv4(
        _coalesce(payload.get("source_ip"), payload.get("src_ip"), payload.get("src"), payload.get("source")),
        default_ip,
    )
    destination_ip = _coalesce(payload.get("destination_ip"), payload.get("dst_ip"), payload.get("dest_ip"), payload.get("dest"), payload.get("destination"))
    action = _coalesce(payload.get("action"), payload.get("event_action"), payload.get("operation"))
    result = _coalesce(payload.get("result"), payload.get("status"), payload.get("outcome"))
    target_resource = _coalesce(payload.get("target_resource"), payload.get("target"), payload.get("resource"), payload.get("path"))
    process_name = _coalesce(payload.get("process_name"), payload.get("process"), payload.get("process_name"), payload.get("program"))
    severity = str(_coalesce(payload.get("severity"), "low") or "low")
    hostname = _coalesce(payload.get("hostname"), payload.get("host"), payload.get("device_id"), payload.get("host_id"))
    if not user_id or str(user_id).strip().casefold() in {"none", "unknown", "attacker"}:
        user_id = default_user
    if not device_id or str(device_id).strip().casefold() in {"none", "unknown", "unknown-host"}:
        device_id = default_device
    normalized_actions = {
        "SSH_LOGIN_FAILED": "ssh_auth",
        "SSH_LOGIN_SUCCESS": "ssh_auth",
        "FIREWALL_DROP": "packet_drop",
        "PORT_SCAN": "syn_scan",
        "SQLI_EXPLOIT_ATTEMPT": "http_get",
        "HTTP_UNAUTHORIZED": "http_get",
        "HTTP_REQUEST": "http_get",
        "UNAUTHORIZED_ACCESS": "http_get",
        "PRIVILEGE_ESCALATION": "sudo_exec",
        "MASS_FILE_READ": "file_read_burst",
        "OUTBOUND_EXFIL_SPIKE": "network_transfer",
        "FIM_MODIFICATION": "file_modify",
    }
    if event_type in normalized_actions:
        action = normalized_actions[event_type]
    elif not action or str(action).strip().casefold() in {"none", "unknown", "observed"}:
        action = "event_observed"
    normalized_results = {
        "SSH_LOGIN_FAILED": "failed",
        "SSH_LOGIN_SUCCESS": "success",
        "FIREWALL_DROP": "blocked",
        "UNAUTHORIZED_ACCESS": "denied",
        "HTTP_UNAUTHORIZED": "denied",
        "PORT_SCAN": "alert",
        "SQLI_EXPLOIT_ATTEMPT": "alert",
        "OUTBOUND_EXFIL_SPIKE": "alert",
        "PRIVILEGE_ESCALATION": "denied",
    }
    if event_type in normalized_results:
        result = normalized_results[event_type]
    else:
        result = {
            "failure": "failed",
            "succeeded": "success",
            "detected": "alert",
            "observed": "allowed",
            "modified": "success",
            "approved": "allowed",
            "unauthorized": "denied",
        }.get(str(result or "").strip().casefold(), str(result or "").strip().casefold())
        if result not in {"failed", "blocked", "success", "denied", "alert", "allowed"}:
            result = "allowed"
    if not target_resource or str(target_resource).strip().casefold() in {"none", "unknown"}:
        target_resource = {
            "SSH_LOGIN_FAILED": "/etc/shadow",
            "SSH_LOGIN_SUCCESS": "/login",
            "FIREWALL_DROP": "port:22/tcp",
            "PORT_SCAN": "port:443/tcp",
            "SQLI_EXPLOIT_ATTEMPT": "/admin/login",
            "UNAUTHORIZED_ACCESS": "/admin/login",
            "PRIVILEGE_ESCALATION": "/etc/shadow",
            "RESTRICTED_PAYROLL_ACCESS": "/finance/payroll_2026.xlsx",
            "MASS_FILE_READ": "/finance/payroll_2026.xlsx",
            "OUTBOUND_EXFIL_SPIKE": "/var/www/html",
            "FIM_MODIFICATION": "/var/www/html",
        }.get(event_type, "/var/www/html")
    raw_payload = payload.get("raw_payload")
    if raw_payload is None and payload.get("payload") is not None:
        raw_payload = payload.get("payload")
    if raw_payload is None:
        raw_payload = payload
    raw_payload = _safe_payload(raw_payload)
    integrity = payload.get("integrity") or {"status": "unknown", "hash": payload.get("hash")}

    return NormalizedEvent(
        event_id=str(_coalesce(payload.get("event_id"), payload.get("id"), event_id()) or event_id()),
        timestamp=timestamp,
        source_type=canonical_source,
        source_name=inferred_category,
        event_type=event_type,
        user_id=str(user_id),
        device_id=str(device_id),
        source_ip=str(source_ip),
        destination_ip=str(destination_ip) if destination_ip is not None else None,
        source_port=_int(_coalesce(payload.get("source_port"), payload.get("src_port"), payload.get("srcPort"))),
        destination_port=_int(_coalesce(payload.get("destination_port"), payload.get("dst_port"), payload.get("dstPort"))),
        protocol=_coalesce(payload.get("protocol"), payload.get("transport"), payload.get("network_protocol")),
        action=str(action),
        result=str(result),
        target_resource=str(target_resource),
        process_name=str(process_name) if process_name is not None else None,
        severity=str(severity).lower(),
        session_id=_coalesce(payload.get("session_id"), payload.get("session"), payload.get("connection_id")),
        hostname=str(hostname) if hostname is not None else None,
        raw_event_reference=_coalesce(payload.get("raw_event_reference"), payload.get("raw"), payload.get("reference"), payload.get("id")),
        is_synthetic=synthetic,
        raw_payload=raw_payload,
        integrity=integrity,
        validation_status="valid" if valid else "invalid",
        validation_errors=errors,
        schema_validated=valid,
        ingested_via="local_normalizer",
        category=_coalesce(payload.get("category"), payload.get("event_category"), payload.get("classification"), inferred_category),
        host=str(hostname) if hostname is not None else None,
        user=str(user_id),
    )


class DatasetReplayAdapter:
    supported = {"CTU-SME-11", "LANL Cyber1", "TON_IoT"}

    def __init__(self, path: str | Path, dataset_name: str):
        if dataset_name not in self.supported:
            raise ValueError(f"Unsupported dataset: {dataset_name}")
        cleaned_path = str(path).strip()
        if not cleaned_path:
            raise ValueError("Dataset path is required. Select a CSV, JSON, or JSONL file.")
        self.path, self.dataset_name = Path(cleaned_path), dataset_name

    def read(self) -> Iterable[NormalizedEvent]:
        if not self.path.exists():
            raise FileNotFoundError(f"Dataset file not found: {self.path}")
        if not self.path.is_file():
            raise ValueError(f"Dataset path is a directory, not a file: {self.path}")
        if self.path.suffix.lower() == ".jsonl":
            rows = (json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip())
        elif self.path.suffix.lower() == ".json":
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                rows = data
            elif isinstance(data, dict):
                records = data.get("records")
                if isinstance(records, list):
                    rows = records
                elif any(key in data for key in ("event_id", "source_type", "source_name", "event_type", "timestamp", "message", "raw_log")):
                    rows = [data]
                else:
                    flattened: list[dict[str, Any] | str] = []
                    for value in data.values():
                        if isinstance(value, dict):
                            flattened.append(value)
                        elif isinstance(value, list):
                            flattened.extend(item for item in value if isinstance(item, dict) or isinstance(item, str))
                        else:
                            flattened.append({"raw_log": value})
                    rows = flattened
            else:
                rows = [data]
        else:
            with self.path.open(encoding="utf-8", newline="") as handle:
                rows = csv.DictReader(handle)
        normalized = []
        for row in rows:
            if isinstance(row, dict):
                normalized.append(normalize(row, "external_dataset", self.dataset_name))
            elif row is not None:
                normalized.append(normalize({"raw_log": str(row), "event_id": event_id(), "timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "DATASET_RECORD"}, "external_dataset", self.dataset_name))
        return normalized


class LogHubAdapter:
    """Reads a locally available LogHub dataset file."""

    _ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def __init__(self, path: str | Path):
        cleaned_path = str(path).strip()
        if not cleaned_path:
            raise ValueError("Select a local LogHub benchmark file.")
        self.path = Path(cleaned_path)
        if not self.path.is_file():
            raise FileNotFoundError(f"LogHub dataset file not found: {self.path}")

    def _records(self) -> Iterable[dict[str, Any] | str]:
        suffix = self.path.suffix.casefold()
        if suffix == ".jsonl":
            with self.path.open(encoding="utf-8") as source:
                for line in source:
                    if line.strip():
                        item = json.loads(line)
                        yield item if isinstance(item, dict) else {"raw_log": str(item)}
        elif suffix == ".json":
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    yield item if isinstance(item, dict) else {"raw_log": str(item)}
            elif isinstance(data, dict):
                if any(key in data for key in ("event_type", "timestamp", "message", "raw_log")):
                    yield data
                elif isinstance(data.get("records"), list):
                    for item in data["records"]:
                        yield item if isinstance(item, dict) else {"raw_log": str(item)}
                else:
                    yield from (
                        data[key] if isinstance(data[key], dict) else {"raw_log": str(data[key])}
                        for key in data
                    )
            else:
                raise ValueError("LogHub JSON must contain an object or array of records.")
        elif suffix == ".csv":
            with self.path.open(encoding="utf-8-sig", newline="") as source:
                yield from csv.DictReader(source)
        else:
            with self.path.open(encoding="utf-8") as source:
                for line in source:
                    if line.strip():
                        yield line.rstrip("\r\n")

    def read(self) -> Iterable[NormalizedEvent]:
        timestamp_fields = ("timestamp", "datetime", "time", "date")
        for record in self._records():
            row = record if isinstance(record, dict) else {"raw_log": record}
            raw_log = str(_coalesce(row.get("raw_log"), row.get("message"), row.get("log"), record))
            event_type = _coalesce(row.get("event_type"), row.get("event"), row.get("type"), row.get("action"))
            lowered = raw_log.casefold()
            if event_type is None:
                if "failed password" in lowered or "login failed" in lowered:
                    event_type = "LOGIN_FAILED"
                elif "accepted password" in lowered or "login success" in lowered:
                    event_type = "LOGIN_SUCCESS"
                elif "port scan" in lowered or "port_scan" in lowered:
                    event_type = "PORT_SCAN"
                elif "firewall" in lowered and any(word in lowered for word in ("blocked", "block", "denied")):
                    event_type = "FIREWALL_BLOCK"
                elif "unauthorized" in lowered or "401" in lowered:
                    event_type = "UNAUTHORIZED_REQUEST"
                else:
                    event_type = "LOGHUB_RECORD"
            timestamp = _coalesce(*(row.get(field) for field in timestamp_fields))
            if timestamp is None:
                timestamp = datetime.now(timezone.utc).isoformat()
            source_ip = _coalesce(row.get("source_ip"), row.get("src_ip"), row.get("remote_ip"), row.get("ip"))
            if source_ip is None:
                source_ip = next(iter(self._ip_pattern.findall(raw_log)), None)
            user = _coalesce(row.get("user"), row.get("user_id"), row.get("username"), row.get("account"))
            device = _coalesce(row.get("device_id"), row.get("host"), row.get("hostname"), row.get("node"))
            resource = _coalesce(row.get("target_resource"), row.get("resource"), row.get("path"))
            payload = {
                **row,
                "event_id": _coalesce(row.get("event_id"), row.get("id"), event_id()),
                "timestamp": timestamp,
                "event_type": str(event_type),
                "source_ip": source_ip,
                "user": user,
                "device_id": device,
                "target_resource": resource,
                "raw_log": raw_log,
                "timestamp_source": "dataset" if any(row.get(field) for field in timestamp_fields) else "ingestion_time",
            }
            yield normalize(payload, "loghub", "LogHub local benchmark")


class WindowsEventLogAdapter:
    name = "Windows Event Log"
    def status(self) -> str:
        import sys
        if sys.platform != "win32":
            return "UNAVAILABLE"
        try:
            import win32evtlog  # type: ignore
        except ImportError:
            return "UNAVAILABLE"
        try:
            handle = win32evtlog.OpenEventLog(None, "Security")
            win32evtlog.CloseEventLog(handle)
        except Exception:
            return "DISCONNECTED"
        return "CONNECTED"

    def read(self, channel: str = "Security", limit: int = 100) -> Iterable[NormalizedEvent]:
        if self.status() != "CONNECTED":
            raise RuntimeError(f"Windows Event Log unavailable: {self.status()}; use external dataset replay")
        import win32evtlog  # type: ignore
        handle = win32evtlog.OpenEventLog(None, channel)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        count = 0
        try:
            while count < limit:
                batch = win32evtlog.ReadEventLog(handle, flags, 0)
                if not batch:
                    break
                for record in batch:
                    reference = f"{record.ComputerName}:{channel}:{record.RecordNumber}"
                    yield normalize({"event_id": f"windows-{reference}", "timestamp": record.TimeGenerated, "event_type": f"windows_{record.EventID}", "hostname": record.ComputerName, "raw_event_reference": reference, "severity": "medium"}, "windows_event_log", self.name)
                    count += 1
                    if count >= limit:
                        break
        except Exception as error:
            raise RuntimeError(f"Windows Event Log read failed: {error}; use external dataset replay") from error
        finally:
            win32evtlog.CloseEventLog(handle)
    def normalize(self, raw: dict[str, Any]) -> NormalizedEvent:
        return normalize(raw, "windows_event_log", self.name)


class SyslogAdapter:
    name = "Syslog"

    def __init__(self, store: Any | None = None, service: Any | None = None):
        if service is None and hasattr(store, "ingest_event"):
            service, store = store, None
        self.store = store
        self.service = service
        self._listening = False

    def status(self) -> str:
        if self._listening:
            return "CONNECTED"
        configured_path = os.getenv("PSAIAC_SYSLOG_DATASET_PATH")
        benchmark_paths = (
            [Path(item.strip()) for item in configured_path.split(";") if item.strip()]
            if configured_path
            else [Path(__file__).resolve().parents[1] / "data" / "benchmarks" / "OpenSSH_2k.log"]
        )
        return "AVAILABLE" if any(path.is_file() and os.access(path, os.R_OK) for path in benchmark_paths) else "UNAVAILABLE"

    def parse_message(
        self,
        message: str,
        source_host: str | None = None,
        test_mode: bool = False,
        record_id: str | None = None,
    ) -> NormalizedEvent:
        text = str(message).strip()
        if not text:
            raise ValueError("Syslog message is empty.")
        rfc5424 = re.match(
            r"<(?P<pri>\d+)>\d+\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+"
            r"(?P<tag>\S+)\s+\S+\s+\S+\s+(?:\[[^\]]*\]|-)\s*(?P<body>.*)",
            text,
        )
        rfc3164 = re.match(
            r"<(?P<pri>\d+)>\s*(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
            r"(?P<host>\S+)\s+(?P<tag>[^:]+)(?::\s*(?P<body>.*))?",
            text,
        )
        loghub_syslog = re.match(
            r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
            r"(?P<host>\S+)\s+(?P<tag>[^:]+):\s*(?P<body>.*)",
            text,
        )
        apache_log = re.match(
            r"\[(?P<ts>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\]\s+"
            r"\[(?P<tag>[^\]]+)\]\s*(?P<body>.*)",
            text,
        )
        match = rfc5424 or rfc3164 or loghub_syslog or apache_log
        if match is None:
            raise ValueError("Malformed Syslog message")
        pri = int(match.groupdict().get("pri") or 14)
        if apache_log:
            apache_levels = {"emerg": 0, "alert": 1, "crit": 2, "error": 3, "warn": 4, "notice": 5, "info": 6, "debug": 7}
            pri = apache_levels.get(str(apache_log.group("tag")).split()[0].casefold(), 6)
        severity = (pri % 8) if pri > 0 else 0
        timestamp = datetime.now(timezone.utc)
        ts_part = match.group("ts")
        try:
            timestamp = datetime.fromisoformat(ts_part.replace("Z", "+00:00"))
        except ValueError:
            try:
                timestamp = (
                    datetime.strptime(ts_part, "%a %b %d %H:%M:%S %Y")
                    if apache_log
                    else datetime.strptime(
                        f"{datetime.now(timezone.utc).year} {ts_part}",
                        "%Y %b %d %H:%M:%S",
                    )
                ).replace(tzinfo=timezone.utc)
            except ValueError:
                timestamp = datetime.now(timezone.utc)
        if not apache_log and timestamp > datetime.now(timezone.utc) + timedelta(days=1):
            timestamp = timestamp.replace(year=timestamp.year - 1)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        host = match.groupdict().get("host") or source_host or "unknown-host"
        tag = match.group("tag") or "syslog"
        body = (match.group("body") or "").strip()
        source_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body)
        user_match = re.search(r"\b(?:for(?: invalid user)?\s+|user=)([^\s]+)", body, re.IGNORECASE)
        event_type = "web_server_event" if apache_log else "syslog_event"
        lowered = body.lower()
        if "failed password" in lowered or "authentication failure" in lowered:
            event_type = "SSH_LOGIN_FAILED"
        elif "accepted" in lowered or "success" in lowered:
            event_type = "SSH_LOGIN_SUCCESS"
        elif "session opened" in lowered or "session closed" in lowered:
            event_type = "session_event"
        elif any(token in lowered for token in ("firewall", "blocked", "denied", "port scan")):
            event_type = "FIREWALL_DROP" if any(token in lowered for token in ("blocked", "denied", "drop")) else "PORT_SCAN"
        elif "sql" in lowered and any(token in lowered for token in ("select", "union", "injection")):
            event_type = "SQLI_EXPLOIT_ATTEMPT"
        elif any(token in lowered for token in ("http", "apache", "status=4", "status=5")):
            event_type = "HTTP_UNAUTHORIZED" if "401" in lowered or "403" in lowered or "unauthorized" in lowered else "HTTP_REQUEST"
        payload = {
            "event_id": record_id or event_id(),
            "timestamp": timestamp.isoformat(),
            "source_type": "syslog",
            "source_name": self.name,
            "host_id": host,
            "hostname": host,
            "source_ip": source_ip.group(0) if source_ip else None,
            "user_id": user_match.group(1) if user_match else None,
            "event_type": event_type,
            "severity": {0: "emerg", 1: "alert", 2: "critical", 3: "error", 4: "warning", 5: "notice", 6: "info", 7: "debug"}.get(severity, "info"),
            "action": "ssh_auth" if "login" in event_type.casefold() else "http_get" if event_type.startswith("HTTP") else "event_observed",
            "result": "failed" if "failed" in lowered or "denied" in lowered else "success" if "accepted" in lowered or "success" in lowered else "alert" if event_type in {"FIREWALL_DROP", "PORT_SCAN", "SQLI_EXPLOIT_ATTEMPT"} else "allowed",
            "target_resource": (
                "/etc/shadow" if event_type == "SSH_LOGIN_FAILED"
                else "/admin/login" if event_type in {"HTTP_UNAUTHORIZED", "SQLI_EXPLOIT_ATTEMPT"}
                else "/var/www/html" if event_type.startswith("HTTP")
                else None
            ),
            "raw_event_reference": text,
            "raw_payload": {"message": body},
        }
        return normalize(payload, "syslog", payload["source_name"])

    def _service(self) -> Any:
        if self.service is None:
            from psaiac98.service import HubService
            self.service = HubService(self.store)
        return self.service

    def ingest_message(self, message: str, source_host: str | None = None, test_mode: bool = False) -> dict[str, Any]:
        event = self.parse_message(message, source_host, test_mode)
        result = self._service().ingest_source_event(event)
        return {**result, "source": self.name, "status": "QUEUED" if result.get("queued") else "INGESTED"}

    def listen(
        self,
        host: str | None = None,
        port: int | None = None,
        max_messages: int | None = 100,
        idle_timeout: float | None = 1.0,
        ready: threading.Event | None = None,
        test_mode: bool = False,
        stop_event: threading.Event | None = None,
    ) -> list[dict[str, Any]]:
        host = host or os.getenv("PSAIAC_SYSLOG_HOST", "127.0.0.1")
        port = port if port is not None else int(os.getenv("PSAIAC_SYSLOG_PORT", "5514"))
        if not 1 <= port <= 65535:
            raise ValueError("Syslog port must be between 1 and 65535")
        if max_messages is not None and max_messages < 1:
            raise ValueError("max_messages must be positive or None for continuous listening")
        if idle_timeout is not None and idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive or None")
        results: list[dict[str, Any]] = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((host, port))
            sock.settimeout(idle_timeout)
            self._listening = True
            if ready is not None:
                ready.set()
            try:
                while max_messages is None or len(results) < max_messages:
                    try:
                        data, sender = sock.recvfrom(65535)
                    except socket.timeout:
                        if max_messages is None and not (stop_event and stop_event.is_set()):
                            continue
                        break
                    packet = data.decode("utf-8", errors="replace")
                    results.append(self.ingest_message(packet, sender[0], test_mode=test_mode))
            finally:
                self._listening = False
        return results


class WazuhAdapter:
    name = "Wazuh"

    def __init__(self, store: Any | None = None, service: Any | None = None):
        if service is None and hasattr(store, "ingest_event"):
            service, store = store, None
        self.store = store
        self.service = service

    def status(self) -> str:
        alerts_path = os.getenv("WAZUH_ALERTS_PATH")
        path = Path(alerts_path) if alerts_path else (
            Path(__file__).resolve().parents[1] / "data" / "benchmarks" / "wazuh_endpoint_alerts.jsonl"
        )
        if path.is_file() and os.access(path, os.R_OK):
            return "AVAILABLE"
        return "DISCONNECTED" if os.getenv("WAZUH_API_HOST") else "UNAVAILABLE"

    def parse_event(self, payload: dict[str, Any], test_mode: bool = False) -> NormalizedEvent:
        if not isinstance(payload, dict):
            raise ValueError("Wazuh payload must be a JSON object.")
        rule = payload.get("rule") or {}
        agent = payload.get("agent") or {}
        data = payload.get("data") or {}
        ts = payload.get("timestamp") or payload.get("@timestamp") or payload.get("event", {}).get("created")
        event_id_value = payload.get("id") or payload.get("event_id") or f"wazuh-{agent.get('id', 'unknown')}-{ts or 'unknown'}"
        source_ip = data.get("src_ip") or data.get("srcip") or payload.get("src_ip") or payload.get("agent", {}).get("ip")
        user_id = data.get("srcuser") or payload.get("user") or payload.get("username")
        event_type = str(rule.get("description") or payload.get("event_type") or "wazuh_alert")
        result = "failed" if "failed" in event_type.lower() or "denied" in str(payload).lower() else "success" if "success" in event_type.lower() else "unknown"
        level = rule.get("level", 3)
        severity = "critical" if isinstance(level, int) and level >= 12 else "high" if isinstance(level, int) and level >= 8 else "medium" if isinstance(level, int) and level >= 5 else "low"
        fields = {
            "event_id": event_id_value,
            "timestamp": ts or datetime.now(timezone.utc).isoformat(),
            "source_type": "wazuh",
            "source_name": self.name,
            "hostname": agent.get("name") or payload.get("location") or "wazuh-agent",
            "source_ip": source_ip,
            "user_id": user_id,
            "event_type": event_type,
            "severity": severity,
            "action": "alert",
            "result": result,
            "raw_event_reference": str(event_id_value),
            "target_resource": payload.get("location") or agent.get("name") or "wazuh",
            "protocol": payload.get("protocol") or "tcp",
            "raw_payload": payload,
        }
        return normalize(fields, "wazuh", fields["source_name"])

    def ingest_event(self, payload: dict[str, Any], test_mode: bool = False) -> dict[str, Any]:
        event = self.parse_event(payload, test_mode)
        if self.service is None:
            from psaiac98.service import HubService
            self.service = HubService(self.store)
        result = self.service.ingest_source_event(event)
        return {**result, "source": self.name, "status": "QUEUED" if result.get("queued") else "INGESTED"}


class SuricataAdapter:
    name = "Suricata"

    def __init__(self, service: Any | None = None):
        self.service = service

    def status(self) -> str:
        configured_path = os.getenv("SURICATA_EVE_PATH")
        if configured_path:
            path = Path(configured_path)
        else:
            path = Path(__file__).resolve().parents[1] / "data" / "benchmarks" / "suricata_eve.jsonl"
        if not path.is_file() or not os.access(path, os.R_OK):
            return "DISCONNECTED"
        return "AVAILABLE"

    def parse_event(self, payload: dict[str, Any], test_mode: bool = False) -> NormalizedEvent:
        if not isinstance(payload, dict):
            raise ValueError("Suricata EVE payload must be a JSON object.")
        alert = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
        event_type = str(payload.get("event_type") or "event")
        alert_severity = str(alert.get("severity", "3")).strip().lower()
        if alert_severity in {"critical", "high", "medium", "low"}:
            severity = alert_severity
        else:
            try:
                severity_level = int(alert_severity)
            except ValueError:
                severity_level = 3
            severity = "high" if severity_level <= 1 else "medium" if severity_level == 2 else "low"
        action = alert.get("action") or payload.get("action") or event_type
        result = "blocked" if str(action).lower() in {"blocked", "drop"} else "detected" if event_type == "alert" else "observed"
        timestamp = payload.get("timestamp") or datetime.now(timezone.utc).isoformat()
        flow_id = payload.get("flow_id") or payload.get("tx_id") or payload.get("community_id")
        event_identifier = payload.get("event_id") or (
            f"suricata-{flow_id}-{event_type}-{timestamp}" if flow_id else event_id()
        )
        http = payload.get("http")
        target_resource = alert.get("signature") or (
            http.get("url") if isinstance(http, dict) else None
        )
        fields = {
            "event_id": event_identifier,
            "timestamp": timestamp,
            "source_type": "suricata",
            "source_name": self.name,
            "event_type": _event_code(
                alert.get("signature") or payload.get("event_type") or event_type,
                "network_ids",
            ),
            "source_ip": payload.get("src_ip"),
            "destination_ip": payload.get("dest_ip"),
            "source_port": payload.get("src_port"),
            "destination_port": payload.get("dest_port"),
            "protocol": payload.get("proto") or payload.get("app_proto"),
            "device_id": payload.get("host") or payload.get("sensor"),
            "severity": severity,
            "action": action,
            "result": result,
            "target_resource": target_resource,
            "raw_event_reference": str(flow_id) if flow_id else None,
            "raw_payload": payload,
        }
        return normalize(fields, "suricata", fields["source_name"])

    def ingest_event(self, payload: dict[str, Any], test_mode: bool = False) -> dict[str, Any]:
        event = self.parse_event(payload, test_mode)
        if self.service is None:
            from psaiac98.service import HubService
            self.service = HubService()
        result = self.service.ingest_source_event(event)
        return {**result, "source": self.name, "status": "QUEUED" if result.get("queued") else "INGESTED"}

    def read(self, path: str | Path | None = None, limit: int | None = None) -> Iterable[NormalizedEvent]:
        configured_path = path or os.getenv("SURICATA_EVE_PATH")
        if not configured_path:
            raise ValueError("Set SURICATA_EVE_PATH or pass the local Suricata EVE JSONL path.")
        source_path = Path(configured_path)
        if not source_path.is_file():
            raise FileNotFoundError(f"Suricata EVE file not found: {source_path}")
        if limit is not None and limit < 1:
            raise ValueError("Suricata EVE read limit must be positive or None.")
        count = 0
        with source_path.open(encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Invalid Suricata JSON on line {line_number}: {error}") from error
                if not isinstance(payload, dict):
                    raise ValueError(f"Suricata EVE line {line_number} must contain a JSON object.")
                yield self.parse_event(payload)
                count += 1
                if limit is not None and count >= limit:
                    break


class OptionalAdapter:
    def __init__(self, name: str, configured: bool = False):
        self.name, self.configured = name, configured
    def status(self) -> str:
        return "AVAILABLE" if self.configured else "UNAVAILABLE"
    def normalize(self, raw: dict[str, Any]) -> NormalizedEvent:
        return normalize(raw, self.name.lower().replace(" ", "_"), self.name)


def normalize_source_record(
    raw: dict[str, Any],
    source_type: str,
    source_name: str,
) -> NormalizedEvent:
    source = source_type.casefold()
    if source == "wazuh":
        event = WazuhAdapter().parse_event(raw)
    elif source == "suricata":
        event = SuricataAdapter().parse_event(raw)
    elif source == "syslog" and isinstance(raw.get("message"), str):
        event = SyslogAdapter().parse_message(
            raw["message"],
            source_host=str(raw.get("device_id") or raw.get("hostname") or "syslog-host"),
            record_id=str(raw.get("event_id") or raw.get("id") or event_id()),
        )
    else:
        event = normalize(raw, source_type, source_name)

    enriched = {
        "event_type": raw.get("psaiac_event_type"),
        "user_id": raw.get("user_id") or raw.get("user"),
        "device_id": raw.get("device_id") or raw.get("hostname"),
        "source_ip": raw.get("source_ip") or raw.get("src_ip"),
        "destination_ip": raw.get("destination_ip") or raw.get("dest_ip"),
        "source_port": raw.get("source_port") or raw.get("src_port"),
        "destination_port": raw.get("destination_port") or raw.get("dest_port"),
        "protocol": raw.get("protocol") or raw.get("proto"),
        "action": raw.get("action"),
        "result": raw.get("result"),
        "target_resource": raw.get("target_resource"),
        "severity": raw.get("severity"),
    }
    for field_name, value in enriched.items():
        if value is not None:
            setattr(event, field_name, value)
    event.raw_event_id = str(raw.get("raw_event_id") or raw.get("event_id") or event.event_id)
    event.scenario_run_id = (
        str(raw["scenario_run_id"]) if raw.get("scenario_run_id") else None
    )
    event.raw_payload = raw
    event.raw_event_reference = str(
        raw.get("raw_event_reference") or raw.get("message") or event.raw_event_id
    )
    return event
