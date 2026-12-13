from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from psaiac98.service import HubService
from telemetry.adapters import SuricataAdapter, SyslogAdapter, WazuhAdapter


def ensure_local_suricata_feed(path: str | Path | None = None) -> Path:
    configured = path or os.getenv("SURICATA_EVE_PATH")
    if configured:
        feed = Path(configured)
        if not feed.is_file():
            raise FileNotFoundError(f"Configured Suricata EVE feed not found: {feed}")
        return feed

    feed = Path(__file__).resolve().parents[1] / "data" / "benchmarks" / "suricata_eve.jsonl"
    feed.parent.mkdir(parents=True, exist_ok=True)
    if not feed.exists():
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        samples = (
            {
                "timestamp": now,
                "event_type": "alert",
                "src_ip": "203.0.113.88",
                "dest_ip": "10.0.0.12",
                "proto": "TCP",
                "flow_id": 918273,
                "alert": {
                    "signature": "ET SCAN Suspicious inbound connection",
                    "severity": 2,
                    "action": "allowed",
                },
                "host": "sme-fw-01",
            },
            {
                "timestamp": now,
                "event_type": "flow",
                "src_ip": "10.0.0.24",
                "dest_ip": "10.0.0.18",
                "proto": "TCP",
                "flow_id": 918274,
                "app_proto": "http",
                "host": "sme-web-02",
            },
        )
        feed.write_text(
            "".join(json.dumps(sample, separators=(",", ":")) + "\n" for sample in samples),
            encoding="utf-8",
        )
    return feed


def follow_json_lines(path: str | Path, poll_seconds: float = 0.5) -> Iterator[dict[str, Any]]:
    source = Path(path)
    if poll_seconds <= 0:
        raise ValueError("Collector polling interval must be positive.")
    if not source.exists():
        raise FileNotFoundError(f"Telemetry source file not found: {source}")
    if not source.is_file():
        raise ValueError(f"Telemetry source path is not a file: {source}")
    position = 0
    while True:
        with source.open("r", encoding="utf-8") as stream:
            if source.stat().st_size < position:
                position = 0
            stream.seek(position)
            while True:
                line_start = stream.tell()
                line = stream.readline()
                if not line or not line.endswith("\n"):
                    stream.seek(line_start)
                    position = line_start
                    break
                position = stream.tell()
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Invalid JSON in {source}: {error}") from error
                if not isinstance(value, dict):
                    raise ValueError(f"JSONL records in {source} must be JSON objects.")
                yield value
        time.sleep(poll_seconds)


def run_file_collector(source: str, path: str | Path, service: HubService | None = None) -> None:
    hub = service or HubService()
    if source == "wazuh":
        adapter = WazuhAdapter(service=hub)
        ingest: Callable[[dict[str, Any]], Any] = adapter.ingest_event
    elif source == "suricata":
        adapter = SuricataAdapter(service=hub)
        ingest = lambda record: hub.ingest_source_event(adapter.parse_event(record))
    else:
        raise ValueError(f"Unsupported JSONL source: {source}")
    for record in follow_json_lines(path):
        ingest(record)


def main() -> None:
    parser = argparse.ArgumentParser(description="PSAIAC_98 local telemetry source collectors")
    parser.add_argument("source", choices=("wazuh", "suricata", "syslog"))
    parser.add_argument("--path", help="Wazuh or Suricata JSONL file path")
    parser.add_argument("--host", default=os.getenv("PSAIAC_SYSLOG_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("PSAIAC_SYSLOG_PORT", "5514")))
    args = parser.parse_args()

    if args.source == "syslog":
        SyslogAdapter().listen(args.host, args.port, max_messages=None, idle_timeout=None)
        return
    configured_path = args.path or os.getenv(
        "WAZUH_ALERTS_PATH" if args.source == "wazuh" else "SURICATA_EVE_PATH"
    )
    if args.source == "suricata" and not configured_path:
        configured_path = str(ensure_local_suricata_feed())
    if not configured_path:
        parser.error(f"--path or the source path environment variable is required for {args.source}.")
    run_file_collector(args.source, configured_path)


if __name__ == "__main__":
    main()
