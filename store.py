from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from threading import RLock
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

TABLES = [
    "raw_events", "normalized_events", "correlated_groups", "incidents", "rule_gaps", "rules",
    "rule_versions", "rule_proposals", "replay_results", "evidence", "telemetry_health",
    "endpoint_status", "audit_log", "admin_accounts", "config_secrets",
    "processing_runs",
]
SOURCE_TYPE_MIGRATIONS = {
    "synthetic": "Syslog",
    "loghub": "Syslog",
    "authentication": "Syslog",
    "firewall": "Syslog",
    "web_server": "Syslog",
    "access_control": "Syslog",
    "endpoint": "Wazuh",
    "psutil_socket": "Wazuh",
    "windows_event_log": "Wazuh",
    "network_ids": "Suricata",
}
LEGACY_SOURCE_TYPES = {"psutil_socket", "authentication", "firewall", "web_server"}
LEGACY_ROW_MARKERS = re.compile(r"\b(?:none|process_observed|combo|corr-0018)\b", re.IGNORECASE)


def _has_legacy_row_marker(value: Any) -> bool:
    serialized = json.dumps(value, ensure_ascii=True, default=str)
    return LEGACY_ROW_MARKERS.search(serialized) is not None


def _has_legacy_attacker_identity(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if (
                str(key).casefold() in {"user_id", "user", "username", "actor"}
                and isinstance(item, str)
                and item.casefold() == "attacker"
            ):
                return True
            if _has_legacy_attacker_identity(item):
                return True
    elif isinstance(value, list):
        return any(_has_legacy_attacker_identity(item) for item in value)
    return False


def _strip_legacy_payload_markers(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            key_name = str(key).casefold()
            if key_name == "is_synthetic":
                continue
            if key_name == "ingestion_mode" and isinstance(item, str) and item.casefold() == "test mode":
                continue
            cleaned[key] = _strip_legacy_payload_markers(item)
        return cleaned
    if isinstance(value, list):
        return [_strip_legacy_payload_markers(item) for item in value]
    return value


def _migrate_event_payload(payload: dict[str, Any]) -> dict[str, Any]:
    migrated = _strip_legacy_payload_markers(payload)
    previous_source = str(migrated.get("source_type") or "").casefold()
    canonical_source = SOURCE_TYPE_MIGRATIONS.get(previous_source, previous_source)
    if canonical_source.casefold() not in {"wazuh", "syslog", "suricata"}:
        canonical_source = "Syslog"
    else:
        canonical_source = canonical_source.title()
    event_type = str(migrated.get("event_type") or "").casefold()
    if canonical_source.casefold() == "suricata":
        category = "network_ids"
    elif canonical_source.casefold() == "wazuh":
        category = "endpoint_socket" if "socket" in event_type or "connection" in event_type else (
            "endpoint_process" if "process" in event_type else "endpoint"
        )
    elif any(token in event_type for token in ("firewall", "port_scan", "block")):
        category = "firewall"
    elif any(token in event_type for token in ("web", "http", "apache", "request")):
        category = "web_server"
    else:
        category = "authentication"
    migrated.update(
        source_type=canonical_source,
        source_name=category,
        category=migrated.get("category") or category,
        ingested_via=migrated.get("ingested_via") or "legacy_migration",
        schema_validated=bool(migrated.get(
            "schema_validated",
            migrated.get("validation_status", "valid") == "valid",
        )),
    )
    return migrated


class Store:
    def __init__(self, path: str = "psaiac98.db"):
        self.path = Path(path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = RLock()
        self._transaction_depth = 0
        self._init()

    @contextmanager
    def transaction(self) -> Iterator["Store"]:
        with self._lock:
            depth = self._transaction_depth
            savepoint = f"psaiac_savepoint_{depth}"
            if depth == 0:
                self.conn.execute("BEGIN IMMEDIATE")
            else:
                self.conn.execute(f"SAVEPOINT {savepoint}")
            self._transaction_depth += 1
            try:
                yield self
            except BaseException:
                if depth == 0:
                    self.conn.rollback()
                else:
                    self.conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    self.conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                raise
            else:
                if depth == 0:
                    self.conn.commit()
                else:
                    self.conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            finally:
                self._transaction_depth -= 1

    def _init(self) -> None:
        for table in TABLES:
            self.conn.execute(f"CREATE TABLE IF NOT EXISTS {table} (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, payload TEXT NOT NULL)")
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS normalized_events_event_id_idx "
            "ON normalized_events(json_extract(payload, '$.event_id'))"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS normalized_events_source_type_idx "
            "ON normalized_events(json_extract(payload, '$.source_type'))"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS incidents_status_idx "
            "ON incidents(json_extract(payload, '$.status'))"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS incidents_classification_tag_idx "
            "ON incidents(json_extract(payload, '$.classification_tag'))"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS rules_status_idx "
            "ON rules(json_extract(payload, '$.status'))"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS rule_gaps_evidence_status_idx "
            "ON rule_gaps(json_extract(payload, '$.evidence_status'))"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS rule_gaps_admin_status_idx "
            "ON rule_gaps(json_extract(payload, '$.admin_status'))"
        )
        self.conn.commit()

    def add(self, table: str, payload: dict[str, Any]) -> dict[str, Any]:
        if table not in TABLES:
            raise ValueError(table)
        now = datetime.now(timezone.utc).isoformat()
        with self.transaction():
            self.conn.execute(f"INSERT INTO {table}(created_at,payload) VALUES (?,?)", (now, json.dumps(payload, default=str)))
        return payload

    def add_many(self, table: str, payloads: list[dict[str, Any]]) -> None:
        if table not in TABLES:
            raise ValueError(table)
        if not payloads:
            return
        now = datetime.now(timezone.utc).isoformat()
        with self.transaction():
            self.conn.executemany(
                f"INSERT INTO {table}(created_at,payload) VALUES (?,?)",
                [(now, json.dumps(payload, default=str)) for payload in payloads],
            )

    def add_many_events_if_new(self, payloads: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        if not payloads:
            return {}
        event_ids = list(dict.fromkeys(str(item["event_id"]) for item in payloads))
        existing: dict[str, dict[str, Any]] = {}
        with self.transaction():
            for offset in range(0, len(event_ids), 500):
                batch_ids = event_ids[offset:offset + 500]
                placeholders = ",".join("?" for _ in batch_ids)
                rows = self.conn.execute(
                    "SELECT id, created_at, payload FROM normalized_events "
                    f"WHERE json_extract(payload, '$.event_id') IN ({placeholders})",
                    batch_ids,
                ).fetchall()
                for row in rows:
                    payload = json.loads(row["payload"])
                    existing[str(payload["event_id"])] = {
                        "id": row["id"],
                        "created_at": row["created_at"],
                        **payload,
                    }

            now = datetime.now(timezone.utc).isoformat()
            inserted_ids: set[str] = set()
            new_rows = []
            for payload in payloads:
                event_identifier = str(payload["event_id"])
                if event_identifier in existing or event_identifier in inserted_ids:
                    continue
                inserted_ids.add(event_identifier)
                new_rows.append((now, json.dumps(payload, default=str)))
            self.conn.executemany(
                "INSERT INTO normalized_events(created_at, payload) VALUES (?, ?)",
                new_rows,
            )
        return existing

    def find(self, table: str, identity: dict[str, Any]) -> dict[str, Any] | None:
        if table not in TABLES:
            raise ValueError(table)
        with self._lock:
            rows = self.conn.execute(f"SELECT id, created_at, payload FROM {table} ORDER BY id DESC").fetchall()
        for row in rows:
            payload = json.loads(row["payload"])
            if all(payload.get(key) == value for key, value in identity.items()):
                return {"id": row["id"], "created_at": row["created_at"], **payload}
        return None

    def add_if_new(self, table: str, payload: dict[str, Any], identity_fields: tuple[str, ...]) -> bool:
        if table not in TABLES:
            raise ValueError(table)
        with self.transaction():
            rows = self.conn.execute(f"SELECT payload FROM {table}").fetchall()
            for row in rows:
                existing = json.loads(row["payload"])
                if all(existing.get(field) == payload.get(field) for field in identity_fields):
                    return False
            now = datetime.now(timezone.utc).isoformat()
            self.conn.execute(f"INSERT INTO {table}(created_at,payload) VALUES (?,?)", (now, json.dumps(payload, default=str)))
            return True

    def replace_latest(self, table: str, identity: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        if table not in TABLES:
            raise ValueError(table)
        with self.transaction():
            rows = self.conn.execute(f"SELECT id, payload FROM {table} ORDER BY id DESC").fetchall()
            for row in rows:
                existing = json.loads(row["payload"])
                if all(existing.get(key) == value for key, value in identity.items()):
                    self.conn.execute(f"UPDATE {table} SET payload = ? WHERE id = ?", (json.dumps(payload, default=str), row["id"]))
                    return payload
            now = datetime.now(timezone.utc).isoformat()
            self.conn.execute(
                f"INSERT INTO {table}(created_at,payload) VALUES (?,?)",
                (now, json.dumps(payload, default=str)),
            )
        return payload

    def save_gap_decision(
        self,
        gap: dict[str, Any],
        decision: str,
        actor: str,
    ) -> dict[str, Any]:
        gap_id = gap.get("gap_id")
        if not gap_id:
            raise ValueError("Rule Gap requires a gap_id.")
        event_ids = {str(value) for value in gap.get("event_ids", [])}
        now = datetime.now(timezone.utc).isoformat()
        with self.transaction():
            matching_gaps = self.conn.execute(
                "SELECT id, payload FROM rule_gaps ORDER BY id DESC"
            ).fetchall()
            gap_row = next(
                (
                    row for row in matching_gaps
                    if json.loads(row["payload"]).get("gap_id") == gap_id
                ),
                None,
            )
            if gap_row is None:
                self.conn.execute(
                    "INSERT INTO rule_gaps(created_at, payload) VALUES (?, ?)",
                    (now, json.dumps(gap, default=str)),
                )
            else:
                self.conn.execute(
                    "UPDATE rule_gaps SET payload = ? WHERE id = ?",
                    (json.dumps(gap, default=str), gap_row["id"]),
                )
            for row in self.conn.execute("SELECT id, payload FROM incidents").fetchall():
                incident = json.loads(row["payload"])
                if event_ids.intersection(str(value) for value in incident.get("event_ids", [])):
                    incident["evidence_gate_decision"] = decision
                    incident["rule_gap_id"] = gap_id
                    self.conn.execute(
                        "UPDATE incidents SET payload = ? WHERE id = ?",
                        (json.dumps(incident, default=str), row["id"]),
                    )
            audit = {
                "action": "rule_gap_decision",
                "actor": actor,
                "details": {"gap_id": gap_id, "decision": decision},
            }
            self.conn.execute(
                "INSERT INTO audit_log(created_at, payload) VALUES (?, ?)",
                (now, json.dumps(audit, default=str)),
            )
        return gap

    def list(self, table: str, limit: int = 500) -> list[dict[str, Any]]:
        if table not in TABLES:
            raise ValueError(table)
        with self._lock:
            rows = self.conn.execute(f"SELECT id, created_at, payload FROM {table} ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"id": row["id"], "created_at": row["created_at"], **json.loads(row["payload"])} for row in rows]

    def list_page(
        self,
        table: str,
        limit: int = 25,
        offset: int = 0,
        filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        if table not in TABLES:
            raise ValueError(table)
        if not 1 <= limit <= 100 or offset < 0:
            raise ValueError("Page size must be 1-100 and offset cannot be negative.")
        clauses = []
        parameters: list[Any] = []
        for field, expected in (filters or {}).items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field):
                raise ValueError("Invalid JSON field name.")
            if isinstance(expected, (list, tuple, set)):
                values = list(expected)
                if not values:
                    return []
                placeholders = ",".join("?" for _ in values)
                clauses.append(f"json_extract(payload, '$.{field}') IN ({placeholders})")
                parameters.extend(values)
            else:
                clauses.append(f"json_extract(payload, '$.{field}') = ?")
                parameters.append(expected)
        where_clause = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        parameters.extend((limit, offset))
        with self._lock:
            rows = self.conn.execute(
                f"SELECT id, created_at, payload FROM {table}{where_clause} "
                "ORDER BY id DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [
            {"id": row["id"], "created_at": row["created_at"], **json.loads(row["payload"])}
            for row in rows
        ]

    def count_filtered(self, table: str, filters: dict[str, Any] | None = None) -> int:
        if table not in TABLES:
            raise ValueError(table)
        clauses = []
        parameters: list[Any] = []
        for field, expected in (filters or {}).items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field):
                raise ValueError("Invalid JSON field name.")
            if isinstance(expected, (list, tuple, set)):
                values = list(expected)
                if not values:
                    return 0
                placeholders = ",".join("?" for _ in values)
                clauses.append(f"json_extract(payload, '$.{field}') IN ({placeholders})")
                parameters.extend(values)
            else:
                clauses.append(f"json_extract(payload, '$.{field}') = ?")
                parameters.append(expected)
        where_clause = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            row = self.conn.execute(
                f"SELECT COUNT(*) FROM {table}{where_clause}",
                parameters,
            ).fetchone()
        return int(row[0])

    def list_by_values(
        self,
        table: str,
        field: str,
        values: list[str],
    ) -> list[dict[str, Any]]:
        if table not in TABLES or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field):
            raise ValueError("Invalid table or JSON field name.")
        unique_values = list(dict.fromkeys(str(value) for value in values if value is not None))
        result = []
        with self._lock:
            for offset in range(0, len(unique_values), 400):
                batch = unique_values[offset:offset + 400]
                if not batch:
                    continue
                placeholders = ",".join("?" for _ in batch)
                rows = self.conn.execute(
                    f"SELECT id, created_at, payload FROM {table} "
                    f"WHERE json_extract(payload, '$.{field}') IN ({placeholders}) "
                    "ORDER BY id DESC",
                    batch,
                ).fetchall()
                result.extend(
                    {"id": row["id"], "created_at": row["created_at"], **json.loads(row["payload"])}
                    for row in rows
                )
        return result

    def event_summaries_by_ids(self, event_ids: list[str]) -> list[dict[str, Any]]:
        unique_ids = list(dict.fromkeys(str(value) for value in event_ids if value is not None))
        result = []
        with self._lock:
            for offset in range(0, len(unique_ids), 400):
                batch = unique_ids[offset:offset + 400]
                if not batch:
                    continue
                placeholders = ",".join("?" for _ in batch)
                rows = self.conn.execute(
                    "SELECT "
                    "json_extract(payload, '$.event_id') AS event_id, "
                    "json_extract(payload, '$.timestamp') AS timestamp, "
                    "json_extract(payload, '$.source_type') AS source_type, "
                    "json_extract(payload, '$.source_name') AS source_name, "
                    "json_extract(payload, '$.event_type') AS event_type, "
                    "json_extract(payload, '$.result') AS result, "
                    "json_extract(payload, '$.severity') AS severity, "
                    "json_extract(payload, '$.source_ip') AS source_ip, "
                    "json_extract(payload, '$.target_resource') AS target_resource "
                    "FROM normalized_events "
                    "WHERE json_extract(payload, '$.event_id') IN ("
                    + placeholders
                    + ")",
                    batch,
                ).fetchall()
                result.extend(dict(row) for row in rows)
        return result

    def incidents_for_event_ids(
        self,
        event_ids: list[str],
        classification_tag: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("Incident lookup limit must be 1-500.")
        unique_ids = list(dict.fromkeys(str(value) for value in event_ids if value is not None))
        if not unique_ids:
            return []
        clauses = [
            "EXISTS (SELECT 1 FROM json_each(incidents.payload, '$.event_ids') AS linked "
            "JOIN json_each(?) AS selected ON CAST(linked.value AS TEXT) = CAST(selected.value AS TEXT))"
        ]
        parameters: list[Any] = [json.dumps(unique_ids)]
        if classification_tag is not None:
            clauses.append("json_extract(incidents.payload, '$.classification_tag') = ?")
            parameters.append(classification_tag)
        parameters.append(limit)
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, created_at, payload FROM incidents WHERE "
                + " AND ".join(clauses)
                + " ORDER BY id DESC LIMIT ?",
                parameters,
            ).fetchall()
        return [
            {"id": row["id"], "created_at": row["created_at"], **json.loads(row["payload"])}
            for row in rows
        ]

    def dashboard_summary(self) -> dict[str, Any]:
        with self._lock:
            totals = self.conn.execute(
                "SELECT "
                "(SELECT COUNT(*) FROM normalized_events) AS event_count, "
                "(SELECT COUNT(*) FROM incidents) AS incident_count, "
                "(SELECT COUNT(*) FROM correlated_groups) AS group_count, "
                "(SELECT COUNT(*) FROM rule_gaps) AS gap_count, "
                "(SELECT COUNT(*) FROM incidents WHERE json_extract(payload, '$.status') "
                "IN ('OPEN', 'TRIGGERED', 'ACKNOWLEDGED')) AS open_incidents, "
                "(SELECT COUNT(*) FROM incidents WHERE json_extract(payload, '$.classification_tag') = ?) "
                "AS rule_match_count",
                ("[Rule-Based Signature Match]",),
            ).fetchone()
            source_rows = self.conn.execute(
                "SELECT json_extract(payload, '$.source_type') AS source, COUNT(*) AS total "
                "FROM normalized_events GROUP BY source"
            ).fetchall()
            severity_rows = self.conn.execute(
                "SELECT json_extract(payload, '$.severity') AS severity, COUNT(*) AS total "
                "FROM normalized_events WHERE json_extract(payload, '$.severity') IS NOT NULL "
                "GROUP BY severity"
            ).fetchall()
            classification_rows = self.conn.execute(
                """
                WITH incident_event_ids(event_id) AS (
                    SELECT DISTINCT CAST(linked.value AS TEXT)
                    FROM incidents AS incident,
                         json_each(incident.payload, '$.event_ids') AS linked
                )
                SELECT json_extract(event.payload, '$.source_type') AS source,
                       CASE
                           WHEN associated.event_id IS NOT NULL THEN 'Confirmed Incident-associated'
                           WHEN lower(COALESCE(json_extract(event.payload, '$.severity'), ''))
                                    IN ('medium', 'high', 'critical')
                             OR lower(COALESCE(json_extract(event.payload, '$.result'), ''))
                                    IN ('failed', 'failure', 'denied', 'blocked', 'unauthorized')
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'brute') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'exfil') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'sqli') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'exploit') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'privilege') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'unauthorized') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'port_scan') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'firewall') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'malware') > 0
                             OR instr(lower(COALESCE(json_extract(event.payload, '$.event_type'), '')), 'suspicious') > 0
                           THEN 'Suspicious'
                           ELSE 'Normal'
                       END AS category,
                       COUNT(*) AS total
                FROM normalized_events AS event
                LEFT JOIN incident_event_ids AS associated
                  ON associated.event_id = json_extract(event.payload, '$.event_id')
                GROUP BY source, category
                """
            ).fetchall()
            trend_rows = self.conn.execute(
                "SELECT substr(json_extract(payload, '$.timestamp'), 1, 10) AS day, "
                "COUNT(*) AS total FROM normalized_events "
                "WHERE json_extract(payload, '$.timestamp') IS NOT NULL "
                "GROUP BY day ORDER BY day DESC LIMIT 30"
            ).fetchall()
        return {
            "event_count": int(totals["event_count"]),
            "incident_count": int(totals["incident_count"]),
            "group_count": int(totals["group_count"]),
            "gap_count": int(totals["gap_count"]),
            "open_incidents": int(totals["open_incidents"]),
            "rule_match_count": int(totals["rule_match_count"]),
            "source_counts": {
                str(row["source"]).title(): int(row["total"])
                for row in source_rows if row["source"] is not None
            },
            "severity_counts": {
                str(row["severity"]): int(row["total"])
                for row in severity_rows if row["severity"] is not None
            },
            "source_breakdown": [
                {"Source": str(row["source"]).title(), "Category": row["category"], "Events": int(row["total"])}
                for row in classification_rows if row["source"] is not None
            ],
            "recent_trend": [
                {"Date": row["day"], "Events": int(row["total"])}
                for row in reversed(trend_rows) if row["day"] is not None
            ],
        }

    def count(self, table: str) -> int:
        if table not in TABLES:
            raise ValueError(table)
        with self._lock:
            return int(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def count_by_field(self, table: str, field_name: str) -> dict[str, int]:
        if table not in TABLES or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field_name):
            raise ValueError("Invalid table or JSON field name.")
        with self._lock:
            records = self.conn.execute(
                f"SELECT json_extract(payload, ?) AS value, COUNT(*) AS total "
                f"FROM {table} GROUP BY value",
                (f"$.{field_name}",),
            ).fetchall()
        return {
            str(record["value"]): int(record["total"])
            for record in records
            if record["value"] is not None
        }

    def count_matching(self, table: str, identity: dict[str, Any]) -> int:
        if table not in TABLES:
            raise ValueError(table)
        if not identity:
            return self.count(table)
        if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) for key in identity):
            raise ValueError("Invalid JSON field name.")
        clauses = " AND ".join("json_extract(payload, ?) = ?" for _ in identity)
        parameters = tuple(
            value
            for key, expected in identity.items()
            for value in (f"$.{key}", expected)
        )
        with self._lock:
            row = self.conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE {clauses}",
                parameters,
            ).fetchone()
        return int(row[0])

    def purge_invalid_rules(self) -> int:
        removed = 0
        with self.transaction():
            for row in self.conn.execute("SELECT id, payload FROM rules").fetchall():
                payload = json.loads(row["payload"])
                if not all(
                    isinstance(payload.get(field), str) and payload[field].strip()
                    for field in ("rule_id", "name", "status")
                ):
                    self.conn.execute("DELETE FROM rules WHERE id = ?", (row["id"],))
                    removed += 1
        return removed

    def clear(self) -> None:
        with self.transaction():
            for table in TABLES:
                self.conn.execute(f"DELETE FROM {table}")

    def clear_tables(self, tables: tuple[str, ...]) -> None:
        if any(table not in TABLES for table in tables):
            raise ValueError("Unknown table in clear request.")
        with self.transaction():
            for table in tables:
                self.conn.execute(f"DELETE FROM {table}")

    def purge_legacy_telemetry(self) -> dict[str, int]:
        with self.transaction():
            event_rows = self.conn.execute(
                "SELECT id, payload FROM normalized_events"
            ).fetchall()
            removed_ids: set[str] = set()
            stale_row_ids: list[int] = []
            migrated = 0
            for row in event_rows:
                payload = json.loads(row["payload"])
                event_identifier = str(payload.get("event_id") or "")
                if (
                    str(payload.get("source_type") or "").casefold() in LEGACY_SOURCE_TYPES
                    or _has_legacy_attacker_identity(payload)
                    or _has_legacy_row_marker(payload)
                ):
                    stale_row_ids.append(row["id"])
                    removed_ids.add(event_identifier)
                    continue
                migrated_payload = _migrate_event_payload(payload)
                if migrated_payload != payload:
                    self.conn.execute(
                        "UPDATE normalized_events SET payload = ? WHERE id = ?",
                        (json.dumps(migrated_payload, default=str), row["id"]),
                    )
                    migrated += 1

            for row_id in stale_row_ids:
                self.conn.execute("DELETE FROM normalized_events WHERE id = ?", (row_id,))

            removed_artifacts = 0
            for table in ("correlated_groups", "incidents", "rule_gaps"):
                linked_rows = self.conn.execute(
                    f"SELECT id, payload FROM {table}"
                ).fetchall()
                for row in linked_rows:
                    payload = json.loads(row["payload"])
                    if removed_ids.intersection(str(item) for item in payload.get("event_ids", [])):
                        self.conn.execute(f"DELETE FROM {table} WHERE id = ?", (row["id"],))
                        removed_artifacts += 1

            seen_correlations: set[str] = set()
            duplicate_correlations: list[int] = []
            correlation_rows = self.conn.execute(
                "SELECT id, payload FROM correlated_groups ORDER BY id DESC"
            ).fetchall()
            for row in correlation_rows:
                payload = json.loads(row["payload"])
                correlation_id = str(payload.get("correlation_id") or payload.get("group_id") or "")
                if correlation_id and correlation_id in seen_correlations:
                    duplicate_correlations.append(row["id"])
                elif correlation_id:
                    seen_correlations.add(correlation_id)
            for row_id in duplicate_correlations:
                self.conn.execute("DELETE FROM correlated_groups WHERE id = ?", (row_id,))
            for table in TABLES:
                marked = self.conn.execute(f"SELECT id, payload FROM {table}").fetchall()
                for row in marked:
                    payload = json.loads(row["payload"])
                    if _has_legacy_row_marker(payload):
                        self.conn.execute(f"DELETE FROM {table} WHERE id = ?", (row["id"],))
                        removed_artifacts += int(table != "normalized_events")
                        if table == "normalized_events":
                            event_identifier = str(payload.get("event_id") or "")
                            if event_identifier:
                                removed_ids.add(event_identifier)
            if removed_ids:
                for table in ("correlated_groups", "incidents", "rule_gaps", "evidence"):
                    linked_rows = self.conn.execute(f"SELECT id, payload FROM {table}").fetchall()
                    for row in linked_rows:
                        payload = json.loads(row["payload"])
                        if removed_ids.intersection(str(item) for item in payload.get("event_ids", [])):
                            self.conn.execute(f"DELETE FROM {table} WHERE id = ?", (row["id"],))
                            removed_artifacts += 1
        return {
            "events_removed": len(stale_row_ids),
            "artifacts_removed": removed_artifacts,
            "correlations_deduplicated": len(duplicate_correlations),
            "events_migrated": migrated,
        }

    def purge_demo_artifacts(self) -> dict[str, int]:
        stale_audit_actions = {
            "wazuh_test_ingest",
            "syslog_test_ingest",
            "legacy_telemetry_cleanup",
        }
        with self.transaction():
            audit_rows = self.conn.execute("SELECT id, payload FROM audit_log").fetchall()
            stale_audits = []
            for row in audit_rows:
                payload = json.loads(row["payload"])
                if (
                    payload.get("action") in stale_audit_actions
                    or str(payload.get("actor") or "").casefold() == "unknown_account"
                ):
                    stale_audits.append(row["id"])
            for row_id in stale_audits:
                self.conn.execute("DELETE FROM audit_log WHERE id = ?", (row_id,))

            incident_rows = self.conn.execute("SELECT id, payload FROM incidents").fetchall()
            stale_incidents = []
            for row in incident_rows:
                payload = json.loads(row["payload"])
                score = payload.get("risk_score", payload.get("score"))
                if (
                    payload.get("rule_id") == "RULE-806"
                    or (score is None and str(payload.get("device_id") or "").casefold() == "labsz")
                ):
                    stale_incidents.append(row["id"])
            for row_id in stale_incidents:
                self.conn.execute("DELETE FROM incidents WHERE id = ?", (row_id,))
            correlation_rows = self.conn.execute(
                "SELECT id, payload FROM correlated_groups"
            ).fetchall()
            stale_correlations = [
                row["id"] for row in correlation_rows
                if not 3 <= len(json.loads(row["payload"]).get("event_ids", [])) <= 25
            ]
            for row_id in stale_correlations:
                self.conn.execute("DELETE FROM correlated_groups WHERE id = ?", (row_id,))
        return {
            "audit_rows_removed": len(stale_audits),
            "incidents_removed": len(stale_incidents),
            "correlations_removed": len(stale_correlations),
        }

    def trim_benchmark_events(
        self,
        source_type: str,
        event_types: set[str],
        keep_count: int,
    ) -> int:
        if keep_count < 0:
            raise ValueError("Benchmark event retention count cannot be negative.")
        matching = [
            item for item in self.list("normalized_events", 10000)
            if item.get("source_type") == source_type
            and item.get("event_type") in event_types
            and item.get("raw_event_reference")
        ]
        removed = matching[keep_count:]
        removed_ids = {str(item.get("event_id")) for item in removed if item.get("event_id")}
        with self.transaction():
            for item in removed:
                self.conn.execute("DELETE FROM normalized_events WHERE id = ?", (item["id"],))
            if removed_ids:
                for table in ("correlated_groups", "incidents", "rule_gaps", "evidence"):
                    for row in self.conn.execute(f"SELECT id, payload FROM {table}").fetchall():
                        payload = json.loads(row["payload"])
                        if removed_ids.intersection(str(value) for value in payload.get("event_ids", [])):
                            self.conn.execute(f"DELETE FROM {table} WHERE id = ?", (row["id"],))
        return len(removed)

    def close(self) -> None:
        with self._lock:
            self.conn.close()


class PostgreSQLStore:
    def __init__(self, dsn: str):
        if not dsn.startswith(("postgresql://", "postgres://")):
            raise ValueError("PostgreSQL DSN must use postgres:// or postgresql://.")
        try:
            import psycopg
            from psycopg.rows import dict_row
            from psycopg.types.json import Jsonb
        except ImportError as error:
            raise ImportError(
                "PostgreSQL persistence requires psycopg. Install the project requirements first."
            ) from error

        self._Jsonb = lambda value: Jsonb(value, dumps=lambda item: json.dumps(item, default=str))
        self.conn = psycopg.connect(dsn, row_factory=dict_row)
        self._lock = RLock()
        self._init()

    @staticmethod
    def _check_table(table: str) -> None:
        if table not in TABLES:
            raise ValueError(table)

    @contextmanager
    def get_cursor(self) -> Iterator[Any]:
        with self._lock, self.conn.transaction():
            with self.conn.cursor() as cursor:
                yield cursor

    @contextmanager
    def transaction(self) -> Iterator["PostgreSQLStore"]:
        with self.get_cursor():
            yield self

    def _init(self) -> None:
        with self.get_cursor() as cursor:
            for table in TABLES:
                cursor.execute(
                    f"CREATE TABLE IF NOT EXISTS {table} ("
                    "id BIGSERIAL PRIMARY KEY, "
                    "created_at TIMESTAMPTZ NOT NULL, "
                    "payload JSONB NOT NULL)"
                )
                cursor.execute(
                    f"CREATE INDEX IF NOT EXISTS {table}_payload_gin "
                    f"ON {table} USING GIN (payload jsonb_path_ops)"
                )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS normalized_events_event_id_idx "
                "ON normalized_events ((payload ->> 'event_id'))"
            )

    @staticmethod
    def _row_payload(row: dict[str, Any]) -> dict[str, Any]:
        created_at = row["created_at"]
        return {
            "id": row["id"],
            "created_at": created_at.isoformat() if isinstance(created_at, datetime) else str(created_at),
            **row["payload"],
        }

    def _identity_clause(self, identity: dict[str, Any]) -> tuple[str, tuple[Any, ...]]:
        if not identity:
            return "TRUE", ()
        structured_values = {
            field: value
            for field, value in identity.items()
            if isinstance(value, (list, dict))
        }
        scalar_values = {
            field: value
            for field, value in identity.items()
            if field not in structured_values
        }
        conditions: list[str] = []
        parameters: list[Any] = []
        if scalar_values:
            conditions.append("payload @> %s")
            parameters.append(self._Jsonb(scalar_values))
        for field, value in structured_values.items():
            conditions.append("payload -> %s = %s")
            parameters.extend((field, self._Jsonb(value)))
        return " AND ".join(conditions), tuple(parameters)

    def add(self, table: str, payload: dict[str, Any]) -> dict[str, Any]:
        self._check_table(table)
        now = datetime.now(timezone.utc)
        with self.get_cursor() as cursor:
            cursor.execute(
                f"INSERT INTO {table}(created_at, payload) VALUES (%s, %s)",
                (now, self._Jsonb(payload)),
            )
        return payload

    def add_many(self, table: str, payloads: list[dict[str, Any]]) -> None:
        self._check_table(table)
        if not payloads:
            return
        now = datetime.now(timezone.utc)
        with self.get_cursor() as cursor:
            cursor.executemany(
                f"INSERT INTO {table}(created_at, payload) VALUES (%s, %s)",
                [(now, self._Jsonb(payload)) for payload in payloads],
            )

    def add_many_events_if_new(self, payloads: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        if not payloads:
            return {}
        event_ids = list(dict.fromkeys(str(item["event_id"]) for item in payloads))
        lock_keys = [
            json.dumps(
                ["normalized_events", {"event_id": event_identifier}],
                sort_keys=True,
                default=str,
            )
            for event_identifier in sorted(event_ids)
        ]
        existing: dict[str, dict[str, Any]] = {}
        with self.get_cursor() as cursor:
            for lock_key in lock_keys:
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (lock_key,),
                )
            cursor.execute(
                "SELECT id, created_at, payload FROM normalized_events "
                "WHERE payload ->> 'event_id' = ANY(%s)",
                (event_ids,),
            )
            for row in cursor.fetchall():
                payload = row["payload"]
                existing[str(payload["event_id"])] = self._row_payload(row)

            now = datetime.now(timezone.utc)
            inserted_ids: set[str] = set()
            new_payloads = []
            for payload in payloads:
                event_identifier = str(payload["event_id"])
                if event_identifier in existing or event_identifier in inserted_ids:
                    continue
                inserted_ids.add(event_identifier)
                new_payloads.append((now, self._Jsonb(payload)))
            if new_payloads:
                cursor.executemany(
                    "INSERT INTO normalized_events(created_at, payload) VALUES (%s, %s)",
                    new_payloads,
                )
        return existing

    def find(self, table: str, identity: dict[str, Any]) -> dict[str, Any] | None:
        self._check_table(table)
        where, parameters = self._identity_clause(identity)
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT id, created_at, payload FROM {table} "
                f"WHERE {where} ORDER BY id DESC LIMIT 1",
                parameters,
            )
            row = cursor.fetchone()
        return self._row_payload(row) if row else None

    def add_if_new(self, table: str, payload: dict[str, Any], identity_fields: tuple[str, ...]) -> bool:
        self._check_table(table)
        identity = {field: payload.get(field) for field in identity_fields}
        lock_key = json.dumps([table, identity], sort_keys=True, default=str)
        where, parameters = self._identity_clause(identity)
        with self.get_cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (lock_key,))
            cursor.execute(
                f"SELECT id FROM {table} WHERE {where} LIMIT 1",
                parameters,
            )
            if cursor.fetchone():
                return False
            cursor.execute(
                f"INSERT INTO {table}(created_at, payload) VALUES (%s, %s)",
                (datetime.now(timezone.utc), self._Jsonb(payload)),
            )
        return True

    def replace_latest(self, table: str, identity: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        self._check_table(table)
        where, parameters = self._identity_clause(identity)
        lock_key = json.dumps([table, identity], sort_keys=True, default=str)
        with self.get_cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (lock_key,),
            )
            cursor.execute(
                f"SELECT id FROM {table} WHERE {where} ORDER BY id DESC LIMIT 1 FOR UPDATE",
                parameters,
            )
            row = cursor.fetchone()
            if row:
                cursor.execute(
                    f"UPDATE {table} SET payload = %s WHERE id = %s",
                    (self._Jsonb(payload), row["id"]),
                )
                return payload
        return self.add(table, payload)

    def save_gap_decision(
        self,
        gap: dict[str, Any],
        decision: str,
        actor: str,
    ) -> dict[str, Any]:
        gap_id = gap.get("gap_id")
        if not gap_id:
            raise ValueError("Rule Gap requires a gap_id.")
        event_ids = {str(value) for value in gap.get("event_ids", [])}
        where, parameters = self._identity_clause({"gap_id": gap_id})
        lock_key = json.dumps(
            ["rule_gaps", {"gap_id": gap_id}],
            sort_keys=True,
            default=str,
        )
        with self.get_cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (lock_key,),
            )
            cursor.execute(
                f"SELECT id FROM rule_gaps WHERE {where} ORDER BY id DESC LIMIT 1 FOR UPDATE",
                parameters,
            )
            gap_row = cursor.fetchone()
            if gap_row is None:
                cursor.execute(
                    "INSERT INTO rule_gaps(created_at, payload) VALUES (%s, %s)",
                    (datetime.now(timezone.utc), self._Jsonb(gap)),
                )
            else:
                cursor.execute(
                    "UPDATE rule_gaps SET payload = %s WHERE id = %s",
                    (self._Jsonb(gap), gap_row["id"]),
                )
            cursor.execute("SELECT id, payload FROM incidents FOR UPDATE")
            for row in cursor.fetchall():
                incident = row["payload"]
                if event_ids.intersection(str(value) for value in incident.get("event_ids", [])):
                    incident["evidence_gate_decision"] = decision
                    incident["rule_gap_id"] = gap_id
                    cursor.execute(
                        "UPDATE incidents SET payload = %s WHERE id = %s",
                        (self._Jsonb(incident), row["id"]),
                    )
            cursor.execute(
                "INSERT INTO audit_log(created_at, payload) VALUES (%s, %s)",
                (
                    datetime.now(timezone.utc),
                    self._Jsonb({
                        "action": "rule_gap_decision",
                        "actor": actor,
                        "details": {"gap_id": gap_id, "decision": decision},
                    }),
                ),
            )
        return gap

    def list(self, table: str, limit: int = 500) -> list[dict[str, Any]]:
        self._check_table(table)
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT id, created_at, payload FROM {table} ORDER BY id DESC LIMIT %s",
                (limit,),
            )
            rows = cursor.fetchall()
        return [self._row_payload(row) for row in rows]

    def list_page(
        self,
        table: str,
        limit: int = 25,
        offset: int = 0,
        filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        self._check_table(table)
        if not 1 <= limit <= 100 or offset < 0:
            raise ValueError("Page size must be 1-100 and offset cannot be negative.")
        clauses = []
        parameters: list[Any] = []
        for field, expected in (filters or {}).items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field):
                raise ValueError("Invalid JSON field name.")
            if isinstance(expected, (list, tuple, set)):
                values = [str(value) for value in expected]
                if not values:
                    return []
                clauses.append(f"payload ->> '{field}' = ANY(%s)")
                parameters.append(values)
            else:
                clauses.append(f"payload ->> '{field}' = %s")
                parameters.append(str(expected))
        where_clause = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        parameters.extend((limit, offset))
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT id, created_at, payload FROM {table}{where_clause} "
                "ORDER BY id DESC LIMIT %s OFFSET %s",
                tuple(parameters),
            )
            rows = cursor.fetchall()
        return [self._row_payload(row) for row in rows]

    def count_filtered(self, table: str, filters: dict[str, Any] | None = None) -> int:
        self._check_table(table)
        clauses = []
        parameters: list[Any] = []
        for field, expected in (filters or {}).items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field):
                raise ValueError("Invalid JSON field name.")
            if isinstance(expected, (list, tuple, set)):
                values = [str(value) for value in expected]
                if not values:
                    return 0
                clauses.append(f"payload ->> '{field}' = ANY(%s)")
                parameters.append(values)
            else:
                clauses.append(f"payload ->> '{field}' = %s")
                parameters.append(str(expected))
        where_clause = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT COUNT(*) AS total FROM {table}{where_clause}",
                tuple(parameters),
            )
            return int(cursor.fetchone()["total"])

    def list_by_values(
        self,
        table: str,
        field: str,
        values: list[str],
    ) -> list[dict[str, Any]]:
        self._check_table(table)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field):
            raise ValueError("Invalid JSON field name.")
        unique_values = list(dict.fromkeys(str(value) for value in values if value is not None))
        if not unique_values:
            return []
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT id, created_at, payload FROM {table} "
                f"WHERE payload ->> '{field}' = ANY(%s) ORDER BY id DESC",
                (unique_values,),
            )
            rows = cursor.fetchall()
        return [self._row_payload(row) for row in rows]

    def event_summaries_by_ids(self, event_ids: list[str]) -> list[dict[str, Any]]:
        unique_ids = list(dict.fromkeys(str(value) for value in event_ids if value is not None))
        if not unique_ids:
            return []
        with self.get_cursor() as cursor:
            cursor.execute(
                "SELECT "
                "payload ->> 'event_id' AS event_id, "
                "payload ->> 'timestamp' AS timestamp, "
                "payload ->> 'source_type' AS source_type, "
                "payload ->> 'source_name' AS source_name, "
                "payload ->> 'event_type' AS event_type, "
                "payload ->> 'result' AS result, "
                "payload ->> 'severity' AS severity, "
                "payload ->> 'source_ip' AS source_ip, "
                "payload ->> 'target_resource' AS target_resource "
                "FROM normalized_events WHERE payload ->> 'event_id' = ANY(%s)",
                (unique_ids,),
            )
            rows = cursor.fetchall()
        return [dict(row) for row in rows]

    def incidents_for_event_ids(
        self,
        event_ids: list[str],
        classification_tag: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("Incident lookup limit must be 1-500.")
        unique_ids = list(dict.fromkeys(str(value) for value in event_ids if value is not None))
        if not unique_ids:
            return []
        clauses = [
            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(payload -> 'event_ids') AS linked(event_id) "
            "WHERE linked.event_id = ANY(%s))"
        ]
        parameters: list[Any] = [unique_ids]
        if classification_tag is not None:
            clauses.append("payload ->> 'classification_tag' = %s")
            parameters.append(classification_tag)
        parameters.append(limit)
        with self.get_cursor() as cursor:
            cursor.execute(
                "SELECT id, created_at, payload FROM incidents WHERE "
                + " AND ".join(clauses)
                + " ORDER BY id DESC LIMIT %s",
                tuple(parameters),
            )
            rows = cursor.fetchall()
        return [self._row_payload(row) for row in rows]

    def dashboard_summary(self) -> dict[str, Any]:
        with self.get_cursor() as cursor:
            cursor.execute(
                "SELECT "
                "(SELECT COUNT(*) FROM normalized_events) AS event_count, "
                "(SELECT COUNT(*) FROM incidents) AS incident_count, "
                "(SELECT COUNT(*) FROM correlated_groups) AS group_count, "
                "(SELECT COUNT(*) FROM rule_gaps) AS gap_count, "
                "(SELECT COUNT(*) FROM incidents WHERE payload ->> 'status' "
                "IN ('OPEN', 'TRIGGERED', 'ACKNOWLEDGED')) AS open_incidents, "
                "(SELECT COUNT(*) FROM incidents WHERE payload ->> 'classification_tag' = %s) "
                "AS rule_match_count",
                ("[Rule-Based Signature Match]",),
            )
            totals = cursor.fetchone()
            cursor.execute(
                "SELECT payload ->> 'source_type' AS source, COUNT(*) AS total "
                "FROM normalized_events GROUP BY source"
            )
            source_rows = cursor.fetchall()
            cursor.execute(
                "SELECT payload ->> 'severity' AS severity, COUNT(*) AS total "
                "FROM normalized_events WHERE payload ->> 'severity' IS NOT NULL "
                "GROUP BY severity"
            )
            severity_rows = cursor.fetchall()
            cursor.execute(
                """
                WITH incident_event_ids(event_id) AS (
                    SELECT DISTINCT linked.event_id
                    FROM incidents AS incident
                    CROSS JOIN LATERAL jsonb_array_elements_text(incident.payload -> 'event_ids') AS linked(event_id)
                )
                SELECT event.payload ->> 'source_type' AS source,
                       CASE
                           WHEN associated.event_id IS NOT NULL THEN 'Confirmed Incident-associated'
                           WHEN lower(COALESCE(event.payload ->> 'severity', ''))
                                    IN ('medium', 'high', 'critical')
                             OR lower(COALESCE(event.payload ->> 'result', ''))
                                    IN ('failed', 'failure', 'denied', 'blocked', 'unauthorized')
                             OR lower(COALESCE(event.payload ->> 'event_type', '')) LIKE ANY
                                    (ARRAY['%brute%', '%exfil%', '%sqli%', '%exploit%', '%privilege%',
                                           '%unauthorized%', '%port_scan%', '%firewall%', '%malware%', '%suspicious%'])
                           THEN 'Suspicious'
                           ELSE 'Normal'
                       END AS category,
                       COUNT(*) AS total
                FROM normalized_events AS event
                LEFT JOIN incident_event_ids AS associated
                  ON associated.event_id = event.payload ->> 'event_id'
                GROUP BY source, category
                """
            )
            classification_rows = cursor.fetchall()
            cursor.execute(
                "SELECT left(payload ->> 'timestamp', 10) AS day, COUNT(*) AS total "
                "FROM normalized_events WHERE payload ->> 'timestamp' IS NOT NULL "
                "GROUP BY day ORDER BY day DESC LIMIT 30"
            )
            trend_rows = cursor.fetchall()
        return {
            "event_count": int(totals["event_count"]),
            "incident_count": int(totals["incident_count"]),
            "group_count": int(totals["group_count"]),
            "gap_count": int(totals["gap_count"]),
            "open_incidents": int(totals["open_incidents"]),
            "rule_match_count": int(totals["rule_match_count"]),
            "source_counts": {
                str(row["source"]).title(): int(row["total"])
                for row in source_rows if row["source"] is not None
            },
            "severity_counts": {
                str(row["severity"]): int(row["total"])
                for row in severity_rows if row["severity"] is not None
            },
            "source_breakdown": [
                {"Source": str(row["source"]).title(), "Category": row["category"], "Events": int(row["total"])}
                for row in classification_rows if row["source"] is not None
            ],
            "recent_trend": [
                {"Date": row["day"], "Events": int(row["total"])}
                for row in reversed(trend_rows) if row["day"] is not None
            ],
        }

    def count(self, table: str) -> int:
        self._check_table(table)
        with self.get_cursor() as cursor:
            cursor.execute(f"SELECT COUNT(*) AS total FROM {table}")
            return int(cursor.fetchone()["total"])

    def count_by_field(self, table: str, field_name: str) -> dict[str, int]:
        self._check_table(table)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field_name):
            raise ValueError("Invalid JSON field name.")
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT payload ->> %s AS value, COUNT(*) AS total FROM {table} "
                "WHERE payload ->> %s IS NOT NULL GROUP BY value",
                (field_name, field_name),
            )
            return {str(row["value"]): int(row["total"]) for row in cursor.fetchall()}

    def count_matching(self, table: str, identity: dict[str, Any]) -> int:
        self._check_table(table)
        clause, parameters = self._identity_clause(identity)
        with self.get_cursor() as cursor:
            cursor.execute(
                f"SELECT COUNT(*) AS total FROM {table} WHERE {clause}",
                parameters,
            )
            return int(cursor.fetchone()["total"])

    def purge_invalid_rules(self) -> int:
        with self.get_cursor() as cursor:
            cursor.execute(
                "DELETE FROM rules WHERE "
                "COALESCE(NULLIF(BTRIM(payload ->> 'rule_id'), ''), '') = '' OR "
                "COALESCE(NULLIF(BTRIM(payload ->> 'name'), ''), '') = '' OR "
                "COALESCE(NULLIF(BTRIM(payload ->> 'status'), ''), '') = ''"
            )
            return int(cursor.rowcount)

    def clear(self) -> None:
        self.clear_tables(tuple(TABLES))

    def clear_tables(self, tables: tuple[str, ...]) -> None:
        if any(table not in TABLES for table in tables):
            raise ValueError("Unknown table in clear request.")
        with self.get_cursor() as cursor:
            for table in tables:
                cursor.execute(f"DELETE FROM {table}")

    def purge_legacy_telemetry(self) -> dict[str, int]:
        with self.get_cursor() as cursor:
            cursor.execute("SELECT id, payload FROM normalized_events")
            event_rows = cursor.fetchall()
            removed_ids: set[str] = set()
            stale_row_ids: list[int] = []
            migrated = 0
            for row in event_rows:
                payload = row["payload"]
                event_identifier = str(payload.get("event_id") or "")
                if (
                    str(payload.get("source_type") or "").casefold() in LEGACY_SOURCE_TYPES
                    or _has_legacy_attacker_identity(payload)
                    or _has_legacy_row_marker(payload)
                ):
                    stale_row_ids.append(row["id"])
                    removed_ids.add(event_identifier)
                    continue
                migrated_payload = _migrate_event_payload(payload)
                if migrated_payload != payload:
                    cursor.execute(
                        "UPDATE normalized_events SET payload = %s WHERE id = %s",
                        (self._Jsonb(migrated_payload), row["id"]),
                    )
                    migrated += 1

            removed_artifacts = 0
            for table in ("correlated_groups", "incidents", "rule_gaps"):
                cursor.execute(f"SELECT id, payload FROM {table}")
                for row in cursor.fetchall():
                    payload = row["payload"]
                    if removed_ids.intersection(str(item) for item in payload.get("event_ids", [])):
                        cursor.execute(f"DELETE FROM {table} WHERE id = %s", (row["id"],))
                        removed_artifacts += 1
            for row_id in stale_row_ids:
                cursor.execute("DELETE FROM normalized_events WHERE id = %s", (row_id,))

            cursor.execute("SELECT id, payload FROM correlated_groups ORDER BY id DESC")
            seen_correlations: set[str] = set()
            duplicate_correlations: list[int] = []
            for row in cursor.fetchall():
                payload = row["payload"]
                correlation_id = str(payload.get("correlation_id") or payload.get("group_id") or "")
                if correlation_id and correlation_id in seen_correlations:
                    duplicate_correlations.append(row["id"])
                elif correlation_id:
                    seen_correlations.add(correlation_id)
            for row_id in duplicate_correlations:
                cursor.execute("DELETE FROM correlated_groups WHERE id = %s", (row_id,))
            for table in TABLES:
                cursor.execute(f"SELECT id, payload FROM {table}")
                for row in cursor.fetchall():
                    payload = row["payload"]
                    if _has_legacy_row_marker(payload):
                        cursor.execute(f"DELETE FROM {table} WHERE id = %s", (row["id"],))
                        removed_artifacts += int(table != "normalized_events")
                        if table == "normalized_events":
                            event_identifier = str(payload.get("event_id") or "")
                            if event_identifier:
                                removed_ids.add(event_identifier)
            if removed_ids:
                for table in ("correlated_groups", "incidents", "rule_gaps", "evidence"):
                    cursor.execute(f"SELECT id, payload FROM {table}")
                    for row in cursor.fetchall():
                        payload = row["payload"]
                        if removed_ids.intersection(str(item) for item in payload.get("event_ids", [])):
                            cursor.execute(f"DELETE FROM {table} WHERE id = %s", (row["id"],))
                            removed_artifacts += 1
        return {
            "events_removed": len(stale_row_ids),
            "artifacts_removed": removed_artifacts,
            "correlations_deduplicated": len(duplicate_correlations),
            "events_migrated": migrated,
        }

    def purge_demo_artifacts(self) -> dict[str, int]:
        stale_audit_actions = {
            "wazuh_test_ingest",
            "syslog_test_ingest",
            "legacy_telemetry_cleanup",
        }
        with self.get_cursor() as cursor:
            cursor.execute("SELECT id, payload FROM audit_log")
            stale_audits = [
                row["id"] for row in cursor.fetchall()
                if row["payload"].get("action") in stale_audit_actions
                or str(row["payload"].get("actor") or "").casefold() == "unknown_account"
            ]
            for row_id in stale_audits:
                cursor.execute("DELETE FROM audit_log WHERE id = %s", (row_id,))

            cursor.execute("SELECT id, payload FROM incidents")
            stale_incidents = []
            for row in cursor.fetchall():
                payload = row["payload"]
                score = payload.get("risk_score", payload.get("score"))
                if (
                    payload.get("rule_id") == "RULE-806"
                    or (score is None and str(payload.get("device_id") or "").casefold() == "labsz")
                ):
                    stale_incidents.append(row["id"])
            for row_id in stale_incidents:
                cursor.execute("DELETE FROM incidents WHERE id = %s", (row_id,))
            cursor.execute("SELECT id, payload FROM correlated_groups")
            stale_correlations = [
                row["id"] for row in cursor.fetchall()
                if not 3 <= len(row["payload"].get("event_ids", [])) <= 25
            ]
            for row_id in stale_correlations:
                cursor.execute("DELETE FROM correlated_groups WHERE id = %s", (row_id,))
        return {
            "audit_rows_removed": len(stale_audits),
            "incidents_removed": len(stale_incidents),
            "correlations_removed": len(stale_correlations),
        }

    def trim_benchmark_events(
        self,
        source_type: str,
        event_types: set[str],
        keep_count: int,
    ) -> int:
        if keep_count < 0:
            raise ValueError("Benchmark event retention count cannot be negative.")
        matching = [
            item for item in self.list("normalized_events", 10000)
            if item.get("source_type") == source_type
            and item.get("event_type") in event_types
            and item.get("raw_event_reference")
        ]
        removed = matching[keep_count:]
        removed_ids = {str(item.get("event_id")) for item in removed if item.get("event_id")}
        with self.get_cursor() as cursor:
            for item in removed:
                cursor.execute("DELETE FROM normalized_events WHERE id = %s", (item["id"],))
            if removed_ids:
                for table in ("correlated_groups", "incidents", "rule_gaps", "evidence"):
                    cursor.execute(f"SELECT id, payload FROM {table}")
                    for row in cursor.fetchall():
                        payload = row["payload"]
                        if removed_ids.intersection(str(value) for value in payload.get("event_ids", [])):
                            cursor.execute(f"DELETE FROM {table} WHERE id = %s", (row["id"],))
        return len(removed)

    def close(self) -> None:
        with self._lock:
            self.conn.close()


class ResilientStore:
    def __init__(self, path: str | Path, fallback_path: str | Path | None = None):
        self.path = str(path)
        configured_db = os.getenv("PSAIAC_DB", "soc.db")
        default_fallback = (
            configured_db
            if not configured_db.startswith(("postgresql://", "postgres://"))
            else "soc.db"
        )
        self.fallback_path = str(
            fallback_path or os.getenv("PSAIAC_FALLBACK_DB", default_fallback)
        )
        self._lock = RLock()
        self._using_fallback = False
        self.last_connection_error: Exception | None = None
        self._last_primary_retry = 0.0
        try:
            self._store = create_store(self.path)
        except Exception as error:
            if not self._is_database_error(error):
                raise
            self.last_connection_error = error
            self._using_fallback = True
            self._store = Store(self.fallback_path)

    @staticmethod
    def _is_database_error(error: Exception) -> bool:
        if isinstance(error, sqlite3.Error):
            return True
        if isinstance(error, ImportError) and "PostgreSQL persistence requires psycopg" in str(error):
            return True
        try:
            from psycopg import Error as PsycopgError
        except ImportError:
            return False
        return isinstance(error, PsycopgError)

    @property
    def using_fallback(self) -> bool:
        return self._using_fallback

    def _reconnect(self, *, use_fallback: bool = False) -> None:
        if use_fallback:
            replacement = Store(self.fallback_path)
            self._using_fallback = True
            previous = self._store
            self._store = replacement
            try:
                previous.close()
            except Exception:
                pass
            return
        configured_error: Exception | None = None
        try:
            replacement = create_store(self.path)
        except Exception as error:
            if not self._is_database_error(error):
                raise
            self.last_connection_error = error
            raise
        else:
            self._using_fallback = False
        previous = self._store
        self._store = replacement
        self.last_connection_error = configured_error
        try:
            previous.close()
        except Exception:
            pass

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._store, name)
        if not callable(attribute):
            return attribute

        def call_with_reconnect(*args: Any, **kwargs: Any) -> Any:
            try:
                return getattr(self._store, name)(*args, **kwargs)
            except Exception as error:
                if not self._is_database_error(error):
                    raise
                self.last_connection_error = error
                if self._using_fallback:
                    raise
                with self._lock:
                    self._reconnect()
                    return getattr(self._store, name)(*args, **kwargs)

        return call_with_reconnect


def operational_database_path() -> str:
    return os.getenv("PSAIAC_DATABASE_URL") or os.getenv("PSAIAC_DB", "soc.db")


def create_store(path: str | Path | None = None) -> Store | PostgreSQLStore:
    configured = str(path) if path is not None else operational_database_path()
    if configured.startswith(("postgresql://", "postgres://")):
        return PostgreSQLStore(configured)
    return Store(configured)


def create_resilient_store(path: str | Path | None = None) -> ResilientStore:
    configured = str(path) if path is not None else operational_database_path()
    fallback_db = os.getenv("PSAIAC_DB", "soc.db")
    fallback = (
        str(configured)
        if not str(configured).startswith(("postgresql://", "postgres://"))
        else fallback_db
        if not fallback_db.startswith(("postgresql://", "postgres://"))
        else "soc.db"
    )
    return ResilientStore(configured, fallback)
