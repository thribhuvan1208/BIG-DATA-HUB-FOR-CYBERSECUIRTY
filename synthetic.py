from datetime import datetime, timedelta, timezone
from psaiac98.models import NormalizedEvent, event_id
from .adapters import normalize


def scenarios() -> dict[str, list[NormalizedEvent]]:
    base = datetime.now(timezone.utc).replace(microsecond=0)
    def make(code: str, rows: list[dict]) -> list[NormalizedEvent]:
        return [normalize({"timestamp": (base + timedelta(seconds=index)).isoformat(), **row}, "synthetic", f"Scenario {code}", True) for index, row in enumerate(rows)]
    return {
        "A": make("A", [{"event_type":"login","user":"alice","result":"success"}]),
        "B": make("B", [{"event_type":"login","user":"alice","result":"failed"},{"event_type":"login","user":"alice","result":"success"}]),
        "C": make("C", [{"event_type":"login","user":"alice","result":"failed"} for _ in range(3)]),
        "D": make("D", [{"event_type":"access","user":"bob","target":"admin-console","result":"denied"}]),
        "E": make("E", [{"event_type":"network","source_ip":"203.0.113.7","destination_port":port,"result":"observed"} for port in range(20, 25)]),
        "F": make("F", [{"event_type":"unusual_api","user":"carol","target":"billing-api","result":"success","severity":"high"} for _ in range(2)]),
        "G": make("G", [{"event_type":"unusual_api","user":"carol","target":"billing-api","result":"success","severity":"high"} for _ in range(2)]),
        "H": make("H", [{"event_type":"unusual_api","user":"carol","target":"billing-api","result":"success","severity":"high"} for _ in range(2)]),
        "I": make("I", [{"event_type":"replay","user":"replay-user","result":"observed"}]),
        "J": make("J", [{"event_type":"rule_activation","user":"admin","result":"approved"}]),
        "K": make("K", [{"event_type":"unusual_api","user":"carol","target":"billing-api","result":"success","severity":"high"} for _ in range(2)]),
        "L": make("L", [{"event_type":"evidence","user":"admin","result":"modified"}]),
    }


def attack_scenarios() -> dict[str, list[NormalizedEvent]]:
    base = datetime.now(timezone.utc).replace(microsecond=0)
    known_user = "emp_rahul"
    known_device = "workstation-fin-04"
    known_ip = "198.51.100.24"
    rows_by_case = {
        "Normal employee typo": [
            ("authentication", "LOGIN_FAILED", "failed", "/login", 0, "sshd: Failed password for sme.employee from 198.51.100.24"),
            ("authentication", "LOGIN_FAILED", "failed", "/login", 3, "auth user=sme.employee result=failed src=198.51.100.24"),
            ("authentication", "LOGIN_SUCCESS", "success", "/login", 8, "sshd: Accepted password for sme.employee from 198.51.100.24"),
            ("access_control", "DOCUMENT_OPEN", "success", "/Documents", 18, "user=sme.employee action=open resource=/Documents result=success"),
            ("access_control", "RESTRICTED_FOLDER_OPEN", "success", "/Shared/Restricted/AnnualReports", 20, "user=sme.employee action=open resource=/Shared/Restricted/AnnualReports result=success"),
        ],
        "Network brute force + firewall block": [
            ("authentication", "LOGIN_FAILED", "failed", "/login", 0, "sshd: Failed password for emp_rahul from 203.0.113.88"),
            ("authentication", "LOGIN_FAILED", "failed", "/login", 5, "auth user=emp_rahul result=failed src=203.0.113.88"),
            ("authentication", "LOGIN_FAILED", "failed", "/login", 10, "sshd: Failed password for emp_rahul from 203.0.113.88"),
            ("authentication", "LOGIN_FAILED", "failed", "/login", 15, "auth user=emp_rahul result=failed src=203.0.113.88"),
            ("authentication", "LOGIN_FAILED", "failed", "/login", 20, "sshd: Failed password for emp_rahul from 203.0.113.88"),
            ("firewall", "PORT_SCAN", "observed", "tcp/22", 23, "firewall src=203.0.113.88 dst_port=22 action=scan"),
            ("firewall", "PORT_SCAN", "observed", "tcp/23", 24, "firewall src=203.0.113.88 dst_port=23 action=scan"),
            ("firewall", "PORT_SCAN", "observed", "tcp/80", 25, "firewall src=203.0.113.88 dst_port=80 action=scan"),
            ("firewall", "PORT_SCAN", "observed", "tcp/443", 26, "firewall src=203.0.113.88 dst_port=443 action=scan"),
            ("firewall", "PORT_SCAN", "observed", "tcp/3389", 27, "firewall src=203.0.113.88 dst_port=3389 action=scan"),
            ("firewall", "FIREWALL_BLOCK", "blocked", "tcp/443", 40, "firewall action=block src=203.0.113.88 dst_port=443"),
            ("network_ids", "SURICATA_ALERT", "detected", "tcp/443", 42, "suricata alert signature=ET SCAN suspicious inbound connection"),
            ("web_server", "UNAUTHORIZED_REQUEST", "unauthorized", "/admin", 75, "203.0.113.88 - emp_rahul [GET /admin] 401"),
            ("web_server", "SERVER_ERROR", "error", "/admin", 80, "203.0.113.88 - - [GET /admin] 500"),
        ],
        "Spoofed IP/device rapid authentication": [
            *[("authentication", "LOGIN_FAILED", "failed", "/login", second, f"auth user={known_user} result=failed src={known_ip}") for second in (0, 2, 4, 6, 8)],
            ("authentication", "LOGIN_SUCCESS", "success", "/login", 10, f"sshd: Accepted password for {known_user} from {known_ip}"),
        ],
        "Stolen laptop post-login anomaly": [
            ("authentication", "LOGIN_FAILED", "failed", "/login", 0, f"sshd: Failed password for {known_user} from {known_ip}"),
            ("authentication", "LOGIN_SUCCESS", "success", "/login", 12, f"sshd: Accepted password for {known_user} from {known_ip}"),
            ("access_control", "ACCESS_DENIED_PAYROLL", "denied", "/Admin/Payroll", 16, f"user={known_user} action=access result=denied resource=/Admin/Payroll"),
            ("endpoint", "SUSPICIOUS_PROCESS", "observed", "process:suspicious.exe", 18, f"endpoint user={known_user} process=suspicious.exe action=launch device={known_device}"),
            ("endpoint", "MASS_FILE_DOWNLOAD", "observed", "/Documents", 20, f"endpoint user={known_user} action=download files=500 device={known_device}"),
        ],
        "Novel post-login file-access velocity": [
            ("access_control", "FILE_ACCESS", "success", "/Documents/annual-report.docx", -60, "user=novel-analyst action=read files=1"),
            ("access_control", "FILE_ACCESS", "success", "/Documents/annual-report.docx", -40, "user=novel-analyst action=read files=1"),
            ("access_control", "FILE_ACCESS", "success", "/Documents/annual-report.docx", -20, "user=novel-analyst action=read files=1"),
            ("authentication", "LOGIN_SUCCESS", "success", "/login", 0, "user=novel-analyst result=success"),
            ("endpoint", "MASS_FILE_READ", "observed", "/Documents/shared", 1, "user=novel-analyst action=read files=25 device=workstation-ops-02"),
        ],
        "Network port scan and endpoint behavior": [
            *[
                (
                    "network_ids",
                    "PORT_SCAN",
                    "alert",
                    f"port:10{index}/tcp",
                    index,
                    f"Suricata alert source={known_ip} destination_port=10{index} protocol=tcp",
                )
                for index in range(11)
            ],
            ("endpoint", "SUSPICIOUS_PROCESS", "observed", "process:suspicious.exe", 12,
             f"endpoint user={known_user} process=suspicious.exe device={known_device}"),
        ],
        "Auto-mix · brute force and network intrusion": [
            *[("authentication", "SSH_LOGIN_FAILED", "failed", "/etc/shadow", second, f"sshd: Failed password for {known_user} from 203.0.113.88") for second in (0, 2, 4, 6, 8)],
            ("firewall", "FIREWALL_DROP", "blocked", "port:22/tcp", 10, "firewall drop src=203.0.113.88 dst_port=22"),
            ("network_ids", "PORT_SCAN", "alert", "port:443/tcp", 11, "Suricata ET SCAN port scan"),
            ("endpoint", "UNAUTHORIZED_ADMIN_ACCESS", "denied", "/admin/login", 12, f"wazuh unauthorized admin access user={known_user}"),
        ],
        "Auto-mix · web exploit and privilege escalation": [
            ("network_ids", "SQLI_EXPLOIT_ATTEMPT", "alert", "/admin/login", 0, "Suricata SQL injection attempt"),
            ("web_server", "HTTP_UNAUTHORIZED", "denied", "/admin/login", 2, f"HTTP unauthorized request user={known_user}"),
            ("endpoint", "PRIVILEGE_ESCALATION", "denied", "/etc/shadow", 4, f"wazuh privilege escalation user={known_user}"),
        ],
        "Auto-mix · insider exfiltration anomaly": [
            ("access_control", "DOCUMENT_OPEN", "success", "/Documents", -60, f"user=svc_payroll action=open resource=/Documents"),
            ("access_control", "DOCUMENT_OPEN", "success", "/Documents", -40, f"user=svc_payroll action=open resource=/Documents"),
            ("access_control", "DOCUMENT_OPEN", "success", "/Documents", -20, f"user=svc_payroll action=open resource=/Documents"),
            ("authentication", "SSH_LOGIN_FAILED", "failed", "/etc/shadow", 0, f"sshd: Failed password for {known_user} from {known_ip}"),
            ("authentication", "SSH_LOGIN_SUCCESS", "success", "/login", 2, f"sshd: Accepted password for {known_user} from {known_ip}"),
            ("access_control", "RESTRICTED_PAYROLL_ACCESS", "denied", "/finance/payroll_2026.xlsx", 4, f"user={known_user} payroll access denied"),
            ("endpoint", "MASS_FILE_READ", "alert", "/finance/payroll_2026.xlsx", 7, f"user={known_user} action=read files=500"),
            ("network_ids", "OUTBOUND_EXFIL_SPIKE", "alert", "/var/www/html", 9, "Suricata outbound exfiltration spike"),
        ],
        "Auto-mix · benign employee password typo": [
            ("authentication", "SSH_LOGIN_FAILED", "failed", "/etc/shadow", 0, f"sshd: Failed password for {known_user} from {known_ip}"),
            ("authentication", "SSH_LOGIN_FAILED", "failed", "/etc/shadow", 2, f"sshd: Failed password for {known_user} from {known_ip}"),
            ("authentication", "SSH_LOGIN_SUCCESS", "success", "/login", 4, f"sshd: Accepted password for {known_user} from {known_ip}"),
            ("access_control", "DOCUMENT_OPEN", "success", "/Documents", 7, f"user={known_user} action=open resource=/Documents"),
        ],
    }
    result: dict[str, list[NormalizedEvent]] = {}
    source_names = {
        "authentication": "Authentication Logs",
        "firewall": "Firewall Logs",
        "web_server": "Web/Server Logs",
        "endpoint": "Endpoint Activity Logs",
        "access_control": "Access-Control Logs",
        "network_ids": "Suricata Network IDS",
    }
    for case_name, rows in rows_by_case.items():
        scenario_user, scenario_ip, scenario_device = {
            "Normal employee typo": ("sme.employee", "198.51.100.99", "workstation-fin-04"),
            "Auto-mix · brute force and network intrusion": ("emp_rahul", "203.0.113.88", "sme-fw-01"),
            "Auto-mix · web exploit and privilege escalation": ("admin_kiran", "198.51.100.42", "sme-web-02"),
            "Auto-mix · insider exfiltration anomaly": ("svc_payroll", "10.20.1.44", "sme-db-01"),
            "Auto-mix · benign employee password typo": ("www-data", "10.20.1.15", "workstation-fin-04"),
            "Stolen laptop post-login anomaly": ("fw_daemon", "198.51.100.24", "workstation-fin-04"),
            "Novel post-login file-access velocity": ("novel-analyst", "203.0.113.121", "workstation-ops-02"),
        }.get(
            case_name,
            (known_user, "203.0.113.88", "sme-fw-01")
            if case_name.startswith("Network")
            else (known_user, known_ip, known_device),
        )
        result[case_name] = [
            normalize(
                {
                    "event_id": event_id(),
                    "timestamp": (base + timedelta(seconds=offset)).isoformat(),
                    "event_type": event_type,
                    "user": scenario_user,
                    "device_id": scenario_device,
                    "source_ip": scenario_ip,
                    "target": target,
                    "action": event_type.lower(),
                    "result": outcome,
                    "severity": "high" if event_type in {
                        "FIREWALL_BLOCK", "FIREWALL_DROP", "UNAUTHORIZED_REQUEST",
                        "UNAUTHORIZED_ADMIN_ACCESS", "HTTP_UNAUTHORIZED", "SQLI_EXPLOIT_ATTEMPT",
                        "PRIVILEGE_ESCALATION", "ACCESS_DENIED_PAYROLL", "MASS_FILE_DOWNLOAD",
                        "MASS_FILE_READ", "OUTBOUND_EXFIL_SPIKE",
                    } else "low",
                    "raw_log": raw_log,
                    "files_accessed": (
                        25 if case_name == "Novel post-login file-access velocity" and event_type == "MASS_FILE_READ"
                        else 500 if event_type in {"MASS_FILE_DOWNLOAD", "MASS_FILE_READ"}
                        else 1 if event_type == "FILE_ACCESS"
                        else None
                    ),
                    "known_device": not case_name.startswith("Network"),
                    "destination_port": (
                        int(target.rsplit(":", 1)[1].split("/", 1)[0])
                        if event_type in {"PORT_SCAN", "FIREWALL_DROP"} and ":" in target
                        else int(target.split("/", 1)[1])
                        if event_type == "PORT_SCAN" and "/" in target
                        else None
                    ),
                    "process_name": "suspicious.exe" if event_type == "SUSPICIOUS_PROCESS" else None,
                },
                source_type,
                source_names[source_type],
                True,
            )
            for source_type, event_type, outcome, target, offset, raw_log in rows
        ]
    return result


def _source_record(event: NormalizedEvent, scenario_run_id: str) -> dict:
    raw = event.raw_payload if isinstance(event.raw_payload, dict) else {}
    log_text = str(raw.get("raw_log") or raw.get("message") or event.event_type)
    record = {
        "event_id": event.event_id,
        "raw_event_id": event.event_id,
        "scenario_run_id": scenario_run_id,
        "telemetry_origin": "SIMULATED",
        "timestamp": event.timestamp.isoformat() if event.timestamp else datetime.now(timezone.utc).isoformat(),
        "psaiac_event_type": event.event_type,
        "user_id": event.user_id,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "device_id": event.device_id,
        "target_resource": event.target_resource,
        "action": event.action,
        "result": event.result,
        "severity": event.severity,
        "destination_port": event.destination_port,
        "protocol": event.protocol or "tcp",
        "files_accessed": raw.get("files_accessed"),
        "baseline_data": bool(raw.get("baseline_data", False)),
        "raw_log": log_text,
    }
    if event.source_type == "Wazuh":
        return {
            **record,
            "source_type": "wazuh",
            "source_name": "Wazuh",
            "id": event.event_id,
            "rule": {
                "id": "100001",
                "description": event.event_type,
                "level": 12 if event.severity in {"critical", "high"} else 5,
            },
            "agent": {
                "id": "001",
                "name": event.device_id or "endpoint-lab-01",
                "ip": event.source_ip,
            },
            "data": {"src_ip": event.source_ip, "srcuser": event.user_id},
            "full_log": log_text,
            "location": event.target_resource,
        }
    if event.source_type == "Suricata":
        eve_type = "alert" if event.event_type in {"PORT_SCAN", "SURICATA_ALERT"} else "flow"
        return {
            **record,
            "source_type": "suricata",
            "source_name": "Suricata",
            "event_type": eve_type,
            "src_ip": event.source_ip,
            "dest_ip": event.destination_ip or "10.20.1.20",
            "src_port": event.source_port or 51515,
            "dest_port": event.destination_port or 443,
            "flow_id": event.event_id,
            "alert": {
                "signature": event.event_type,
                "severity": 1 if event.severity in {"critical", "high"} else 3,
                "action": "allowed" if event.result not in {"blocked", "denied"} else "blocked",
            },
        }
    return {
        **record,
        "source_type": "syslog",
        "source_name": "Syslog",
        "message": (
            f"<134>1 {record['timestamp']} {event.device_id or 'sme-host-01'} "
            f"psaiac 1001 ID47 - {log_text}"
        ),
    }


def generate_raw_scenario(scenario_key: str, scenario_run_id: str) -> list[dict]:
    scenario_names = {
        "brute_force": "Network brute force + firewall block",
        "sqli": "Auto-mix · web exploit and privilege escalation",
        "port_scan_process": "Network port scan and endpoint behavior",
        "novel_behavior": "Novel post-login file-access velocity",
        "benign_typo": "Normal employee typo",
        "recurrence": "Novel post-login file-access velocity",
    }
    scenario_name = scenario_names.get(scenario_key, scenario_key)
    events = attack_scenarios().get(scenario_name)
    if events is None:
        raise ValueError(f"Unsupported telemetry scenario: {scenario_key}")
    return [_source_record(event, scenario_run_id) for event in events]


def generate_raw_baseline_batch(scenario_run_id: str) -> list[dict]:
    """Produce source-format routine telemetry and a small labeled benign history."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    baseline = [
        normalize(
            {
                "event_id": event_id(),
                "timestamp": (now - timedelta(seconds=70 - index * 10)).isoformat(),
                "event_type": "FILE_ACCESS",
                "user": "novel-analyst",
                "device_id": "workstation-ops-02",
                "source_ip": "203.0.113.121",
                "target": "/Documents/annual-report.docx",
                "action": "read",
                "result": "success",
                "severity": "low",
                "files_accessed": 1,
                "raw_log": "user=novel-analyst action=read files=1",
                "baseline_data": True,
            },
            "syslog",
            "Syslog",
            True,
        )
        for index in range(4)
    ]
    routine = [
        normalize(
            {
                "event_id": event_id(),
                "timestamp": now.isoformat(),
                "event_type": "PROCESS_OBSERVED",
                "user": "employee",
                "device_id": "workstation-fin-04",
                "source_ip": "10.20.1.15",
                "severity": "low",
                "raw_log": "endpoint process inventory completed",
            },
            "wazuh",
            "Wazuh",
            True,
        ),
        normalize(
            {
                "event_id": event_id(),
                "timestamp": now.isoformat(),
                "event_type": "FLOW",
                "source_ip": "10.20.1.15",
                "destination_ip": "10.20.1.1",
                "destination_port": 443,
                "protocol": "tcp",
                "severity": "low",
                "raw_log": "routine outbound TLS flow",
            },
            "suricata",
            "Suricata",
            True,
        ),
    ]
    return [_source_record(event, scenario_run_id) for event in [*baseline, *routine]]


def generate_live_attack_cycle(cycle: int = 0, scenario_name: str | None = None) -> list[NormalizedEvent]:
    if scenario_name:
        selected = attack_scenarios().get(scenario_name)
        if selected is None:
            raise ValueError(f"Unsupported attack scenario: {scenario_name}")
        return selected
    base = datetime.now(timezone.utc).replace(microsecond=0)
    cycle_offset = cycle * 12
    rows = [
        {"event_type": "login", "user": "alice", "source_ip": "203.0.113.44", "result": "failed", "severity": "high"},
        {"event_type": "login", "user": "alice", "source_ip": "203.0.113.44", "result": "failed", "severity": "high"},
        {"event_type": "login", "user": "alice", "source_ip": "203.0.113.44", "result": "failed", "severity": "high"},
        {"event_type": "access", "user": "alice", "source_ip": "203.0.113.44", "target": "admin-console", "result": "denied", "severity": "high"},
        {"event_type": "powershell", "user": "alice", "device_id": "host-07", "process_name": "powershell.exe", "result": "executed", "severity": "critical"},
        {"event_type": "network", "source_ip": "203.0.113.44", "destination_port": 22, "result": "observed", "severity": "medium"},
        {"event_type": "network", "source_ip": "203.0.113.44", "destination_port": 23, "result": "observed", "severity": "medium"},
        {"event_type": "network", "source_ip": "203.0.113.44", "destination_port": 80, "result": "observed", "severity": "medium"},
    ]
    return [
        normalize({
            "timestamp": (base + timedelta(seconds=offset + cycle_offset)).isoformat(),
            **row,
        }, "synthetic", "Live SOC Attack", True)
        for offset, row in enumerate(rows)
    ]
