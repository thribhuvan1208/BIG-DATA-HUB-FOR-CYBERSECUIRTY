from pathlib import Path

from database.store import Store
from security.auth import AdminAccountManager, password_hash, verify_password
from telemetry.adapters import normalize, SyslogAdapter, WazuhAdapter
from telemetry.synthetic import scenarios


def test_admin_setup_hashes_password_and_checks_login(tmp_path):
    store = Store(str(tmp_path / "phase1.db"))
    manager = AdminAccountManager(store)
    created = manager.create_admin(
        name="Alice Admin",
        username="alice",
        email="alice@example.com",
        password="StrongPass!2025",
        organization="Widget Co",
    )
    assert created["username"] == "alice"
    assert created["password_hash"] != "StrongPass!2025"
    assert verify_password("StrongPass!2025", created["password_hash"]) is True
    assert manager.verify_login("alice", "WrongPass!") is False
    assert manager.verify_login("alice", "StrongPass!2025") is True


def test_admin_setup_rejects_invalid_password(tmp_path):
    store = Store(str(tmp_path / "phase1_invalid.db"))
    manager = AdminAccountManager(store)
    try:
        manager.create_admin(
            name="Alice Admin",
            username="alice",
            email="alice@example.com",
            password="short",
            organization="Widget Co",
        )
        assert False
    except ValueError as error:
        assert "Password" in str(error)


def test_admin_signup_login_pin_and_security_audit(tmp_path):
    store = Store(str(tmp_path / "admin-audit.db"))
    manager = AdminAccountManager(store)
    created = manager.create_admin(
        name="Sam Admin",
        username="sam@example.test",
        email="sam@example.test",
        password="StrongPass!2026",
        organization="Example SME",
        department="Security Operations",
        role="Chief Security Administrator",
        security_pin="482951",
    )

    assert created["password_hash"] != "StrongPass!2026"
    assert created["security_pin_hash"] != "482951"
    assert not manager.verify_login("sam@example.test", "StrongPass!2026")
    assert manager.verify_login("sam@example.test", "StrongPass!2026", "482951")
    manager.logout(created)
    audit_actions = [row["action"] for row in store.list("audit_log", 20)]
    assert {"administrator_signup", "administrator_login_failed", "administrator_login", "administrator_logout"}.issubset(audit_actions)


def test_syslog_and_wazuh_normalize_into_common_model(tmp_path):
    store = Store(str(tmp_path / "ingest.db"))
    syslog = SyslogAdapter(store)
    syslog_event = syslog.parse_message("<34>Oct 11 22:14:15 host sshd[1234]: Failed password for invalid user bob from 10.0.0.2 port 2222 ssh2")
    assert syslog_event.source_type == "Syslog"
    assert syslog_event.source_ip == "10.0.0.2"
    assert syslog_event.event_type.startswith("auth") or "failed" in syslog_event.event_type.lower()

    wazuh = WazuhAdapter(store)
    wazuh_event = wazuh.parse_event({
        "timestamp": "2025-01-01T00:00:00Z",
        "rule": {"id": "100100", "level": 5, "description": "User login failed"},
        "agent": {"id": "001", "name": "wazuh-agent"},
        "data": {"src_ip": "192.168.40.20", "srcuser": "root", "dstuser": "bob"},
        "location": "wazuh.local"
    })
    assert wazuh_event.source_type == "Wazuh"
    assert wazuh_event.source_ip == "192.168.40.20"
    assert wazuh_event.user_id == "root"


def test_synthetic_scenarios_still_work():
    values = scenarios()
    assert set(values) == set("ABCDEFGHIJKL")
    assert any(event.is_synthetic for scenario in values.values() for event in scenario)
