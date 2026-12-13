from datetime import datetime, timezone
from correlation.engine import correlate
from database.store import Store
from evidence.integrity import hash_bytes, verify
from replay.engine import activate, replay
from rule_gap.workflow import create_gap, propose, verify_gap
from rules.engine import detect
from telemetry.adapters import DatasetReplayAdapter, normalize
from telemetry.synthetic import scenarios


def events(rows):
    return [normalize({"timestamp": datetime.now(timezone.utc).isoformat(), **row}, "test", "pytest", True) for row in rows]


def test_normalization_and_rules():
    values = events([{"event_type": "login", "user": "a", "result": "failed"}] * 3)
    assert values[0].is_synthetic and values[0].schema_version == "1.0"
    assert detect(values)[0]["rule_id"] == "RULE-001"


def test_correlation_explains_group():
    values = events([{"event_type": "login", "user": "a"}, {"event_type": "access", "user": "a"}])
    assert "Same user" in correlate(values)[0]["reason"]


def test_gap_gate_and_activation(tmp_path):
    values = events([{"event_type": "unusual_api", "user": "a", "target": "billing"}])
    incomplete = create_gap(values, "Same user", {})
    verify_gap(incomplete, "MALICIOUS")
    assert propose(incomplete, values)["status"] == "BLOCKED"
    complete = create_gap(values, "Same user", {"firewall": "fw-1"})
    verify_gap(complete, "MALICIOUS")
    proposal = propose(complete, values)
    result = replay(values, proposal)
    assert result["records_checked"] == 1
    proposal.update({"status": "APPROVED", "reviewed_by": "admin", "replay_status": "COMPLETED"})
    assert activate(proposal, "admin")["status"] == "ACTIVE"


def test_store_and_integrity(tmp_path):
    store = Store(str(tmp_path / "test.db"))
    store.add("audit_log", {"action": "test"})
    assert store.list("audit_log")[0]["action"] == "test"
    digest = hash_bytes(b"evidence")
    assert verify(b"evidence", digest)["verified"]
    assert not verify(b"changed", digest)["verified"]


def test_scenarios_a_to_l():
    values = scenarios()
    assert set(values) == set("ABCDEFGHIJKL")
    assert all(event.is_synthetic for scenario in values.values() for event in scenario)
