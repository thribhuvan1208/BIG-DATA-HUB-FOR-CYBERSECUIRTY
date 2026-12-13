import json

from database.store import create_resilient_store
from evidence.integrity import verify
from psaiac98.service import HubService
from telemetry.synthetic import attack_scenarios


def main() -> None:
    store = create_resilient_store()
    service = HubService(store)
    print("PSAIAC_98 local pipeline demonstration")

    scenario = attack_scenarios()["Novel post-login file-access velocity"]
    result = service.ingest_batch(scenario)
    processing = result["processing_result"]
    print(
        "Novel behavior: "
        f"{processing['verdict']} | rules={processing['matched_rule_ids']} | "
        f"R={processing['observed_rate']} | mu={processing['baseline_mean']} | "
        f"sigma={processing['baseline_sigma']} | mu+3sigma={processing['statistical_threshold']}"
    )

    gap = result["rule_gaps"][0] if result["rule_gaps"] else None
    if gap is None:
        print("No Rule Gap: the persisted statistical condition was not exceeded.")
        store.close()
        return

    blocked = service.create_candidate(gap["gap_id"])
    print(f"Evolution before evidence: {blocked['status']} | {blocked['explanation']}")
    evidence_event = scenario[-1]
    service.attach_gap_evidence(
        gap["gap_id"],
        {
            "host": evidence_event.device_id or "",
            "source_ip": evidence_event.source_ip or "",
        },
        "demo-admin",
    )
    service.decide_gap(gap["gap_id"], "MALICIOUS", "demo-admin")
    candidate = service.create_candidate(gap["gap_id"])
    replay_result = service.replay_candidate(candidate["proposal_id"])
    service.review_candidate(candidate["proposal_id"], "APPROVED", "demo-admin")
    active_rule = service.activate_candidate(candidate["proposal_id"], "demo-admin")
    print(
        f"Candidate {candidate['proposal_id']} activated as {active_rule['rule_id']} | "
        f"replay matched {replay_result['match_count']} stored events."
    )

    recurrence = attack_scenarios()["Novel post-login file-access velocity"]
    recurrence_result = service.ingest_batch(recurrence)
    recurrence_matches = [
        incident
        for incident in recurrence_result["incidents"]
        if incident.get("proposal_id") == candidate["proposal_id"]
    ]
    print(f"Recurrence detected by the active evolved rule: {bool(recurrence_matches)}")

    stored_event = store.find(
        "normalized_events",
        {"event_id": recurrence_result["events"][-1]["event_id"]},
    )
    if stored_event is None:
        raise RuntimeError("The recurrence event was not persisted.")
    evidence_payload = json.dumps(
        stored_event["raw_payload"],
        sort_keys=True,
        default=str,
    ).encode("utf-8")
    original_hash = stored_event["integrity"]["sha256"]
    verification = verify(evidence_payload, original_hash)
    store.add(
        "evidence",
        {"event_id": stored_event["event_id"], "original_hash": original_hash, **verification},
    )
    print(f"Raw-payload integrity: {verification['integrity_status']}")
    store.close()


if __name__ == "__main__":
    main()
