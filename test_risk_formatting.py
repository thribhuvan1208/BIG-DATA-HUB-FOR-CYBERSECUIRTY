from risk.scoring import stringify_risk_factors


def test_stringify_risk_factors_keeps_readable_breakdown() -> None:
    assert stringify_risk_factors([
        {"factor": "Repeated failures", "points": 3},
        {"factor": "External IP", "points": 2},
    ]) == "Repeated failures (+3); External IP (+2)"
    assert stringify_risk_factors({"factor": "Sensitive resource", "points": 3}) == "Sensitive resource (+3)"
