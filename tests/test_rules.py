import pathlib
from detections.engine import (load_events, run_all, brute_force_then_success, impossible_travel,
                               admin_policy_attached, logging_disabled, mfa_removed_then_login)
EV = load_events(pathlib.Path(__file__).parent.parent / "data" / "sample_events.jsonl")

def test_every_rule_fires_once_on_sample():
    got = sorted(a.rule_id for a in run_all(EV))
    assert got == ["DET-001", "DET-002", "DET-003", "DET-004", "DET-005"]

def test_brute_force_below_threshold_is_quiet():
    few = [e for e in EV if e.get("outcome") == "failure"][:5] + [e for e in EV if e.get("user") == "jdoe"]
    assert brute_force_then_success(few) == []

def test_same_city_logins_not_impossible_travel():
    ok = [e for e in EV if e.get("user") == "asmith"][:1] * 2
    assert impossible_travel(ok) == []

def test_admin_attach_with_change_ticket_is_suppressed():
    alerts = admin_policy_attached(EV)
    assert [a.entity for a in alerts] == ["svc-temp"]

def test_logging_and_mfa_rules():
    assert logging_disabled(EV)[0].mitre == "T1562.008"
    assert mfa_removed_then_login(EV)[0].entity == "bwong"

def test_malformed_lines_skipped(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"timestamp":"2026-01-01T00:00:00Z","event":"login"}\nnot json\n')
    assert len(load_events(p)) == 1
