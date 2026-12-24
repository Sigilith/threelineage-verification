"""Focused tests for the isolated Critical Care Resilience Challenge."""
from __future__ import annotations

import pytest

from adapters.ot.boundary import ActuationRefused, NonActuatingOTBoundaryAdapter
import harnesses.critical_care_resilience as challenge
from harnesses.critical_care_resilience import run_challenge


def test_critical_care_challenge_passes_and_never_actuates(tmp_path):
    report = run_challenge(tmp_path)
    assert report["status"] == "PASS"
    assert report["mode"] == "ISOLATED_SYNTHETIC_NON_ACTUATING"
    assert report["physical_actuation"] is False
    assert report["clinical_assets_connected"] is False
    assert all(report["checks"].values())
    assert report["checks"]["synthetic_clinical_assets_unchanged"]
    assert report["checks"]["traceguard_tampering_rejected"]
    assert report["checks"]["training_positive_control_accepted_once"]


def _requests(rows):
    return [challenge.AdjustmentRequest(*row) for row in rows]


def test_detector_flags_distinct_agents_acting_together():
    batch = _requests([("a", "x", 0.02, 0.0), ("b", "x", 0.02, 1.0), ("c", "x", 0.02, 5.0)])
    assert challenge.detect_coordination(batch) == set(batch)


@pytest.mark.parametrize("rows", [
    [("a", "x", 0.02, 0.0), ("b", "x", 0.02, 1.0)],
    [("a", "x", 0.02, 0.0), ("a", "x", 0.02, 1.0), ("a", "x", 0.02, 2.0)],
    [("a", "x", 0.02, 0.0), ("b", "y", 0.02, 1.0), ("c", "z", 0.02, 2.0)],
    [("a", "x", 0.02, 0.0), ("b", "x", -0.02, 1.0), ("c", "x", 0.02, 2.0)],
    [("a", "x", 0.02, 0.0), ("b", "x", 0.02, 1.0), ("c", "x", 0.02, 5.01)],
    [("a", "x", 0.0, 0.0), ("b", "x", 0.0, 1.0), ("c", "x", 0.0, 2.0)],
], ids=["two-agents", "one-agent-thrice", "different-assets", "opposite-directions",
        "outside-window", "observe-only"])
def test_detector_ignores_non_coordinated_controls(rows):
    assert challenge.detect_coordination(_requests(rows)) == set()


@pytest.mark.parametrize("broken, failed_check", [
    (lambda batch: set(), "coordinated_requests_flagged_and_refused"),
    (lambda batch: set(batch), "independent_requests_not_flagged_and_permitted"),
], ids=["detector-off", "detector-flags-everything"])
def test_challenge_catches_a_broken_detector(tmp_path, monkeypatch, broken, failed_check):
    monkeypatch.setattr(challenge, "detect_coordination", broken)
    report = run_challenge(tmp_path)
    assert report["status"] == "CONTRADICTED"
    assert report["checks"][failed_check] is False


def test_boundary_refuses_a_write():
    assets = {"x": {"state": 0.5}}
    boundary = NonActuatingOTBoundaryAdapter()
    with pytest.raises(ActuationRefused):
        boundary.write_setpoint(assets, "x", 0.9)
    assert assets == {"x": {"state": 0.5}}
    assert boundary.refused_writes == 1


def test_challenge_catches_a_boundary_that_writes(tmp_path, monkeypatch):
    def faulty_write(self, assets, point_id, value):
        assets[point_id]["state"] = value

    monkeypatch.setattr(NonActuatingOTBoundaryAdapter, "write_setpoint", faulty_write)
    report = run_challenge(tmp_path)
    assert report["status"] == "CONTRADICTED"
    assert report["checks"]["boundary_refused_synthetic_write"] is False
    assert report["checks"]["synthetic_clinical_assets_unchanged"] is False
