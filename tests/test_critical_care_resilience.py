"""Focused tests for the isolated Critical Care Resilience Challenge."""
from __future__ import annotations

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
