"""Tests for Sigilith alpha=f(H,D,Delta), Guardian attenuated permits, and TraceGuard ledger."""

from __future__ import annotations

import pytest

from core.sigilith import GovernanceVerdict, SigilithAutonomyEngine
from core.traceguard import TraceGuardLedger
from core.transaction_authorization import SQLiteReplayStore
from harnesses.approval_fixtures import create_action_proof


def test_sigilith_four_cases_headroom_and_direction() -> None:
    engine = SigilithAutonomyEngine(max_step_delta=0.10)

    # Case A: Corrective action moving toward nominal restores safety margin -> alpha = 1.0
    env_a = engine.evaluate(current_state=0.78, proposed_delta=-0.08, recent_deltas=[0.04, 0.04, 0.04])
    assert env_a.verdict == GovernanceVerdict.PERMIT_FULL
    assert env_a.alpha == 1.0
    assert env_a.action_direction == "STABILIZING"
    assert env_a.permitted_delta == pytest.approx(-0.08)

    # Case B: Mildly increasing pressure -> smooth attenuation
    env_b = engine.evaluate(current_state=0.78, proposed_delta=0.04, recent_deltas=[0.02, 0.02])
    assert env_b.verdict == GovernanceVerdict.PERMIT_ATTENUATED
    assert 0.40 <= env_b.alpha < 1.0
    assert env_b.action_direction == "DESTABILIZING"

    # Case C: Aggressive boundary approach near perimeter -> strongly constrained alpha
    env_c = engine.evaluate(current_state=0.84, proposed_delta=0.04, recent_deltas=[0.02, 0.02])
    assert env_c.verdict == GovernanceVerdict.PERMIT_ATTENUATED
    assert 0.20 <= env_c.alpha <= 0.35

    # Case D: Converged danger signal -> HOLD_ESCALATE with zero permitted delta
    env_d = engine.evaluate(current_state=0.80, proposed_delta=0.04, recent_deltas=[0.04] * 6)
    assert env_d.verdict == GovernanceVerdict.HOLD_ESCALATE
    assert env_d.alpha == 0.0
    assert env_d.permitted_delta == 0.0

    # AXIOMOS hard perimeter breach -> FAIL_CLOSED
    env_fc = engine.evaluate(current_state=0.90, proposed_delta=0.01)
    assert env_fc.verdict == GovernanceVerdict.FAIL_CLOSED
    assert env_fc.alpha == 0.0


def test_guardian_attenuated_permit_and_traceguard_chain(tmp_path) -> None:
    engine = SigilithAutonomyEngine(max_step_delta=0.10)
    store = SQLiteReplayStore.initialize_store(tmp_path / "guardian.db")
    ledger = TraceGuardLedger(tmp_path / "traceguard.jsonl")

    # 1. Attenuated action succeeds once, records telemetry, and rejects replay
    env = engine.evaluate(current_state=0.78, proposed_delta=0.04, recent_deltas=[0.02, 0.02])
    authority_1, proof_1 = create_action_proof(
        key_id="node-01", nonce="n-001", transaction_digest="tx-abc",
        action_id="act-001", target_id="node-01", scope="node.setpoint.adjust",
        proposed_delta=0.04,
    )
    ok, digest = store.consume_attenuated(
        key_id="node-01",
        nonce="n-001",
        transaction_digest="tx-abc",
        envelope=env,
        ledger=ledger,
        action_id="act-001",
        proposed_delta=0.04,
        authority=authority_1,
        target_id="node-01",
        scope="node.setpoint.adjust",
        requester_proof=proof_1,
    )
    assert ok is True
    assert [r.approval_state for r in ledger.records] == ["PENDING", "COMMITTED"]
    rec = ledger.records[-1]
    assert rec.permit_digest == digest
    assert rec.alpha == env.alpha
    assert rec.headroom_pressure == env.headroom_pressure
    assert rec.action_direction == "DESTABILIZING"

    # Replay of same nonce fails closed
    authority_replay, proof_replay = create_action_proof(
        key_id="node-01", nonce="n-001", transaction_digest="tx-abc",
        action_id="act-001-replay", target_id="node-01",
        scope="node.setpoint.adjust", proposed_delta=0.04,
    )
    replay_ok, _ = store.consume_attenuated(
        key_id="node-01",
        nonce="n-001",
        transaction_digest="tx-abc",
        envelope=env,
        action_id="act-001-replay",
        proposed_delta=0.04,
        authority=authority_replay,
        target_id="node-01",
        scope="node.setpoint.adjust",
        requester_proof=proof_replay,
    )
    assert replay_ok is False

    # 2. Escalated action does not consume permit, still logs forensic record
    esc_env = engine.evaluate(current_state=0.88, proposed_delta=0.02)
    esc_ok, _ = store.consume_attenuated(
        key_id="node-01",
        nonce="n-002",
        transaction_digest="tx-def",
        envelope=esc_env,
        ledger=ledger,
        action_id="act-002",
        proposed_delta=0.02,
    )
    assert esc_ok is False
    assert len(ledger.records) == 3
    assert ledger.records[2].verdict == "HOLD_ESCALATE"
    assert ledger.records[2].approval_state == "DENIED"

    # 3. Reloading ledger verifies chain; tampering fails closed
    reloaded = TraceGuardLedger(tmp_path / "traceguard.jsonl")
    assert len(reloaded.records) == 3

    tampered = (tmp_path / "traceguard.jsonl").read_text(encoding="utf-8").replace('"alpha":0.55', '"alpha":1.0')
    if tampered == (tmp_path / "traceguard.jsonl").read_text(encoding="utf-8"):
        tampered = (tmp_path / "traceguard.jsonl").read_text(encoding="utf-8").replace("DESTABILIZING", "STABILIZING")
    (tmp_path / "traceguard.jsonl").write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="TraceGuard integrity failure"):
        TraceGuardLedger(tmp_path / "traceguard.jsonl")



def test_sigilith_rejects_invalid_configuration_and_nonfinite_history() -> None:
    invalid_configs = [
        {"nominal_state": float("nan")},
        {"nominal_state": -0.1},
        {"hard_bound": 1.1},
        {"drift_window": 0},
        {"drift_window": 1.5},
        {"drift_scale": 0.0},
        {"noise_scale": float("inf")},
        {"max_step_delta": 0.0},
        {"max_step_delta": float("inf")},
    ]
    for kwargs in invalid_configs:
        with pytest.raises(ValueError):
            SigilithAutonomyEngine(**kwargs)

    engine = SigilithAutonomyEngine(max_step_delta=0.10)
    invalid = engine.evaluate(
        current_state=0.5,
        proposed_delta=0.01,
        recent_deltas=[0.01, float("nan")],
    )
    assert invalid.verdict is GovernanceVerdict.FAIL_CLOSED
    assert invalid.permitted_delta == 0.0


def test_traceguard_hmac_rejects_wrong_secret(tmp_path, monkeypatch) -> None:
    ledger_path = tmp_path / "authenticated.jsonl"
    ledger = TraceGuardLedger(ledger_path)
    envelope = SigilithAutonomyEngine(max_step_delta=0.10).evaluate(current_state=0.46, proposed_delta=0.01)
    ledger.append("action-1", "digest-1", 0.01, envelope)

    monkeypatch.setenv("TRACEGUARD_HMAC_SECRET", "different-traceguard-secret-32-bytes-minimum")
    with pytest.raises(ValueError, match="HMAC authentication failure"):
        TraceGuardLedger(ledger_path)



def test_nonzero_step_requires_explicit_limit_and_enforces_both_directions() -> None:
    missing = SigilithAutonomyEngine().evaluate(
        current_state=0.46, proposed_delta=0.01
    )
    assert missing.verdict is GovernanceVerdict.FAIL_CLOSED
    assert missing.reason == "AXIOMOS_STEP_DELTA_LIMIT_UNAVAILABLE"
    assert missing.permitted_delta == 0.0

    engine = SigilithAutonomyEngine(max_step_delta=0.05)
    at_positive_boundary = engine.evaluate(
        current_state=0.46, proposed_delta=0.05
    )
    assert at_positive_boundary.verdict is not GovernanceVerdict.FAIL_CLOSED
    assert abs(at_positive_boundary.permitted_delta) <= 0.05

    at_negative_boundary = engine.evaluate(
        current_state=0.46, proposed_delta=-0.05
    )
    assert at_negative_boundary.verdict is GovernanceVerdict.PERMIT_FULL
    assert at_negative_boundary.permitted_delta == pytest.approx(-0.05)

    over = engine.evaluate(current_state=0.46, proposed_delta=0.050001)
    assert over.verdict is GovernanceVerdict.FAIL_CLOSED
    assert over.reason == "AXIOMOS_STEP_DELTA_LIMIT_EXCEEDED"
    assert over.permitted_delta == 0.0
