from __future__ import annotations

import pytest

from core.sigilith import GovernanceVerdict, SigilithAutonomyEngine
from core.traceguard import TraceGuardLedger
from core.transaction_authorization import SQLiteReplayStore
from harnesses.approval_fixtures import create_action_proof


def _permit():
    return SigilithAutonomyEngine(max_step_delta=0.10).evaluate(
        current_state=0.78,
        proposed_delta=0.04,
        recent_deltas=[0.02, 0.02],
    )


def test_pending_record_without_nonce_consumption_is_aborted_on_recovery(tmp_path, monkeypatch):
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    ledger_path = tmp_path / "traceguard.jsonl"
    ledger = TraceGuardLedger(ledger_path)
    original_consume = store._consume_locked

    def crash_before_consume(*args, **kwargs):
        raise RuntimeError("simulated process interruption before nonce consumption")

    monkeypatch.setattr(store, "_consume_locked", crash_before_consume)
    authority_1, proof_1 = create_action_proof(
        key_id="synthetic-agent", nonce="nonce-before-consume",
        transaction_digest="synthetic-tx", action_id="action-before-consume",
        target_id="synthetic-target", scope="synthetic.adjust",
        proposed_delta=0.04,
    )
    with pytest.raises(RuntimeError, match="simulated process interruption"):
        store.consume_attenuated(
            key_id="synthetic-agent",
            nonce="nonce-before-consume",
            transaction_digest="synthetic-tx",
            envelope=_permit(),
            ledger=ledger,
            action_id="action-before-consume",
            proposed_delta=0.04,
            authority=authority_1,
            target_id="synthetic-target",
            scope="synthetic.adjust",
            requester_proof=proof_1,
        )

    assert [record.approval_state for record in ledger.records] == ["PENDING"]
    monkeypatch.setattr(store, "_consume_locked", original_consume)
    result = store.reconcile_pending(ledger)
    assert result["aborted"] == 1
    assert [record.approval_state for record in ledger.records] == ["PENDING", "ABORTED"]
    assert store._lookup_nonce_locked("synthetic-agent", "nonce-before-consume") is None


def test_pending_record_after_durable_nonce_commit_is_committed_on_recovery(tmp_path, monkeypatch):
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    ledger_path = tmp_path / "traceguard.jsonl"
    ledger = TraceGuardLedger(ledger_path)
    original_append = ledger.append

    def fail_commit_append(*args, **kwargs):
        if kwargs.get("approval_state") == "COMMITTED":
            raise OSError("simulated crash before final evidence append")
        return original_append(*args, **kwargs)

    monkeypatch.setattr(ledger, "append", fail_commit_append)
    authority_2, proof_2 = create_action_proof(
        key_id="synthetic-agent", nonce="nonce-after-consume",
        transaction_digest="synthetic-tx", action_id="action-after-consume",
        target_id="synthetic-target", scope="synthetic.adjust",
        proposed_delta=0.04,
    )
    with pytest.raises(OSError, match="simulated crash"):
        store.consume_attenuated(
            key_id="synthetic-agent",
            nonce="nonce-after-consume",
            transaction_digest="synthetic-tx",
            envelope=_permit(),
            ledger=ledger,
            action_id="action-after-consume",
            proposed_delta=0.04,
            authority=authority_2,
            target_id="synthetic-target",
            scope="synthetic.adjust",
            requester_proof=proof_2,
        )

    assert [record.approval_state for record in ledger.records] == ["PENDING"]
    reloaded = TraceGuardLedger(ledger_path)
    result = store.reconcile_pending(reloaded)
    assert result["committed"] == 1
    assert [record.approval_state for record in reloaded.records] == ["PENDING", "COMMITTED"]
    assert reloaded.records[-1].approval_nonce == "nonce-after-consume"
    assert reloaded.records[-1].transaction_digest == reloaded.records[0].permit_digest


def test_pending_record_without_reconciliation_identity_remains_unresolved(tmp_path):
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    ledger = TraceGuardLedger(tmp_path / "traceguard.jsonl")
    ledger.append(
        action_id="legacy-pending",
        permit_digest="legacy-digest",
        proposed_delta=0.01,
        envelope=_permit(),
        approval_state="PENDING",
    )

    result = store.reconcile_pending(ledger)
    assert result["required"] == 1
    assert [record.approval_state for record in ledger.records] == [
        "PENDING", "RECONCILIATION_REQUIRED"
    ]
