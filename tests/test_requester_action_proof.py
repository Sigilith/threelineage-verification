from __future__ import annotations

import time

from cryptography.hazmat.primitives.asymmetric import ed25519

from core.identity import sign_requester_action
from core.sigilith import GovernanceVerdict, SigilithAutonomyEngine
from core.traceguard import TraceGuardLedger
from core.transaction_authorization import SQLiteReplayStore
from harnesses.approval_fixtures import create_action_proof


def _permit():
    return SigilithAutonomyEngine(max_step_delta=0.10).evaluate(
        current_state=0.46, proposed_delta=0.02
    )


def _args():
    return {
        "key_id": "requester-key-01",
        "nonce": "requester-nonce-01",
        "transaction_digest": "transaction-digest-01",
        "action_id": "action-01",
        "target_id": "asset/setpoint-01",
        "scope": "asset.setpoint.adjust",
        "proposed_delta": 0.02,
    }


def test_valid_leaf_signed_requester_proof_is_bound_into_committed_evidence(tmp_path):
    args = _args()
    authority, proof = create_action_proof(**args)
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    ledger = TraceGuardLedger(tmp_path / "traceguard.jsonl")

    accepted, digest = store.consume_attenuated(
        **{k: v for k, v in args.items() if k in ("key_id", "nonce", "transaction_digest", "action_id", "proposed_delta")},
        envelope=_permit(), ledger=ledger, authority=authority,
        target_id=args["target_id"], scope=args["scope"], requester_proof=proof,
    )

    assert accepted is True
    assert ledger.records[-1].approval_state == "COMMITTED"
    assert ledger.records[-1].target_id == args["target_id"]
    assert ledger.records[-1].scope == args["scope"]
    assert ledger.records[-1].requester_proof_digest == proof.digest()
    assert ledger.records[-1].permit_digest == digest


def test_missing_or_mismatched_proof_fails_closed_without_consuming_nonce(tmp_path):
    args = _args()
    authority, proof = create_action_proof(**args)
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    ledger = TraceGuardLedger(tmp_path / "traceguard.jsonl")

    missing, _ = store.consume_attenuated(
        key_id=args["key_id"], nonce=args["nonce"],
        transaction_digest=args["transaction_digest"], envelope=_permit(),
        ledger=ledger, action_id=args["action_id"], proposed_delta=args["proposed_delta"],
        authority=authority, target_id=args["target_id"], scope=args["scope"],
    )
    assert missing is False
    assert ledger.records[-1].approval_state == "DENIED"
    assert store._lookup_nonce_locked(args["key_id"], args["nonce"]) is None

    mismatch, _ = store.consume_attenuated(
        key_id=args["key_id"], nonce=args["nonce"],
        transaction_digest=args["transaction_digest"], envelope=_permit(),
        ledger=ledger, action_id=args["action_id"], proposed_delta=args["proposed_delta"],
        authority=authority, target_id="asset/other-target", scope=args["scope"],
        requester_proof=proof,
    )
    assert mismatch is False
    assert ledger.records[-1].approval_state == "DENIED"
    assert store._lookup_nonce_locked(args["key_id"], args["nonce"]) is None


def test_proof_signed_by_untrusted_leaf_key_is_rejected(tmp_path):
    args = _args()
    authority, _ = create_action_proof(**args)
    rogue = ed25519.Ed25519PrivateKey.generate()
    rogue_proof = sign_requester_action(
        rogue,
        requester_id=authority.requester_id,
        key_id=args["key_id"],
        nonce=args["nonce"],
        transaction_digest=args["transaction_digest"],
        action_id=args["action_id"],
        target_id=args["target_id"],
        scope=args["scope"],
        proposed_delta=args["proposed_delta"],
        issued_at=time.time() - 1,
        expires_at=time.time() + 300,
    )
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    accepted, _ = store.consume_attenuated(
        key_id=args["key_id"], nonce=args["nonce"],
        transaction_digest=args["transaction_digest"], envelope=_permit(),
        action_id=args["action_id"], proposed_delta=args["proposed_delta"],
        authority=authority, target_id=args["target_id"], scope=args["scope"],
        requester_proof=rogue_proof,
    )
    assert accepted is False
    assert store._lookup_nonce_locked(args["key_id"], args["nonce"]) is None


def test_expired_authority_and_requester_proof_are_rejected(tmp_path):
    args = _args()
    authority, proof = create_action_proof(**args, now=time.time() - 600)
    store = SQLiteReplayStore.initialize_store(tmp_path / "approvals.sqlite")
    accepted, _ = store.consume_attenuated(
        key_id=args["key_id"], nonce=args["nonce"],
        transaction_digest=args["transaction_digest"], envelope=_permit(),
        action_id=args["action_id"], proposed_delta=args["proposed_delta"],
        authority=authority, target_id=args["target_id"], scope=args["scope"],
        requester_proof=proof,
    )
    assert accepted is False
    assert store._lookup_nonce_locked(args["key_id"], args["nonce"]) is None
