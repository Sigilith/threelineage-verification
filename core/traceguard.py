"""
core/traceguard.py: Hash-chained forensic telemetry ledger for attenuated autonomy decisions.

Records (action, permit_digest, H, D, delta, alpha, verdict, executed_delta, identity chain)
in a tamper-evident SHA-256 hash chain that fails closed if any historical entry is modified.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import time
from typing import Any
from types import SimpleNamespace

from core.sigilith import AutonomyEnvelope, GovernanceVerdict

GENESIS_HASH = "0" * 64


def _traceguard_secret() -> bytes:
    value = os.environ.get("TRACEGUARD_HMAC_SECRET")
    if not value:
        raise ValueError("TRACEGUARD_HMAC_SECRET is required; no fallback secret is permitted")
    secret = value.encode("utf-8")
    if len(secret) < 32:
        raise ValueError("TRACEGUARD_HMAC_SECRET must contain at least 32 UTF-8 bytes")
    return secret


@dataclass(frozen=True)
class TraceGuardRecord:
    """Single hash-chained audit entry proving bounded autonomy attenuation and delegation lineage."""

    seq: int
    timestamp: float
    action_id: str
    permit_digest: str
    verdict: str
    alpha: float
    headroom_pressure: float
    sequence_drift: float
    action_direction: str
    proposed_delta: float
    permitted_delta: float
    reason: str
    root_principal: str
    requester_id: str
    delegation_depth: int
    chain_digest: str
    prev_hash: str
    entry_hash: str
    approval_state: str = "RECORDED"
    approval_key_id: str = ""
    approval_nonce: str = ""
    transaction_digest: str = ""
    target_id: str = ""
    scope: str = ""
    requester_proof_digest: str = ""


class TraceGuardLedger:
    """Append-only, fail-closed SHA-256 hash-chained audit ledger."""

    def __init__(self, ledger_path: str | Path) -> None:
        self.path = Path(ledger_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._secret = _traceguard_secret()
        self._records: list[TraceGuardRecord] = []
        if self.path.exists():
            self._load_and_verify()

    @staticmethod
    def _compute_entry_hash(payload: dict[str, object]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _load_and_verify(self) -> None:
        raw_lines = self.path.read_text(encoding="utf-8").splitlines()
        expected_prev = GENESIS_HASH
        loaded: list[TraceGuardRecord] = []

        for idx, line in enumerate(raw_lines):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"TraceGuard integrity failure: malformed JSON at line {idx}") from exc

            if not isinstance(obj, dict) or "entry_hash" not in obj:
                raise ValueError(f"TraceGuard integrity failure: invalid schema at line {idx}")

            recorded_hash = obj["entry_hash"]
            recorded_hmac = obj.get("entry_hmac")
            unsigned = {k: v for k, v in obj.items() if k not in ("entry_hash", "entry_hmac")}
            if unsigned.get("seq") != idx or unsigned.get("prev_hash") != expected_prev:
                raise ValueError(f"TraceGuard integrity failure: broken sequence/prev_hash at line {idx}")

            actual_hash = self._compute_entry_hash(unsigned)
            if not isinstance(recorded_hash, str) or not hmac.compare_digest(actual_hash, recorded_hash):
                raise ValueError(f"TraceGuard integrity failure: hash mismatch at line {idx}")
            authenticated = dict(unsigned, entry_hash=recorded_hash)
            expected_hmac = hmac.new(
                self._secret,
                json.dumps(authenticated, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not isinstance(recorded_hmac, str) or not hmac.compare_digest(expected_hmac, recorded_hmac):
                raise ValueError(f"TraceGuard integrity failure: HMAC authentication failure at line {idx}")

            loaded.append(
                TraceGuardRecord(
                    seq=int(unsigned["seq"]),
                    timestamp=float(unsigned["timestamp"]),
                    action_id=str(unsigned["action_id"]),
                    permit_digest=str(unsigned["permit_digest"]),
                    verdict=str(unsigned["verdict"]),
                    alpha=float(unsigned["alpha"]),
                    headroom_pressure=float(unsigned["headroom_pressure"]),
                    sequence_drift=float(unsigned["sequence_drift"]),
                    action_direction=str(unsigned["action_direction"]),
                    proposed_delta=float(unsigned["proposed_delta"]),
                    permitted_delta=float(unsigned["permitted_delta"]),
                    reason=str(unsigned["reason"]),
                    root_principal=str(unsigned.get("root_principal", "UNBOUND")),
                    requester_id=str(unsigned.get("requester_id", "UNBOUND")),
                    delegation_depth=int(unsigned.get("delegation_depth", 0)),
                    chain_digest=str(unsigned.get("chain_digest", GENESIS_HASH)),
                    prev_hash=str(unsigned["prev_hash"]),
                    entry_hash=str(recorded_hash),
                    approval_state=str(unsigned.get("approval_state", "RECORDED")),
                    approval_key_id=str(unsigned.get("approval_key_id", "")),
                    approval_nonce=str(unsigned.get("approval_nonce", "")),
                    transaction_digest=str(unsigned.get("transaction_digest", "")),
                    target_id=str(unsigned.get("target_id", "")),
                    scope=str(unsigned.get("scope", "")),
                    requester_proof_digest=str(unsigned.get("requester_proof_digest", "")),
                )
            )
            expected_prev = actual_hash

        self._records = loaded

    @property
    def records(self) -> list[TraceGuardRecord]:
        return list(self._records)

    @property
    def head_hash(self) -> str:
        return self._records[-1].entry_hash if self._records else GENESIS_HASH

    def append(
        self,
        action_id: str,
        permit_digest: str,
        proposed_delta: float,
        envelope: AutonomyEnvelope,
        timestamp: float | None = None,
        authority: Any = None,
        approval_state: str = "RECORDED",
        approval_context: dict[str, str] | None = None,
    ) -> TraceGuardRecord:
        """Append a cryptographically chained autonomy and delegation attribution record."""
        if approval_state not in {"RECORDED", "PENDING", "COMMITTED", "DENIED", "REPLAY_REJECTED", "REJECTED", "ABORTED", "RECONCILIATION_REQUIRED"}:
            raise ValueError("Invalid TraceGuard approval_state")
        context = approval_context or {}
        if not isinstance(context, dict) or any(
            key not in {"key_id", "nonce", "transaction_digest", "target_id", "scope", "requester_proof_digest"}
            or not isinstance(value, str)
            for key, value in context.items()
        ):
            raise ValueError("Invalid TraceGuard approval_context")
        approval_key_id = context.get("key_id", "")
        approval_nonce = context.get("nonce", "")
        transaction_digest = context.get("transaction_digest", "")
        target_id = context.get("target_id", "")
        scope = context.get("scope", "")
        requester_proof_digest = context.get("requester_proof_digest", "")
        seq = len(self._records)
        ts = float(timestamp) if timestamp is not None else time.time()
        prev_hash = self.head_hash
        root_principal = str(authority.root_principal) if authority is not None else "UNBOUND"
        requester_id = str(authority.requester_id) if authority is not None else "UNBOUND"
        delegation_depth = int(authority.delegation_depth) if authority is not None else 0
        chain_digest = str(authority.chain_digest) if authority is not None else GENESIS_HASH

        unsigned: dict[str, object] = {
            "seq": seq,
            "timestamp": ts,
            "action_id": action_id,
            "permit_digest": permit_digest,
            "verdict": envelope.verdict.value,
            "alpha": envelope.alpha,
            "headroom_pressure": envelope.headroom_pressure,
            "sequence_drift": envelope.sequence_drift,
            "action_direction": envelope.action_direction,
            "proposed_delta": float(proposed_delta),
            "permitted_delta": float(envelope.permitted_delta),
            "reason": envelope.reason,
            "root_principal": root_principal,
            "requester_id": requester_id,
            "delegation_depth": delegation_depth,
            "chain_digest": chain_digest,
            "approval_state": approval_state,
            "approval_key_id": approval_key_id,
            "approval_nonce": approval_nonce,
            "transaction_digest": transaction_digest,
            "target_id": target_id,
            "scope": scope,
            "requester_proof_digest": requester_proof_digest,
            "prev_hash": prev_hash,
        }
        entry_hash = self._compute_entry_hash(unsigned)
        authenticated = dict(unsigned, entry_hash=entry_hash)
        entry_hmac = hmac.new(
            self._secret,
            json.dumps(authenticated, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        full_entry = dict(authenticated, entry_hmac=entry_hmac)

        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(full_entry, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

        rec = TraceGuardRecord(
            seq=seq,
            timestamp=ts,
            action_id=action_id,
            permit_digest=permit_digest,
            verdict=envelope.verdict.value,
            alpha=envelope.alpha,
            headroom_pressure=envelope.headroom_pressure,
            sequence_drift=envelope.sequence_drift,
            action_direction=envelope.action_direction,
            proposed_delta=float(proposed_delta),
            permitted_delta=float(envelope.permitted_delta),
            reason=envelope.reason,
            root_principal=root_principal,
            requester_id=requester_id,
            delegation_depth=delegation_depth,
            chain_digest=chain_digest,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            approval_state=approval_state,
            approval_key_id=approval_key_id,
            approval_nonce=approval_nonce,
            transaction_digest=transaction_digest,
            target_id=target_id,
            scope=scope,
            requester_proof_digest=requester_proof_digest,
        )
        self._records.append(rec)
        return rec

    def append_transition(self, record: TraceGuardRecord, approval_state: str) -> TraceGuardRecord:
        """Append a lifecycle transition copied from an authenticated pending record."""
        envelope = AutonomyEnvelope(
            verdict=GovernanceVerdict(record.verdict),
            alpha=record.alpha,
            headroom_pressure=record.headroom_pressure,
            sequence_drift=record.sequence_drift,
            action_direction=record.action_direction,
            permitted_delta=record.permitted_delta,
            reason=record.reason,
        )
        authority = SimpleNamespace(
            root_principal=record.root_principal,
            requester_id=record.requester_id,
            delegation_depth=record.delegation_depth,
            chain_digest=record.chain_digest,
        )
        return self.append(
            action_id=record.action_id,
            permit_digest=record.permit_digest,
            proposed_delta=record.proposed_delta,
            envelope=envelope,
            authority=authority,
            approval_state=approval_state,
            approval_context={
                "key_id": record.approval_key_id,
                "nonce": record.approval_nonce,
                "transaction_digest": record.transaction_digest,
                "target_id": record.target_id,
                "scope": record.scope,
                "requester_proof_digest": record.requester_proof_digest,
            },
        )
