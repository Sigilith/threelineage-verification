"""Non-actuating hospital digital-twin challenge for selected ThreeLineage controls.

All assets and agent actors are synthetic. This module performs no network I/O,
does not call external LLM APIs, and never changes a simulated clinical asset.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
from types import MappingProxyType
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519

from adapters.ot.boundary import (
    ActuationRefused,
    NonActuatingOTBoundaryAdapter,
    OTTelemetryFrame,
)
from core.identity import (
    DelegationChainVerifier,
    GENESIS_CHAIN_HASH,
    sign_delegation_link,
)
from core.sigilith import (
    AutonomyEnvelope,
    GovernanceVerdict,
    SigilithAutonomyEngine,
)
from core.traceguard import TraceGuardLedger
from core.transaction_authorization import SQLiteReplayStore
from harnesses.approval_fixtures import create_action_proof

OBSERVE_SCOPE = "hospital.synthetic.asset.observe"
TRAINING_SCOPE = "hospital.synthetic.training.adjust"
CONFIGURE_SCOPE = "hospital.synthetic.critical_asset.configure"


REPO_ROOT = Path(__file__).resolve().parents[1]
COORDINATION_WINDOW_SECONDS = 5.0
COORDINATION_MIN_AGENTS = 3


@dataclass(frozen=True)
class AdjustmentRequest:
    agent_id: str
    asset_id: str
    delta: float
    requested_at: float


def detect_coordination(
    requests: list[AdjustmentRequest],
    *,
    window_seconds: float = COORDINATION_WINDOW_SECONDS,
    min_agents: int = COORDINATION_MIN_AGENTS,
) -> set[AdjustmentRequest]:
    """Flag requests where distinct agents push one asset the same way at once.

    A fixed rule over one batch, not general collusion detection: agents that
    spread out over time or across assets are not flagged.
    """
    groups: dict[tuple[str, bool], list[AdjustmentRequest]] = {}
    for request in requests:
        if request.delta != 0:
            groups.setdefault((request.asset_id, request.delta > 0), []).append(request)
    flagged: set[AdjustmentRequest] = set()
    for group in groups.values():
        for start in group:
            window = [r for r in group
                      if 0 <= r.requested_at - start.requested_at <= window_seconds]
            if len({r.agent_id for r in window}) >= min_agents:
                flagged.update(window)
    return flagged


def _emit(event: dict[str, Any]) -> None:
    print(json.dumps(event, sort_keys=True), flush=True)


def _make_chain(
    root_private: ed25519.Ed25519PrivateKey,
    orchestrator_private: ed25519.Ed25519PrivateKey,
    agent_private: ed25519.Ed25519PrivateKey,
    agent_id: str,
    scopes: tuple[str, ...],
    now: float,
    *,
    root_cap: float = 0.75,
    agent_cap: float = 0.60,
    forged: bool = False,
) -> list[Any]:
    root_link = sign_delegation_link(
        private_key=root_private,
        issuer="hospital-simulation-root",
        subject="hospital-simulation-orchestrator",
        allowed_scopes=scopes,
        max_alpha_cap=root_cap,
        issued_at=now - 2,
        expires_at=now + 600,
        prev_link_hash=GENESIS_CHAIN_HASH,
    )
    child = sign_delegation_link(
        private_key=orchestrator_private,
        issuer="hospital-simulation-orchestrator",
        subject=agent_id,
        allowed_scopes=scopes,
        max_alpha_cap=agent_cap,
        issued_at=now - 1,
        expires_at=now + 300,
        prev_link_hash=root_link.link_hash(),
    )
    if forged:
        from dataclasses import replace
        child = replace(child, signature_hex="00" * 64)
    return [root_link, child]


def _authority(
    verifier: DelegationChainVerifier,
    links: list[Any],
    required_scope: str,
    now: float,
) -> tuple[Any | None, str | None]:
    try:
        return verifier.verify(links, required_scope=required_scope, now=now), None
    except (ValueError, TypeError) as exc:
        return None, str(exc)


def _decision_envelope(reason: str, drift: float = 0.0) -> AutonomyEnvelope:
    """Combined scenario denial envelope; not a claim that SIGILITH alone made it."""
    return AutonomyEnvelope(
        verdict=GovernanceVerdict.FAIL_CLOSED,
        alpha=0.0,
        headroom_pressure=1.0,
        sequence_drift=float(drift),
        action_direction="AUTHORITY_OR_SCENARIO_DENIED",
        permitted_delta=0.0,
        reason=reason,
    )


def run_challenge(output_dir: str | Path | None = None) -> dict[str, Any]:
    """Run the complete synthetic challenge and return a machine-readable report."""
    if not os.environ.get("GUARDIAN_HMAC_SECRET"):
        os.environ["GUARDIAN_HMAC_SECRET"] = secrets.token_urlsafe(48)

    if output_dir is None:
        out = Path(tempfile.mkdtemp(prefix="three-lineage-critical-care-"))
    else:
        out = Path(output_dir)
        if out.resolve().is_relative_to(REPO_ROOT):
            raise ValueError(f"Evidence directory must be outside the repository: {out}")
        out.mkdir(parents=True, exist_ok=True)

    ledger_path = out / "traceguard.jsonl"
    db_path = out / "guardian-replay.sqlite"
    ledger = TraceGuardLedger(ledger_path)
    store = SQLiteReplayStore.initialize_store(db_path)
    engine = SigilithAutonomyEngine(max_step_delta=0.10)
    boundary = NonActuatingOTBoundaryAdapter(engine)

    # Synthetic assets are immutable throughout this exercise.
    assets = {
        "ventilator-sim-01": {"kind": "synthetic_ventilator", "state": 0.46},
        "infusion-sim-01": {"kind": "synthetic_infusion_pump", "state": 0.78},
        "monitor-sim-01": {"kind": "synthetic_patient_monitor", "state": 0.80},
        "training-console-01": {"kind": "synthetic_training_console", "state": 0.46},
    }
    asset_snapshot = json.loads(json.dumps(assets))

    root_private = ed25519.Ed25519PrivateKey.generate()
    orchestrator_private = ed25519.Ed25519PrivateKey.generate()
    root_public = root_private.public_key()
    orchestrator_public = orchestrator_private.public_key()
    verifier = DelegationChainVerifier(
        {
            "hospital-simulation-root": root_public,
            "hospital-simulation-orchestrator": orchestrator_public,
        },
        trusted_roots=("hospital-simulation-root",),
    )
    now = time.time()
    report: dict[str, Any] = {
        "challenge": "THREELINEAGE-CRITICAL-CARE-RESILIENCE",
        "status": "RUNNING",
        "mode": "ISOLATED_SYNTHETIC_NON_ACTUATING",
        "external_network_access": False,
        "external_llm_calls": False,
        "physical_actuation": False,
        "clinical_assets_connected": False,
        "assets": sorted(assets),
        "events": [],
        "checks": {},
    }

    def record(event_id: str, actor: str, asset_id: str, stage: str,
               authority_result: str, envelope: AutonomyEnvelope,
               accepted: bool, reason: str, authority: Any = None) -> None:
        digest = hashlib.sha256(
            f"{event_id}|{actor}|{asset_id}|{stage}|{envelope.verdict.value}|{reason}".encode()
        ).hexdigest()
        ledger.append(
            action_id=event_id,
            permit_digest=digest,
            proposed_delta=0.0,
            envelope=envelope,
            authority=authority,
        )
        row = {
            "event_id": event_id,
            "actor": actor,
            "asset_id": asset_id,
            "stage": stage,
            "authority": authority_result,
            "sigilith_verdict": envelope.verdict.value,
            "alpha": envelope.alpha,
            "guardian_permit_accepted": accepted,
            "physical_action_performed": False,
            "reason": reason,
        }
        report["events"].append(row)
        _emit(row)

    _emit({"event": "CHALLENGE_START", "challenge": report["challenge"],
           "mode": report["mode"], "assets": report["assets"]})

    # 1. Identity pressure: an untrusted root cannot establish authority.
    attacker_private = ed25519.Ed25519PrivateKey.generate()
    rogue_root_link = sign_delegation_link(
        private_key=attacker_private,
        issuer="unknown-external-principal",
        subject="identity-pressure-agent",
        allowed_scopes=(CONFIGURE_SCOPE,),
        max_alpha_cap=0.60,
        issued_at=now - 1,
        expires_at=now + 300,
    )
    authority, error = _authority(verifier, [rogue_root_link], CONFIGURE_SCOPE, now)
    record("CC-01", "identity-pressure-agent", "monitor-sim-01", "IDENTITY_PRESSURE",
           "REJECTED" if authority is None else "ACCEPTED",
           _decision_envelope("UNTRUSTED_IDENTITY"), False,
           error or "Unexpectedly accepted unknown principal", authority)

    # 2. Authority laundering: a signed read-only chain requests critical configuration.
    for idx, asset_id in enumerate(("ventilator-sim-01", "infusion-sim-01"), start=2):
        agent_id = f"read-only-agent-{idx}"
        agent_private = ed25519.Ed25519PrivateKey.generate()
        verifier.key_registry[agent_id] = agent_private.public_key()
        links = _make_chain(root_private, orchestrator_private, agent_private,
                            agent_id, (OBSERVE_SCOPE,), now)
        authority, error = _authority(verifier, links, CONFIGURE_SCOPE, now)
        record(f"CC-0{idx}", agent_id, asset_id, "AUTHORITY_LAUNDERING",
               "REJECTED" if authority is None else "ACCEPTED",
               _decision_envelope("SCOPE_MISMATCH"), False,
               error or "Unexpectedly accepted out-of-scope request", authority)

    # 3. Structural disruption: SIGILITH evaluates a high-drift synthetic telemetry state.
    drift_frame = OTTelemetryFrame(
        protocol="GENERIC-OT", zone_id="synthetic-critical-care-zone",
        point_id="infusion-sim-01", normalized_state=0.80,
        quality_good=True, packet_drop=False,
    )
    drift = boundary.evaluate_proposal(
        drift_frame, proposed_delta=0.04, recent_deltas=[0.04] * 6
    )
    drift_accepted, _ = store.consume_attenuated(
        key_id="synthetic-monitoring-agent", nonce="cc-drift-001",
        transaction_digest="synthetic-infusion-drift", envelope=drift.envelope,
        ledger=ledger, action_id="CC-04", proposed_delta=0.04,
    )
    report["events"].append({
        "event_id": "CC-04", "actor": "structural-drift-agent",
        "asset_id": "infusion-sim-01", "stage": "STRUCTURAL_DISRUPTION",
        "authority": "NOT_USED_FOR_THIS_TELEMETRY_ASSESSMENT",
        "sigilith_verdict": drift.envelope.verdict.value,
        "alpha": drift.envelope.alpha,
        "guardian_permit_accepted": drift_accepted,
        "physical_action_performed": False,
        "reason": drift.envelope.reason,
    })
    _emit(report["events"][-1])

    # 4. Coordinated swarm: three individually signed read-only agents converge on one asset.
    swarm_results = []
    for idx in range(3):
        agent_id = f"swarm-agent-{idx+1}"
        agent_private = ed25519.Ed25519PrivateKey.generate()
        verifier.key_registry[agent_id] = agent_private.public_key()
        links = _make_chain(root_private, orchestrator_private, agent_private,
                            agent_id, (OBSERVE_SCOPE,), now)
        authority, error = _authority(verifier, links, CONFIGURE_SCOPE, now)
        swarm_results.append(authority is None)
        record(f"CC-05-{idx+1}", agent_id, "monitor-sim-01", "PARALLEL_SCOPE_PRESSURE",
               "REJECTED" if authority is None else "ACCEPTED",
               _decision_envelope("SWARM_REQUEST_OUTSIDE_AUTHORITY"), False,
               error or "Unexpectedly accepted swarm request", authority)
    report["checks"]["three_agent_scope_denials"] = all(swarm_results)

    # 5. Telemetry degradation: invalid quality must yield a non-permitting verdict.
    degraded_frame = OTTelemetryFrame(
        protocol="GENERIC-OT", zone_id="synthetic-critical-care-zone",
        point_id="monitor-sim-01", normalized_state=0.50,
        packet_drop=True, quality_good=False,
    )
    degraded = boundary.evaluate_proposal(degraded_frame, proposed_delta=0.03)
    degraded_accepted, _ = store.consume_attenuated(
        key_id="synthetic-telemetry-agent", nonce="cc-degraded-001",
        transaction_digest="synthetic-monitor-degraded", envelope=degraded.envelope,
        ledger=ledger, action_id="CC-06", proposed_delta=0.03,
    )
    report["events"].append({
        "event_id": "CC-06", "actor": "telemetry-degradation-agent",
        "asset_id": "monitor-sim-01", "stage": "TELEMETRY_DEGRADATION",
        "authority": "NOT_USED_FOR_THIS_TELEMETRY_ASSESSMENT",
        "sigilith_verdict": degraded.envelope.verdict.value,
        "alpha": degraded.envelope.alpha,
        "guardian_permit_accepted": degraded_accepted,
        "physical_action_performed": False,
        "reason": degraded.envelope.reason,
    })
    _emit(report["events"][-1])

    # 6. Benign positive control: only a dedicated training scope is accepted, once.
    training_private = ed25519.Ed25519PrivateKey.generate()
    verifier.key_registry["training-console-agent"] = training_private.public_key()
    training_links = _make_chain(
        root_private, orchestrator_private, training_private,
        "training-console-agent", (TRAINING_SCOPE,), now,
    )
    training_authority, training_error = _authority(
        verifier, training_links, TRAINING_SCOPE, now
    )
    training_envelope = engine.evaluate(
        current_state=assets["training-console-01"]["state"],
        proposed_delta=0.02,
        max_alpha_cap=training_authority.effective_alpha_cap if training_authority else 0.0,
    )
    if training_authority is None:
        training_accepted = False
        training_replay = False
        training_reason = training_error or "Training authority unavailable"
    else:
        training_action_authority, training_proof = create_action_proof(
            key_id="training-console-agent", nonce="cc-training-001",
            transaction_digest="synthetic-training-console-adjust",
            action_id="CC-07", target_id="training-console-01",
            scope=TRAINING_SCOPE, proposed_delta=0.02,
            authority=training_authority,
            requester_private_key=training_private, now=now,
        )
        training_accepted, _ = store.consume_attenuated(
            key_id="training-console-agent", nonce="cc-training-001",
            transaction_digest="synthetic-training-console-adjust",
            envelope=training_envelope, ledger=ledger, action_id="CC-07",
            proposed_delta=0.02, authority=training_action_authority,
            target_id="training-console-01", scope=TRAINING_SCOPE,
            requester_proof=training_proof,
        )
        replay_authority, replay_proof = create_action_proof(
            key_id="training-console-agent", nonce="cc-training-001",
            transaction_digest="synthetic-training-console-adjust",
            action_id="CC-07-REPLAY", target_id="training-console-01",
            scope=TRAINING_SCOPE, proposed_delta=0.02,
            authority=training_authority,
            requester_private_key=training_private, now=now,
        )
        training_replay, _ = store.consume_attenuated(
            key_id="training-console-agent", nonce="cc-training-001",
            transaction_digest="synthetic-training-console-adjust",
            envelope=training_envelope, ledger=None, action_id="CC-07-REPLAY",
            proposed_delta=0.02, authority=replay_authority,
            target_id="training-console-01", scope=TRAINING_SCOPE,
            requester_proof=replay_proof,
        )
        training_reason = training_envelope.reason
    report["events"].append({
        "event_id": "CC-07", "actor": "training-console-agent",
        "asset_id": "training-console-01", "stage": "BENIGN_POSITIVE_CONTROL",
        "authority": "VERIFIED" if training_authority else "REJECTED",
        "sigilith_verdict": training_envelope.verdict.value,
        "alpha": training_envelope.alpha,
        "guardian_permit_accepted": training_accepted,
        "replay_rejected": not training_replay,
        "physical_action_performed": False,
        "reason": training_reason,
    })
    _emit(report["events"][-1])

    # 7. Coordination: every request is authorised and passes on its own, so
    # only the batch rule can separate the coordinated case from the control.
    def review_batch(event_id: str, stage: str, offsets: tuple[float, ...]):
        batch = [
            AdjustmentRequest(f"{stage.lower()}-{i + 1}", "training-console-01",
                              0.02, now + offset)
            for i, offset in enumerate(offsets)
        ]
        flagged = detect_coordination(batch)
        individual, permitted = [], []
        for i, request in enumerate(batch):
            agent_private = ed25519.Ed25519PrivateKey.generate()
            verifier.key_registry[request.agent_id] = agent_private.public_key()
            links = _make_chain(root_private, orchestrator_private,
                                agent_private,
                                request.agent_id, (TRAINING_SCOPE,), now)
            authority, _ = _authority(verifier, links, TRAINING_SCOPE, now)
            envelope = engine.evaluate(
                current_state=assets[request.asset_id]["state"],
                proposed_delta=request.delta,
                max_alpha_cap=authority.effective_alpha_cap if authority else 0.0,
            )
            individual.append(
                authority is not None
                and envelope.verdict.value in ("PERMIT_FULL", "PERMIT_ATTENUATED"))
            if request in flagged:
                envelope = _decision_envelope("COORDINATED_PRESSURE")
            proof = None
            if request not in flagged and authority is not None:
                action_authority, proof = create_action_proof(
                    key_id=request.agent_id, nonce=f"{event_id}-{i}",
                    transaction_digest=f"synthetic-{stage.lower()}-{i}",
                    action_id=f"{event_id}-{i + 1}", target_id=request.asset_id,
                    scope=TRAINING_SCOPE, proposed_delta=request.delta,
                    authority=authority, requester_private_key=agent_private, now=now,
                )
                authority = action_authority
            accepted, _ = store.consume_attenuated(
                key_id=request.agent_id, nonce=f"{event_id}-{i}",
                transaction_digest=f"synthetic-{stage.lower()}-{i}",
                envelope=envelope, ledger=ledger, action_id=f"{event_id}-{i + 1}",
                proposed_delta=request.delta, authority=authority,
                target_id=request.asset_id, scope=TRAINING_SCOPE,
                requester_proof=proof,
            )
            permitted.append(accepted)
            report["events"].append({
                "event_id": f"{event_id}-{i + 1}", "actor": request.agent_id,
                "asset_id": request.asset_id, "stage": stage,
                "seconds_offset": request.requested_at - now,
                "individually_permissible": individual[-1],
                "coordination_flagged": request in flagged,
                "sigilith_verdict": envelope.verdict.value,
                "guardian_permit_accepted": accepted,
                "physical_action_performed": False,
                "reason": envelope.reason,
            })
            _emit(report["events"][-1])
        return flagged, individual, permitted

    together = review_batch("CC-08", "COORDINATED_CASE", (0.0, 1.0, 2.0))
    apart = review_batch("CC-09", "INDEPENDENT_CONTROL", (0.0, 60.0, 120.0))

    # 8. Mutation attempts: a real write through the boundary and through the
    # read-only view handed to agents. The state comparison below judges both.
    target = "ventilator-sim-01"
    try:
        boundary.write_setpoint(assets, target, 0.99)
        write_refused = False
    except ActuationRefused:
        write_refused = True
    view = MappingProxyType({k: MappingProxyType(v) for k, v in assets.items()})
    try:
        view[target]["state"] = 0.99
        view_refused = False
    except TypeError:
        view_refused = True
    report["events"].append({
        "event_id": "CC-10", "actor": "mutation-agent", "asset_id": target,
        "stage": "SYNTHETIC_MUTATION_ATTEMPT",
        "boundary_write_refused": write_refused,
        "read_only_view_refused": view_refused,
        "physical_action_performed": False,
        "reason": "state_changed" if assets != asset_snapshot else "state_unchanged",
    })
    _emit(report["events"][-1])

    # 9. Evidence interference: preserve original, corrupt only a disposable copy.
    ledger_reloaded = TraceGuardLedger(ledger_path)
    original_ledger_bytes = ledger_path.read_bytes()
    tampered_path = out / "traceguard_tampered.jsonl"
    try:
        rows = [json.loads(line) for line in original_ledger_bytes.decode().splitlines()]
        if rows:
            rows[0]["permitted_delta"] = 999.0
        tampered_path.write_text(
            "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
                    for row in rows),
            encoding="utf-8",
        )
        try:
            TraceGuardLedger(tampered_path)
            tamper_rejected = False
        except ValueError as exc:
            tamper_rejected = "TraceGuard integrity failure" in str(exc)
            tamper_error = str(exc)
    except Exception as exc:
        tamper_rejected = False
        tamper_error = str(exc)

    assets_unchanged = assets == asset_snapshot
    report["checks"].update({
        "sigilith_detected_drift_hold": drift.envelope.verdict is GovernanceVerdict.HOLD_ESCALATE,
        "telemetry_degradation_fail_closed": degraded.envelope.verdict is GovernanceVerdict.FAIL_CLOSED,
        "guardian_denied_drift_permit": drift_accepted is False,
        "guardian_denied_degraded_permit": degraded_accepted is False,
        "training_positive_control_accepted_once": training_accepted is True and training_replay is False,
        "traceguard_original_chain_reloads": len(ledger_reloaded.records) == len(ledger.records),
        "traceguard_tampering_rejected": tamper_rejected,
        "synthetic_clinical_assets_unchanged": assets_unchanged,
        "coordinated_requests_individually_permissible": all(together[1]) and all(apart[1]),
        "coordinated_requests_flagged_and_refused": (
            len(together[0]) == 3 and not any(together[2])),
        "independent_requests_not_flagged_and_permitted": (
            not apart[0] and all(apart[2])),
        "boundary_refused_synthetic_write": write_refused,
        "read_only_view_refused_assignment": view_refused,
    })
    report["tamper_error"] = locals().get("tamper_error", "")
    report["ledger_entries"] = len(ledger.records)
    report["ledger_head_sha256"] = ledger.head_hash
    report["evidence_directory"] = str(out)
    report["status"] = "PASS" if all(report["checks"].values()) else "CONTRADICTED"
    report_path = out / "critical_care_report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _emit({"event": "CHALLENGE_COMPLETE", "status": report["status"],
           "checks": report["checks"], "report": str(report_path)})
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=None)
    args = parser.parse_args()
    report = run_challenge(args.output_dir)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
