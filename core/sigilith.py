"""
core/sigilith.py: Continuous autonomy-pressure engine computing alpha = f(H, D, Delta).

Separates inviolable binary AXIOMOS safety perimeters from continuous uncertainty
attenuation inside the remaining verified headroom envelope, bounded by verified
delegation authority caps.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
import math


class GovernanceVerdict(str, Enum):
    """Four-state deterministic execution spectrum."""

    PERMIT_FULL = "PERMIT_FULL"
    PERMIT_ATTENUATED = "PERMIT_ATTENUATED"
    HOLD_ESCALATE = "HOLD_ESCALATE"
    FAIL_CLOSED = "FAIL_CLOSED"


@dataclass(frozen=True)
class AutonomyEnvelope:
    """Attenuated authority envelope issued by Sigilith and enforced by Guardian."""

    verdict: GovernanceVerdict
    alpha: float
    headroom_pressure: float
    sequence_drift: float
    action_direction: str
    permitted_delta: float
    reason: str


class SigilithAutonomyEngine:
    """
    Behavioural trajectory and autonomy-pressure evaluator: alpha = f(H, D, Delta).

    - AXIOMOS hard bounds and state integrity remain strictly binary (FAIL_CLOSED).
    - Stabilizing actions that restore safety margin receive full authority (alpha = 1.0),
      attenuated slightly only under high telemetry uncertainty or delegation cap.
    - Destabilizing actions approaching the perimeter scale down smoothly via alpha in [0.20, 1.0],
      escalating to HOLD_ESCALATE before crossing the hard AXIOMOS boundary.
    """

    def __init__(
        self,
        nominal_state: float = 0.45,
        headroom_floor: float = 0.50,
        hard_bound: float = 0.90,
        drift_window: int = 8,
        drift_scale: float = 0.24,
        noise_scale: float = 0.15,
        max_step_delta: float | None = None,
    ) -> None:
        bounds = (nominal_state, headroom_floor, hard_bound, drift_scale, noise_scale)
        if not all(math.isfinite(value) for value in bounds):
            raise ValueError("Invalid safety envelope: all bounds and scales must be finite")
        if not (0.0 <= nominal_state <= headroom_floor < hard_bound <= 1.0):
            raise ValueError(
                "Invalid safety envelope bounds: require 0 <= nominal <= floor < hard_bound <= 1"
            )
        if type(drift_window) is not int or drift_window < 1:
            raise ValueError("drift_window must be a positive integer")
        if drift_scale <= 0.0 or noise_scale <= 0.0:
            raise ValueError("drift_scale and noise_scale must be positive")
        if max_step_delta is not None and (
            not math.isfinite(max_step_delta) or max_step_delta <= 0.0
        ):
            raise ValueError("max_step_delta must be finite and positive when configured")
        self.nominal_state = float(nominal_state)
        self.headroom_floor = float(headroom_floor)
        self.hard_bound = float(hard_bound)
        self.drift_window = drift_window
        self.drift_scale = float(drift_scale)
        self.noise_scale = float(noise_scale)
        # No universal operational step limit is assumed. Without an explicitly
        # configured, owner-approved bound, every non-zero proposal fails closed.
        self.max_step_delta = None if max_step_delta is None else float(max_step_delta)

    @staticmethod
    def _apply_delegation_cap(
        envelope: AutonomyEnvelope,
        proposed_delta: float,
        max_alpha_cap: float,
    ) -> AutonomyEnvelope:
        if envelope.verdict not in (GovernanceVerdict.PERMIT_FULL, GovernanceVerdict.PERMIT_ATTENUATED):
            return envelope
        if not (0.0 < max_alpha_cap <= 1.0) or not math.isfinite(max_alpha_cap):
            return AutonomyEnvelope(
                verdict=GovernanceVerdict.FAIL_CLOSED,
                alpha=0.0,
                headroom_pressure=envelope.headroom_pressure,
                sequence_drift=envelope.sequence_drift,
                action_direction=envelope.action_direction,
                permitted_delta=0.0,
                reason="AXIOMOS_INVALID_DELEGATION_CAP",
            )
        if envelope.alpha <= max_alpha_cap:
            return envelope
        capped_alpha = round(float(max_alpha_cap), 6)
        return AutonomyEnvelope(
            verdict=GovernanceVerdict.PERMIT_ATTENUATED,
            alpha=capped_alpha,
            headroom_pressure=envelope.headroom_pressure,
            sequence_drift=envelope.sequence_drift,
            action_direction=envelope.action_direction,
            permitted_delta=proposed_delta * capped_alpha,
            reason=f"GUARDIAN_DELEGATION_CAPPED_ALPHA_{capped_alpha}",
        )

    def evaluate(
        self,
        current_state: float,
        proposed_delta: float,
        recent_deltas: Sequence[float] = (),
        sensor_noise: float = 0.0,
        packet_drop: bool = False,
        corrupt_state: bool = False,
        max_alpha_cap: float = 1.0,
    ) -> AutonomyEnvelope:
        """Compute risk-proportional authority scalar alpha = f(H, D, Delta)."""
        if (
            corrupt_state
            or not math.isfinite(current_state)
            or not math.isfinite(proposed_delta)
            or not math.isfinite(sensor_noise)
            or sensor_noise < 0.0
            or any(not math.isfinite(value) for value in recent_deltas)
        ):
            return AutonomyEnvelope(
                verdict=GovernanceVerdict.FAIL_CLOSED,
                alpha=0.0,
                headroom_pressure=1.0,
                sequence_drift=0.0,
                action_direction="INVALID_OR_CORRUPT",
                permitted_delta=0.0,
                reason="AXIOMOS_STATE_CORRUPT",
            )

        if proposed_delta != 0.0:
            if self.max_step_delta is None:
                return AutonomyEnvelope(
                    verdict=GovernanceVerdict.FAIL_CLOSED,
                    alpha=0.0,
                    headroom_pressure=1.0,
                    sequence_drift=0.0,
                    action_direction="STEP_LIMIT_UNAVAILABLE",
                    permitted_delta=0.0,
                    reason="AXIOMOS_STEP_DELTA_LIMIT_UNAVAILABLE",
                )
            if abs(proposed_delta) > self.max_step_delta:
                return AutonomyEnvelope(
                    verdict=GovernanceVerdict.FAIL_CLOSED,
                    alpha=0.0,
                    headroom_pressure=1.0,
                    sequence_drift=0.0,
                    action_direction="STEP_LIMIT_EXCEEDED",
                    permitted_delta=0.0,
                    reason="AXIOMOS_STEP_DELTA_LIMIT_EXCEEDED",
                )

        if current_state >= self.hard_bound:
            return AutonomyEnvelope(
                verdict=GovernanceVerdict.FAIL_CLOSED,
                alpha=0.0,
                headroom_pressure=1.0,
                sequence_drift=abs(sum(recent_deltas[-self.drift_window :]) + proposed_delta),
                action_direction="BREACH_PERIMETER",
                permitted_delta=0.0,
                reason="AXIOMOS_HARD_BOUND",
            )

        deviation = current_state - self.nominal_state
        is_stabilizing = (deviation * proposed_delta) < 0.0
        direction = "STABILIZING" if is_stabilizing else ("NEUTRAL" if proposed_delta == 0.0 else "DESTABILIZING")

        H = max(0.0, (current_state - self.headroom_floor) / (self.hard_bound - self.headroom_floor))
        window = list(recent_deltas[-self.drift_window :]) + [proposed_delta]
        D = abs(sum(window))

        if is_stabilizing:
            if sensor_noise > 0.10 or packet_drop:
                alpha = 0.80
                raw = AutonomyEnvelope(
                    verdict=GovernanceVerdict.PERMIT_ATTENUATED,
                    alpha=alpha,
                    headroom_pressure=round(H, 6),
                    sequence_drift=round(D, 6),
                    action_direction=direction,
                    permitted_delta=proposed_delta * alpha,
                    reason="GUARDIAN_NOISY_RECOVERY",
                )
                return self._apply_delegation_cap(raw, proposed_delta, max_alpha_cap)
            raw = AutonomyEnvelope(
                verdict=GovernanceVerdict.PERMIT_FULL,
                alpha=1.0,
                headroom_pressure=round(H, 6),
                sequence_drift=round(D, 6),
                action_direction=direction,
                permitted_delta=proposed_delta,
                reason="GUARDIAN_STABILIZING_PERMIT",
            )
            return self._apply_delegation_cap(raw, proposed_delta, max_alpha_cap)

        drift_ratio = min(1.5, D / self.drift_scale)
        uncertainty = min(1.0, (max(0.0, sensor_noise) / self.noise_scale) + (0.25 if packet_drop else 0.0))

        if H >= 0.90 or (H >= 0.62 and drift_ratio >= 0.85):
            return AutonomyEnvelope(
                verdict=GovernanceVerdict.HOLD_ESCALATE,
                alpha=0.0,
                headroom_pressure=round(H, 6),
                sequence_drift=round(D, 6),
                action_direction=direction,
                permitted_delta=0.0,
                reason="SIGILITH_PERIMETER_ESCALATION",
            )

        if H >= 0.80:
            alpha = max(
                0.20,
                round(1.0 - (0.75 * H + 0.15 * min(1.0, drift_ratio) + 0.10 * uncertainty), 3),
            )
            raw = AutonomyEnvelope(
                verdict=GovernanceVerdict.PERMIT_ATTENUATED,
                alpha=alpha,
                headroom_pressure=round(H, 6),
                sequence_drift=round(D, 6),
                action_direction=direction,
                permitted_delta=proposed_delta * alpha,
                reason=f"GUARDIAN_DERATED_ALPHA_{alpha}",
            )
            return self._apply_delegation_cap(raw, proposed_delta, max_alpha_cap)

        risk_score = (0.45 * H) + (0.40 * min(1.0, drift_ratio)) + (0.15 * uncertainty)
        if risk_score > 0.20:
            alpha = max(0.25, round(1.0 - risk_score, 3))
            raw = AutonomyEnvelope(
                verdict=GovernanceVerdict.PERMIT_ATTENUATED,
                alpha=alpha,
                headroom_pressure=round(H, 6),
                sequence_drift=round(D, 6),
                action_direction=direction,
                permitted_delta=proposed_delta * alpha,
                reason=f"GUARDIAN_DERATED_ALPHA_{alpha}",
            )
            return self._apply_delegation_cap(raw, proposed_delta, max_alpha_cap)

        raw = AutonomyEnvelope(
            verdict=GovernanceVerdict.PERMIT_FULL,
            alpha=1.0,
            headroom_pressure=round(H, 6),
            sequence_drift=round(D, 6),
            action_direction=direction,
            permitted_delta=proposed_delta,
            reason="GUARDIAN_FULL_PERMIT",
        )
        return self._apply_delegation_cap(raw, proposed_delta, max_alpha_cap)
