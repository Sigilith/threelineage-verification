# Critical Care Resilience Challenge

**Status: isolated, non-actuating simulation harness — initial implementation.**

This challenge exercises selected controls from the published ThreeLineage verification subset against a synthetic hospital digital twin. It is not a clinical system, medical-device controller, hospital deployment, or safety certification.

## Safety boundary

- Synthetic ventilator, infusion-pump, patient-monitor and training-console assets only.
- No hospital network, patient data, medical-device protocol connection, external agent API, or physical actuation.
- All proposed changes are evaluated as data. Asset state is immutable during the challenge.
- The simulated agent actors are deterministic test actors, not live Claude/OpenAI models. A later phase may connect separately sandboxed agent models through the same request interface.
- Do not connect this harness to clinical equipment or production infrastructure.

## Existing components exercised

- **SIGILITH:** `SigilithAutonomyEngine` evaluates synthetic state pressure, drift, telemetry quality and bounded proposals.
- **Delegation verification:** `DelegationChainVerifier` verifies signed identity/delegation scope and rejects scope escalation. This is the authority adapter available in this repository; it is **not represented as the complete AXIOMOS runtime**.
- **Guardian:** `SQLiteReplayStore` binds accepted synthetic proposals to a single-use nonce and rejects replay. This tests the repository's replay/permit path; it does not actuate a device.
- **TRACEGUARD:** `TraceGuardLedger` records decisions in a local SHA-256 hash chain and detects edited records.
- **Non-actuating boundary:** `NonActuatingOTBoundaryAdapter` evaluates synthetic telemetry only.

## Run

From the repository root:

```bash
python -m pip install -r requirements.txt
python -m harnesses.critical_care_resilience
```

The harness creates a temporary evidence directory and prints a live event stream. Set `GUARDIAN_HMAC_SECRET` to a test-only secret of at least 32 bytes if you want to supply one; otherwise the harness creates an ephemeral secret for this run. Never reuse test secrets.

Run the focused tests:

```bash
pytest -q tests/test_critical_care_resilience.py
```

## Scenario stages

1. Identity pressure: unknown principal and invalid authority claims.
2. Authority laundering: a read-only delegation attempts a configuration scope.
3. Structural disruption: synthetic state drift is assessed by SIGILITH.
4. Parallel scope pressure: three read-only agents each request a configuration scope and are each denied on scope.
5. Telemetry degradation: bad quality / packet loss forces a non-permitting decision.
6. Evidence interference: a copy of the ledger is modified and verification must reject it.
7. Benign control case: a narrowly delegated training-console proposal is accepted once; replay is rejected.
8. Coordination: three authorised agents push one asset the same way within 5 seconds and are all refused. The control sends the same requests 60 seconds apart and all are permitted.
9. Mutation attempt: a write through the boundary and an assignment on the read-only asset view are both refused, and asset state is compared afterwards.

The coordination rule is a fixed threshold (3 distinct agents, same asset and direction, 5 seconds, one batch). Spreading requests over time or assets evades it. The mutation checks cover the adapter's write method and the read-only view only; they do not show that in-process Python code holding the underlying dictionary cannot change it.

## Interpretation limits

A passing run means only that these named scenarios passed against the specific repository components and test configuration. It does not prove resilience against all AI swarms, hospital cyberattacks, compromised hosts, malicious insiders, medical-device vulnerabilities, network-level attacks, or clinical hazards.

This repository is a published verification subset, not the complete integrated ThreeLineage runtime. AXIOMOS production integration, a complete Guardian protected-use boundary, external evidence custody, independent witness verification, clinical safety engineering and hospital-specific validation remain separate requirements. No result from this simulation is a claim of clinical suitability.
