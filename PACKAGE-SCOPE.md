# Package scope — ThreeLineage Verification (current main branch)

**Scope status: current main branch, updated 24 December 2026.** This document describes the current repository contents, including the published V1.1.0 verification artefacts and post-release Critical Care Resilience and independent AI-agent/dashboard additions. The post-release additions are not retroactively part of the V1.1.0 release tag. This remains a focused verification subset, not the complete integrated ThreeLineage deployment.

## Included

- `core/auth_sidecar.py`: HMAC sidecar authentication for SQLite replay state.
- `core/transaction_authorization.py`: SQLite-backed consumed-approval replay store.
- `core/verifier_auth.py`: canonical authenticated verifier-state envelope and local generation marker.
- `core/telemetry_verifier.py`: heartbeat replay verifier; persistent nonce state is routed through `VerifierAuthManager`.
- `tests/`: FIX1/FIX2 regression coverage, telemetry integration tests, and crash-boundary/paired-rollback demonstrations.
- `harnesses/`: ADV-003-A2 and ADV-003-B-R1A adversarial harnesses, ADV-004 elastic-pipeline and ADV-005 delegation-chain harnesses, plus the synthetic Critical Care Resilience and independent AI-agent harnesses.
- `scenarios/critical_care_resilience/`: synthetic challenge scenarios, operating boundaries and independent-agent documentation.
- `tests/`: regression coverage for the challenge, agent proposal validation, coordination detection, mutation refusal and evidence-journal behaviour.
- Dashboard: loopback-only local interface for the experimental independent-agent harness; model outputs remain untrusted proposals and are not granted tools or execution access.
- `evidence/`: original contradicted pre-integration ADV-003-B-R1A output and current release-gate logs.
- Root governance and reproducibility files: architecture, threat model, evidence rules, security policy, Apache-2.0 licence, manifest and runner.

## Excluded

Unrelated application/business logic, unrelated research or proprietary IP, backups, bytecode, caches, local environment files, credentials, production values, developer home paths and development-only artefacts.

## Persistence and recovery boundaries

SQLite and its `.auth.json` sidecar are separate filesystem objects and cannot be committed in one atomic filesystem operation. The implementation commits the SQLite transaction and then publishes the sidecar. A hard power loss or process termination strictly between those operations can leave a state/sidecar mismatch. On the next operation this must fail closed and require administrative reconciliation; automatic repair or silent reinitialization is not supported.

The verifier `.lock` generation marker is adjacent to the authenticated state envelope on the same filesystem. It can detect missing, partial, or unanchored state changes when the marker remains intact. It cannot prevent an attacker with sufficient write access from restoring both files to a previously valid pair. Such full-host or paired-file rollback is out of scope without an external immutable anchor or hardware monotonic counter.

This package does not claim atomicity across separate files, protection against privileged host compromise, independent certification, kernel-enforced isolation, or universal security.

## Release interpretation

V1.1.0 is the latest published release; V1.0.0 remains historical. The Critical Care Resilience Challenge and independent AI-agent/dashboard additions were merged into the current main branch on 24 December 2026 and are post-release mainline work, not part of the V1.1.0 tag. The recorded developer checks are not independent certification or production assurance. See `docs/RELEASE_STATUS.md` for the release record, limitations and outstanding assurance work.
