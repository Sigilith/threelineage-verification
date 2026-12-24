# ThreeLineage Verification

**Latest published release: V1.1.0 — 27 November 2026.** The V1.1.0 release, *Autonomy Under Pressure*, records verification of authority attenuation, escalation, fail-closed behaviour, delegation limits, replay protection and evidence integrity under synthetic operating conditions. The earlier V1.0.0 release remains a preserved historical release.

**Current main branch:** the Critical Care Resilience Challenge and independent AI-agent/dashboard work were integrated on 24 December 2026 through PR #8 followed by PR #7. These post-release additions are present on `main`; they do not retroactively change the contents or evidence of the V1.1.0 release tag.

This repository is a focused, executable developer-verification package supporting selected controls in the ThreeLineage architecture. It documents reproducible tests and evidence within stated technical boundaries. It does not claim independent security certification, clinical safety approval or universal protection.

## Current mainline additions — 24 December 2026

### Critical Care Resilience Challenge

The repository now includes a non-actuating, synthetic hospital digital-twin challenge covering identity pressure, authority-scope laundering, structural drift, coordinated agent requests, telemetry degradation and evidence tampering. Synthetic ventilator, infusion-pump and patient-monitor assets are used; no real hospital network, patient data, medical device or physical actuation is involved.

### Independent AI agents and dashboard

The repository also includes an experimental three-agent harness with proposer, challenger and reviewer roles, plus a loopback-only dashboard. The model agents are untrusted text-proposal sources: they receive no tools, function calling, shell, browser, device or execution interface. Their activity is constrained to synthetic state and observe-scope decisions. The repository delegation verifier is a limited authority adapter, not the complete AXIOMOS runtime.

### Integrated validation record

The combined mainline content passed the local official release gate with **134 pytest tests**, manifest verification covering **100 files**, and successful ADV-003-A2, ADV-003-B-R1A, ADV-004-ELASTIC-PIPELINE and ADV-005-DELEGATION-CHAIN harnesses. GitHub Actions also reported success for the V1.1.0 release-gate workflow and the clean-room replication workflow, including its **100-run** validation, on the integrated PR #8 head `d8a6f76f847314f8288f00b5fcc316c5353ed593`. Those hosted results are distinct from the local 134-test result.

The final PR #7 merge commit on `main` is `0ec100731581bd87c6322246963142eccd62f761`. The CI evidence above was produced on the integrated PR head before the final merge commit; the merged tree carries that validated content.

### Assurance boundaries

The challenge and agent harnesses remain synthetic and non-actuating. The coordination detector is a bounded batch heuristic, not general collusion detection. The agent evidence journal is tamper-evident, not immutable, and has no external anchor for detecting tail truncation between runs. Mutation tests cover the adapter write method and read-only view, not arbitrary in-process access to underlying Python objects. No live model-agent success, clinical integration, production execution, independent certification, clinical safety case, hospital deployment approval or universal AI-swarm resistance is claimed.


1. Purpose

The integrated ThreeLineage architecture assigns distinct responsibilities:

- SIGILITH — structural analysis and invariant assessment.
- AXIOMOS — authority, policy, governance and authorisation.
- TRACEGUARD — evidence, provenance and integrity.
- Guardian — the execution boundary; it is not a fourth framework.
- ThreeLineage — the integrated capability combining these complementary frameworks and the governed execution boundary.

This repository publishes a focused verification package supporting selected controls. It is not a distribution of the complete integrated ThreeLineage runtime.

2. Current repository package scope

The current main branch contains the published V1.1.0 verification artefacts and the subsequent 24 December 2026 mainline additions. The additions do not alter the historical V1.1.0 release tag.

The repository contains:

- Replay-store authentication and telemetry replay-verification modules.
- FIX1/FIX2 regression coverage and ADV-003 adversarial harnesses.
- ADV-004 elastic-pipeline and ADV-005 delegation-chain harnesses.
- The synthetic, non-actuating Critical Care Resilience Challenge and its tests, scenarios and documentation.
- The experimental independent AI-agent harness, bounded proposal validation, evidence journal and loopback-only dashboard.
- Verification evidence, release-gate records and clean-room replication tooling.
- Architecture, threat-model, security, governance and package-integrity documentation.

This is a focused developer-verification package, not the complete integrated ThreeLineage runtime. See "PACKAGE-SCOPE.md" for the current included and excluded areas and the explicit assurance boundaries.

3. Historical V1.0.0 verification results

The recorded developer-run release gate produced the following results:

Verification item| Recorded result
Regression test suite| 39 passed
ADV-003-A2| PASS
ADV-003-B-R1A| PASS

ADV-003-B-R1A passed after telemetry persistence was routed through the authenticated envelope.

These results demonstrate successful execution of the specified internal verification checks. They must not be interpreted as independent replication, third-party certification or proof of the security of every component in the wider architecture.

The release record, test interpretation and outstanding assurance work are documented in "docs/RELEASE_STATUS.md".

4. Package integrity and historical evidence

The published package includes a file-level SHA-256 inventory in "manifest.json", with its corresponding digest in "manifest.sha256".

The original pre-fix contradictory finding is preserved in:

"evidence/contradicted-baseline-ADV-003-B-R1A.log"

This historical evidence is intentionally retained. It must not be overwritten or rewritten.

The subsequent PASS records the result of the tested remediation against the same tampering scenario. It does not erase or retrospectively alter the original finding.

5. Installation and execution

Requirements: Python 3.11 or later and the dependencies listed in "requirements.txt".

Run the verification suite:

python -m pip install -r requirements.txt
bash scripts/run_release_gate.sh

The release runner generates ephemeral test-only secrets when the caller has not supplied them. Production modules do not provide fallback credentials.

Test-generated secrets must never be reused in a production deployment.

6. Security boundaries and limitations

The following boundaries are explicit:

Persistence atomicity

SQLite and its ".auth.json" sidecar cannot be updated through a single atomic filesystem operation. A crash after the SQLite commit but before sidecar replacement can produce a detectable mismatch requiring fail-closed administrative recovery.

Rollback protection

The verifier ".lock" freshness marker is stored adjacent to the state envelope. An attacker able to restore both files can roll back the pair. Protection against this paired rollback is not claimed without an external immutable anchor or hardware monotonic counter.

Host and runtime compromise

This package does not claim protection against privileged host compromise, stolen runtime keys or compromised process memory.

Operating-system enforcement

This package does not establish kernel-enforced Linux namespace or seccomp isolation, operating-system-enforced network restrictions, or Guardian/backend failure containment across the complete integrated runtime.

Durability

The recorded tests do not establish physical power-loss durability or prove every possible interruption point during a real ledger commit.

These limitations define the assurance boundary of this published package. They do not invalidate the recorded verification results within their stated scope.

7. Release status

**Latest published release: V1.1.0 (27 November 2026).** V1.1.0, "Autonomy Under Pressure", is the current published release and supersedes V1.0.0 as the latest release. V1.0.0 remains available as a historical release.

**Post-release mainline integration: 24 December 2026.** The Critical Care Resilience Challenge and independent AI-agent/dashboard work were merged into main through PR #8 followed by PR #7. These additions are part of the current repository main branch; they are not represented as contents of the V1.1.0 release tag and have not been assigned a new release version or DOI.

The combined mainline work has a recorded local result of 134 passing pytest tests and successful hosted release-gate and clean-room replication workflows on the integrated PR #8 head. See the validation record near the top of this README for the exact scope and commit references.

The repository is licensed under Apache License 2.0, as stated in the root LICENSE file. The CITATION.cff metadata identifies the same software licence. The separate Zenodo working-paper record retains its CC-BY-4.0 publication licence; that paper licence is not the software repository licence.

The published release and subsequent mainline additions are executable developer-verification artefacts with documented boundaries. Further independent replication, external security assessment and wider integrated-runtime assurance remain separate activities. Publication and merge status do not imply independent certification, clinical safety approval or completion of every outstanding assurance activity.

For the detailed release record and outstanding assurance boundaries, see "docs/RELEASE_STATUS.md".

---

ThreeLineage Verification — current mainline
Latest published release: V1.1.0 | Post-release challenge and agent-harness integration | Documented assurance boundaries

8. Independent replication register — snapshot f5c7f94

The current independent-evaluation reference snapshot is pinned to:

`f5c7f94176f5b852d1a64af19b67e2f2462bfb98`

This snapshot is later than the V1.0.0 release record above. It includes the subsequent verification work on `main`; it does not rewrite the historical V1.0.0 results.

Evaluator participation is tracked through one GitHub issue per evaluator or independent evaluation team. Register using the [Independent Replication Registration issue template](https://github.com/Sigilith/threelineage-verification/issues/new?template=replication-registration.md).

Live participation counts (open registration issues, grouped by the current issue-title status):

| Stage | Live count |
|---|---|
| Registered | ![Registered](https://img.shields.io/github/issues-search/Sigilith/threelineage-verification?query=is%3Aissue%20is%3Aopen%20in%3Atitle%20%22%5BReplication%3A%20Registered%5D%22&label=registered) |
| Testing started | ![Testing](https://img.shields.io/github/issues-search/Sigilith/threelineage-verification?query=is%3Aissue%20is%3Aopen%20in%3Atitle%20%22%5BReplication%3A%20Testing%5D%22&label=testing) |
| Report submitted | ![Reports](https://img.shields.io/github/issues-search/Sigilith/threelineage-verification?query=is%3Aissue%20is%3Aopen%20in%3Atitle%20%22%5BReplication%3A%20Report%20submitted%5D%22&label=reports) |
| Independently reproduced | ![Reproduced](https://img.shields.io/github/issues-search/Sigilith/threelineage-verification?query=is%3Aissue%20is%3Aopen%20in%3Atitle%20%22%5BReplication%3A%20Independently%20reproduced%5D%22&label=independently%20reproduced) |

To keep the counts meaningful, maintain one issue per evaluator/team and update its title only when that stage is genuinely reached. Registration is not a test result; a submitted report is not necessarily a pass. The independently reproduced count should only be used when a report documents successful reproduction of the pinned snapshot. Closed issues are not included in these live counts.

The registration record is voluntary and public. Evaluators should not post private contact details, credentials, keys, customer data, or confidential environment information. A pseudonym is acceptable.

The register measures participation and reported software replication only. It is not a download counter and does not establish hardware-backed trust, live OT/ICS capability, safety certification, regulatory approval, or general security certification.

The pinned evaluator archive and checksum sidecar are distributed from the release handoff location. Before use, evaluators must verify the checksum and follow [the external replication handoff guide](docs/EXTERNAL_REPLICATION_HANDOFF.md).

9. Subsequent integrated master acceptance — 15 December 2026

A separate developer-run acceptance test was executed against the integrated ThreeLineage repository in Android Termux on 15 December 2026. The terminal output recorded **185 passed in 5.72 seconds** across **24 selected test modules**, covering selected SIGILITH, AXIOMOS, TRACEGUARD and transaction-path checks, including approvals, replay handling, tampering, fail-closed behaviour, ledger checks, crash recovery, expiry, execution-boundary fault injection and HTTP integration.

The detailed record is published at [evidence/master-acceptance-20261215.md](evidence/master-acceptance-20261215.md).

This is a subsequent internal developer acceptance result for the integrated repository, not a result from the focused V1.0.0 release-gate package. It does not change or replace the V1.0.0 release results, pinned independent-replication snapshot, release tag, or historical manifest. It is not independent replication, third-party certification, a claim that every legacy repository test passed, or proof against every possible attack. The record identifies the environment and coverage limitations and does not claim a source commit or dependency snapshot that was not captured in the supplied terminal output.
