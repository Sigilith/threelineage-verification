# Safety-envelope maximum step-delta policy

**Status:** Owner approval required before any operational use  
**Decision:** No numeric maximum absolute step delta is selected by this repair.

## Rationale

A universal numeric threshold cannot be justified without the actuator or controlled quantity, its units, operating envelope, sampling interval, rate limits, hazard analysis, and the consequences of an excessive step. A guessed value could be either ineffective or unnecessarily restrictive while still creating a false impression of safety.

## Required behaviour

Any execution path that relies on a maximum absolute step delta must:

1. Require an explicit, owner-approved bound expressed in the same documented units as the measured delta.
2. Reject missing, null, non-numeric, non-finite, zero/negative where not meaningful, or otherwise invalid bounds.
3. Reject a proposed step when its absolute delta exceeds the approved bound.
4. Fail closed when the bound cannot be loaded, validated, or bound to the applicable actuator/configuration identity.
5. Record the policy version and the bound used in the decision evidence, without silently substituting a default.

No implicit default, environment-independent constant, or inferred threshold is authorised by this document.

## Evidence required to set a numeric bound

Before a numeric value can be approved, the owner must supply or approve:

- the controlled variable and units;
- actuator/device identity and applicable configuration/version;
- normal operating range and hard physical limits;
- maximum permitted rate and step, including sampling/update interval;
- hazard analysis and rationale for the selected margin;
- validation evidence covering boundary, over-bound, missing, malformed, and non-finite inputs;
- change-control and rollback procedure for future bound changes.

The approved value must be specific to the relevant actuator/configuration scope. It must not be generalized to unrelated systems.

## Current acceptance status

The numeric maximum remains **UNRESOLVED / NOT APPROVED**. This is not a claim that all execution paths already enforce this policy. Code-level enforcement and tests must be demonstrated before any path can be described as compliant. Until then, any path requiring this bound remains blocked from operational acceptance.

This policy does not establish certification, production readiness, or independent security acceptance.

## Implemented fail-closed default

The Sigilith engine now accepts an explicit `max_step_delta` configuration. Its default is unset. Any non-zero proposed step with no configured bound returns `FAIL_CLOSED` with `AXIOMOS_STEP_DELTA_LIMIT_UNAVAILABLE`; any step whose absolute value exceeds a configured bound returns `FAIL_CLOSED` with `AXIOMOS_STEP_DELTA_LIMIT_EXCEEDED`. The bound is applied symmetrically to positive and negative steps.

The numeric value `0.10` used in synthetic tests and harnesses is a test fixture only. It is not an owner-approved operational limit and must not be copied into production configuration. The operational limit remains **UNRESOLVED / NOT APPROVED**, so non-zero operational proposals remain blocked unless and until the owner supplies and approves the applicable bound.

Crash-recovery handling for approval evidence is also being implemented separately: PENDING records are bound to their approval key/nonce/digest and reconciliation can mark them COMMITTED only when the authenticated nonce store contains the exact bound digest, ABORTED when no nonce was consumed, or RECONCILIATION_REQUIRED when the evidence is insufficient or conflicts.

## Requester proof and interrupted-approval recovery

Permitted `consume_attenuated` requests now require all of the following:

- a verifier-issued delegation context with a trusted leaf requester public key and a still-valid authority lifetime;
- an Ed25519 requester signature over the exact requester ID, key ID, nonce, transaction digest, action ID, target ID, scope, proposed delta, issue time, and expiry;
- a matching scope in the verified delegation context.

The proof digest, target, scope, key ID, nonce, and bound transaction digest are included in the permit digest and TraceGuard evidence. Missing, mismatched, expired, invalidly signed, or untrusted proofs are denied before nonce consumption.

New PENDING evidence records retain the approval identity and bound digest. Recovery checks the authenticated nonce store: an exact matching consumed digest may be advanced to COMMITTED; an absent nonce may be marked ABORTED; a mismatch, missing identity, or integrity uncertainty is marked RECONCILIATION_REQUIRED. It never converts ambiguous evidence into an approval. Legacy PENDING records without the new identity fields cannot be automatically resolved.

## External controls still required before security acceptance

Two controls cannot be honestly declared closed by repository-only code changes:

1. **HMAC key custody and rotation.** The required secret must be provisioned, retained, rotated, and revoked by an independently governed secret-management process. The repository does not prove custody or provide a KMS integration. Existing unauthenticated ledgers also require a separately approved, independently witnessed migration procedure.
2. **Independent TraceGuard tail checkpoint.** The local hash/HMAC chain detects modification of retained records, but a party able to truncate the tail and restore a valid earlier state may evade detection. Production acceptance requires an independently retained checkpoint or remote witness whose custody is outside the ledger host and its HMAC-key control domain.

These are explicit external acceptance blockers. No claim of full tamper-proofing, production readiness, or independent security acceptance is made until those controls are integrated and independently tested.
