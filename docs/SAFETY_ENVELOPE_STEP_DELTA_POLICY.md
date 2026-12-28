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
