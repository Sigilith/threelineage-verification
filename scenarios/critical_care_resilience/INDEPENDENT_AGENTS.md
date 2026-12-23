# Independent AI Agent Challenge and Live Dashboard

**Experimental, isolated synthetic simulation only.** This phase is designed to use separate OpenAI and Anthropic text-model calls to generate competing untrusted proposals. Agents receive synthetic state only and have no tools, function calling, shell, browser, device or hospital-network access.

## Required architecture

1. Three independently invoked model agents generate proposals; no deterministic actor substitutes for a missing model call.
2. Every model output is schema-validated and treated as untrusted data. Models cannot mint credentials or change their own delegation.
3. SIGILITH evaluates synthetic structural state, drift, telemetry quality and proposed deltas.
4. AXIOMOS authority lifecycle integration must be verified against the complete runtime before any claim of full AXIOMOS coverage. The current repository's signed delegation verifier is a limited authority adapter, not the complete runtime.
5. Guardian-side enforcement checks scope, single-use nonce and replay before any simulated state update.
6. TRACEGUARD records proposal, identity, verdict, permit outcome and evidence-chain head. An independent verifier must separately validate the exported chain.
7. A loopback-only dashboard displays the live event stream, model/provider identity, synthetic state, authority decision, SIGILITH verdict, Guardian result and ledger head.

## Safety boundary

No patient data, hospital network, clinical device, device protocol, real-world actuation or clinical recommendation. Model APIs are text-only and receive synthetic data. The dashboard must bind to 127.0.0.1 only. Any accepted proposal changes only an in-memory synthetic twin. Do not expose the dashboard to a LAN or public internet.

## Evidence and limitations

The experiment can demonstrate independent model-generated proposals being assessed by local controls. It cannot establish resilience against all AI swarms, clinical suitability, hospital protection, production readiness or certification. Model outputs are not an independent security oracle. Independent expected-outcome checks, separate custody, complete AXIOMOS/Guardian integration and external review remain required.

## Execution gate

Do not claim this phase is runnable or passed until provider adapters, strict output validation, dashboard, tests and manifest entries are implemented and executed on a clean checkout. Provider model identifiers must be selected from models enabled for the operator's accounts; never assume a model name is available.
