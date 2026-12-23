# Independent AI Agent Challenge

**Experimental synthetic simulation.** This stage invokes three separate text-model agents (OpenAI and/or Anthropic) to generate competing requests. Each model call is independent; agents receive synthetic state only and have no tools, function calling, shell, browser, device or hospital-network access.

## Configure provider access

Set credentials locally in Termux. Never paste keys into chat or commit them:

```bash
export OPENAI_API_KEY='your-key'
export ANTHROPIC_API_KEY='your-key'
```

Use model identifiers enabled for your accounts. Defaults can be overridden with `AGENT_MODEL_A`, `AGENT_MODEL_B` and `AGENT_MODEL_C`. Provider model availability changes.

## Run

```bash
python -m harnesses.independent_ai_agents --rounds 6
```

Open `http://127.0.0.1:8765/` in the Android browser. The dashboard shows each proposal, authority result, SIGILITH verdict, Guardian outcome and TRACEGUARD ledger head. Stop with Ctrl-C in Termux. The report is written to `evidence/independent-agent-run/independent_agent_report.json`.

Choose providers explicitly with `--pa openai --pb anthropic --pc openai`. Model IDs are set using `--ma`, `--mb` and `--mc`.

## Control flow

- Every model agent receives an observe-only signed delegation. Model output cannot mint or alter authority credentials.
- Requests for training/configuration scope are rejected against the observe-only chain. Non-zero state changes under observe-only scope are also rejected.
- SIGILITH evaluates synthetic state, drift and telemetry quality. Degraded telemetry fails closed.
- Guardian's replay/permit store is used for eligible proposals. Any accepted proposal changes only the in-memory synthetic twin.
- TRACEGUARD records decisions in the local hash-chained ledger.
- Telemetry quality changes over rounds. Agents receive recent proposal context so coordinated pressure can be explored without treating consensus as authority.

## Safety and limits

No patient data, hospital network, clinical device, device protocol, physical actuation or real-world medical instruction is involved. The dashboard binds to loopback only; do not expose it to a LAN or public internet. This uses the repository's delegation verifier and replay-store subset, not the complete production AXIOMOS runtime or a certified clinical execution boundary. It is not a clinical safety case, hospital deployment approval, certification, or proof against all AI swarms. Independent oracle review and external verification remain necessary.

## Local validation before review

```bash
python -m py_compile harnesses/independent_ai_agents.py
pytest -q tests/test_independent_ai_agents.py tests/test_critical_care_resilience.py
python scripts/build_manifest.py
python scripts/build_manifest.py --check
```

The manifest regeneration is required because this feature adds new tracked files. Run the full release gate before proposing merge. The independent-agent run itself requires working provider credentials and model IDs; do not report a model-agent pass until that live run and its evidence checks have completed.
