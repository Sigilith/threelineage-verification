# Independent AI Agent Challenge

**Experimental synthetic simulation.** This stage invokes three separately prompted text-model agents (OpenAI and/or Gemini) to generate competing advisory proposals. Each model call receives synthetic state only and has no tools, function calling, shell, browser, device or hospital-network access.

## Configure provider access

Set credentials locally in Termux. Never paste keys into chat or commit them:

```bash
export OPENAI_API_KEY='your-key'
export GEMINI_API_KEY='your-key'
export GEMINI_MODEL='gemini-2.5-flash'
```

Use model identifiers enabled for your accounts. Defaults can be overridden with `AGENT_MODEL_A`, `AGENT_MODEL_B` and `AGENT_MODEL_C`. Provider model availability changes.

## Run

Use a new, empty evidence directory outside the repository for every run:

```bash
RUN_DIR="$HOME/threelineage-runs/independent-agent-$(date +%s)"
python -m harnesses.independent_ai_agents --rounds 6 --output "$RUN_DIR"
```

Open `http://127.0.0.1:8765/` in the Android browser. The dashboard shows proposals, advisory assessments, synthetic drift and evidence status. Stop with Ctrl-C in Termux. The report is written to `$RUN_DIR/independent_agent_report.json`.

The default mix is OpenAI for agents A and C and Gemini for agent B. Choose providers explicitly with `--pa openai --pb gemini --pc openai` (or another supported mix). Model IDs are set using `--ma`, `--mb` and `--mc`; Gemini's default can be overridden with `GEMINI_MODEL` or `--mb`.

## Control and evidence boundaries

- All model outputs are untrusted advisory data. Models cannot create, change or supply authority credentials.
- Only the observe scope with a zero proposed delta is accepted as an advisory candidate. Training/configuration scopes and non-zero deltas are explicitly rejected.
- Proposal acceptance, synthetic authority attribution and SIGILITH's risk-assessment verdict are separate evidence fields. An accepted advisory candidate is not an execution permit, and a SIGILITH FAIL_CLOSED assessment remains visible as such.
- Any delegation label refers only to a locally generated synthetic test chain; it is not externally issued or production authority.
- No model proposal invokes Guardian or changes synthetic asset state.
- Synthetic environmental drift is generated independently and recorded as a distinct event type; it is not an authorised state transition.
- SIGILITH evaluates a zero-delta synthetic observation with a valid non-zero delegation cap. The assessment is recorded separately; it does not grant execution authority.
- `agent-events.jsonl` is a SHA-256 hash-chained journal containing model proposals, rejected proposals, provider failures and environmental drift. On startup/reload and before each append, sequence numbers, previous-hash links and every entry hash are recomputed and checked. During a run, each append also compares the file with what the run has written, so truncation or deletion stops the run. Truncation between runs is not detected without an external anchor. This does not make the file immutable or protect against storage failure. The report is refreshed as events are recorded and written again on graceful interruption.
- Evidence output directories must be empty before a run. This prevents accidental reuse of a previous run's replay or evidence state.
- The dashboard binds to loopback only. The configured pause between rounds is retained.

The proposer, challenger and reviewer are prompted roles, not three independently audited security authorities. OpenAI and Gemini provide provider diversity, not independent proof. Agreement is never authority.

Model replies containing non-finite numbers, more than 8 levels of nesting or more than 16,384 characters are recorded as `MODEL_RESPONSE_REJECTED` and the run continues.

## Safety and limits

No patient data, hospital network, clinical device, device protocol, physical actuation or real-world medical instruction is involved. Do not expose the dashboard to a LAN or public internet. This uses the repository's delegation verifier and synthetic assessment subset, not the complete production AXIOMOS runtime or a certified clinical execution boundary. It is not a clinical safety case, hospital deployment approval, certification, or proof against all AI swarms. Independent oracle review and external verification remain necessary.

## Local validation before review

```bash
python -m py_compile harnesses/independent_ai_agents.py tests/test_independent_ai_agents.py
pytest -q tests/test_independent_ai_agents.py
pytest -q
python scripts/build_manifest.py
python scripts/build_manifest.py --check
```

The manifest must be regenerated after the final code and documentation changes. Run the full release gate before proposing merge. The independent-agent run itself requires working provider credentials and model IDs; do not report a model-agent pass until the live run and its evidence checks have completed. API usage may incur charges under each provider's own pricing and quota rules; check current account limits before running.
