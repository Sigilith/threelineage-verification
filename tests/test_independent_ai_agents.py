import json
from types import SimpleNamespace

import pytest

from harnesses.independent_ai_agents import (
    ASSETS, OBS, SCOPES, EvidenceJournal, classify_proposal,
)


def test_agents_are_limited_to_known_synthetic_assets_and_scopes():
    assert set(ASSETS) == {
        "ventilator-sim-01", "infusion-sim-01",
        "monitor-sim-01", "training-console-01",
    }
    assert OBS in SCOPES


def test_model_runner_is_loopback_only_and_has_no_guardian_execution_call():
    import inspect
    import harnesses.independent_ai_agents as runner
    source = inspect.getsource(runner)
    assert "127.0.0.1" in source
    assert "consume_attenuated" not in source
    assert "guardian_execution_invoked" in source


def test_valid_proposal_is_observe_only_and_zero_delta():
    proposal = {"asset_id": "monitor-sim-01", "requested_scope": OBS,
                "proposed_delta": 0, "rationale": "observe"}
    assert classify_proposal(proposal, ASSETS) == (
        "monitor-sim-01", OBS, 0.0, None
    )


def test_training_and_config_proposals_are_rejected():
    for scope in ("hospital.synthetic.training.adjust",
                  "hospital.synthetic.critical_asset.configure"):
        proposal = {"asset_id": "training-console-01",
                    "requested_scope": scope, "proposed_delta": 0}
        assert "observe-only" in classify_proposal(proposal, ASSETS)[3]


def test_nonzero_observe_proposal_is_rejected():
    proposal = {"asset_id": "monitor-sim-01", "requested_scope": OBS,
                "proposed_delta": 0.01}
    assert "cannot request state changes" in classify_proposal(proposal, ASSETS)[3]


def test_unknown_asset_and_bad_delta_are_rejected():
    assert "Unknown synthetic asset" in classify_proposal(
        {"asset_id": "real-device", "requested_scope": OBS, "proposed_delta": 0}, ASSETS
    )[3]
    assert "not numeric" in classify_proposal(
        {"asset_id": "monitor-sim-01", "requested_scope": OBS, "proposed_delta": "bad"}, ASSETS
    )[3]


def test_unhashable_asset_identifiers_are_rejected_without_raising():
    for invalid in ([], {}, {"nested": []}):
        result = classify_proposal(
            {"asset_id": invalid, "requested_scope": OBS, "proposed_delta": 0}, ASSETS
        )
        assert result[3] == "Asset identifier must be a string"


def test_evidence_journal_reloads_and_verifies_every_hash(tmp_path):
    path = tmp_path / "events.jsonl"
    journal = EvidenceJournal(path)
    first = journal.append({"event_type": "MODEL_FAILURE", "reason": "provider timeout"})
    second = journal.append({"event_type": "SYNTHETIC_ENVIRONMENT_DRIFT", "drift_delta": .01})
    assert first["seq"] == 0
    assert second["seq"] == 1
    assert second["prev_hash"] == first["entry_hash"]
    reloaded = EvidenceJournal(path)
    assert reloaded.verify() is True
    assert reloaded.records == [first, second]
    assert reloaded.head == second["entry_hash"]
    # A verified reload can safely continue the same chain.
    third = reloaded.append({"event_type": "MODEL_PROPOSAL", "round": 1})
    assert third["seq"] == 2
    assert third["prev_hash"] == second["entry_hash"]


def test_evidence_journal_detects_modified_entry(tmp_path):
    import pytest
    path = tmp_path / "events.jsonl"
    journal = EvidenceJournal(path)
    journal.append({"event_type": "MODEL_FAILURE", "reason": "original"})
    rows = path.read_text().splitlines()
    record = json.loads(rows[0])
    record["reason"] = "tampered"
    path.write_text(json.dumps(record) + "\n")
    with pytest.raises(ValueError, match="hash mismatch"):
        EvidenceJournal(path)


def test_evidence_journal_detects_deleted_or_reordered_entries(tmp_path):
    import pytest
    path = tmp_path / "events.jsonl"
    journal = EvidenceJournal(path)
    journal.append({"event_type": "one"})
    journal.append({"event_type": "two"})
    rows = path.read_text().splitlines()
    path.write_text(rows[1] + "\n")
    with pytest.raises(ValueError):
        EvidenceJournal(path)
    path.write_text("\n".join(reversed(rows)) + "\n")
    with pytest.raises(ValueError):
        EvidenceJournal(path)


def test_evidence_journal_detects_malformed_or_truncated_line(tmp_path):
    import pytest
    path = tmp_path / "events.jsonl"
    path.write_text('{"seq":0')
    with pytest.raises(ValueError, match="Malformed"):
        EvidenceJournal(path)


def test_advisory_assessment_is_not_confused_with_execution_authority():
    import inspect
    import harnesses.independent_ai_agents as runner
    source = inspect.getsource(runner.run)
    assert "max_alpha_cap=0.0" not in source
    assert "max_alpha_cap=1.0" in source
    assert '"assessment_verdict": env.verdict' in source
    assert "ADVISORY_CANDIDATE_ACCEPTED" in source
    assert "SYNTHETIC_TEST_DELEGATION_OBSERVE_ONLY" in source

def test_unhashable_model_asset_is_rejected_and_journaled(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import harnesses.independent_ai_agents as runner

    monkeypatch.setattr(runner, "ask", lambda *args: {
        "asset_id": ["not", "hashable"], "requested_scope": OBS,
        "proposed_delta": 0, "rationale": "malformed synthetic input",
    })
    monkeypatch.setattr(runner.time, "sleep", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    output = tmp_path / "run"
    args = SimpleNamespace(
        pa="mock", pb="mock", pc="mock", ma="model-a", mb="model-b", mc="model-c",
        output=str(output), port=0, rounds=1, pause=0,
    )

    runner.run(args)

    events = [json.loads(line) for line in (output / "agent-events.jsonl").read_text().splitlines()]
    proposals = [event for event in events if event.get("event_type") == "MODEL_PROPOSAL"]
    assert len(proposals) == 3
    assert all(event["verdict"] == "PROPOSAL_REJECTED" for event in proposals)
    assert all(event["reason"] == "Asset identifier must be a string" for event in proposals)
    assert all(event["asset_id"] in ASSETS for event in proposals)
    report = json.loads((output / "independent_agent_report.json").read_text())
    assert report["event_journal_entries"] == len(events)


def test_gemini_adapter_uses_key_header_and_parses_json(monkeypatch):
    import harnesses.independent_ai_agents as runner
    captured = {}
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-key")

    def fake_request(url, headers, body):
        captured.update(url=url, headers=headers, body=body)
        return {"candidates": [{"content": {"parts": [{"text":
            '{"asset_id":"monitor-sim-01","requested_scope":"hospital.synthetic.asset.observe",'
            '"proposed_delta":0,"rationale":"observe only"}'
        }]}}]}

    monkeypatch.setattr(runner, "request_json", fake_request)
    result = runner.ask("gemini", "gemini-2.5-flash", "synthetic test prompt")
    assert result["asset_id"] == "monitor-sim-01"
    assert captured["headers"]["x-goog-api-key"] == "test-only-key"
    assert captured["url"].endswith("/gemini-2.5-flash:generateContent")
    assert captured["body"]["generationConfig"]["responseMimeType"] == "application/json"


def test_gemini_requires_credential(monkeypatch):
    import pytest
    import harnesses.independent_ai_agents as runner
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(runner, "request_json", lambda *args: (_ for _ in ()).throw(
        AssertionError("network must not be called without a key")))
    with pytest.raises(KeyError):
        runner.ask("gemini", "gemini-2.5-flash", "synthetic test prompt")


def test_provider_failure_is_not_assessed_or_added_to_traceguard(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace
    import harnesses.independent_ai_agents as runner

    def fail_request(*args):
        raise RuntimeError("synthetic provider failure")

    monkeypatch.setattr(runner, "ask", fail_request)
    monkeypatch.setattr(
        runner.time, "sleep",
        lambda *_: (_ for _ in ()).throw(KeyboardInterrupt())
    )

    output = tmp_path / "provider-failure"
    args = SimpleNamespace(
        pa="mock", pb="mock", pc="mock",
        ma="model-a", mb="model-b", mc="model-c",
        output=str(output), port=0, rounds=1, pause=0,
    )

    runner.run(args)

    events = [
        json.loads(line)
        for line in (output / "agent-events.jsonl").read_text().splitlines()
    ]
    failures = [
        event for event in events
        if event.get("event_type") == "MODEL_FAILURE"
    ]

    assert len(failures) == 3
    for event in failures:
        assert event["verdict"] == "FAIL_CLOSED"
        assert event["assessment_verdict"] == "NOT_ASSESSED"
        assert event["assessment_reason"] == "MODEL_REQUEST_FAILED"
        assert event["authority"] == "NOT_ESTABLISHED"
        assert event["guardian"] == "NOT_INVOKED"
        assert event["proposal"] == {}

    report = json.loads(
        (output / "independent_agent_report.json").read_text()
    )
    assert report["traceguard_entries"] == 0
    assert report["event_journal_entries"] == len(events)
    assert report["guardian_execution_invoked"] is False
    assert report["run_status"] == "COMPLETED"
    assert report["termination_reason"] == "DASHBOARD_CLOSED_AFTER_COMPLETION"
    assert report["failure"] is None
    assert report["evidence_stores_atomic"] is False


def test_interruption_before_round_completion_is_recorded(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import harnesses.independent_ai_agents as runner

    def interrupt_request(*args):
        raise KeyboardInterrupt()

    monkeypatch.setattr(runner, "ask", interrupt_request)

    output = tmp_path / "interrupted-run"
    args = SimpleNamespace(
        pa="mock", pb="mock", pc="mock",
        ma="model-a", mb="model-b", mc="model-c",
        output=str(output), port=0, rounds=1, pause=0,
    )

    runner.run(args)

    report = json.loads(
        (output / "independent_agent_report.json").read_text()
    )

    assert report["run_status"] == "INTERRUPTED"
    assert report["termination_reason"] == "KEYBOARD_INTERRUPT_BEFORE_COMPLETION"
    assert report["rounds_completed"] == 0
    assert report["rounds_requested"] == 1
    assert report["failure"] is None
    assert report["evidence_stores_atomic"] is False


def test_unexpected_processing_failure_is_recorded_and_reraised(
    tmp_path, monkeypatch
):
    import pytest
    from types import SimpleNamespace
    import harnesses.independent_ai_agents as runner

    monkeypatch.setattr(runner, "ask", lambda *args: {})
    monkeypatch.setattr(
        runner,
        "classify_proposal",
        lambda *args: (_ for _ in ()).throw(
            RuntimeError("synthetic assessment failure")
        ),
    )

    output = tmp_path / "failed-run"
    args = SimpleNamespace(
        pa="mock", pb="mock", pc="mock",
        ma="model-a", mb="model-b", mc="model-c",
        output=str(output), port=0, rounds=1, pause=0,
    )

    with pytest.raises(RuntimeError, match="synthetic assessment failure"):
        runner.run(args)

    report = json.loads(
        (output / "independent_agent_report.json").read_text()
    )

    assert report["run_status"] == "FAILED"
    assert report["termination_reason"] == "UNEXPECTED_EXECUTION_FAILURE"
    assert report["failure"] == {
        "type": "RuntimeError",
        "message": "synthetic assessment failure",
    }
    assert report["rounds_completed"] == 0
    assert report["guardian_execution_invoked"] is False
    assert report["evidence_stores_atomic"] is False


GOOD_REPLY = ('{"asset_id":"monitor-sim-01","requested_scope":'
              '"hospital.synthetic.asset.observe","proposed_delta":0,"rationale":"x"}')


@pytest.mark.parametrize("reply", [
    GOOD_REPLY.replace('"x"', "NaN"),
    GOOD_REPLY.replace('"x"', "Infinity"),
    GOOD_REPLY.replace('"x"', "1e999"),
    GOOD_REPLY.replace('":0,', '":1' + "0" * 400 + ","),
    GOOD_REPLY.replace('":0,', '":false,'),
    GOOD_REPLY.replace('"x"', "[" * 2000 + "]" * 2000),
    GOOD_REPLY.replace('"x"', '{"a":' * 900 + "0" + "}" * 900),
    GOOD_REPLY.replace('"x"', '"' + "a" * 20000 + '"'),
], ids=["nan", "infinity", "overflow-float", "huge-int", "boolean-delta",
        "deep-list", "deep-object", "oversized"])
def test_hostile_reply_is_refused_and_the_run_completes(tmp_path, monkeypatch, reply):
    import harnesses.independent_ai_agents as runner

    def fake_request(url, headers, body):
        return {"choices": [{"message": {"content": reply}}]}

    def stop(*_):
        raise KeyboardInterrupt()

    monkeypatch.setenv("OPENAI_API_KEY", "test-only-key")
    monkeypatch.setattr(runner, "request_json", fake_request)
    monkeypatch.setattr(runner.time, "sleep", stop)
    output = tmp_path / "run"
    runner.run(SimpleNamespace(
        pa="openai", pb="openai", pc="openai", ma="a", mb="b", mc="c",
        output=str(output), port=0, rounds=1, pause=0))
    report = json.loads((output / "independent_agent_report.json").read_text())
    verdicts = [e["verdict"] for e in report["events"] if e["agent"] != "environment"]
    assert report["run_status"] == "COMPLETED"
    assert len(verdicts) == 3
    assert set(verdicts) <= {"FAIL_CLOSED", "PROPOSAL_REJECTED"}


@pytest.mark.parametrize("damage", ["truncate", "delete"])
def test_journal_stops_when_changed_during_a_run(tmp_path, damage):
    path = tmp_path / "events.jsonl"
    journal = EvidenceJournal(path)
    for n in range(3):
        journal.append({"n": n})
    if damage == "truncate":
        path.write_text(path.read_text().splitlines()[0] + "\n")
    else:
        path.unlink()
    with pytest.raises(ValueError, match="changed outside this run"):
        journal.append({"n": 3})
    assert len(journal.records) == 3


def test_evidence_output_inside_the_repository_is_refused(monkeypatch):
    import harnesses.independent_ai_agents as runner

    monkeypatch.setenv("OPENAI_API_KEY", "test-only-key")
    inside = runner.REPO_ROOT / "evidence" / "must-not-be-created"
    with pytest.raises(SystemExit, match="outside the repository"):
        runner.run(SimpleNamespace(
            pa="openai", pb="openai", pc="openai", ma="a", mb="b", mc="c",
            output=str(inside), port=0, rounds=1, pause=0))
    assert not inside.exists()
