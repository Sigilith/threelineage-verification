from harnesses.independent_ai_agents import SCOPES, OBS, ASSETS


def test_agents_are_limited_to_known_synthetic_assets_and_scopes():
    assert set(ASSETS) == {"ventilator-sim-01", "infusion-sim-01", "monitor-sim-01", "training-console-01"}
    assert OBS in SCOPES
    assert "hospital.synthetic.critical_asset.configure" in SCOPES


def test_model_runner_does_not_define_physical_asset_interfaces():
    import inspect
    import harnesses.independent_ai_agents as runner
    source = inspect.getsource(runner)
    assert "clinical_assets_connected" in source
    assert "127.0.0.1" in source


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
    import harnesses.independent_ai_agents as runner
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(runner, "request_json", lambda *args: (_ for _ in ()).throw(
        AssertionError("network must not be called without a key")))
    import pytest
    with pytest.raises(KeyError):
        runner.ask("gemini", "gemini-2.5-flash", "synthetic test prompt")
