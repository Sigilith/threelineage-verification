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
