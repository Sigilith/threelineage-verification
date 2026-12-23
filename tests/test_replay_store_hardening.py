import json
import time

import pytest

from core.telemetry_verifier import ReplayProtectedHeartbeatVerifier as Verifier
from core.verifier_auth import VerifierAuthManager


class AcceptingPublicKey:
    def verify(self, signature, message):
        return None


def packet(nonce, **overrides):
    return {
        "node_id": "n",
        "timestamp": time.time(),
        "nonce": nonce,
        "payload": {"seq": 1},
        "signature": "00" * 64,
        **overrides,
    }


def build(path, drift=30.0):
    return Verifier({"n": AcceptingPublicKey()}, str(path), max_drift_seconds=drift)


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "telemetry.state"
    Verifier.initialise_store(path)
    return path


def deeply_nested():
    value = {}
    for _ in range(5000):
        value = {"a": value}
    return value


@pytest.mark.parametrize("overrides", [
    {"payload": {"a": 10**400}},
    {"timestamp": 10**400},
    {"payload": deeply_nested()},
], ids=["huge-int-payload", "huge-timestamp", "deep-nesting"])
def test_hostile_input_is_rejected_without_raising(store, overrides):
    assert build(store).verify_and_accept(packet("x", **overrides)) is False


def test_missing_store_fails_closed(tmp_path):
    with pytest.raises(ValueError, match="replay store missing"):
        build(tmp_path / "absent.state")


def test_deleting_state_and_anchor_does_not_silently_recreate_store(store):
    running = build(store)
    assert running.verify_and_accept(packet("once")) is True
    store.unlink()
    store.with_name(store.name + ".lock").unlink()
    with pytest.raises(ValueError, match="replay store missing"):
        build(store)
    with pytest.raises(ValueError, match="replay store missing"):
        running.verify_and_accept(packet("next"))


def test_existing_store_is_not_reinitialised(store):
    with pytest.raises(ValueError, match="already exists"):
        Verifier.initialise_store(store)


def test_automated_recovery_is_refused_without_trusted_checkpoint(tmp_path):
    path = tmp_path / "recovered.state"
    with pytest.raises(ValueError, match="Automated replay-store recovery is disabled"):
        Verifier.initialise_store(path, recovery=True, max_drift_seconds=0.25)


def test_recovery_refusal_does_not_create_replacement_store(tmp_path):
    path = tmp_path / "recovered.state"
    with pytest.raises(ValueError, match="Automated replay-store recovery is disabled"):
        Verifier.initialise_store(path, recovery=True, max_drift_seconds=0.25)
    assert not path.exists()
    assert not path.with_name(path.name + ".lock").exists()


def test_nonce_history_is_not_pruned_by_wall_clock(store):
    short = build(store, drift=0.2)
    old = packet("old")
    assert short.verify_and_accept(old) is True
    time.sleep(0.3)
    assert short.verify_and_accept(packet("new")) is True
    _, records = VerifierAuthManager(store).load_and_verify()
    assert len(records["nonces"]) == 2
    assert "per_node_pruned_before" not in records
    assert build(store, drift=3600).verify_and_accept(old) is False


def test_tampering_with_store_identity_fails_closed(store):
    assert build(store).verify_and_accept(packet("identity")) is True
    envelope = json.loads(store.read_text(encoding="utf-8"))
    envelope["state_records"]["store_id"] = "0" * 64
    store.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(ValueError, match="State hash mismatch"):
        build(store)




def test_forward_then_backward_clock_correction_preserves_replay_history(store, monkeypatch):
    import core.telemetry_verifier as telemetry

    clock = {"now": 1_000.0}
    monkeypatch.setattr(telemetry.time, "time", lambda: clock["now"])
    instance = Verifier({"n": AcceptingPublicKey()}, str(store), max_drift_seconds=10.0)

    first = packet("first", timestamp=1_000.0)
    assert instance.verify_and_accept(first) is True

    clock["now"] = 10_000.0
    assert instance.verify_and_accept(packet("during-forward-jump", timestamp=10_000.0)) is True

    clock["now"] = 1_000.0
    assert instance.verify_and_accept(packet("after-correction", timestamp=1_000.0)) is True
    assert instance.verify_and_accept(first) is False


def test_copying_another_store_into_this_path_is_rejected(tmp_path):
    import shutil

    source = tmp_path / "source.state"
    destination = tmp_path / "destination.state"
    Verifier.initialise_store(source)
    Verifier.initialise_store(destination)
    assert build(source).verify_and_accept(packet("source-only")) is True

    shutil.copy2(source, destination)
    shutil.copy2(source.with_name(source.name + ".lock"),
                 destination.with_name(destination.name + ".lock"))
    with pytest.raises(ValueError, match="store identity does not match"):
        build(destination)


def test_running_verifier_detects_older_valid_snapshot_restore(store):
    import shutil

    instance = build(store)
    assert instance.verify_and_accept(packet("first")) is True
    state_backup = store.with_name("state.snapshot")
    anchor_backup = store.with_name("anchor.snapshot")
    shutil.copy2(store, state_backup)
    shutil.copy2(store.with_name(store.name + ".lock"), anchor_backup)

    assert instance.verify_and_accept(packet("second")) is True
    shutil.copy2(state_backup, store)
    shutil.copy2(anchor_backup, store.with_name(store.name + ".lock"))

    with pytest.raises(ValueError, match="generation rollback"):
        instance.verify_and_accept(packet("third"))


def test_simulated_full_disk_between_state_and_anchor_publication_fails_closed(store, monkeypatch):
    import core.verifier_auth as verifier_auth

    instance = build(store)
    original_anchor = store.with_name(store.name + ".lock")
    assert original_anchor.exists()

    def disk_full(self, generation):
        raise OSError("No space left on device")

    monkeypatch.setattr(verifier_auth.VerifierAuthManager, "_write_anchor", disk_full)
    assert instance.verify_and_accept(packet("interrupted-write")) is False
    assert store.exists()
    assert original_anchor.exists()
    with pytest.raises(ValueError, match="State generation ahead of freshness marker"):
        build(store)


def test_deleted_telemetry_pair_cannot_be_reprovisioned_while_writer_marker_remains(store):
    assert build(store).verify_and_accept(packet("once")) is True
    store.unlink()
    store.with_name(store.name + ".lock").unlink()
    assert store.with_name(store.name + ".writer.lock").exists()
    with pytest.raises(ValueError, match="already exists"):
        Verifier.initialise_store(store)
