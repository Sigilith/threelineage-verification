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


def test_recovery_quarantine_blocks_acceptance_until_deadline(tmp_path):
    path = tmp_path / "recovered.state"
    Verifier.initialise_store(path, recovery=True, max_drift_seconds=0.25)
    with pytest.raises(ValueError, match="Recovery quarantine active"):
        build(path).verify_and_accept(packet("too-early"))
    time.sleep(0.30)
    assert build(path).verify_and_accept(packet("after-quarantine")) is True


def test_recovery_quarantine_survives_restart(tmp_path):
    path = tmp_path / "recovered.state"
    Verifier.initialise_store(path, recovery=True, max_drift_seconds=0.25)
    with pytest.raises(ValueError, match="Recovery quarantine active"):
        build(path)
    time.sleep(0.30)
    assert build(path).verify_and_accept(packet("after-restart")) is True


def test_expired_nonces_are_pruned_and_watermark_is_authenticated(store):
    short = build(store, drift=0.2)
    old = packet("old")
    assert short.verify_and_accept(old) is True
    time.sleep(0.3)
    assert short.verify_and_accept(packet("new")) is True
    _, records = VerifierAuthManager(store).load_and_verify()
    assert len(records["nonces"]) == 1
    assert records["per_node_pruned_before"]["n"] == old["timestamp"]
    assert build(store, drift=3600).verify_and_accept(old) is False


def test_tampering_with_watermark_fails_closed(store):
    short = build(store, drift=0.2)
    assert short.verify_and_accept(packet("old")) is True
    time.sleep(0.3)
    assert short.verify_and_accept(packet("new")) is True
    envelope = json.loads(store.read_text(encoding="utf-8"))
    envelope["state_records"]["per_node_pruned_before"]["n"] = 0.0
    store.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(ValueError, match="State hash mismatch"):
        build(store)



def test_pruning_watermark_is_scoped_to_its_node(store):
    short = Verifier(
        {"n": AcceptingPublicKey(), "other": AcceptingPublicKey()},
        str(store),
        max_drift_seconds=0.2,
    )
    old = packet("old")
    assert short.verify_and_accept(old) is True
    time.sleep(0.3)
    assert short.verify_and_accept(packet("new")) is True

    # A different node may legitimately report a timestamp older than node n's
    # pruning watermark, provided it is fresh within that node's own drift window.
    other = Verifier(
        {"n": AcceptingPublicKey(), "other": AcceptingPublicKey()},
        str(store),
        max_drift_seconds=3600,
    )
    other_packet = packet(
        "other-node-delayed",
        node_id="other",
        timestamp=old["timestamp"] - 0.05,
    )
    assert other.verify_and_accept(other_packet) is True
