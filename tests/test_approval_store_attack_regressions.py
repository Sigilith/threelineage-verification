import hashlib
import json
import sqlite3
import time
from pathlib import Path

import pytest

from core.auth_sidecar import (
    AuthSidecarManager, compute_hmac, compute_legacy_state_hash,
)
from core.transaction_authorization import SQLiteReplayStore


def provision(path):
    return SQLiteReplayStore.initialize_store(path)



def test_schema_validation_accepts_equivalent_whitespace_formatting(tmp_path):
    path = tmp_path / "schema-whitespace.sqlite"
    provision(path)
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE consumed_approvals")
        db.execute("""
            CREATE TABLE consumed_approvals (
                key_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                transaction_digest TEXT NOT NULL,
                consumed_at REAL NOT NULL,
                PRIMARY KEY (key_id, nonce)
            )
        """)
    # The authenticated empty-row state is unchanged; only harmless SQL formatting differs.
    reopened = SQLiteReplayStore(path)
    assert reopened.consume("key", "nonce", "digest") is True

def test_database_deletion_with_sidecar_fails_closed(tmp_path):
    path = tmp_path / "approval.sqlite"
    store = provision(path)
    assert store.consume("key", "used-nonce", "digest") is True
    path.unlink()
    with pytest.raises(sqlite3.IntegrityError, match="database missing"):
        SQLiteReplayStore(path)
    with pytest.raises(sqlite3.IntegrityError, match="already exists"):
        SQLiteReplayStore.initialize_store(path)


def test_rebuilt_table_without_primary_key_fails_closed(tmp_path):
    path = tmp_path / "schema.sqlite"
    store = provision(path)
    assert store.consume("key", "used-nonce", "digest") is True
    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE consumed_approvals RENAME TO old_approvals")
        db.execute("""
            CREATE TABLE consumed_approvals (
                key_id TEXT NOT NULL, nonce TEXT NOT NULL,
                transaction_digest TEXT NOT NULL, consumed_at REAL NOT NULL
            )
        """)
        db.execute("INSERT INTO consumed_approvals SELECT * FROM old_approvals")
        db.execute("DROP TABLE old_approvals")
    with pytest.raises(sqlite3.IntegrityError, match="table definition altered|schema or primary key altered"):
        SQLiteReplayStore(path)


def test_delete_trigger_fails_closed_before_consumption(tmp_path):
    path = tmp_path / "trigger.sqlite"
    store = provision(path)
    with sqlite3.connect(path) as db:
        db.execute("""
            CREATE TRIGGER erase_after_insert AFTER INSERT ON consumed_approvals
            BEGIN DELETE FROM consumed_approvals; END
        """)
    with pytest.raises(sqlite3.DatabaseError, match="unexpected triggers"):
        store.consume("key", "nonce", "digest")


def test_transaction_digest_tampering_fails_closed(tmp_path):
    path = tmp_path / "digest.sqlite"
    store = provision(path)
    assert store.consume("key", "nonce", "original-digest") is True
    with sqlite3.connect(path) as db:
        db.execute("UPDATE consumed_approvals SET transaction_digest='forged-digest'")
    with pytest.raises(sqlite3.IntegrityError, match="state hash mismatch"):
        SQLiteReplayStore(path)


def test_duplicate_identity_checked_in_code_even_without_constraint(tmp_path):
    path = tmp_path / "duplicate.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("""
            CREATE TABLE consumed_approvals (
                key_id TEXT NOT NULL, nonce TEXT NOT NULL,
                transaction_digest TEXT NOT NULL, consumed_at REAL NOT NULL
            )
        """)
        db.execute("INSERT INTO consumed_approvals VALUES ('key', 'nonce', 'd1', 1.0)")
        db.execute("INSERT INTO consumed_approvals VALUES ('key', 'nonce', 'd2', 2.0)")
        with pytest.raises(sqlite3.DatabaseError, match="duplicate approval identity"):
            SQLiteReplayStore._read_rows(db)


def test_legacy_delimiter_collision_merge_is_detected_by_v2(tmp_path):
    path = tmp_path / "collision.sqlite"
    store = provision(path)
    assert store.consume("a", "b:c", "digest-one") is True
    assert store.consume("a:b", "c", "digest-two") is True

    # The old nonce-only concatenation hashes both rows as the same byte string
    # as this single merged row. V2 authenticates the structured full rows.
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM consumed_approvals")
        db.execute(
            "INSERT INTO consumed_approvals VALUES (?, ?, ?, ?)",
            ("a", "b:ca:b:c", "forged-digest", time.time()),
        )
    with pytest.raises(sqlite3.IntegrityError, match="state hash mismatch"):
        SQLiteReplayStore(path)


def test_v2_hash_is_unambiguous_and_covers_all_columns():
    left = [{
        "key_id": "a", "nonce": "b:c", "transaction_digest": "d", "consumed_at": 1.0
    }]
    right = [{
        "key_id": "a:b", "nonce": "c", "transaction_digest": "d", "consumed_at": 1.0
    }]
    from core.auth_sidecar import compute_state_hash
    assert compute_state_hash(left) != compute_state_hash(right)
    changed_digest = [dict(left[0], transaction_digest="changed")]
    assert compute_state_hash(left) != compute_state_hash(changed_digest)


def test_legacy_sidecar_requires_explicit_verified_migration(tmp_path):
    path = tmp_path / "legacy.sqlite"
    store = provision(path)
    assert store.consume("key", "legacy-nonce", "legacy-digest") is True
    rows = [{
        "key_id": "key", "nonce": "legacy-nonce",
        "transaction_digest": "legacy-digest", "consumed_at": 1.0,
    }]
    with sqlite3.connect(path) as db:
        actual = db.execute(
            "SELECT key_id, nonce, transaction_digest, consumed_at FROM consumed_approvals"
        ).fetchone()
    rows[0]["consumed_at"] = float(actual[3])
    manager = AuthSidecarManager(str(path))
    legacy_hash = compute_legacy_state_hash(["key:legacy-nonce"])
    signature = compute_hmac(1, 1, legacy_hash, manager.secret)
    manager.sidecar_path.write_text(json.dumps({
        "version": 1, "monotonic_counter": 1,
        "state_hash": legacy_hash, "hmac_signature": signature,
    }), encoding="utf-8")
    with pytest.raises(sqlite3.IntegrityError, match="Legacy approval sidecar"):
        SQLiteReplayStore(path)
    migrated = SQLiteReplayStore.migrate_legacy_store(
        path, expected_db_sha256=hashlib.sha256(path.read_bytes()).hexdigest()
    )
    assert migrated.consume("key", "legacy-nonce", "legacy-digest") is False
    assert json.loads(manager.sidecar_path.read_text())["version"] == 2


def test_provisioning_refuses_existing_partial_state(tmp_path):
    path = tmp_path / "partial.sqlite"
    Path(str(path) + ".auth.json").write_text("{}", encoding="utf-8")
    with pytest.raises(sqlite3.IntegrityError, match="Refusing to initialise"):
        SQLiteReplayStore.initialize_store(path)


def test_simulated_full_disk_during_sidecar_save_leaves_store_fail_closed(tmp_path, monkeypatch):
    path = tmp_path / "disk-full.sqlite"
    store = provision(path)

    def disk_full(self, counter, rows):
        raise OSError("No space left on device")

    monkeypatch.setattr(AuthSidecarManager, "commit", disk_full)
    with pytest.raises(OSError, match="No space left"):
        store.consume("key", "not-yet-authorised", "digest")

    # SQLite committed before sidecar publication. Neither deleting files nor
    # constructing a new store may silently heal the mismatch.
    with sqlite3.connect(path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM consumed_approvals WHERE nonce='not-yet-authorised'"
        ).fetchone()[0] == 1
    with pytest.raises(sqlite3.IntegrityError, match="state hash mismatch"):
        SQLiteReplayStore(path)
    assert Path(str(path) + ".auth.json").exists()


def test_deleting_database_and_sidecar_but_leaving_writer_marker_blocks_reprovision(tmp_path):
    path = tmp_path / "erased.sqlite"
    store = provision(path)
    assert store.consume("key", "consumed", "digest") is True
    Path(str(path) + ".auth.json").unlink()
    path.unlink()
    assert Path(str(path) + ".writer.lock").exists()
    with pytest.raises(sqlite3.IntegrityError, match="already exists"):
        SQLiteReplayStore.initialize_store(path)


def test_valid_database_and_sidecar_copy_to_another_path_is_rejected(tmp_path):
    source = tmp_path / "source.sqlite"
    destination = tmp_path / "destination.sqlite"
    source_store = provision(source)
    assert source_store.consume("key", "source-nonce", "digest") is True
    destination.write_bytes(source.read_bytes())
    Path(str(destination) + ".auth.json").write_bytes(
        Path(str(source) + ".auth.json").read_bytes()
    )
    with pytest.raises(sqlite3.IntegrityError, match="store identity"):
        SQLiteReplayStore(destination)


def test_running_approval_store_detects_restored_older_valid_pair(tmp_path):
    import shutil

    path = tmp_path / "rollback.sqlite"
    store = provision(path)
    assert store.consume("key", "first", "digest-1") is True
    db_backup = tmp_path / "approval.snapshot"
    sidecar_backup = tmp_path / "approval.auth.snapshot"
    shutil.copy2(path, db_backup)
    shutil.copy2(str(path) + ".auth.json", sidecar_backup)

    assert store.consume("key", "second", "digest-2") is True
    shutil.copy2(db_backup, path)
    shutil.copy2(sidecar_backup, str(path) + ".auth.json")

    with pytest.raises(sqlite3.IntegrityError, match="counter rollback"):
        store.consume("key", "third", "digest-3")
