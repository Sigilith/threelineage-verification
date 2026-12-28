#!/usr/bin/env python3
"""Transaction authorization and durable, authenticated approval replay store."""

import contextlib
import fcntl
import hashlib
import hmac
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from core.auth_sidecar import AuthSidecarManager
from core.identity import RequesterActionProof, verify_requester_action


class SQLiteReplayStore:
    """SQLite nonce store whose complete authoritative rows are HMAC-bound."""

    _TABLE_SQL = """
        CREATE TABLE consumed_approvals (
            key_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            transaction_digest TEXT NOT NULL,
            consumed_at REAL NOT NULL,
            PRIMARY KEY (key_id, nonce)
        )
    """

    def __init__(self, path: str | Path):
        self.path = str(path)
        self.sidecar = AuthSidecarManager(self.path)
        self.lock_path = self.path + ".writer.lock"
        with self._exclusive_lock():
            if not Path(self.path).is_file():
                raise sqlite3.IntegrityError(
                    "Persistence integrity check failed: approval database missing; restore a trusted backup"
                )
            if not self.sidecar.exists():
                raise sqlite3.IntegrityError(
                    "Persistence integrity check failed: authentication sidecar missing"
                )
            with contextlib.closing(self._connect()) as db:
                try:
                    self._validate_schema(db)
                    rows = self._get_all_rows(db)
                    self._counter = self.sidecar.load_and_verify(rows)
                except Exception as exc:
                    raise sqlite3.IntegrityError(
                        f"Persistence integrity check failed: {exc}"
                    ) from exc

    @classmethod
    def initialize_store(cls, path: str | Path) -> "SQLiteReplayStore":
        """Explicitly provision a brand-new store; never use for recovery."""
        path = str(path)
        sidecar_path = Path(path + ".auth.json")
        db_path = Path(path)
        if db_path.exists() or sidecar_path.exists() or Path(path + ".writer.lock").exists():
            raise sqlite3.IntegrityError(
                "Refusing to initialise: database or authentication sidecar already exists"
            )
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        manager = AuthSidecarManager(path)
        with open(path + ".writer.lock", "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                if db_path.exists() or sidecar_path.exists():
                    raise sqlite3.IntegrityError("Store appeared during provisioning")
                with contextlib.closing(sqlite3.connect(path)) as db:
                    db.execute(cls._TABLE_SQL)
                    db.commit()
                manager.commit(0, [])
            except Exception:
                # Do not remove partial state automatically: retain it for diagnosis.
                raise
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        return cls(path)

    @classmethod
    def migrate_legacy_store(cls, path: str | Path, *, expected_db_sha256: str) -> "SQLiteReplayStore":
        """One-time v1->v2 migration, gated by a hash from an independent trusted backup."""
        path = str(path)
        if not isinstance(expected_db_sha256, str) or len(expected_db_sha256) != 64:
            raise ValueError("Migration requires an independently verified database SHA-256")
        if Path(path + "-wal").exists() or Path(path + "-shm").exists():
            raise sqlite3.IntegrityError("Legacy migration requires an offline checkpointed database without WAL/SHM files")
        manager = AuthSidecarManager(path)
        if not Path(path).is_file() or not manager.exists():
            raise sqlite3.IntegrityError("Legacy migration requires both database and sidecar")
        with open(path + ".writer.lock", "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                actual_db_sha256 = hashlib.sha256(Path(path).read_bytes()).hexdigest()
                if not hmac.compare_digest(actual_db_sha256, expected_db_sha256.lower()):
                    raise sqlite3.IntegrityError("Legacy migration database hash does not match trusted checkpoint")
                with contextlib.closing(sqlite3.connect(path)) as db:
                    db.execute("BEGIN IMMEDIATE")
                    cls._validate_schema(db)
                    rows = cls._read_rows(db)
                    counter = manager.load_and_verify(rows, allow_legacy=True)
                    sidecar_data = manager._read()
                    if sidecar_data.get("version") != 1:
                        raise sqlite3.IntegrityError("Migration accepts only a verified v1 sidecar")
                    manager.commit(counter + 1, rows)
                    db.execute("COMMIT")
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        return cls(path)

    @contextlib.contextmanager
    def _exclusive_lock(self):
        parent = os.path.dirname(os.path.abspath(self.lock_path))
        os.makedirs(parent, exist_ok=True)
        with open(self.lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _connect(self):
        # mode=rw prevents SQLite from silently creating a missing database.
        uri = Path(self.path).resolve().as_uri() + "?mode=rw"
        db = sqlite3.connect(uri, uri=True, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @classmethod
    def _validate_schema(cls, db) -> None:
        table = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='consumed_approvals'"
        ).fetchone()
        if table is None:
            raise sqlite3.DatabaseError("Integrity failure: consumed_approvals table missing")
        normalise_sql = lambda value: re.sub(r"\s+", " ", value).strip().upper()
        if normalise_sql(table[0]) != normalise_sql(cls._TABLE_SQL):
            raise sqlite3.DatabaseError("Integrity failure: approval table definition altered")
        columns = db.execute("PRAGMA table_xinfo(consumed_approvals)").fetchall()
        expected = [
            ("key_id", "TEXT", 1, 1, 0),
            ("nonce", "TEXT", 1, 2, 0),
            ("transaction_digest", "TEXT", 1, 0, 0),
            ("consumed_at", "REAL", 1, 0, 0),
        ]
        actual = [(r[1], str(r[2]).upper(), r[3], r[5], r[6]) for r in columns]
        if actual != expected:
            raise sqlite3.DatabaseError("Integrity failure: approval table schema or primary key altered")
        triggers = db.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='consumed_approvals'"
        ).fetchall()
        if triggers:
            raise sqlite3.DatabaseError("Integrity failure: approval table has unexpected triggers")
        duplicates = db.execute(
            "SELECT key_id, nonce FROM consumed_approvals GROUP BY key_id, nonce HAVING COUNT(*) > 1 LIMIT 1"
        ).fetchone()
        if duplicates is not None:
            raise sqlite3.DatabaseError("Integrity failure: duplicate approval identity")

    @staticmethod
    def _read_rows(db) -> list[dict]:
        rows = db.execute(
            "SELECT key_id, nonce, transaction_digest, consumed_at "
            "FROM consumed_approvals ORDER BY key_id, nonce"
        ).fetchall()
        result = []
        seen = set()
        for key_id, nonce, digest, consumed_at in rows:
            if not all(isinstance(v, str) and v for v in (key_id, nonce, digest)):
                raise sqlite3.DatabaseError("Integrity failure: invalid approval row values")
            identity = (key_id, nonce)
            if identity in seen:
                raise sqlite3.DatabaseError("Integrity failure: duplicate approval identity")
            seen.add(identity)
            if type(consumed_at) not in (int, float):
                raise sqlite3.DatabaseError("Integrity failure: invalid approval timestamp")
            result.append({
                "key_id": key_id, "nonce": nonce,
                "transaction_digest": digest, "consumed_at": float(consumed_at),
            })
        return result

    def _get_all_rows(self, db_conn=None) -> list[dict]:
        if db_conn is not None:
            return self._read_rows(db_conn)
        with contextlib.closing(self._connect()) as db:
            self._validate_schema(db)
            return self._read_rows(db)

    def _get_all_nonces(self, db_conn=None) -> list:
        """Compatibility helper; identity strings are never used for v2 integrity."""
        return [f"{r['key_id']}:{r['nonce']}" for r in self._get_all_rows(db_conn)]

    def _lookup_nonce_locked(self, key_id: str, nonce: str) -> str | None:
        """Return the stored transaction digest for a nonce after full integrity verification."""
        with contextlib.closing(self._connect()) as db:
            self._validate_schema(db)
            rows = self._get_all_rows(db)
            counter = self.sidecar.load_and_verify(rows)
            if counter < self._counter:
                raise sqlite3.IntegrityError(
                    "Persistence integrity failure: running approval store detected counter rollback"
                )
            self._counter = counter
            matches = [
                row for row in rows
                if row["key_id"] == key_id and row["nonce"] == nonce
            ]
            if len(matches) > 1:
                raise sqlite3.IntegrityError("Persistence integrity failure: duplicate approval identity")
            return matches[0]["transaction_digest"] if matches else None

    def _nonce_exists_locked(self, key_id: str, nonce: str) -> bool:
        return self._lookup_nonce_locked(key_id, nonce) is not None

    def reconcile_pending(self, ledger: Any) -> dict[str, int]:
        """Resolve crash-interrupted PENDING records against the authenticated nonce store.

        A matching durable nonce row becomes COMMITTED; an absent row becomes ABORTED.
        Missing identity fields or any store-integrity uncertainty remain
        RECONCILIATION_REQUIRED and never become an approval.
        """
        counts = {"committed": 0, "aborted": 0, "required": 0, "already_terminal": 0}
        terminal = {"COMMITTED", "ABORTED", "RECONCILIATION_REQUIRED", "DENIED", "REPLAY_REJECTED", "REJECTED"}
        with self._exclusive_lock():
            for pending in ledger.records:
                if pending.approval_state != "PENDING":
                    continue
                records_now = ledger.records
                if any(
                    later.seq > pending.seq
                    and later.approval_key_id == pending.approval_key_id
                    and later.approval_nonce == pending.approval_nonce
                    and later.approval_state in terminal
                    for later in records_now
                ):
                    counts["already_terminal"] += 1
                    continue
                if not pending.approval_key_id or not pending.approval_nonce or not pending.permit_digest:
                    ledger.append_transition(pending, "RECONCILIATION_REQUIRED")
                    counts["required"] += 1
                    continue
                stored_digest = self._lookup_nonce_locked(
                    pending.approval_key_id, pending.approval_nonce
                )
                if stored_digest is None:
                    ledger.append_transition(pending, "ABORTED")
                    counts["aborted"] += 1
                elif hmac.compare_digest(stored_digest, pending.permit_digest):
                    ledger.append_transition(pending, "COMMITTED")
                    counts["committed"] += 1
                else:
                    ledger.append_transition(pending, "RECONCILIATION_REQUIRED")
                    counts["required"] += 1
        return counts

    def consume(self, key_id: str, nonce: str, digest: str) -> bool:
        if not all(isinstance(v, str) and v for v in (key_id, nonce, digest)):
            raise ValueError("key_id, nonce and digest must be non-empty strings")
        with self._exclusive_lock():
            return self._consume_locked(key_id, nonce, digest)

    def _consume_locked(self, key_id: str, nonce: str, digest: str) -> bool:
        with contextlib.closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._validate_schema(db)
                rows = self._get_all_rows(db)
                counter = self.sidecar.load_and_verify(rows)
                if counter < self._counter:
                    raise sqlite3.IntegrityError(
                        "Persistence integrity failure: running approval store detected counter rollback"
                    )
                self._counter = counter
                # Explicit duplicate check is mandatory; never rely only on SQLite PKs.
                if any(r["key_id"] == key_id and r["nonce"] == nonce for r in rows):
                    db.execute("ROLLBACK")
                    return False
                db.execute(
                    "INSERT INTO consumed_approvals "
                    "(key_id, nonce, transaction_digest, consumed_at) VALUES (?, ?, ?, ?)",
                    (key_id, nonce, digest, time.time()),
                )
                updated_rows = self._get_all_rows(db)
                db.execute("COMMIT")
            except sqlite3.IntegrityError:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                # Duplicate approvals are handled by the explicit identity check
                # above. Any SQL integrity exception is an unexpected failure.
                raise
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            # If sidecar publication fails after DB commit, remain fail-closed.
            self.sidecar.commit(counter + 1, updated_rows)
            self._counter = counter + 1
            return True

    @staticmethod
    def bind_envelope_digest(
        transaction_digest: str,
        alpha: float,
        permitted_delta: float,
        verdict: str,
        authority: Any = None,
        target_id: str = "",
        scope: str = "",
        requester_proof_digest: str = "",
    ) -> str:
        import hashlib
        import json
        canonical = json.dumps({
            "transaction_digest": transaction_digest,
            "alpha": round(float(alpha), 6),
            "permitted_delta": round(float(permitted_delta), 8),
            "verdict": str(verdict),
            "root_principal": str(authority.root_principal) if authority is not None else "UNBOUND",
            "requester_id": str(authority.requester_id) if authority is not None else "UNBOUND",
            "chain_digest": str(authority.chain_digest) if authority is not None else "0" * 64,
            "target_id": target_id,
            "scope": scope,
            "requester_proof_digest": requester_proof_digest,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def consume_attenuated(
        self, key_id: str, nonce: str, transaction_digest: str, envelope: Any,
        ledger: Any = None, action_id: str | None = None,
        proposed_delta: float = 0.0, authority: Any = None,
        target_id: str | None = None, scope: str | None = None,
        requester_proof: RequesterActionProof | None = None,
    ) -> tuple[bool, str]:
        action_id_value = action_id or f"{key_id}:{nonce}"
        permitted = envelope.verdict.value in ("PERMIT_FULL", "PERMIT_ATTENUATED")
        proof_digest = ""
        proof_error = None
        if permitted:
            if not target_id or not scope or authority is None or requester_proof is None:
                proof_error = "Requester action proof, target, scope, and verified authority are required"
            else:
                try:
                    proof_digest = verify_requester_action(
                        requester_proof, authority,
                        key_id=key_id, nonce=nonce,
                        transaction_digest=transaction_digest,
                        action_id=action_id_value, target_id=target_id, scope=scope,
                        proposed_delta=proposed_delta,
                    )
                except (ValueError, TypeError) as exc:
                    proof_error = str(exc)

        bound_digest = self.bind_envelope_digest(
            transaction_digest, envelope.alpha, envelope.permitted_delta,
            envelope.verdict.value, authority,
            target_id=target_id or "", scope=scope or "",
            requester_proof_digest=proof_digest,
        )
        record_args = {
            "action_id": action_id_value,
            "permit_digest": bound_digest,
            "proposed_delta": proposed_delta,
            "envelope": envelope,
            "authority": authority,
            "approval_context": {
                "key_id": key_id,
                "nonce": nonce,
                "transaction_digest": bound_digest,
                "target_id": target_id or "",
                "scope": scope or "",
                "requester_proof_digest": proof_digest,
            },
        }
        if not permitted or proof_error is not None:
            if ledger is not None:
                ledger.append(**record_args, approval_state="DENIED")
            return False, bound_digest

        if ledger is None:
            return self.consume(key_id, nonce, bound_digest), bound_digest

        # Serialize the ledger prepare and nonce consume under the same writer lock.
        # If the process dies or final evidence publication fails, PENDING remains
        # an explicit UNKNOWN state; execution must require a COMMITTED record.
        with self._exclusive_lock():
            if self._nonce_exists_locked(key_id, nonce):
                ledger.append(**record_args, approval_state="REPLAY_REJECTED")
                return False, bound_digest
            ledger.append(**record_args, approval_state="PENDING")
            accepted = self._consume_locked(key_id, nonce, bound_digest)
            if not accepted:
                ledger.append(**record_args, approval_state="REJECTED")
                return False, bound_digest
            ledger.append(**record_args, approval_state="COMMITTED")
            return True, bound_digest
