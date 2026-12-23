#!/usr/bin/env python3
"""HMAC-authenticated sidecar for the SQLite approval replay store."""

import hashlib
import hmac
import json
import os
from pathlib import Path


def get_hmac_secret() -> bytes:
    env_secret = os.environ.get("GUARDIAN_HMAC_SECRET")
    if not env_secret:
        raise ValueError("GUARDIAN_HMAC_SECRET is required; no fallback secret is permitted")
    secret = env_secret.encode("utf-8")
    if len(secret) < 32:
        raise ValueError("GUARDIAN_HMAC_SECRET must contain at least 32 UTF-8 bytes")
    return secret


def _canonical_rows(rows: list[dict]) -> bytes:
    normalized = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "key_id", "nonce", "transaction_digest", "consumed_at"
        }:
            raise ValueError("Invalid approval row schema")
        key_id, nonce, digest = row["key_id"], row["nonce"], row["transaction_digest"]
        consumed_at = row["consumed_at"]
        if not all(isinstance(v, str) and v for v in (key_id, nonce, digest)):
            raise ValueError("Approval identity and digest fields must be non-empty strings")
        if type(consumed_at) not in (int, float):
            raise ValueError("Invalid approval consumed_at")
        normalized.append({
            "key_id": key_id,
            "nonce": nonce,
            "transaction_digest": digest,
            "consumed_at": float(consumed_at),
        })
    normalized.sort(key=lambda r: (r["key_id"], r["nonce"]))
    identities = [(r["key_id"], r["nonce"]) for r in normalized]
    if len(identities) != len(set(identities)):
        raise ValueError("Duplicate approval identity detected")
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compute_state_hash(rows: list[dict]) -> str:
    """Hash every authoritative field using unambiguous canonical JSON."""
    return hashlib.sha256(_canonical_rows(rows)).hexdigest()


def compute_legacy_state_hash(nonces: list) -> str:
    """Version-1 compatibility only; preserves the historical delimiter encoding."""
    h = hashlib.sha256()
    for nonce in sorted(str(n) for n in nonces):
        h.update(nonce.encode("utf-8"))
    return h.hexdigest()


def compute_hmac(
    version: int, monotonic_counter: int, state_hash: str,
    secret: bytes, store_id: str | None = None,
) -> str:
    if version == 1:
        payload = f"{version}:{monotonic_counter}:{state_hash}".encode("utf-8")
    else:
        if not isinstance(store_id, str) or not store_id:
            raise ValueError("Version-2 sidecar requires a store identity")
        payload = json.dumps(
            [version, monotonic_counter, state_hash, store_id],
            separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


class AuthSidecarManager:
    def __init__(self, db_path: str):
        self.db_path = Path(db_path)
        self.sidecar_path = Path(str(db_path) + ".auth.json")
        self.store_id = hashlib.sha256(os.path.realpath(str(db_path)).encode("utf-8")).hexdigest()
        self.secret = get_hmac_secret()

    def exists(self) -> bool:
        return self.sidecar_path.exists()

    def _read(self) -> dict:
        if not self.sidecar_path.exists():
            raise ValueError(f"Integrity failure: Missing authentication sidecar for {self.db_path}")
        try:
            with open(self.sidecar_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as exc:
            raise ValueError(f"Integrity failure: Corrupt sidecar JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("Integrity failure: sidecar must be an object")
        return data

    def load_and_verify(self, rows: list[dict], *, allow_legacy: bool = False) -> int:
        data = self._read()
        version = data.get("version")
        counter = data.get("monotonic_counter")
        stored_hash = data.get("state_hash")
        stored_hmac = data.get("hmac_signature")
        if type(version) is not int or version not in (1, 2):
            raise ValueError("Integrity failure: unsupported sidecar version")
        if type(counter) is not int or counter < 0 or not all(
            isinstance(v, str) for v in (stored_hash, stored_hmac)
        ):
            raise ValueError("Integrity failure: incomplete sidecar schema fields")
        if version == 2 and data.get("store_id") != self.store_id:
            raise ValueError("Integrity failure: approval store identity does not match this path")
        expected = compute_hmac(version, counter, stored_hash, self.secret, data.get("store_id"))
        if not hmac.compare_digest(expected, stored_hmac):
            raise ValueError("Integrity failure: HMAC signature mismatch")
        if version == 1:
            if not allow_legacy:
                raise ValueError("Legacy approval sidecar requires explicit migration")
            legacy_nonces = [f"{r['key_id']}:{r['nonce']}" for r in rows]
            actual_hash = compute_legacy_state_hash(legacy_nonces)
        else:
            actual_hash = compute_state_hash(rows)
        if not hmac.compare_digest(actual_hash, stored_hash):
            raise ValueError("Integrity failure: approval row state hash mismatch")
        return counter

    def commit(self, new_counter: int, rows: list[dict]) -> None:
        if type(new_counter) is not int or new_counter < 0:
            raise ValueError("Invalid sidecar counter")
        state_hash = compute_state_hash(rows)
        version = 2
        signature = compute_hmac(version, new_counter, state_hash, self.secret, self.store_id)
        payload = {
            "version": version,
            "monotonic_counter": new_counter,
            "state_hash": state_hash,
            "store_id": self.store_id,
            "hmac_signature": signature,
        }
        self.sidecar_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.sidecar_path.with_name(self.sidecar_path.name + ".tmp")
        with open(temp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, self.sidecar_path)
        dir_fd = os.open(str(self.sidecar_path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
