"""Synthetic Ed25519 requester-proof fixtures for tests and verification harnesses.

These ephemeral keys are deliberately test-only. Production callers must supply
keys and delegation contexts from their independently governed trust registry.
"""
from __future__ import annotations

import time
from cryptography.hazmat.primitives.asymmetric import ed25519

from core.identity import (
    DelegationChainVerifier,
    sign_delegation_link,
    sign_requester_action,
)


def create_action_proof(
    *,
    key_id: str,
    nonce: str,
    transaction_digest: str,
    action_id: str,
    target_id: str,
    scope: str,
    proposed_delta: float,
    authority=None,
    requester_private_key=None,
    now: float | None = None,
):
    """Return a verifier-issued synthetic authority and matching requester proof."""
    check_time = time.time() if now is None else float(now)
    if authority is None:
        root_private = ed25519.Ed25519PrivateKey.generate()
        requester_private_key = ed25519.Ed25519PrivateKey.generate()
        root_id = "synthetic-test-root"
        requester_id = f"synthetic-test-requester-{key_id}"
        link = sign_delegation_link(
            private_key=root_private,
            issuer=root_id,
            subject=requester_id,
            allowed_scopes=(scope,),
            max_alpha_cap=1.0,
            issued_at=check_time - 1.0,
            expires_at=check_time + 300.0,
        )
        verifier = DelegationChainVerifier(
            {root_id: root_private.public_key(), requester_id: requester_private_key.public_key()},
            trusted_roots=(root_id,),
        )
        authority = verifier.verify([link], required_scope=scope, now=check_time)
    elif requester_private_key is None:
        raise ValueError("An existing authority requires its leaf requester's private key")

    proof = sign_requester_action(
        requester_private_key,
        requester_id=authority.requester_id,
        key_id=key_id,
        nonce=nonce,
        transaction_digest=transaction_digest,
        action_id=action_id,
        target_id=target_id,
        scope=scope,
        proposed_delta=proposed_delta,
        issued_at=check_time - 1.0,
        expires_at=check_time + 300.0,
    )
    return authority, proof
