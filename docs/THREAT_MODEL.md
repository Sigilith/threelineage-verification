# Threat model — RC2.2 candidate

## Assets
- consumed-approval nonce records in SQLite;
- telemetry verifier nonce/timestamp history;
- verifier state envelope and local generation marker;
- runtime HMAC keys and reproducible verification evidence.

## Adversary capabilities considered
- read, modify, insert or delete local persistence records;
- substitute historical telemetry nonces in the persisted envelope;
- restore stale local state while leaving a newer adjacent generation marker;
- remove or corrupt authentication metadata;
- provide a missing, malformed or incorrect runtime HMAC secret;
- trigger ordinary SQLite read/write failures or terminate a process during persistence.

## Controls in this candidate
- HMAC-authenticated canonical verifier-state envelope;
- generation strictly increases on each telemetry state commit;
- telemetry verifier loads and commits exclusively through `VerifierAuthManager`;
- missing/invalid runtime secrets raise `ValueError`; no source-code fallback credentials;
- SQLite read errors are surfaced rather than converted into empty state;
- approval-store sidecars authenticate canonical, length-unambiguous full rows (key ID, nonce, transaction digest and consumed timestamp), not concatenated nonce strings; v2 sidecars are also bound to the canonical database path;
- approval-store startup validates the exact required table schema, primary key, duplicate identities and absence of triggers; duplicate consumption is checked in application code inside the write transaction;
- a missing approval database or sidecar fails closed; provisioning is explicit, refuses pre-existing writer markers and never doubles as recovery; a running instance pins the highest sidecar counter it has observed;
- legacy v1 approval sidecars require an explicit one-off migration, a valid legacy HMAC and a database SHA-256 obtained independently from a trusted offline checkpoint; the legacy hash's delimiter ambiguity means the sidecar alone is insufficient to authorise migration;
- integrity failures reject state loading/consumption rather than silently healing it.

## Telemetry replay store lifecycle

- Provision a new store explicitly with `ReplayProtectedHeartbeatVerifier.initialise_store(path)`; a missing store fails closed.
- Automated replacement of lost replay history is disabled. A wall-clock quarantine is not a security boundary: a forward clock step can expire it early, and a later clock correction can create inconsistent freshness behaviour. Recovery requires restoring a trusted checkpoint or completing a separately authorised identity/key rollover.
- Nonce history is retained rather than pruned by wall-clock timestamps. This avoids replay-history loss and catch-up denial windows after sender/verifier clock jumps. The trade-off is unbounded persistence growth; capacity planning and controlled archival must preserve the replay index.
- Each telemetry store authenticates a path-derived store identity. Copying a valid state/anchor pair to a different store path is rejected. A running verifier also pins its highest observed generation in memory and rejects a lower restored generation.
- A path-derived identity and in-memory generation/counter checks do not detect paired rollback after a full process restart if both local files are restored together. That requires a remote witness, hardware monotonic counter or other independently protected checkpoint. Deleting every local component, including the writer marker, is likewise undetectable without such an external anchor.

## Explicit architectural boundaries

### SQLite / sidecar crash-consistency window

SQLite and the adjacent `.auth.json` sidecar are separate files. POSIX filesystem operations do not provide a single atomic transaction spanning both files. The store commits SQLite and then atomically replaces the sidecar. A crash or full disk between those operations leaves a detectable mismatch and the store remains locked. Do not delete either file or regenerate a sidecar from the database. Recovery procedure: stop every writer; preserve byte-for-byte copies of the database, sidecar, WAL/SHM files and logs; restore a matching database+sidecar pair from a separately protected backup, or have an administrator reconcile against independently retained approval evidence and perform a reviewed migration. If no trusted matching checkpoint exists, keep the store unavailable and re-authorise affected approvals under a new authority/key epoch. There is deliberately no automatic repair that could bless attacker-edited rows.

### Adjacent `.lock` freshness marker

The verifier `.lock` marker resides on the same ordinary filesystem as the authenticated state envelope. The state envelope and marker must report exactly the same generation; a mismatch in either direction fails closed and requires administrative reconciliation. A process interruption between replacing the state envelope and replacing the marker can therefore leave a split pair. The marker can detect partial state truncation, missing components and unanchored state changes while it remains intact. It is not an independent trust anchor. An attacker with unconstrained write access who can restore both files simultaneously can restore an older valid pair. That paired rollback and full-host compromise are out of scope unless an external immutable store, remote witness or hardware monotonic counter is deployed.

## Security claim boundary

Included tests demonstrate only the observed behaviour of this code, under the documented test environment and commands. A passing adversarial harness is not independent assessment, certification, proof of complete threat coverage or proof against all attackers. No claim is made against compromised process memory, privileged host access, stolen runtime keys, or rollback of both local state and marker.
