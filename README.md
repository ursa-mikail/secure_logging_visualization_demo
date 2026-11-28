# YubiVault

A secure-logging demo you can see and touch. Three simulated YubiKeys hold Shamir shares of an Ed25519 key. Any two rebuild it, pass a built-in self-test (BIST), and decrypt a secret. Unplug one and the memory is zeroized. Every step is written to a signed, hash-chained, append-only audit log in Postgres, which you can attack from the UI.

Stack: Rust (axum, tokio-postgres) · PostgreSQL 16 · React (Vite) · nginx · Docker Compose.

## Run it (one word)

Needs Docker with Compose v2. Open a terminal in this folder:

| Do this | Type | Notes |
|---|---|---|
| macOS / Linux / WSL / Git Bash | `. ./activate` once, then `up`, `down`, `clean` | Without `activate`, use `./up`, `./down`, `./clean` |
| Windows cmd / PowerShell | `up`, `down`, `clean` | Run from this folder. Uses `up.cmd` etc. |

- `up`: builds and starts everything, then prints **http://localhost:8088**. The first build takes a few minutes (Rust compile).
- `down`: stops the containers. Your database and audit log are kept.
- `clean`: stops everything and deletes containers, the database volume and the built images. The next `up` starts from a fresh vault and an empty log.

> **Upgrading from an earlier zip?** Run `clean` once. The vault text and log format changed, and an old database would keep the old text.

## What to do in the UI

The progress bar and the yellow coach box tell you the next step at all times.

1. **Plug in key A, then key B** with the switches. The LEDs turn green. Each insertion verifies the share against its commitment and is logged.
2. **Quorum** (2 of 3) triggers the **built-in self-test**: six checks run one by one.
3. The vault **decrypts**: the ciphertext scrambles into the plaintext. The text begins `[WHEN YOU SEE THIS, IT PROVES THE BUILT-IN SELF-TEST (BIST) PASSED]`: the vault never decrypts unless all six tests pass first.
4. **Unplug a key** so only one remains: the seed and plaintext are overwritten, every byte is read back to confirm it is `0x00`, and the text scrambles back into ciphertext (about 3 seconds, then the proof stays on screen). A green `ZEROIZED` entry, marked "wipe verified", is logged. If any byte read back non-zero, a red `ZEROIZE_FAILED` alert is logged instead.
5. **Rotate** the key while the vault is open (BIST-gated, atomic).
6. Press **Verify chain**, then try the **Red team** buttons and verify again.

## What is logged (and what never is)

The log is a custody record of the ceremony, not debug output.

| Logged | Never logged |
|---|---|
| Device serial, share index, share **commitment** (a hash) | Key shares |
| Quorum reached, each BIST verdict | Seed / private key |
| Decrypt, zeroize | AES key |
| Rotation intent, rotation committed (old and new public key, dual signatures) | Plaintext |
| Refusals, blocked mutations, rejected shares, crash recovery | |

Each entry: `hash = SHA-256(prev_hash | seq | timestamp | kind | severity | payload)`, then `Ed25519(audit key, hash)`. Verification recomputes every hash, checks every link to the previous entry, checks sequence continuity (no gaps) and checks every signature.

## Cryptography

- **Secret**: a 32-byte seed. It is the Ed25519 signing key, and an AES-256-GCM key is derived from it with HKDF-SHA256.
- **Shamir 2-of-3** over GF(256), byte by byte (polynomial degree 1, shares at x = 1, 2, 3). One share reveals nothing about the seed.
- **Share commitments**: `SHA-256("yk-share-commit" | index | share)`, checked at insertion. A tampered share is rejected and logged.
- **Vault**: the secret message is AES-256-GCM encrypted, with the vault version bound in as associated data.
- **BIST** (all must pass): SHA-256 known-answer test, Ed25519 known-answer test (RFC 8032), AES-GCM round trip plus tamper rejection, entropy health (monobit and repetition), Shamir reconstruction for all three key pairs, and a check that the reconstructed key matches the vault's public key.
- **Zeroization (checked)**: secrets live in `Zeroizing<…>` buffers (the `zeroize` crate). On quorum loss the reconstructed seed and plaintext are wiped explicitly, then **read back byte by byte** (volatile reads) before the buffers are freed. The result goes into the `ZEROIZED` log entry and drives the green badge. Share copies read from the database, the plaintext copy used during rotation, and new shares are all wiped buffers. The AES key and signing key are never stored: they are wiped as soon as they are used.
- **Rotation**: a new seed is generated, re-split into three new shares, and the secret is re-encrypted under the new key. The old key signs the new public key and the new key signs the old one. Both signatures go into the log entry as a cryptographic bridge.

## Secure atomicity (how it works)

The risk is a half-finished rotation: a new key stored but the log not saying so, or the log claiming a rotation that never happened. The design removes both cases.

1. **One transaction per state change.** `ROTATION_COMMITTED` and the state change (new vault row, new shares, new commitments) happen in a single PostgreSQL transaction. They commit together or not at all. The same is true of every other event: each log append is its own transaction.
2. **Write-ahead intent.** Before doing the work, the backend commits a separate `ROTATION_INTENT` entry carrying a rotation id. That entry survives any crash, so an interrupted operation always leaves evidence.
3. **Optimistic version check.** The vault update is `UPDATE … WHERE version = $old`. If it does not touch exactly one row (a concurrent rotation), the transaction is rolled back.
4. **Gate before change.** The BIST runs before the transaction opens. If it fails, nothing is touched and `BIST_FAILED` plus `ROTATION_ABORTED` are logged.
5. **Serialized, gap-free chain.** Appends take `pg_advisory_xact_lock`, and the next sequence number and previous hash are read inside the transaction. Two writers cannot fork the chain.
6. **Crash recovery.** On startup the backend scans for a `ROTATION_INTENT` with no `COMMITTED`, `ABORTED` or `RECOVERED` outcome. It confirms the vault is unchanged (Postgres already rolled back) and appends `ROTATION_RECOVERED`. RAM is lost on a crash, so secrets are implicitly zeroized, and every key shows as unplugged after restart.
7. **Immutability in the database.** A `BEFORE UPDATE OR DELETE` trigger and a `BEFORE TRUNCATE` trigger reject changes to `audit_log`. Even a compromised app cannot silently edit history. A DBA who disables the trigger is still caught by the hash chain.

**See it:** unlock the vault, then press **Kill the backend mid-rotation**. The process dies with the transaction open. Docker restarts it, and the UI shows the recovery note. The log reads `ROTATION_INTENT` then `ROTATION_RECOVERED`, and the vault is still at the old version, with no half state.

## Red-team panel

| Button | What happens |
|---|---|
| Edit a log row | Postgres refuses (trigger). The attempt is logged as `MUTATION_BLOCKED`. |
| Forge entry as a DB admin | Disables the trigger, edits a row, re-enables it. **Verify chain** flags the entry (`HASH MISMATCH`) and its link turns red. |
| Present a tampered share | The commitment check fails: `SHARE_REJECTED` alert. |
| Inject self-test fault | The next quorum fails the BIST: `BIST_FAILED` and `DECRYPT_REFUSED`. Untick it and the self-test re-runs automatically (if 2 keys are still plugged in). |
| Kill the backend mid-rotation (power-cut test) | Simulates a power cut during a key rotation. The backend dies after writing the new key but before the database commits, so PostgreSQL throws the whole change away. **The vault stays at the old version, so there is no half-rotated state.** It exists to demonstrate the atomicity claim, and it only works while the vault is open. The log shows `CHAOS_CRASH_ARMED`, `ROTATION_INTENT`, then `ROTATION_RECOVERED`, each with a plain-language explanation. |

## Honest limits (it is a demo)

- The "YubiKeys" are simulated. Their shares are stored in a Postgres table, so a database dump reveals them. Real hardware would keep each share on the device.
- The log is signed by a server-held audit key that is not threshold-protected. It detects edits, but it cannot prove that the **latest** entries were not truncated: that would need an external anchor or witnesses.
- Rotation re-issues all three shares at once. A real ceremony would require every custodian to receive their new share physically.
- Share commitments are plain hashes, not Feldman VSS.
- Zeroization is verified for the buffers the app owns. It cannot reach copies inside the Postgres driver or allocator, memory the OS may have paged out, or the plaintext copy sent to the browser. The UI reports exactly this under the wipe proof ("Not covered"). After a crash there is no `ZEROIZED` entry, because a dead process cannot write one: RAM is simply gone.
- The UI keeps the plaintext in browser memory only to animate the wipe, and discards it afterwards.

## Layout

```
backend/    Rust API: shamir, crypto, BIST, audit log, rotation, recovery (src/main.rs)
frontend/   React UI (src/App.jsx, src/styles.css), nginx proxy to /api
docker-compose.yml   db + backend + frontend (backend auto-restarts)
up down clean        the one-word commands (plus .cmd versions for Windows, and `activate`)
```

API (all under `/api`): `GET state, log, verify` · `POST devices/:i/plug, rotate, evaluate, chaos/bist-fault, chaos/tamper, chaos/try-update, chaos/bad-share/:i`.
