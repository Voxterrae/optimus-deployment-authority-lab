# Deployment Authority Guard LAB 0.2 — 30 December 2026

Scope: isolated simulation of the deployment gate, not a production deployment.
Preserve 0.1 and its 45 tests. Reuse Founder Authority principles (trusted
immutable revision and independent approval), not production credentials or workflows.
Public 0.1: https://github.com/Voxterrae/optimus-deployment-authority-lab/tree/893cc2f15f44f30aeb53ead3a10c31bd67caad69

Approach: source-only protections do not control an independently protected
target. Simulate an admission service and execute only an inert SQLite target
effect in the same transaction as the single-use permit. Real cloud adapter
is deliberately excluded: it requires independent production admission,
identity and current revocation, provider access and separate authorization.

The trusted harness supplies policy, authenticated destination/principal,
clock, independent receipt key and state path; requests supply artifact bytes
and signed wire records only. Use v1 attestation and permit verification,
including strict wire parsing. After acquiring transaction, validate with
trusted time, check revocation, insert unique consumption and one synthetic
effect plus signed receipt atomically. No effect on denial; replay denied.
Separate recovery by permit UUID/request fingerprint/authenticated context
retrieves original signed receipt only (even after expiry or revocation);
never reruns a deploy. No automatic recreation of lost state. A corrupted
receipt fails verification. State must be created by an independent admin.

The simulation uses actual Ed25519/SQLite but no real deployment, no code
execution from artifact bytes, no external APIs, no repo or permissions changes.
No physical X270 run or Google integration. All keys ephemeral. SQLite is the
trusted boundary in this model; this does not demonstrate OS-level isolation,
rollback resistance, reliable wall clock, true external protected target or
atomicity with a remote platform. Production requires separately protected
keys and enforced target-side admission, authenticated workload identity,
rollback-resistant state and idempotent reconciliation.
