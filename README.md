# Optimus Deployment Authority Guard LAB 0.1

Independent experimental research by Voxterrae / HUB_Optimus — Benjamin Gerrit Hoff.
Published for technical review on 30 December 2026. **Not a production control, not a Google product or endorsement.**

## Purpose
Possession of identical source code or artifact bytes does not grant authorization to deploy into an independently protected environment. This offline example separates signed build provenance from a second, destination- and principal-bound, short-lived, single-use deployment authorization.

## Reproduce
With Python 3.12 and the `cryptography` package already installed:
```sh
python -m unittest discover -s tests -v
python verify_lab.py
sha256sum -c SHA256SUMS
```
The tests use only synthetic inputs, ephemeral Ed25519 keys, SHA-256 and local SQLite. No provider API, real Google system, production credential or deployment is used.

## Evidence
The [original validation receipt](receipt.json) records 45/45 tests passed. The private archive was independently extracted and all 45 tests re-run before publication. Source hashes are preserved.
- Exact artifact, attestation, repository, revision, signer, deployment destination and requesting identity binding.
- Signature and schema verification, expiration, policy epoch and revocation.
- Denial of duplicate, tampered, malformed and untrusted requests; one admission on concurrent replay.

## Boundary
Trust roots, caller identity, deployment target, clock and state must be supplied by an independently secured admission control plane — not the applicant. This example does not stop someone from running their own copy on their own infrastructure. It does not test any Google service or claim a Gemini leak or vulnerability. State rollback, distributed revocation, actual deployment enforcement, recovery, workload identity, hardware-backed keys, and independent production review remain future work. See the [design](docs/DESIGN.md).

## Existing standards and integration direction
- [Google Cloud Binary Authorization](https://docs.cloud.google.com/binary-authorization/docs/overview)
- [SLSA v1.2 provenance](https://slsa.dev/spec/v1.2/provenance)
- [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations)

This LAB is a potential complement to existing admission controls, not a replacement or a claim that the proposed semantics are native Google features.

## Rights and scope
Public technical-review snapshot of a standalone experimental LAB. No new license is granted. The HUB_Optimus core is not included. No claim is made of exclusive rights in common cryptographic standards or third-party components; respect their existing licenses. All deployment and commercial-use decisions remain separate.
