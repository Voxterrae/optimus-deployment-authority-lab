# Optimus Deployment Authority Guard LAB 0.2

Independent experimental research by Voxterrae / HUB_Optimus — Benjamin Gerrit Hoff.
Published for technical review on 31 December 2026. **Not a production control, not a Google product or endorsement.**

## Purpose
Possession of source code or identical artifact bytes does not grant authorization to deploy into an independently protected environment. This offline LAB separates signed build provenance from a separate short-lived, single-use deployment authorization bound to artifact, source revision, destination and authenticated principal.

## New in 0.2
- Atomic permit consumption, inert simulated effect and signed receipt in one SQLite transaction.
- Separate Ed25519 receipt key; exact request fingerprint and original receipt recovery without executing another effect, including after permit expiry.
- Fail-closed validation of context, state, revocation and signatures; legacy admission cannot consume 0.2 state.
- Eight simultaneous synthetic requests: one simulated effect, seven replay denials.

## Reproduce
With Python 3.12 and cryptography already installed (tested 3.12.16 / 50.0.0):

```sh
sha256sum -c SHA256SUMS
python verify_lab.py
python demo.py
```

[Validation receipt](receipt.json): 88/88 tests (45 regression, 43 new), no failures, errors or skips. [Full test log](final-test.log) and [demo receipt](demo-receipt.json) record synthetic results. Each demo uses fresh ephemeral keys. No production credentials, artifact execution, provider API or real deployment. The example public receipt key is synthetic, not a production trust anchor.

## Boundary
The trusted harness supplies policy, identity, clock and state. A simulated SQLite row is not a cloud deployment. This does not demonstrate OS-level isolation, rollback-resistant distributed state, real remote reconciliation or control over execution on another party's infrastructure. Production requires independently enforced admission, secure key custody, workload identity, fresh revocation and idempotent remote reconciliation. See [design](docs/DESIGN.md).

## Existing controls and standards
- [Google Cloud Binary Authorization](https://docs.cloud.google.com/binary-authorization/docs/overview)
- [Cloud Deploy external approval](https://docs.cloud.google.com/deploy/docs/integrating)
- [SLSA v1.2 provenance](https://slsa.dev/spec/v1.2/provenance)
- [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations)

Potential complement to existing admission controls, not a claim about a Gemini incident, Google vulnerability, native integration or vendor approval.

## Rights and scope
Public technical-review snapshot of a standalone experimental LAB. No new license is granted. The HUB_Optimus core is not included. No claim is made of exclusive rights in common cryptographic standards or third-party components; respect their existing licenses. All deployment and commercial-use decisions remain separate.
[Version 0.1 immutable snapshot](https://github.com/Voxterrae/optimus-deployment-authority-lab/tree/893cc2f15f44f30aeb53ead3a10c31bd67caad69).
