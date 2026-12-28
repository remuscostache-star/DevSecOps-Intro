# Lab 8 — Supply Chain: Signing, Tampering, and Attestation

## Task 1
* **Signed Digest:** `localhost:5000/juice-shop@sha256:28870b9d2bec49e605d6ebbf4b22ed1ec1ca0a72347ef19217bbbb21ea44e3fe` (selected by filtering for the `localhost:5000/` registry manifest digest rather than the upstream Docker Hub multi-arch index).
* **Original Verification:** `cosign verify` succeeded (`The cosign claims were validated`, `The signatures were verified against the specified public key`).
* **Tamper Test:** Overwriting `:v20.0.0` with `alpine:3.20` changed the digest to `localhost:5000/juice-shop@sha256:c64c687cbea9300178b30c95835354e34c4e4febc4badfe27102879de0483b5e`, failing verification with `Error: no signatures found`. Re-running `cosign verify` against the original `sha256:28870b9d...` digest still succeeded.
* **Why Digest Binding Matters:** Cosign binds the cryptographic signature to the immutable content hash (`sha256` digest) of the image manifest, not to the mutable tag string. If signatures were bound to tags like `v20.0.0`, an attacker with registry push access could overwrite the tag with a malicious image and reuse the old signature.

## Task 2
* **Component Counts:** Original SBOM: `3069` components; Extracted from attestation: `3069` components.
* **Verified `predicateType` Values:**
  * CycloneDX SBOM: `https://cyclonedx.org`
  * SLSA Provenance: `https://slsa.dev`
* **Decoded Statement Fields:**
  * `_type`: `https://in-toto.io` (filled in automatically by Cosign's in-toto wrapper).
  * `subject`: `localhost:5000/juice-shop` with digest `sha256:28870b9d2bec49e605d6ebbf4b22ed1ec1ca0a72347ef19217bbbb21ea44e3fe` (resolved and populated by Cosign from the target image digest).
  * `predicateType`: `https://cyclonedx.org` and `https://slsa.dev` (derived from the `--type` flag we supplied).
* **Incident Response (3 AM Log4Shell Scenario):** Unlike a plain signature that only proves authenticity, a signed SBOM attestation lets you query the exact dependency inventory of all 2,000 images in seconds without pulling or rescanning every container. For this to work at 3 AM, every build pipeline must have consistently generated and attached accurate SBOM attestations at build time, and your cluster admission policy must block unsigned/unattested images.

## Bonus
* **Verification Output:**
  * Original tarball: `Verified OK`
  * Modified tarball (without re-signing): `Error: failed to verify signature: could not verify message: invalid signature when validating ASN.1 encoded signature`
* **Files Needed by Consumer:** The consumer needs the artifact (`my-tool.tar.gz`) plus the signature bundle (`my-tool.tar.gz.bundle`) and the signer's public key (`cosign.pub`). The `.bundle` can travel over the same channel/CDN as the artifact, while `cosign.pub` must be distributed over a separate trusted channel (or pinned in docs/package managers) so an attacker who compromises the CDN cannot swap both the script and the key.
* **Safe Install Instructions:** Users should download the tarball, bundle, and pinned public key separately, run `cosign verify-blob --key cosign.pub --bundle my-tool.tar.gz.bundle my-tool.tar.gz`, and only extract/execute after seeing `Verified OK`—never piping `curl | bash`. Most projects skip verifying the signature before execution (or distribute the public key on the exact same compromised mirror as the script).
