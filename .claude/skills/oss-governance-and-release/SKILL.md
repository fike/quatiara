---
name: oss-governance-and-release
description: "Audits quatiara Apache-2.0/OpenSSF compliance, runs cargo-deny/DCO/uirapia checks, verifies quatiara-first GitHub launch order, and cuts SLSA releases."
license: Apache-2.0
---

# Open-Source Governance & Verifiable Release Workflow (`quatiara`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Steps

1. **Pre-Publish OpenSSF & Apache-2.0 Audit:**
   - Verify `LICENSE`, `NOTICE`, `SECURITY.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `.github/CODEOWNERS`, `deny.toml`, and `uirapia.toml`.
   - Confirm DCO `Signed-off-by` trailers, clean licensing, anti-panic lints, and zero findings via the unified pre-PR gate:
     ```bash
     ./scripts/verify.sh --strict
     ```

2. **Publish `quatiara` First Before Downstream Repositories:**
   - Downstream `ibitus-os` and `boasaba` CI jobs check out `fike/quatiara`. Dry-run and execute the unified launcher from sibling `../ibitus-os`:
     ```bash
     ../ibitus-os/scripts/bootstrap-github-repos.sh --dry-run
     ```
   - Confirm `main` branch protection (`Verify Contracts, Policy & Rust Crate`, `Verify DCO Signed-off-by`), Private Vulnerability Reporting, Dependabot, and Secret Scanning + Push Protection.

3. **Cut a Verifiable SemVer Release (`vX.Y.Z`):**
   - Validate SemVer impact on `.proto`, `.wit`, `policy/cedar/`, and Rust APIs, update `CHANGELOG.md`, run `./scripts/release-check.sh --tag vX.Y.Z` (validates SARIF 2.1.0 via `uirapia scan . --format sarif`, plus CycloneDX 1.6 SBOM via `uirapia sbom` when `uirapia >= 0.2.0` is installed), push tag `vX.Y.Z`, and verify `.github/workflows/release.yml` produces `SHA256SUMS.txt`, SLSA Build Provenance, and `SHA256SUMS.txt.sigstore.json`.
