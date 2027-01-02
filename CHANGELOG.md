# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to Quatiara are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2027-01-02

### Added

- **CRI Streaming, Stats, `ImageGC` & Hardware Topology Contracts (`#46`)**: Added additive `ibitus.v0` RPCs for `ExecCotis`, `AttachCotis`, `StreamCotisLogs`, `PortForwardCotis`, `GetCotisStats`, `ListCotisStats`, `ImageGC`, `GetStorageDiskUsage`, `GetHardwareInventory`, and `GetTopology`.
- **Datacenter Bonding, Bridge & VRF Contracts (`#47`)**: Added additive `PisanService` Protobuf/gRPC contracts for datacenter link bonding, bridging, and VRF configuration.
- **`RemoveImage`, `orchestrator` Role, Keepalives & Fuzz Replay (`#55`)**: Added `RemoveImage` RPC, the `orchestrator` Cedar role with `CotisExec` authorization, HTTP/2 keepalives on `quatiara::transport`, a `ring` ban in `deny.toml`, and fuzz corpus replay coverage.

### Fixed

- **Validation, Transport Hardening & Mutation Closure (`#43`)**: Hardened field validation and PQ-mTLS transport checks, closed mutation gaps, and enforced reproducible release packaging.
- **Client HTTPS `TCP_NODELAY` (`#50`)**: Enabled `TCP_NODELAY` on client HTTPS connections to avoid Linux delayed-ACK stalls.
- **Release Workflow Fixes (`#55`)**: Fixed release artifact verification and packaging edge cases in `release.yml`.

### Changed

- **Unified 4-Repo Scripts, Sumex CI & Release Gates (`#49`, `#51`, `#52`, `#56`)**: Unified shared verification/packaging scripts across all 4 repositories, added `buf lint`/`buf breaking`, `cargo-semver-checks`, `cargo-deny`, and `quatiara` pin checks, and aligned Sumex and GitHub release workflows.
- **Dependency Refreshes & Documentation (`#37`, `#38`, `#39`, `#40`, `#48`, `#57`)**: Refreshed root and `fuzz/Cargo.lock` dependencies, updated `README.md`, architecture SVG diagrams, cross-project design lineage overview, and crate usage guide for `v0.3.0`.

## [0.2.0] - 2026-12-27

### Added

- **v0.2.0 Contracts, ADRs & Shared Field-Bound Validators (`#25`, `#26`)**: Added Protobuf/gRPC, Cedar policy, and ADR contracts for Day-0 seed, `NodeConfig`, `WatchEvents`, hardware/telemetry health, and signed policy/break-glass overrides, closed remaining v0.2.0 contract gaps, and introduced shared field-bound validators.
- **Sumex CI Cutover & Fuzzing (`#23`, `#28`, `#29`, `#30`)**: Enabled `client-transport` fuzzing and verification parity, added release packaging, SARIF upload, and Scorecard scripts for Sumex Stage 1, added `proto`/`wit`/`policy` inputs for `fuzz-clippy` with offline release packaging, and retired the redundant GitHub Actions `ci.yml` after Sumex CI cutover.

### Fixed

- **Post-Quantum mTLS Transport & Cedar Policy Hardening (`#22`)**: Hardened post-quantum mTLS transport, enforced pure SPIFFE SVIDs, reloadable certificates, SAN/DER verification, and UDS checks, and pinned immutable Cedar `forbid` rules with role and trust-domain binding.
- **Release Signing Order (`#23`)**: Updated release publishing to sign with Cosign before uploading assets.

### Changed

- **Architecture Documentation & Harness Sync**: Synced 10-crate taxonomy, diagrams, Horizon 2 Framekernel guide, portal links, and `tech-writer` harness.

## [0.1.0] - 2026-12-18

### Added

- **Multi-Agent Harness & Zero-Drift Sync (`AGENTS.md`, `proto/AGENTS.md`, `.agents/`, `scripts/sync-agents.sh`)**: Native skills (`author-contract-and-adr`, `tech-writer-docs`, `oss-governance-and-release`, `verify-and-release-gates`, `sync-agent-harness`), subagents (`contract-and-boundary-architect`, `policy-and-spiffe-red-teamer`, `tech-writer`, `release-governance-steward`, `verification-mutant-hunter`), and automated parity projection across Claude Code, Cursor, VS Code, Gemini/Antigravity, and GitHub Copilot.
- **DCO & Verifiable Release Workflows (`.github/workflows/dco.yml`, `.github/workflows/release.yml`)**: Enforced `Signed-off-by` commit verification on PRs/main and added SHA-pinned contract archival with SLSA Build Provenance and keyless Sigstore Cosign signing (Rekor v2 failover).
- **Unified Quality Gates & Anti-Panic Lints (`scripts/verify.sh`, `scripts/release-check.sh`, `Cargo.toml`, `.sumex/pipeline.ts`)**: Enabled `[lints.clippy]` forbidding non-test `unwrap_used`/`expect_used`/`panic`/`dbg_macro`, refactored `.sumex/pipeline.ts` into explicit `pre_pr` / `release` / `scheduled` stages (zero `bash -c`), and added automated SPDX, `rustdoc`, SHA-pinning, DCO, link, and SemVer parity scripts.
- **Speculative CI, Fuzzing & Mutation Gates**: Added [`.sumex/pipeline.ts`](./.sumex/pipeline.ts), [`uirapia.toml`](./uirapia.toml) (`fail_on = "medium"`), [`fuzz/`](./fuzz) (`fuzz_spiffe_and_policy`), and `cargo mutants` gate enforcement.
- **Protobuf / gRPC Contracts (`proto/ibitus/v0/`)**: Node-sovereign APIs covering `common`, `node`, `cotis`, `aron`, `pisan`, `inspect`, `pisasu`, and `storage`, enforcing the *Principle of Least Awareness*.
- **WASI 0.3 Capability Contract (`wit/ibitus-cotis/world.wit`)**: Strict zero-ambient-authority WIT world (`ibitus:cotis@0.1.0`) for Tier 3 Capability Cotes.
- **Cedar Authorization Schema & Policies (`policy/cedar/`)**: Typed schema and default-deny policy set gating operator, auditor, updater, and debugger roles while explicitly forbidding debug attachment to system cotes, host root, or TTL > 900 seconds.
- **Rust Crate (`quatiara`)**: `#![forbid(unsafe_code)]` library generating `tonic`/`prost` v0 bindings alongside strict SPIFFE ID validation and Cedar policy evaluation.
- **Architecture, Threat Model & ADRs (`docs/`)**: Reference architecture, security threat model, `docs/SUMMARY.md`, and ADRs 0001–0007 resolving Day-0 bootstrap, `ntpd-rs` clock gate, `ipisd` event loop, Cedar PEP boundaries, encrypted state storage, microVM guest init/snapshot safety, and static docs/portal architecture.
- **OpenSSF Governance & CI**: Apache-2.0 licensing, `SECURITY.md`, `GOVERNANCE.md`, `deny.toml`, `clippy.toml`, CodeQL, Dependabot, and SHA-pinned OpenSSF Scorecard workflows.

### Changed & Fixed

- **Wave A Feature-Matrix & Policy Hardening (`#2`, `#3`, `#4`)**: Verified `quatiara` across all feature combinations (`default`, `--no-default-features`, `client-transport`, `grpc-transport`, `--all-features`), tightened strict SPIFFE trust-domain/path validation and Cedar default-deny checks, aligned fuzz `cargo-deny` validation, and verified `97.84%` default / `94.15%` `--all-features` line coverage with Uirapia v0.3.0 (`0` findings, SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0).
