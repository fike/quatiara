# Quatiara Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

Quatiara evolves across the five phases of the IbitusOS engineering roadmap while preserving backward-compatible `ibitus.v0` protobuf contracts until `v1.0` stabilization.

## Phase 0 — Contract Freeze & Governance (Completed — `v0.1.0`)
- [x] Complete `ibitus.v0` Protobuf surface (`Node`, `Cotis`, `Aron`, `Pisan`, `Inspect`, `Pisasu`, `Storage`).
- [x] Define WASI 0.3 (`ibitus:cotis@0.1.0`) WIT world and Cedar default-deny policy schema.
- [x] Ratify Threat Model and ADRs `0001–0007` (initial architecture and static docs portal).
- [x] Validate reproducible Rust crate codegen (`tonic`/`prost`), `cargo deny`, coverage `>= 80%`, and zero SAST findings.

## Phase 1 — Control Plane & `v0.2.0` Substrate Contracts (Current — `v0.2.0`)
- [x] Stabilize `NodeService` and `PisasuService` wire semantics for PoC-1 and Dogfood (`oquenad` over PQ-mTLS UDS/TCP and `ibctl`).
- [x] Add `v0.2.0` contracts and `ADR-0008` for Day-0 seed, `NodeConfig`, `WatchEvents`, hardware/telemetry health, signed policy bundles & break-glass overrides, TPM remote attestation, LUKS2 escrow, `sysext`/OTA, cryptographic wipe, and `OpenDebugSession`.
- [x] Harden PQ-TLS mTLS transport, pure SPIFFE SVIDs, reloadable certs, immutable Cedar `forbid` rules, and shared field-bound validators.
- [x] Migrate CI/release packaging/Scorecard/SARIF scripts to Sumex CI (retiring redundant `ci.yml`).
- [ ] Add `buf` lint/breaking-change detection and `cargo-semver-checks` in CI (`v0.3.0`).

## Phase 2 — Identity & Zero-Root Datapath (`arond` / `pisand` / `asoium`)
- Finalize `AronService` Bottom Turtle EK/AK credential-chain attestation and dual-SPIRE HA server fields.
- Finalize `PisanService` datacenter networking (bonding, bridges, VRF) and eBPF `raicus` telemetry counters.

## Phase 3 — Multi-Tier Execution & Zero-SSH Observability (`ocad` / `maiand` / `boasaba`)
- Extend `CotisService` & `StorageService` for Kubernetes CRI v1 streaming (`exec`/`logs`/`attach`/`portforward`), pod stats, and OCI image GC (`#7`).
- Add hardware inventory and NUMA/PCIe/GPU/SR-IOV topology RPCs (`#9`).
- Validate `CotisService` parity across Tier 1 (OCI/`youki`), Tier 2A (Firecracker), Tier 2B (Cloud Hypervisor), and Tier 3 (WASI 0.3 / Wasmtime).
- Publish TypeScript and Go client SDK codegen artifacts from `quatiara` (`#10`).

## Phase 4 — Fleet Scale, `ibitus.v1` Stabilization & Horizon 2 Framekernel Readiness
- Freeze stable `ibitus.v1` contracts (`#8`, `#20`).
- Extend attestation messages for Confidential Computing (AMD SEV-SNP / Intel TDX).
- Audit syscall-independent contract portability against an experimental Horizon 2 Rust Framekernel (Asterinas/OSTD) prototype.
