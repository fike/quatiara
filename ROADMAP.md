# Quatiara Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

Quatiara evolves across the five phases of the IbitusOS engineering roadmap while preserving backward-compatible `ibitus.v0` protobuf contracts until `v1.0` stabilization.

## Phase 0 — Contract Freeze & Governance (Current)
- Complete `ibitus.v0` Protobuf surface (`Node`, `Cotis`, `Aron`, `Pisan`, `Inspect`, `Pisasu`, `Storage`).
- Define WASI 0.3 (`ibitus:cotis@0.1.0`) WIT world and Cedar default-deny policy schema.
- Ratify Threat Model and ADRs 0001–0006.
- Validate reproducible Rust crate codegen (`tonic`/`prost`), `cargo deny`, coverage `>= 80%`, and zero SAST findings.

## Phase 1 — Control Plane Integration (`ipisd` / `oquenad` / `pisasud`)
- Stabilize `NodeService` and `PisasuService` wire semantics for PoC-1 (`oquenad` over mTLS UDS/TCP and `ibctl`).
- Add `buf` lint/breaking-change detection in CI once image tooling is integrated.

## Phase 2 — Identity & Zero-Root Datapath (`arond` / `pisand` / `asoium`)
- Finalize `AronService` Bottom Turtle TPM attestation status and audience-scoped JWT-SVID minting fields.
- Finalize `PisanService` WireGuard peer and eBPF `raicus` telemetry counters.

## Phase 3 — Multi-Tier Execution & Zero-SSH Observability (`ocad` / `maiand` / `boasaba`)
- Validate `CotisService` parity across Tier 1 (OCI/`youki`), Tier 2A (Firecracker), Tier 2B (Cloud Hypervisor), and Tier 3 (WASI 0.3 / Wasmtime).
- Finalize `InspectService` structured queries, eBPF packet capture filters, support bundle streaming, and `AttachDebugCotis` audit claims.
- Publish TypeScript and Go client SDK codegen artifacts from `quatiara`.

## Phase 4 — Fleet Scale & Horizon 2 Framekernel Readiness
- Extend attestation messages for Confidential Computing (AMD SEV-SNP / Intel TDX).
- Audit syscall-independent contract portability against an experimental Horizon 2 Rust Framekernel (Asterinas/OSTD) prototype.
