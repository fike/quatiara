# ADR-0001: Hybrid Four-Repository Topology

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

IbitusOS spans four distinct build lifecycles and dependency boundaries: formal API/policy contracts, the Rust control/data-plane workspace (`Cargo.lock`), reproducible OS image/kernel/QEMU tooling, and external orchestrator adapters that must remain isolated from node internals (*Principle of Least Awareness*).

## Decision

Organize IbitusOS as four sibling Git repositories under a shared workspace directory:

1. `quatiara`: `.proto` contracts, WASI 0.3 `.wit` worlds, Cedar schemas/policies, Threat Model, ADRs, and Rust bindings crate.
2. `ibitus-os`: Unified Rust workspace (`tecus`, `ipisd`, `oquenad`, `ibctl`, and Phase 2–3 System Cotes), sharing one `Cargo.lock` for cryptographic/RPC crate consistency (`rustls`, `tonic`, `cedar-policy`), with nightly `ebpf/raicus` kept outside workspace default members.
3. `monangar`: Kernel KSPP configs, UKI/EROFS/`dm-verity` A/B pipeline, reproducible toolchain container, and PoC/benchmark harness.
4. `boasaba`: External orchestrator bridges (CRI/Nomad) importing **only** `quatiara`.

## Consequences

- Physical separation enforces the *Principle of Least Awareness* (`boasaba` cannot link `ibitus-os` internals).
- All OS daemons share one audited `Cargo.lock` in `ibitus-os`.
- Kernel/eBPF nightly toolchains never block fast `cargo test --locked` loops on control-plane Rust crates.
