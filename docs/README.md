# Quatiara Documentation Index

<!-- SPDX-License-Identifier: Apache-2.0 -->

This directory holds the canonical architectural governance, threat boundaries, and decision records shared across the four IbitusOS repositories (`quatiara`, `ibitus-os`, `monangar`, `boasaba`). Narrative user guides, CLI references, and tutorials live on the [IbitusOS Documentation Portal](https://fike.github.io/ibitus-os/docs/).

## Architecture & Security

- [Using `quatiara` as a Rust Crate](./using-quatiara.md) — Feature flags, Rust `1.98` MSRV, `quatiara::transport` (`SpiffeOnly` vs. `WebPkiAndSpiffe`), validation limits, and release verification.
- [IbitusOS Reference Architecture Overview](./architecture/overview.md) — Two-horizon kernel strategy, 17-entry Old Tupi taxonomy, multi-tier execution, and Hypotheses H1–H5.
- [IbitusOS Threat Model & Security Boundaries](./security/threat-model.md) — Hardware RoT, PID 1 containment, zero-root controls, `io_uring` isolation, and microVM snapshot safeguards.

## Architecture Decision Records (ADRs)

Full index in [`adr/README.md`](./adr/README.md):

- [ADR-0001: Hybrid Four-Repository Topology](./adr/ADR-0001-hybrid-four-repo-topology.md)
- [ADR-0002: Day-0 Seed Bootstrap and `ntpd-rs` Pre-Attestation Gate](./adr/ADR-0002-day0-bootstrap-and-ntpd-rs-time-gate.md)
- [ADR-0003: Minimal Synchronous `ipisd` Event Loop and Cgroup v2 `init.scope` Leaf](./adr/ADR-0003-minimal-ipisd-event-loop-and-cgroupv2-leaf.md)
- [ADR-0004: Cedar Policy Enforcement Point in `oquenad` and `arond` Factotum Custody](./adr/ADR-0004-cedar-pep-and-arond-factotum-boundary.md)
- [ADR-0005: Encrypted State Partition, Storage Contract, and `tecus` Durable WAL](./adr/ADR-0005-encrypted-state-partition-storage-and-tecus-wal.md)
- [ADR-0006: MicroVM Guest Init Agent and Snapshot Integrity Guardrails](./adr/ADR-0006-microvm-guest-init-and-snapshot-safety.md)
- [ADR-0007: Static Website, Zero-Duplication `mdBook` Portal, and Tech Writer Harness](./adr/ADR-0007-static-website-mdbook-and-tech-writer.md)
- [ADR-0008: `v0.2.0` Contracts, Dynamic Policy Bundles, and Debug Sessions](./adr/ADR-0008-v020-contracts-dynamic-policy-and-debug-sessions.md)
