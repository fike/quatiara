# ADR-0008: v0.2.0 Contracts, Dynamic Signed Policy Bundles, and Bounded Debug Sessions

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

Moving from PoC-1 to `v0.2.0` production-grade sovereign node operations requires formalizing node-local contracts for signed Day-0 provisioning, declarative node configuration reconciliation, zero-SSH observability/telemetry, dynamic Cedar policy updates with M-of-N break-glass overrides, remote TPM 2.0 attestation, LUKS2 escrow, `sysext` extensions, factory reset, and interactive debugging of ephemeral Debug Cotes — all without violating [ADR-0001](./ADR-0001-hybrid-four-repo-topology.md) (no cluster consensus, scheduler placements, or Kubernetes objects inside `ibitus.v0`).

## Decision

1. **Signed Day-0 Seed Envelope (`node.proto`, [ADR-0002](./ADR-0002-day0-bootstrap-and-ntpd-rs-time-gate.md)):** Define `Day0SeedSource` (`SMBIOS_OEM`, `EFI_COMPANION`, `NOCLOUD_VERIFIED`), `Day0SeedPayload`, `SignedDay0Seed`, and `NodeService.GetDay0SeedStatus`. Nodes verify the seed signature before starting network attestation and expose only sanitized verification status over gRPC.
2. **Declarative Node-Local `NodeConfig` (`node.proto`):** Add `NodeService.DiffNodeConfig` and `NodeService.ApplyNodeConfig` (with `dry_run`, explicit `ConfigDriftItem` entries, and `tecus` transactional saga ID return) covering safe sysctls, interfaces, WireGuard peers, persistent volumes, and an optional signed policy bundle.
3. **Observability, Hardware Health & Telemetry (`inspect.proto`):** Add `WatchEvents` server streaming (`NodeEventKind`), `GetHardwareHealth` (NVMe SMART, EDAC ECC, thermal zones, and `pstore` crash dumps), `GetTelemetryExportConfig`, and `ExportMetricsSnapshot` (OpenMetrics / OTLP gRPC descriptors).
4. **Signed Dynamic Cedar Policy & M-of-N Break-Glass (`node.proto`, `policy/cedar/`):** Add `NodeService.InstallPolicyBundle` carrying a monotonically increasing `revision`, expiration window, signature metadata, and optional `BreakGlassApproval` entries. Dynamic policy sets remain strictly subordinate to the compiled-in `IMMUTABLE_FORBID_POLICY_SRC` invariants, which unconditionally forbid `BreakGlassOverride` unless `break_glass_quorum >= 2`, `break_glass_approvals >= break_glass_quorum`, and `1 <= ttl_seconds <= 900`.
5. **Debug Cotis Interactive Session Milestone Resolution (`cotis.proto`):** Resolve the milestone overlap between `fike/ibitus-os#18` (`v0.2.0`) and `fike/quatiara#7` (`v0.3.0`) by introducing a narrowly scoped `CotisService.OpenDebugSession` bidirectional stream in `v0.2.0` (`#18`). `OpenDebugSession` may attach only to an already-created ephemeral, non-system, non-host-root Debug Cotis (`1 <= ttl_seconds <= 900`) and emits audit event IDs. General-purpose Kubernetes CRI streaming (`ExecCotis`, `AttachCotis`, `StreamCotisLogs`, `PortForwardCotis`) remains deferred to `v0.3.0` (`#7`).
6. **Additional `v0.2.0` Node Contracts (`#18`) & Shared Bounds (`src/validation.rs`):** Reserve additive RPCs and Cedar actions for `AronService.GetAttestationQuote`, `NodeService.ResetNode`, `PisasuService.{List,Mount,Unmount}Sysext`, `StorageService.EscrowRecoveryKey` + Cosign pull policy + LUKS2 metadata, `PisanService.RemoveWireGuardPeer` + DHCPv4/SLAAC/DNS/static routes, `CotisSpec.trust_attestation`, and shared pure validators so `boasaba` and `ocad` share identical bounds.

## Consequences

- `ibitus.v0` stays strictly node-local and backward-compatible across PoC-1 clients.
- Operators gain declarative Day-2 configuration, live hardware/crash observability, and audited ephemeral debugging without reintroducing SSH or allowing dynamic policies to bypass compiled-in `forbid` rules.
- `ntpd-rs` joins `SYSTEM_COTIS_NAMES` (matching `RESERVED_COTIS_NAMES`) so workload naming and JWT minting cannot impersonate the time-synchronization System Cotis.
