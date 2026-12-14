# ADR-0006: MicroVM Guest Init Agent and Snapshot Integrity Guardrails

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

Empirical MicroVM benchmarks (Layerbase, Nov 2026) documented four production hazards: monotonic clock freezing after snapshot restore, Cloud Hypervisor `--landlock` + `--restore` + `--kernel` fallback to cold boot, silent data loss under Firecracker `cache_type = Unsafe`, and disk corruption when restoring a memory snapshot onto a post-crash disk.

## Decision

1. **Dedicated Guest Init (`ocad-guest`):** Tier 2A/2B MicroVMs boot a hardened guest init binary over a minimal guest kernel to handle `virtio-fs` mounts, `vsock` telemetry/attestation bridges, child reaping, and immediate monotonic/wall clock resynchronization upon snapshot wake.
2. **Contract-Level Snapshot Guardrails:** `quatiara` (`common.proto` / `cotis.proto`) intentionally omits `UNSAFE` from `DiskCacheMode` and sets `DiskCacheMode::Writeback` (`DISK_CACHE_MODE_WRITEBACK`) as the default/minimum floor enforced by `boasaba::TierMapper` and `ocad` (rejecting `DiskCacheMode::Unspecified`), while `RestoreCotis` requires a clean disk snapshot state (`allow_dirty_disk_restore` rejected by server validation).

## Consequences

- Eliminates silent commit loss under power failure and prevents stale clock jumps inside restored MicroVMs.
