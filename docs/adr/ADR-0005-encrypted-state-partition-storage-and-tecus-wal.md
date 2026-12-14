# ADR-0005: Encrypted State Partition, Storage Contract, and `tecus` Durable WAL

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

With an immutable EROFS + `dm-verity` A/B rootfs, persistent state (OCI image blobs, Cotis volumes, and A/B update saga logs) must survive upgrades cleanly while remaining bound to TPM 2.0 integrity policies.

## Decision

1. **Formal `StorageService` Contract:** Define node-local image pull/prune, persistent volume lifecycle, and encrypted state partition telemetry directly in `quatiara` (`storage.proto`), operated under `ocad`/`pisasud` coordination.
2. **Versioned `tecus` WAL:** Persist `tecus` transactional saga event logs in `/var/lib/ibitus/tecus/` on the TPM-sealed encrypted state partition using versioned JSONL entries (`schema_version`) flushed with `sync_data()`, enabling safe recovery across A/B upgrades and crash restarts.

## Consequences

- Prevents orphaned blobs, unrecorded half-applied A/B updates, and state corruption on power loss.
