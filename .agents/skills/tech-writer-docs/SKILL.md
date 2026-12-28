---
name: tech-writer-docs
description: "Authors and reviews quatiara README.md, docs/SUMMARY.md, architecture docs, ADRs, and threat-model accuracy against .proto, WIT, and Cedar contracts."
license: Apache-2.0
---

# `quatiara` Technical Writing & Contract Sync

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Workflow

1. **Inspect Ground Truth First:**
   - Read the authoritative contract files before drafting or reviewing prose:
     - `proto/ibitus/v0/*.proto` (services, RPCs, message types, field names)
     - `wit/ibitus-cotis/world.wit` (WASI 0.3 / Component Model worlds and capabilities)
     - `policy/cedar/ibitus.cedarschema`, `policy/cedar/default-deny.cedar`, and `policy/cedar/immutable-forbid.cedar`
     - `src/{lib,spiffe,policy,transport,validation}.rs` and `docs/using-quatiara.md`

2. **Enforce Core Invariants in Every Document:**
   - Uphold the **Principle of Least Awareness**: `quatiara` models local node sovereignty only—never cluster scheduling or distributed consensus.
   - Distinguish **Shipped (`v0.2.0`)** services/clients (all 7 `ibitus.v0` services, `quatiara::transport`, `quatiara::validation`, `ipisd`, all 6 System Cotes, `ibitus-cotis-rt`, `tecus`, `ibctl`, `boasaba::BoasabaClient`) from **Planned (Phases 2–4)** components (dual-SPIRE HA, remote TUF repo orchestration, `raicus` eBPF, `asoium`, Tier 2 MicroVMs, WASI 0.3, Horizon 2 Framekernel).

3. **Keep Navigation, ADRs, and Cross-Links Synchronized:**
   - Keep `README.md`, `docs/README.md`, `docs/SUMMARY.md`, `docs/adr/README.md`, and `docs/security/threat-model.md` aligned whenever an ADR or contract changes.
   - Verify relative links both within `docs/` and to `https://github.com/fike/ibitus-os` / `https://fike.github.io/ibitus-os/docs/`.

4. **Verify Before Finishing:**
   ```bash
   ./scripts/test-sync-agents.sh
   cargo test --workspace --locked
   uirapia scan .
   ```
