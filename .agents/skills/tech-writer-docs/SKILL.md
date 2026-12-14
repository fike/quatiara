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
     - `policy/cedar/ibitus.cedarschema` and `policy/cedar/default-deny.cedar`
     - `src/{lib,spiffe,policy}.rs`

2. **Enforce Core Invariants in Every Document:**
   - Uphold the **Principle of Least Awareness**: `quatiara` models local node sovereignty only—never cluster scheduling or distributed consensus.
   - Distinguish **PoC-1 Implemented** services/clients (`NodeService`, `PisasuService`, Cedar default-deny PEP in `oquenad`, `boasaba` TierMapper) from **Phase 2–4 Planned** runtime components (`arond`, `ocad`, `pisand`, `raicus`, `asoium`, `maiand`).

3. **Keep Navigation, ADRs, and Cross-Links Synchronized:**
   - Keep `README.md`, `docs/README.md`, `docs/SUMMARY.md`, `docs/adr/README.md`, and `docs/security/threat-model.md` aligned whenever an ADR or contract changes.
   - Verify relative links both within `docs/` and across `../ibitus-os/docs/` (canonical portal book).

4. **Verify Before Finishing:**
   ```bash
   ./scripts/test-sync-agents.sh
   cargo test --workspace --locked
   uirapia scan .
   ```
