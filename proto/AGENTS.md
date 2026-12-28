# Contract, Policy & WIT Guidelines (`proto/AGENTS.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Rules applying to `proto/`, `wit/`, `policy/cedar/`, and `src/` in **Quatiara**:

1. **Principle of Least Awareness:** Every `ibitus.v0` message and RPC must remain strictly node-local (`Node`, `Cotis`, `Aron`, `Pisan`, `Inspect`, `Pisasu`, `Storage`). Never introduce cluster consensus, scheduler placements, Kubernetes pods, or Nomad allocations.
2. **ADR Before Boundary Changes:** Any change to `CotisTier`, `DiskCacheMode`, `AttachDebugCotis`, SPIFFE parsing, or Cedar schema/actions requires a companion ADR under `docs/adr/` and an update to `docs/security/threat-model.md`.
3. **Default-Deny & Debug Bounds:** Never weaken `policy/cedar/immutable-forbid.cedar` forbids (cross-trust-domain deny, `is_system_cotis`, `is_host_root`, `ttl_seconds > 900`, `ttl_seconds <= 0`, M-of-N `break_glass_quorum < 2`).
4. **No Unsafe Rust & Zero Secret Literals:** Enforce `#![forbid(unsafe_code)]`; never commit PEMs, keys, or token literals even inside unit or fuzz tests.
5. **Kill All Mutants:** Keep unit tests thorough enough that `cargo mutants --no-shuffle -j 8 --timeout 30` yields zero surviving mutants in `src/spiffe.rs` and `src/policy.rs`.
