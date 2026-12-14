---
name: author-contract-and-adr
description: "Procedure for proposing or modifying ibitus.v0 Protobuf contracts, WASI 0.3 WIT worlds, Cedar policies, and companion ADRs in Quatiara."
license: Apache-2.0
---

# Author Contract and ADR Changes in Quatiara

Use this workflow whenever modifying `proto/ibitus/v0/`, `wit/`, `policy/cedar/`, or `docs/`.

1. **Check Principle of Least Awareness:** Confirm every new RPC or message describes only sovereign node resources (`Node`, `Cotis`, `Aron`, `Pisan`, `Inspect`, `Pisasu`, `Storage`). Reject cluster-scheduler abstractions.
2. **Write or Update an ADR First:** Add `docs/adr/ADR-NNNN-<slug>.md` and register it in `docs/adr/README.md`. Update `docs/security/threat-model.md` if trust boundaries change.
3. **Red -> Green -> Refactor:**
   - Add failing tests in `src/lib.rs`, `src/spiffe.rs`, or `src/policy.rs` covering valid inputs, malformed inputs, and Cedar `forbid` invariants.
   - Implement the `.proto`, `.wit`, `.cedarschema`/`.cedar`, and Rust code.
   - Update `fuzz/fuzz_targets/fuzz_spiffe_and_policy.rs` when new parsing/authorization inputs are added.
4. **Verify All Contract Gates:** Run `cargo test --workspace --locked`, `cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings`, `cargo mutants --no-shuffle -j 8 --timeout 30`, and `uirapia scan .`.
