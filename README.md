# Quatiara

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Quatiara** *(from Old Tupi **kuatiara** — **"writings / formal records"**)* is the node-sovereign API standard library, authorization schema, and architectural decision repository for **IbitusOS** — an immutable, zero-SSH, zero-root Linux server OS written in **Rust 2024** (`#![forbid(unsafe_code)]`) under **Apache-2.0**.

- **Portal:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **Docs Portal:** [https://fike.github.io/ibitus-os/docs/](https://fike.github.io/ibitus-os/docs/) · **New here?** [IbitusOS in 5 Minutes](https://fike.github.io/ibitus-os/docs/tutorials/ibitusos-in-5-minutes.html) · **Concepts:** [Core Concepts & Glossary](https://fike.github.io/ibitus-os/docs/explanation/concepts-and-glossary.html)
- **Documentation Hub:** [`docs/README.md`](./docs/README.md) · **Using the Crate:** [`docs/using-quatiara.md`](./docs/using-quatiara.md) · **ADRs:** [`docs/adr/`](./docs/adr/README.md)

---

## Scope & Principle of Least Awareness

Quatiara enforces a strict boundary between sovereign IbitusOS nodes and external orchestrators:

- **Node-Sovereign gRPC Contracts (`proto/ibitus/v0/`):** **8 `.proto` files** (`common.proto` + **7 typed RPC services**, **61 RPCs total**: `NodeService`, `CotisService`, `AronService`, `PisanService`, `InspectService`, `PisasuService`, `StorageService`) modeling only local hardware, Cotes, networking, observability, and A/B slots — never cluster schedulers.
- **WASI 0.3 Capability Contract (`wit/ibitus-cotis/world.wit`):** Zero-ambient-authority WIT world (`ibitus:cotis@0.1.0`) for Tier 3 Wasmtime components (`identity`, `telemetry`, `lifecycle`).
- **Cedar Default-Deny Authorization (`policy/cedar/`):** Strongly typed `ibitus.cedarschema`, baseline `default-deny.cedar`, and pinned **`immutable-forbid.cedar`** (enforcing cross-trust-domain deny, `CotisDebug` `1..=900 s` bounds, and M-of-N `BreakGlassOverride` `quorum >= 2` even when hot-swapping signed **`SignedPolicyBundle`** updates).
- **Rust Crate (`src/`, `#![forbid(unsafe_code)]`):** Generates `tonic`/`prost` stubs alongside strict single-SAN SPIFFE URI validation (`SpiffeId::parse`), shared workload/command/env/mount validators (`quatiara::validation`), and Cedar policy evaluation (`PolicyEvaluator`).

> **Implementation Scope (`v0.2.0` vs. Phases 2–3):** All 7 `ibitus.v0` services (`NodeService`, `CotisService`, `AronService`, `PisanService`, `InspectService`, `PisasuService`, `StorageService`), `SpiffeId::parse`, shared `validation`, Cedar `PolicyEvaluator`, `boasaba::TierMapper`, and live `boasaba::BoasabaClient` mTLS RPC bridging are shipped in `v0.2.0`; Tier 2 Firecracker/Cloud Hypervisor VMMs, Wasmtime WASI 0.3 runtime execution, `raicus` eBPF `sockmap`/LSM programs, `asoium`, and dual-SPIRE HA server clusters remain scheduled for Phases 2–3.

![IbitusOS Four-Repository Architecture and Least-Awareness Boundaries](./docs/assets/four-repo-topology.svg)

---

## Related Repositories

| Repository | Responsibility | Docs Link |
| :--- | :--- | :--- |
| **`quatiara`** | Formal `.proto`/WIT contracts, Cedar schemas/policies, ADRs, Threat Model & Rust bindings | [`docs/README.md`](./docs/README.md) |
| [`ibitus-os`](https://github.com/fike/ibitus-os) | 10-crate host Rust workspace (`ipisd`, `ibitus-cotis-rt`, 6 System Cotes, `tecus`, `ibctl`) & web portal | [`ibitus-os` Docs](https://fike.github.io/ibitus-os/docs/) |
| [`monangar`](https://github.com/fike/monangar) | Reproducible Linux `6.12.121` KSPP kernel + signed UKI + EROFS + `dm-verity` (`8 GiB` GPT A/B, `sysext`) | [`monangar/docs/README.md`](https://github.com/fike/monangar/blob/main/docs/README.md) |
| [`boasaba`](https://github.com/fike/boasaba) | Fail-closed CRI/Nomad external orchestrator bridge (zero `ibitus-os` dependencies) | [`boasaba/README.md`](https://github.com/fike/boasaba/blob/main/README.md) |

---

## Verification & Quality Gates

- **Statement coverage:** `96.16%` lines (`cargo llvm-cov --workspace --all-features`)
- **Mutation testing:** `161/172` viable caught (`11` surviving, `41` unviable — full `cargo mutants --all-features` audit tracked for `v0.3.0`)
- **AppSec scan:** `0` findings (`uirapia scan .`)

```bash
# Recommended unified pre-PR gate (includes --all-features, fuzz-clippy, fuzz cargo-deny, rustdoc, uirapia):
./scripts/verify.sh --strict

# Or run individual checks (pass --all-features so quatiara::transport is covered):
./scripts/test-sync-agents.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
cargo test --workspace --all-features --locked
cargo mutants --all-features --no-shuffle -j 8 --timeout 30
cargo deny check
cargo deny --manifest-path fuzz/Cargo.toml check
cargo llvm-cov --workspace --all-features --summary-only --fail-under-lines 80
uirapia scan . --git-history=auto
```

The speculative CI DAG lives in [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) with AppSec policy in [`uirapia.toml`](./uirapia.toml).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE), [`SECURITY.md`](./SECURITY.md), [`GOVERNANCE.md`](./GOVERNANCE.md), [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md), [`ROADMAP.md`](./ROADMAP.md), [`CHANGELOG.md`](./CHANGELOG.md), and [`AGENTS.md`](./AGENTS.md).
