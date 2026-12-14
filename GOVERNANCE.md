# Project Governance (`GOVERNANCE.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Quatiara** (from Old Tupi *kuatiara*, meaning "writings / formal records") defines the formal gRPC/Protobuf API contracts, WASI 0.3 WIT interfaces, Cedar default-deny policies, threat model, and Architectural Decision Records (ADRs) of **IbitusOS**. It is governed in alignment with **The Apache Way** and **OpenSSF Best Practices**.

## 1. Mission & Non-Negotiable Principles

1. **Apache-2.0 Open Source:** All schemas, contracts, generated Rust bindings, documentation, and ADRs are licensed under the [Apache License, Version 2.0](./LICENSE).
2. **Principle of Least Awareness:** Contracts in `quatiara` MUST remain strictly scoped to the sovereign node and its local resources (`Node`, `Cotis`, `Aron`, `Pisan`, `Inspect`, `Pisasu`, `Storage`). Multi-node cluster scheduling, distributed state, and external orchestrator entities MUST NOT leak into `quatiara`.
3. **API-First Determinism:** Every control-plane operation, telemetry query, and update transaction on IbitusOS is modeled statically in typed `.proto` or `.wit` interfaces—never untyped `/dev/ctl` strings or interactive shell hooks.
4. **Zero-Root & Default-Deny Authorization:** Cedar schemas and base policies enforce explicit least-privilege access, forbidding host-root escape and unbounded debug sessions.

## 2. Governance Model & Roles

Quatiara currently operates under a **Lead Maintainer model with open ADR/RFC stewardship**:

- **Users & Reporters:** Anyone opening bug reports, schema issues, or ADR proposals via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/).
- **Contributors:** Anyone submitting a DCO-signed Pull Request passing all contract, security, and test gates.
- **Committers & Schema Stewards** *(merit-based)*: Regular contributors with a sustained track record of API stability, security hygiene, and careful review, nominated publicly.
- **Lead Maintainer (`@fike`):** Holds final tie-breaking decision authority on breaking contract revisions, security advisories, and releases when consensus cannot be reached.

## 3. Contribution Integrity & AI Code Agent Accountability

- **Developer Certificate of Origin (DCO):** Commits MUST be signed off (`git commit -s`), certifying compliance with Apache-2.0 terms.
- **Human Review & Agentic Attribution:** Contributions authored with AI Code Agents are held to the exact same verification standard; submitting contributors assume full responsibility for correctness, security, and licensing.
- **Mandatory Quality Gates:** PRs must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny check`, line coverage `>= 80%`, and `uirapia scan .`.

## 4. Release Management & Security Disclosure

- **Versioning & Changelog:** Releases follow [Semantic Versioning 2.0.0](https://semver.org/) and track changes in [`CHANGELOG.md`](./CHANGELOG.md). Protobuf package `ibitus.v0` covers Horizon 1 pre-1.0 development until API freeze.
- **Security Policy:** Vulnerability reports and Coordinated Vulnerability Disclosure (CVD) targets are governed by [`SECURITY.md`](./SECURITY.md).
