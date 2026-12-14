# Agent Guidelines (`quatiara`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This repository is the single source of truth for **IbitusOS** formal contracts (`proto/ibitus/v0/`), WASI 0.3 WIT worlds (`wit/`), Cedar authorization policies (`policy/cedar/`), ADRs (`docs/adr/`), and Threat Model (`docs/security/`).

## Non-Negotiable Rules

1. **Principle of Least Awareness:** Never add cluster schedulers, multi-node consensus state, Kubernetes Pods/Nodes, or Nomad jobs into `proto/ibitus/v0/`. Node APIs describe only local sovereign resources.
2. **No Ambient Authority or Shell Constructs:** Do not add `/bin/sh` execution RPCs, root-escalation hooks, or unauthenticated endpoints.
3. **No Unsafe Rust or Production Panics:** `quatiara` enforces `#![forbid(unsafe_code)]` plus `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, and `dbg_macro` outside tests.
4. **No Secret or Certificate Literals:** Never commit static PEM certificates, private keys, or token literals—even in tests. Generate ephemeral test inputs programmatically.
5. **Multi-Agent Harness (`AGENTS.md`, `proto/AGENTS.md`, `.agents/`):** Never hand-edit generated files (`CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.github/agents/`, `.github/copilot-instructions.md`, `.mcp.json`, `.vscode/mcp.json`). Edit the source files and run `./scripts/sync-agents.sh`.
6. **Documentation Discipline (`README.md`, `docs/`):** Keep `README.md`, `docs/README.md`, `docs/SUMMARY.md`, `docs/adr/`, and `docs/security/` strictly aligned with `proto/ibitus/v0/*.proto`, `wit/`, `policy/cedar/`, and `../ibitus-os/docs/` cross-links, distinguishing PoC-1 implemented from Phase 2–4 planned components.
7. **Unified Gates Before Commit or Release:**
   - Pre-PR gate: `./scripts/verify.sh --strict` (SPDX headers, `shellcheck`, harness parity, `fmt`, anti-panic `clippy`, `fuzz-clippy`, `test --locked`, `RUSTDOCFLAGS="-D warnings" doc`, `deny`, `uirapia scan`)
   - Pre-release parity gate: `./scripts/release-check.sh --tag vX.Y.Z` (`>= 80%` coverage, SHA-pinned workflows, DCO history, link audit, SARIF / CycloneDX SBOM)
   - Deep mutation gate (`scheduled` in `.sumex/pipeline.ts`): `cargo mutants --no-shuffle -j 8 --timeout 30`
8. **Git Hygiene:** Use Conventional Commits with DCO sign-off (`git commit -s`).
