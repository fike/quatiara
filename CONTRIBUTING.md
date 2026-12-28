# Contributing to Quatiara

<!-- SPDX-License-Identifier: Apache-2.0 -->

Quatiara follows an **Issue-First**, **Test-Driven Development (TDD)** workflow designed for both human engineers and AI coding agents.

## Issue-First Workflow

1. **Open or Link an Issue First:** Ensure a tracking issue exists before modifying `.proto` contracts, `.wit` interfaces, Cedar policies, ADRs, or Rust library code.
2. **Traceable PRs:** Reference the linked issue (`Closes #N` or `Refs #N`) and keep each PR focused on a single contract or architectural topic.

## Red -> Green -> Refactor Loop

1. **RED:** Write a failing unit test in `src/` demonstrating the expected SPIFFE parsing, Protobuf contract, or Cedar policy behavior. Confirm `cargo test --workspace` fails for the expected reason.
2. **GREEN:** Implement the minimal schema, policy, or Rust change required to satisfy the test.
3. **REFACTOR:** Keep functions concise and clean while ensuring all checks remain green.

## Atomic Commits & Pull Request Granularity

1. **One Logical Change per Commit:** Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat`, `fix`, `docs`, `chore`, `security`) and sign off every commit with DCO (`git commit -s`).
2. **Every Commit Must Build & Pass Tests:** Never leave broken intermediate commits in a PR series.
3. **ADR Required for Boundary Changes:** Any change affecting trust boundaries, isolation tiers, or the *Principle of Least Awareness* requires an accompanying update or new ADR under `docs/adr/`.

## Mandatory Quality Gates (`.sumex/pipeline.ts`)

Run the unified verification and pre-release scripts:

```bash
# Pre-PR unified gate (SPDX, shellcheck, harness parity, fmt, anti-panic clippy, fuzz, tests, rustdoc, deny, uirapia):
./scripts/verify.sh --strict

# Pre-release parity gate (adds >=80% coverage, workflow SHA/injection audit, DCO history, links, SARIF/SBOM):
./scripts/release-check.sh --tag v0.2.0

# Deep scheduled mutation check (`v0.2.0`: 161/172 viable caught; 11 surviving tracked for v0.3.0):
cargo mutants --all-features --no-shuffle -j 8 --timeout 30
```

## Multi-Agent Harness

Edit `AGENTS.md`, `proto/AGENTS.md`, or `.agents/` and run `./scripts/sync-agents.sh` to regenerate `CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`.
