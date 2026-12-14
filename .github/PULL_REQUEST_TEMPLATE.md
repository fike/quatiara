<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the contract, policy, ADR, or Rust crate change concisely.
- Link any ADR (`docs/adr/ADR-*.md`) if applicable.

## Verification Checklist

- [ ] Commits are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Each commit is an atomic logical change that builds and passes tests independently
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass locally
- [ ] `cargo test --workspace --locked` and line coverage (`>= 80%`) pass locally
- [ ] `cargo deny check` and `uirapia scan .` report zero violations or findings
- [ ] *Principle of Least Awareness* preserved (no cluster/scheduler entities added to `ibitus.v0`)
