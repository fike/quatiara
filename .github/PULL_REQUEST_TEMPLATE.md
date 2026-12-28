<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the contract, policy, ADR, or Rust crate change concisely.
- Link any ADR (`docs/adr/ADR-*.md`) if applicable.

## Verification Checklist

- [ ] Commits are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Each commit is an atomic logical change that builds and passes tests independently
- [ ] `./scripts/verify.sh --strict` passes (incl. `--all-features`, `cargo fmt`, anti-panic `clippy`, fuzz checks, `cargo test --workspace --all-features --locked`, `cargo deny check`, and `uirapia scan .`)
- [ ] *Principle of Least Awareness* preserved (no cluster/scheduler entities added to `ibitus.v0`)
