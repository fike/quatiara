# ADR-0007: Static Website, Zero-Duplication `mdBook` Portal, and Tech Writer Agent Harness

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13
- **License:** Apache-2.0

## Context

IbitusOS spans four coordinated repositories (`quatiara`, `ibitus-os`, `monangar`, and `boasaba`) with strict zero-shell, Rust memory-safety (`#![forbid(unsafe_code)]`), and supply-chain verification rules (`uirapia`, `cargo-deny`, `cargo-mutants`, OpenSSF Scorecard). Publishing project documentation requires both:

1. **Dual-Mode Experience (`Persuade` + `Read`):** Visitors evaluating IbitusOS need an immediate architectural landing bench showing verified PoC-1 latency/memory numbers (`6.182 s` cold boot, `0.79 MiB` PID 1 RSS, PQ-TLS 1.3 mTLS + Cedar PEP), while engineers adopting or contributing need a searchable **Diátaxis** portal (`tutorials/`, `how-to/`, `reference/`, `explanation/`, `security/`, `adr/`).
2. **Supply-Chain & Zero-Duplication Discipline:** Introducing Node.js documentation frameworks (`Docusaurus`, `VitePress`, `Astro`) or external runtime CDNs would add hundreds of transitive dependencies and conflict with the minimal zero-bloat engineering philosophy of IbitusOS.

## Considered Alternatives

1. **Node.js Static Site Generator + SPA Docs:** Large `node_modules` dependency footprint and build churn unrelated to a Rust/Linux OS workspace. **Rejected.**
2. **Stock `mdBook` Alone at `/`:** Good reference manual, but lacks a high-clarity first-viewport architectural summary, interactive PoC workflow switcher, and brand identity (`ybytu` atmospheric basalt calibration palette). **Rejected.**
3. **Hybrid Zero-Dependency HTML/CSS/JS Landing Site (`site/`) + Custom-Themed `mdBook` (`site/mdbook/` -> `/docs/`) + `scripts/build-site.sh` + Cross-Repo `tech-writer` Harness:** Uses pure standards-based web platform primitives, compiles `docs/` directly with zero Markdown duplication, self-hosts fonts cleanly, and automates synchronization via `tech-writer` subagent/skill rules across all four repositories. **Selected.**

## Decision

1. **Flagship Landing Portal in `ibitus-os` (`site/`):**
   - `site/index.html`, `site/404.html`, `site/styles/main.css`, `site/scripts/main.js`, `site/assets/favicon.svg`, `site/assets/fonts/*.woff2`, `site/.well-known/security.txt`, and `site/.nojekyll` provide a pure zero-CDN static website under the *Atmospheric Wind & Basalt Bedrock* palette.
   - Companion repositories (`quatiara`, `monangar`, `boasaba`) maintain concise README/doc hubs linking back to the unified documentation portal (`https://fike.github.io/ibitus-os/docs/`) alongside repository-scoped `tech-writer` harnesses.
2. **Zero-Duplication `mdBook` Documentation (`docs/SUMMARY.md` + `site/mdbook/`):**
   - `site/mdbook/book.toml` sets `src = "../../docs"` so `docs/` serves both GitHub browsing and the compiled `/docs/` portal using shared theme overrides (`ibitus-book.{css,js}`).
3. **Deterministic Assembly & GitHub Pages Publishing (`scripts/build-site.sh` + Sumex `publish-gh-pages`):**
   - `scripts/build-site.sh` cleans `.site-dist/`, copies static assets, builds `mdbook`, stamps deterministic content hashes onto CSS/JS links across HTML files, validates required outputs, and verifies every local link across `docs/` and `.site-dist/`.
   - **Amendment (2026-12-20 — Sumex CI Cutover):** `.github/workflows/docs.yml` was retired after migrating build validation and `gh-pages` publishing to Sumex (`publish-gh-pages` scheduled on Pool A).
4. **Cross-Repo Tech Writer Harness & Empirical Truth Rules (`PRODUCT.md`, `DESIGN.md`, `.agents/`):**
   - Repository-tailored `tech-writer` subagents and `tech-writer-docs` skills across `ibitus-os`, `quatiara`, `monangar`, and `boasaba` enforce factual separation between verified PoC-1 implementations (`ipisd`, `oquenad`, `tecus`, `ibctl`, `quatiara`, `monangar` PoC-1, `boasaba` mapper) and planned Phase 2–4 Cotes (`arond`, `ocad`, `pisand`, `raicus`, `asoium`, `maiand`, `pisasud`).

## Consequences

- **Positive:** Zero `npm` or extra `Cargo.toml` dependencies; zero Markdown duplication; clean Uirapia SAST/Secrets compliance (zero `.innerHTML`, `eval`, or external URLs); deterministic asset cache busting.
- **Trade-offs:** Local full-site assembly requires `mdbook` (`0.5.x`) on `PATH`, while `docs/` remains natively browseable directly in Git without extra tools.
