# ADR-0002: Day-0 Seed Bootstrap and `ntpd-rs` Pre-Attestation Gate

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

Before `arond` can complete TPM 2.0 Bottom Turtle SPIFFE attestation against `spire-server-a` and `spire-server-b`, the node must acquire minimal network connectivity, accurate wall-clock time (to avoid X.509 certificate validity failures under clock skew), and an initial operator identity mapping without SSH or interactive setup.

## Decision

1. **Signed Day-0 Seed:** Network bootstrap defaults (DHCP or signed static/VLAN seed delivered via SMBIOS OEM strings or EFI/UKI companion partition) and immutable `a.pem`/`b.pem` SPIRE trust-bundle signing keys are baked/verified at boot before `arond` starts network attestation. Initial operator role bindings are defined via immutable Cedar bootstrap policy seeded at image build or Day-0 enrollment.
2. **Pure-Rust Time Gate (`ntpd-rs`):** Adopt memory-safe `ntpd-rs` (with NTS support) instead of C `chrony`. `arond` exposes `GetClockReadiness` in `AronService` and enforces a **fail-closed** pre-attestation gate until `ntpd-rs` reports synchronized time (synchronizing RTC afterward).

## Consequences

- Prevents silent attestation deadlocks caused by clock drift (+2h / +25h PoC-2 test cases).
- Reduces C surface area in early network boot.
