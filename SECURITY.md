# Security Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Quatiara** defines the security-critical API surface, SPIFFE identity parser, WASI capability interfaces, and Cedar default-deny authorization policies for **IbitusOS**. Security flaws in contract validation, SPIFFE parsing, or policy rules directly affect host isolation and are treated as **P0 priorities**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/fike/quatiara/security/advisories/new)** on this repository, including:
1. Affected `.proto` contract, `.wit` interface, Cedar policy/schema, or `quatiara` Rust module (`spiffe`, `policy`, `v0`).
2. Minimal reproduction payload (for example: malformed `spiffe://` URI, crafted authorization context, or schema bypass).
3. Impact assessment (for example: authorization bypass, SPIFFE trust-domain spoofing, debug scope escalation to system cotes or host root).

### Response Targets (OpenSSF Best Practices)
- **Acknowledgement:** within **48 hours**.
- **Triage & Severity Confirmation:** within **5 business days**.
- **Fix & Coordinated Advisory / CVE Publication:** target **14–30 days** depending on complexity.

## In-Scope Security Boundaries & Invariants

- **Strict SPIFFE ID Parsing:** Rejects empty path segments, `.` / `..` path traversal segments, trailing slashes, query strings, fragments, userinfo, non-lowercase trust domains exceeding 255 bytes, and full SPIFFE URIs exceeding 2048 bytes.
- **Default-Deny Cedar Policies:** Authorization rejects any unmapped or unrecognized role and explicitly forbids `CotisDebug` targeting `is_system_cotis == true`, `is_host_root == true`, or `ttl_seconds > 900`.
- **Safe Rust Only:** The `quatiara` crate enforces `#![forbid(unsafe_code)]` and zero embedded secret/certificate literals.
- **Supply Chain Hygiene:** Dependencies are verified against [`deny.toml`](./deny.toml) and scanned via CodeQL, OpenSSF Scorecard, and `uirapia`.
