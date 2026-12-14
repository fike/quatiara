# ADR-0004: Cedar PEP in `oquenad` and `arond` Factotum Custody

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

SPIFFE proves workload identity ("who is calling") but does not express fine-grained authorization, delegation limits, or root-prevention constraints. Simultaneously, workloads must not hold raw X.509-SVID private keys or raw `/dev/tpm0` exclusive handles.

## Decision

1. **Single External PEP (`oquenad`):** `oquenad` terminates mandatory TLS 1.3 mTLS (both network and UDS), extracts the verified SPIFFE ID from peer X.509 SAN URI extensions, and evaluates `quatiara`'s default-deny Cedar policy before forwarding internal requests over privileged private UDS sockets to `ocad`, `pisand`, `maiand`, or `pisasud`.
2. **Factotum Key Isolation (`arond`):** Only `arond` opens `/dev/tpmrm0` (the kernel TPM resource manager). Workloads obtain short-lived audience-restricted JWT-SVIDs from `AronService.MintJwtSvid` via `SO_PEERCRED` + `pidfd` local attestation, while `asoium` performs L4 mTLS encapsulation transparently using `arond`-held X.509-SVIDs.

## Consequences

- Compromised workload containers cannot exfiltrate X.509-SVID private keys.
- Authorization rules are statically schema-checked and auditable inside `quatiara`.
