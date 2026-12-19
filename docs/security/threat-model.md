# IbitusOS Threat Model & Security Boundaries

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS eliminates interactive shells (`/bin/sh`), SSH (`sshd`), package managers, and global `root` login at the image boundary (`monangar`). This document defines both the security boundaries verified in **PoC-1** (`ipisd`, `oquenad`, `tecus`, `ibctl`, `quatiara`, `monangar` PoC-1, and `boasaba` fail-closed mapper) and the defense-in-depth controls scheduled across **Phases 1–3** (`pisasud`, `arond`, `pisand`, `raicus`, `asoium`, `ocad`, `maiand`).

## Trust Boundaries

1. **Hardware & Boot Root (`UEFI Secure Boot` + `TPM 2.0` + `UKI`):** Embedded `.cmdline` ignores interactive bootloader edits (`monangar` PoC-1 verified). Signed TPM PCR 11/12 sealing for the encrypted `/state` partition lands alongside `arond`/`pisasud` in Phases 1–2.
2. **PID 1 Supervisor (`ipisd` — PoC-1 Verified):** Minimal synchronous `rustix` loop isolated in `init.scope` cgroup v2 leaf; holds zero TLS stacks, protobuf parsers, or external network listeners.
3. **System Cotes (`oquenad` PoC-1; `pisasud`, `arond`, `ocad`, `pisand`, `maiand` Planned Ph. 1–3):** Unprivileged, cgroup-capped (`memory.max`, `pids.max`) compartments; failure or OOM in any System Cotis triggers atomic restart by `ipisd` without dropping the node or peer Cotes.
4. **Workload Cotes (Tier 1 / 2A / 2B / 3 — `quatiara` & `boasaba` Enforced; `ocad` Host Runtime Ph. 3):** Strictly isolated per tenant and trust profile. Untrusted workloads and `io_uring`-dependent workloads are prohibited from Tier 1 OCI.
5. **Ephemeral Debug Cotes (Cedar Policy Active; `maiand`/`ocad` Runtime Ph. 3):** Time-bounded (`1 <= ttl_seconds <= 900`) diagnostic attachments to a single target Workload Cotis; never permitted to target a System Cotis or the host root namespace.

## Root-Elimination & Escape Mitigation Matrix

| Attack Vector / Surface | Control | Implementation Status & Mechanism |
| :--- | :--- | :--- |
| **Global UID 0 escalation** | Mandatory UserNS + zero SUID/SGID + `PR_SET_NO_NEW_PRIVS` | **PoC-1 image / Ph. 3 `ocad`:** `monangar` rejects SUID/SGID binaries and shells in rootfs manifests; `ocad` enforces UserNS UID mapping for containers. |
| **`io_uring` kernel exploits** | `kernel.io_uring_disabled=2` + TierMapper / seccomp deny | **PoC-1 host + `boasaba` / Ph. 3 `ocad`:** Host sysctl + `boasaba` reject `io_uring` in Tier 1/3; workloads needing `io_uring` target Tier 2 KVM MicroVMs. |
| **Cgroup v1 `release_agent` escape** | Pure cgroup v2 (`cgroup_no_v1=all`) + `nsdelegate` | **PoC-1 Verified:** `# CONFIG_CGROUP_V1 is not set` in `monangar` kernel config; `ipisd` mounts `nsdelegate` and isolates `init.scope`. |
| **Host filesystem tampering** | EROFS `dm-verity` + `lockdown=integrity` (+ Landlock/Seccomp) | **PoC-1 Verified (rootfs/kernel); Ph. 3 `ocad`:** Read-only `/dev/dm-0` rootfs + `lockdown=integrity` active in PoC-1; Landlock + seccomp bind Workload Cotes in `ocad`. |
| **Evasive syscall monitoring** | eBPF LSM (KRSI) via `raicus` -> `maiand` | **Planned (Phase 3):** Hooks LSM security points directly in kernel regardless of syscall path. |
| **UDS bootstrap paradox** | Role split: `SO_PEERCRED` + `pidfd` on `arond`; TLS 1.3 mTLS on `oquenad` | **`oquenad` mTLS Verified; `arond` Ph. 2:** Control-plane RPCs on `oquenad` require single-SAN SPIFFE TLS 1.3 mTLS today; `arond` local SVID issuance lands in Phase 2. |
| **Boot parameter tampering** | UKI `.cmdline` + UEFI Secure Boot | **PoC-1 Verified:** Signed UKI embeds `.cmdline` measured under OVMF UEFI. |

## Operational Failure Modes Explicitly Mitigated

- **Clock Skew / Premature Attestation (Bottom Turtle — Phase 2 `arond`):** Blocks attestation *fail-closed* until `ntpd-rs` confirms initial NTP/NTS clock synchronization and syncs RTC hardware clock (`hwclock -w`).
- **SPIRE Dual-Server Allowlist Drift (Phase 2 `arond`):** Monitors health independently for both `spire-server-a` and `spire-server-b` and emits explicit alerts on bundle or allowlist divergence.
- **MicroVM Snapshot Hazards (Layerbase 2026 findings — Contract Active; Phase 3 `ocad`):**
  - Guest init (`ocad-guest`) resynchronizes monotonic/wall clocks immediately after snapshot wake.
  - Cloud Hypervisor avoids `--landlock` + `--restore` + `--kernel` cold-boot fallback bug.
  - Contract & `boasaba::TierMapper` enforce `DiskCacheMode::Writeback` (`DISK_CACHE_MODE_WRITEBACK`) as default/minimum (`UNSAFE` omitted from `DiskCacheMode`; `Unspecified` rejected) to prevent silent committed-write loss.
  - Restoring a memory snapshot over a dirty post-crash disk is forbidden by contract.

## v0.2.0 Contract Security Controls (`ADR-0008`)

- **Signed Day-0 Seed Verification:** Day-0 payloads (`SMBIOS_OEM`, `EFI_COMPANION`, `NOCLOUD_VERIFIED`) are signature-verified before `arond` initiates network attestation; `GetDay0SeedStatus` returns metadata/verification status without exposing raw key material.
- **Dynamic Cedar Policy & M-of-N Break-Glass:** `InstallPolicyBundle` requires a signed, time-bounded bundle with monotonic `revision` and merges unconditionally with compiled-in `IMMUTABLE_FORBID_POLICY_SRC`. `BreakGlassOverride` is immutably forbidden unless `break_glass_quorum >= 2`, `break_glass_approvals >= break_glass_quorum`, and `1 <= ttl_seconds <= 900`.
- **Bounded `OpenDebugSession` Isolation (`v0.2.0` vs `v0.3.0`):** Interactive debugging in `v0.2.0` (`#18`) is restricted strictly to ephemeral, non-system, non-host-root Debug Cotes (`1 <= ttl_seconds <= 900`) with emitted `audit_event_id` records. General CRI workload streaming (`ExecCotis`, `AttachCotis`, `StreamCotisLogs`, `PortForwardCotis`) remains deferred to `v0.3.0` (`#7`).
- **Node-Local Provisioning, Attestation & Reset:** `CotisSpec.trust_attestation` carries workload provenance for server-side verification, `AronService.GetAttestationQuote` enforces bounded nonces (`8..=64` bytes) and valid 24-bit PCR masks, and `NodeService.ResetNode` is gated by a dedicated `NodeReset` Cedar action and confirmation token.
