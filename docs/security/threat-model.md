# IbitusOS Threat Model & Security Boundaries

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS eliminates interactive shells (`/bin/sh`), SSH (`sshd`), package managers, and global `root` login at the image boundary (`monangar`). This document defines the security boundaries verified in **`v0.2.0`** (`ipisd`, all six System Cotes — `oquenad`, `arond`, `pisasud`, `pisand`, `ocad`, `maiand` — `ibitus-cotis-rt`, `tecus`, `ibctl`, `quatiara`, `monangar`, and `boasaba` fail-closed mapper/mTLS client) alongside the defense-in-depth controls scheduled for **Phases 2–3** (dual-SPIRE HA, remote TUF metadata orchestration, `raicus` eBPF, `asoium`, Tier 2 MicroVMs, and WASI 0.3).

## Trust Boundaries

![IbitusOS Trust Chain, Separate Keyrings and Key Custody Boundaries](../assets/trust-chain-and-key-custody.svg)

1. **Hardware & Boot Root (`UEFI Secure Boot` + `TPM 2.0` + `UKI`):** Deterministically signed `systemd-boot` and Slot A/B UKIs embed immutable `PARTUUID`-pinned `dm-mod.create="verity-root,..."` `.cmdline` parameters and support 3-failure automatic UEFI rollback (`28.662 s` verified in `monangar/scripts/run-v020-substrate-e2e.sh`). Optional Day-0 Ed25519 seed verification and TPM 2.0-sealed **LUKS2** unlock protect `/var/lib/ibitus` (`ext4`) before System Cotes start.
2. **PID 1 Supervisor (`ipisd` — `v0.2.0` Verified):** Minimal synchronous `rustix` loop isolated in `init.scope` cgroup v2 leaf (`1.28 MiB` PoC-1 / `1.39 MiB` Dogfood `VmRSS`); holds zero TLS stacks, Protobuf parsers, or external network listeners, feeds `/dev/watchdog`, and drops System Cotes via `--cotis-exec` against a **12-capability** allowlist (`cap_last_cap <= 63`).
3. **Six System Cotes (`oquenad`, `arond`, `pisasud`, `pisand`, `ocad`, `maiand` — `v0.2.0` Verified):** Unprivileged, cgroup-capped (`memory.max`, `pids.max`) `#![forbid(unsafe_code)]` compartments communicating over `ibitus-cotis-rt` hardened UDS (`0600`/`0660`, kernel `SO_PEERCRED` UID + cgroup v2 verification). Failure or OOM in any System Cotis triggers atomic exponential-backoff restart by `ipisd` without dropping the node or peer Cotes.
4. **Workload Cotes (Tier 1 Active; Tiers 2A / 2B / 3 Planned Ph. 3):** Strictly isolated per tenant and trust profile. `ocad` executes Tier 1 workloads through an unsafe-free two-stage trampoline (6 namespaces + optional `CLONE_NEWUSER`, `pivot_root`, non-zero UID/GID, capability drop, `PR_SET_NO_NEW_PRIVS`, and a `51`-syscall `x86_64` `seccompiler` BPF `EPERM` deny filter plus conditional `clone(CLONE_NEW*)` and x32 ABI rejection). Untrusted workloads and `io_uring`-dependent workloads remain prohibited from Tier 1 OCI.
5. **Ephemeral Debug Cotes & Interactive PTY (`OpenDebugSession` — `v0.2.0` Verified):** Time-bounded (`1 <= ttl_seconds <= 900`) diagnostic attachments to a single target Workload Cotis inside an isolated `pivot_root` sandbox; Cedar `forbid` rules unconditionally block targeting a System Cotis or the host root namespace.

## Root-Elimination & Escape Mitigation Matrix

| Attack Vector / Surface | Control | Implementation Status & Mechanism |
| :--- | :--- | :--- |
| **Global UID 0 escalation** | Non-zero Tier 1 UID/GID + zero SUID/SGID + `PR_SET_NO_NEW_PRIVS` + 12-cap allowlist | **`v0.2.0` Verified:** `monangar` rejects SUID/SGID binaries and shells before EROFS packing; `ipisd --cotis-exec` bounds System Cotes to 12 allowlisted caps (`cap_last_cap <= 63`); `ocad` enforces non-zero UID/GID (and optional `CLONE_NEWUSER`) with `PR_SET_NO_NEW_PRIVS`. |
| **`io_uring` kernel exploits** | `kernel.io_uring_disabled=2` + `TierMapper` / seccomp deny | **`v0.2.0` Verified (host + Tier 1/3):** Host sysctl + `boasaba` + `ocad::policy` reject `io_uring` outside Tier 2; workloads needing `io_uring` target planned Tier 2 KVM MicroVMs (Ph. 3). |
| **Cgroup v1 `release_agent` escape** | Pure cgroup v2 (`cgroup_no_v1=all`) + `nsdelegate` | **`v0.2.0` Verified:** Legacy cgroup v1 symbols (`CONFIG_MEMCG_V1`, `CONFIG_CPUSETS_V1`, `CONFIG_CGROUP_CPUACCT`, etc.) disabled in `monangar` kernel config; `ipisd` mounts `nsdelegate` and isolates `init.scope` (exempting `Kthread: 1`). |
| **Host filesystem & state tampering** | EROFS `dm-verity` (`restart_on_corruption`) + `lockdown=integrity` + TPM2 LUKS2 + `sysext` | **`v0.2.0` Verified:** Read-only `/dev/dm-0` rootfs + `lockdown=integrity`, optional TPM2-sealed LUKS2 state partition with `IBESC1\0` recovery escrow, and Ed25519-signed detached-verity `sysext` mounts; `ocad` enforces `pivot_root` + 51-syscall seccomp on Tier 1 workloads. |
| **Evasive syscall monitoring** | Audit JSONL + `pstore` + `WatchEvents` (eBPF KRSI planned Ph. 3) | **`v0.2.0` Partial / Ph. 3 KRSI:** `oquenad` and `ocad` emit rotating `4 MiB` `flock(2)` JSONL denials consumed by `maiand` alongside `pstore` crash archives; `raicus` KRSI/LSM kernel probes remain **Planned (Phase 3)**. |
| **UDS bootstrap paradox & key custody** | `SO_PEERCRED` + cgroup path on internal UDS; Factotum TPM 2.0 + PQ-TLS 1.3 mTLS on `oquenad` | **`v0.2.0` Verified / Ph. 2 HA:** Control-plane RPCs on `oquenad` require single-SAN SPIFFE TLS 1.3 mTLS (hybrid ML-KEM by default); `arond` seals ES256 Factotum keys in `tpm2-srk-aead` over `/dev/tpmrm0` with `adjtimex(2)`/`ntpd-rs` NTS clock gating and auto SVID renewal; dual-SPIRE HA lands in **Phase 2**. |
| **Boot parameter tampering** | Signed `systemd-boot` + UKI `.cmdline` + 3-fail rollback | **`v0.2.0` Verified:** Signed UKIs embed `PARTUUID`-pinned `.cmdline` measured under OVMF Secure Boot with verified 3-fail Slot B -> Slot A fallback (`28.662 s`). |

## Operational Failure Modes Explicitly Mitigated

- **Clock Skew / Premature Attestation (`arond` — `v0.2.0` Verified; dual-SPIRE HA Ph. 2):** Blocks SVID minting *fail-closed* via kernel `adjtimex(2)` (`>= 2024-01-01`, `TIME_ERROR`/`STA_UNSYNC`, `<= 500 ms` skew) and optional `ntpd-rs` NTS verification (`--require-nts`).
- **SPIRE Dual-Server Allowlist Drift (Planned Phase 2 `arond`):** Monitors health independently for both `spire-server-a` and `spire-server-b` and emits explicit alerts on bundle or allowlist divergence.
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

## Out of Scope & Residual Risks

- **Physical host compromise** without platform memory encryption (SME/SEV/TDX) and hardware TPM 2.0 Secure Boot.
- **Compromised UEFI firmware / vendor signing keys** or upstream CPU microcode.
- **Malicious M-of-N operator collusion** across two or more break-glass approver keys (still bounded to `1..=900 s` and never overriding `immutable-forbid.cedar`).
- **Untrusted/multi-tenant workloads scheduled on Tier 1 OCI** (namespaces + `seccomp-BPF` are strictly for attested first-party code; hardware-isolated Tier 2 MicroVMs & Tier 3 WASI 0.3 land in Phase 3).
- **CPU side channels and full eBPF KRSI monitoring** (`raicus` lands in Phase 3) and **remote TUF metadata orchestration** (Phase 2).
