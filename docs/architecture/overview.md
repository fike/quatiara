# IbitusOS Reference Architecture Overview

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** is an immutable, API-first, zero-root distributed server operating system synthesizing **Aurae** (Rust control plane, gRPC/Protobuf contracts, SPIFFE/mTLS down to the socket layer, *Principle of Least Awareness*, isolation units called **Cotes**) with **Plan 9** primitives (per-process private namespaces, location transparency, isolated `factotum` secret custody, elimination of global `root`) without adopting 9P lockstep I/O or untyped `/dev/ctl` files.

> **Design lineage:**
> - **Aurae & Plan 9:** Adapts Aurae's *Cells* → **Cotes** and *Least Awareness* alongside Plan 9's `rfork`/`bind` and `factotum(4)` — rejecting `9P2000.L`, `/dev/ctl`, and embedded Deno in PID 1.
> - **Oxide `steno` & Talos/Bottlerocket:** `tecus` applies Oxide's transactional saga pattern (reverse undo on crash); `ipisd` avoids monolithic PID 1 (`machined #12822`), and `Debug Cotis` replaces `sheltie`.
> - **`systemd-boot` / `sysext` (no `systemd` PID 1):** Reuses standalone UEFI `+3` auto-rollback and read-only `/usr` extension images while `ipisd` owns PID 1. See [Architectural Lineage](https://fike.github.io/ibitus-os/docs/explanation/architecture-and-two-horizons.html#architectural-lineage-concepts-borrowed--reshaped).

## Two-Horizon Substrate Strategy

1. **Horizon 1 (Linux Substrate — `v0.2.0` Verified Foundation + Phases 2–3):**
   - **Shipped (`v0.2.0`):** Hardened Linux `6.12.121` KSPP (`lockdown=integrity`, `io_uring_disabled=2`, cgroup v2 `nsdelegate`), EROFS + `dm-verity`, signed UKIs with 3-fail UEFI rollback (`28.662 s`), TPM2 LUKS2 state, signed `sysext`, `ipisd` + 6 System Cotes (`oquenad`, `pisasud`, `arond`, `ocad`, `pisand`, `maiand`), `ibitus-cotis-rt`, `tecus`, `ibctl`, and `boasaba::BoasabaClient`.
   - **Planned (Phases 2–3):** Dual-SPIRE HA, remote TUF orchestration, `raicus` eBPF, `asoium`, Tier 2 MicroVMs, and WASI 0.3.
   - **Start reading:** [IbitusOS in 5 Minutes](https://fike.github.io/ibitus-os/docs/tutorials/ibitusos-in-5-minutes.html) · [Component Architecture](https://fike.github.io/ibitus-os/docs/explanation/components-deep-dive.html) · [Core Concepts & Glossary](https://fike.github.io/ibitus-os/docs/explanation/concepts-and-glossary.html).
2. **Horizon 2 (Structural Evolution — Phase 4 Research):** Strict API/ABI boundaries in `quatiara` keep optional additive migration open toward a memory-safe **Rust Framekernel** (referencing the Asterinas/OSTD model, isolating `unsafe` to a compact OS framework crate while maintaining Linux ABI compatibility). See [Horizon 2: Rust Framekernel Evolution](https://fike.github.io/ibitus-os/docs/explanation/horizon-2-framekernel.html).

![IbitusOS Four-Repository Architecture and Least-Awareness Boundaries](../assets/four-repo-topology.svg)

## Component Taxonomy (17 Entries)

> **Reading tip:** Every daemon has an Old Tupi name inspired by its role. Each row gives the plain-English purpose right after the name so you never need to memorize the vocabulary first.

| Component | Tupi Root | Architectural Role | Repository | Status (`v0.2.0`) |
| :--- | :--- | :--- | :--- | :--- |
| **IbitusOS** | *ybytu* ("wind") | Complete immutable server OS (UKI + EROFS + `dm-verity` 8 GiB A/B) | All | **`v0.2.0` Verified** |
| **Cotis** *(pl. Cotes)* | *koty* ("room") | Atomic isolation unit & private namespace (System/Tier 1 OCI & Debug active; MicroVM/WASI Ph. 3) | `ibitus-os` | **Tier 1 Active / Ph. 3 VMM** |
| **ipisd** | *ypy* ("beginning") | Minimalist PID 1 supervisor (`rustix`, `/usr/lib/ibitus/system-cotes.toml`, Day-0 seed, LUKS2 unseal, watchdog, 12-cap drop) | `ibitus-os` | **`v0.2.0` Verified** |
| **ibitus-cotis-rt** | *(runtime library)* | Shared hardened UDS (`0600`/`0660`), `SO_PEERCRED` UID/cgroup policy & 4 MiB rotating audit logger | `ibitus-os` | **`v0.2.0` Verified** |
| **oquenad** | *okena* ("door") | System Cotis: PQ-mTLS TLS 1.3 gRPC gateway (`NodeConfig`, `SignedPolicyBundle`, M-of-N break-glass, `ResetNode`, `SIGHUP` reload) | `ibitus-os` | **`v0.2.0` Verified** |
| **arond** | *arõ* ("guard") | System Cotis: Factotum key custody (`/dev/tpmrm0` CRB, TPM quotes, encrypted unseal, `ntpd-rs` NTS gate, auto SVID renewal); HA SPIRE Ph. 2 | `ibitus-os` | **`v0.2.0` / Ph. 2 HA** |
| **ocad** | *oka* ("house") | System Cotis: Workload runtime (2-stage Tier 1 trampoline, 51-syscall `x86_64` seccomp, Ed25519 attest, Debug PTY); MicroVM/WASI Ph. 3 | `ibitus-os` | **`v0.2.0` / Ph. 3 VMM** |
| **pisand** | *pysã* ("net") | System Cotis: Network control (`NETLINK_ROUTE`, live WireGuard Generic Netlink, DHCPv4/SLAAC/DNS; `raicus` eBPF Ph. 2) | `ibitus-os` | **`v0.2.0` / Ph. 2 eBPF** |
| **maiand** | *maîána* ("watcher") | System Cotis: Zero-SSH observability (`/proc`, kmsg, `pstore`, hardware, `WatchEvents`, OpenMetrics/OTLP, `ustar` bundles; KRSI Ph. 3) | `ibitus-os` | **`v0.2.0` / Ph. 3 KRSI** |
| **pisasud** | *pysasu* ("new") | System Cotis: Streaming OTA, Cosign pull, signed `sysext`, `IBESC1\0` escrow & 3-fail UEFI A/B rollback; remote TUF Ph. 2 | `ibitus-os` | **`v0.2.0` / Ph. 2 TUF** |
| **asoium** | *aso'í* ("cover") | Per-node transparent L4 mTLS proxy (workload-to-workload encapsulation) | `ibitus-os` | **Planned (Phase 2)** |
| **raicus** | *raíka* ("vein") | Rust eBPF suite (`aya`): `sockmap`/`sk_msg`, `connect*`, KRSI/LSM, capture | `ibitus-os` | **Skeleton (Ph. 2–3)** |
| **tecus** | *teko* ("rule") | Transactional saga engine with CRC32C-framed WAL v1 and bidirectional schema migrations | `ibitus-os` | **`v0.2.0` Verified** |
| **quatiara** | *kuatiara* ("writings") | Node-sovereign `.proto`, WIT, Cedar schema/policy, `ADR-0001..0008` & Threat Model | `quatiara` | **`v0.2.0` Verified** |
| **ibctl** | *IbitusOS* | Remote mTLS CLI with contexts, `--nodes` fan-out, `doctor`, completions & Day-2 ops | `ibitus-os` | **`v0.2.0` Verified** |
| **monangar** | *monhangara* ("maker") | Reproducible UKI + EROFS + `dm-verity` + `ntpd-rs` + `sysext` factory & QEMU harness | `monangar` | **`v0.2.0` Verified** |
| **boasaba** | *boasaba* ("bridge") | Optional external orchestrator bridge (CRI/Nomad) with zero `ibitus-os` deps | `boasaba` | **`v0.2.0` Verified** |

![IbitusOS PQ-mTLS Gateway, Cedar Default-Deny Engine, and arond Factotum Custody](../assets/authz-mtls-cedar-arond.svg)

## Multi-Tier Cotis Execution Model (`ocad`)

- **Tier 1 (`OCI Cotis` — `ocad` 2-stage trampoline today; `youki` / `crun` Ph. 3):** Trusted first-party workloads only (`io_uring_disabled=2`, zero SUID). Uses `--cotis-trampoline[-stage2]` (6 namespaces, optional `CLONE_NEWUSER`, `pivot_root`, non-zero UID/GID, `PR_SET_NO_NEW_PRIVS`, `51`-syscall `x86_64` `seccompiler` BPF `EPERM` filter + `clone`/x32 reject, cgroup v2 limits, `1..=900 s` Debug PTY auto-reap).
- **Tier 2A (`Ephemeral MicroVM Cotis` — Firecracker, Planned Phase 3):** Hardware KVM boundary for untrusted code, serverless, CI runners, and AI agent sandboxes; enforces `cache_type = Writeback` (never `Unsafe`) and guest clock resync post-snapshot restore.
- **Tier 2B (`Stateful / Production MicroVM Cotis` — Cloud Hypervisor, Planned Phase 3):** Low p99 tail latency under sustained load, CPU/memory hotplug, VFIO GPU passthrough, and `virtio-fs` DAX.
- **Tier 3 (`Capability Cotis` — WASI 0.3 / Wasmtime, Planned Phase 3):** Zero ambient authority via `ibitus:cotis@0.1.0` WIT capabilities; no `fork`/`exec`, sub-image footprint, optional Unikraft appliances via Tier 2A VMM.

## Hypotheses H1–H5 & PoC Validation Gates

- **H1:** Two-horizon Linux 6.12+ LTS -> Rust Framekernel transition preserves production viability and future memory-safety evolution.
- **H2:** Compartmentalized PID 1 (`ipisd`) isolated from `oquenad`/`arond`/`ocad`/`pisand`/`maiand`/`pisasud` prevents control-plane leaks from panicking PID 1 (**PoC-1**).
- **H3:** `raicus` (`sockmap`) + `asoium` (TLS 1.3 X.509-SVID) + WireGuard balances tail latency, CPU efficiency, and cryptographic identity (**PoC-2**, **PoC-4**).
- **H4:** Per-Cotis private namespaces over gRPC, `virtio-fs` DAX, and zero-copy shared memory deliver Plan 9 location transparency without 9P lockstep latency (**PoC-4**).
- **H5:** API-native `maiand` telemetry, support bundles, and TTL-bounded ephemeral Debug Cotes sustain zero-SSH operations (**PoC-5**).
