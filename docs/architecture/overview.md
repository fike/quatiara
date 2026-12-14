# IbitusOS Reference Architecture Overview

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** is an immutable, API-first, zero-root distributed server operating system synthesizing **Aurae** (Rust control plane, gRPC/Protobuf contracts, SPIFFE/mTLS down to the socket layer, *Principle of Least Awareness*, isolation units called **Cotes**) with **Plan 9** primitives (per-process private namespaces, location transparency, isolated `factotum` secret custody, elimination of global `root`) without adopting 9P lockstep I/O or untyped `/dev/ctl` files.

## Two-Horizon Substrate Strategy

1. **Horizon 1 (Linux Substrate — PoC-1 Verified Foundation + Phased System Cotes):** Hardened Linux 6.12+ LTS kernel (KSPP profile, `lockdown=integrity`, `kernel.io_uring_disabled=2`, pure cgroup v2 with `nsdelegate`, zero desktop/sound/Bluetooth drivers), immutable EROFS + `dm-verity` rootfs built by `monangar`, UEFI Secure Boot Unified Kernel Image (UKI) with `swtpm`/TPM 2.0 support verified in PoC-1, modular Rust control plane outside PID 1 (`ipisd` + `oquenad` + `tecus` + `ibctl` active in PoC-1), and additional compartmentalized System Cotes (`pisasud`, `arond`, `ocad`, `pisand`, `maiand`) landing in Phases 1–3.
2. **Horizon 2 (Structural Evolution — Phase 4 Research):** Strict API/ABI boundaries in `quatiara` keep optional migration open toward a memory-safe **Rust Framekernel** (Asterinas/OSTD model, isolating `unsafe` to a compact core while maintaining Linux ABI compatibility).

## Component Taxonomy (16 First-Party Components)

| Component | Tupi Root | Architectural Role | Repository | Status |
| :--- | :--- | :--- | :--- | :--- |
| **IbitusOS** | *ybytu* | Complete immutable distribution (UKI + EROFS + dm-verity A/B) | All | **PoC-1 Boot Verified** |
| **Cotis** *(pl. Cotes)* | *koty* | Atomic isolation unit & private namespace (System active; Workload/Debug Phase 3) | `ibitus-os` | **System Active / Ph. 3** |
| **ipisd** | *ypy* | Minimalist PID 1 supervisor (`rustix`, cgroup v2, watchdog, reaping) | `ibitus-os` | **PoC-1 Verified** |
| **oquenad** | *okena* | System Cotis: mTLS TLS 1.3 gRPC gateway (network + UDS) with Cedar PEP | `ibitus-os` | **PoC-1 Verified** |
| **arond** | *arõ* | System Cotis: Factotum key custody, TPM 2.0 Bottom Turtle SPIFFE attestation | `ibitus-os` | **Planned (Phase 2)** |
| **ocad** | *oka* | System Cotis: Multi-tier execution orchestrator (OCI, MicroVM, WASI 0.3) | `ibitus-os` | **Planned (Phase 3)** |
| **pisand** | *pysã* | System Cotis: Network control (`rtnetlink`, WireGuard mesh, eBPF loader) | `ibitus-os` | **Planned (Phase 2)** |
| **maiand** | *maîána* | System Cotis: Zero-SSH observability, eBPF KRSI/USDT, support bundles, Debug Cotes | `ibitus-os` | **Planned (Phase 3)** |
| **pisasud** | *pysasu* | System Cotis: TUF-signed A/B atomic updates & rollback | `ibitus-os` | **Planned (Phase 1)** |
| **asoium** | *aso'í* | Per-node transparent L4 mTLS proxy (workload-to-workload encapsulation) | `ibitus-os` | **Planned (Phase 2)** |
| **raicus** | *raíka* | Rust eBPF suite (`aya`): `sockmap`/`sk_msg`, `connect*`, KRSI/LSM, capture | `ibitus-os` | **Skeleton (Ph. 2–3)** |
| **tecus** | *teko* | Transactional saga engine with durable WAL and compensation actions | `ibitus-os` | **PoC-1 Verified** |
| **quatiara** | *kuatiara* | Node-sovereign `.proto`, WIT, Cedar schema/policy, and ADR standard library | `quatiara` | **Phase 0 Verified** |
| **ibctl** | *IbitusOS* | Remote mTLS CLI replacing SSH and local interactive shells | `ibitus-os` | **PoC-1 Verified** |
| **monangar** | *monhangara* | Reproducible UKI + EROFS + dm-verity image pipeline & PoC harness | `monangar` | **PoC-1 Verified** |
| **boasaba** | *boasaba* | Optional external orchestrator bridge (CRI/Nomad) consuming only `quatiara` | `boasaba` | **Mapper Verified / Ph. 3** |

## Multi-Tier Cotis Execution Model (`ocad`)

- **Tier 1 (`OCI Cotis` — `youki` / `crun`):** Trusted first-party workloads needing minimum host CPU overhead; strict user namespaces, Landlock LSM, seccomp blocking `io_uring_setup`, zero SUID binaries.
- **Tier 2A (`Ephemeral MicroVM Cotis` — Firecracker):** Hardware KVM boundary for untrusted code, serverless, CI runners, and AI agent sandboxes; enforces `cache_type = Writeback` (never `Unsafe`) and guest clock resync post-snapshot restore.
- **Tier 2B (`Stateful / Production MicroVM Cotis` — Cloud Hypervisor):** Low p99 tail latency under sustained load, CPU/memory hotplug, VFIO GPU passthrough, and `virtio-fs` DAX.
- **Tier 3 (`Capability Cotis` — WASI 0.3 / Wasmtime):** Zero ambient authority via `ibitus:cotis@0.1.0` WIT capabilities; no `fork`/`exec`, sub-image footprint, optional Unikraft appliances via Tier 2A VMM.

## Hypotheses H1–H5 & PoC Validation Gates

- **H1:** Two-horizon Linux 6.12+ LTS -> Rust Framekernel transition preserves production viability and future memory-safety evolution.
- **H2:** Compartmentalized PID 1 (`ipisd`) isolated from `oquenad`/`arond`/`ocad`/`pisand`/`maiand`/`pisasud` prevents control-plane leaks from panicking PID 1 (**PoC-1**).
- **H3:** `raicus` (`sockmap`) + `asoium` (TLS 1.3 X.509-SVID) + WireGuard balances tail latency, CPU efficiency, and cryptographic identity (**PoC-2**, **PoC-4**).
- **H4:** Per-Cotis private namespaces over gRPC, `virtio-fs` DAX, and zero-copy shared memory deliver Plan 9 location transparency without 9P lockstep latency (**PoC-4**).
- **H5:** API-native `maiand` telemetry, support bundles, and TTL-bounded ephemeral Debug Cotes sustain zero-SSH operations (**PoC-5**).
