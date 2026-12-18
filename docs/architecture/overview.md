# IbitusOS Reference Architecture Overview

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** is an immutable, API-first, zero-root distributed server operating system synthesizing **Aurae** (Rust control plane, gRPC/Protobuf contracts, SPIFFE/mTLS down to the socket layer, *Principle of Least Awareness*, isolation units called **Cotes**) with **Plan 9** primitives (per-process private namespaces, location transparency, isolated `factotum` secret custody, elimination of global `root`) without adopting 9P lockstep I/O or untyped `/dev/ctl` files.

## Two-Horizon Substrate Strategy

1. **Horizon 1 (Linux Substrate — Dogfood MVP Verified Foundation + Phased Phases 2–3):** Hardened Linux 6.12+ LTS kernel (KSPP profile, `lockdown=integrity`, `kernel.io_uring_disabled=2`, pure cgroup v2 with `nsdelegate`, zero desktop/sound/Bluetooth drivers), immutable EROFS + `dm-verity` rootfs built by `monangar`, UEFI Secure Boot Unified Kernel Image (UKI) with `swtpm`/TPM 2.0 support, modular Rust control plane outside PID 1 (`ipisd` supervising all six System Cotes: `oquenad`, `pisasud`, `arond`, `ocad`, `pisand`, and `maiand`, backed by shared `ibitus-cotis-rt` `SO_PEERCRED` UDS runtime, `tecus`, `ibctl`, and `boasaba::BoasabaClient` mTLS active in Dogfood MVP), with dual-SPIRE HA, full TUF remote updates, `raicus` eBPF, `asoium`, Tier 2 MicroVMs, and WASI 0.3 landing in Phases 2–3. For the detailed runtime map, see [Component Architecture Deep-Dive](https://fike.github.io/ibitus-os/docs/explanation/components-deep-dive.html) and [Core Concepts & Glossary](https://fike.github.io/ibitus-os/docs/explanation/concepts-and-glossary.html).
2. **Horizon 2 (Structural Evolution — Phase 4 Research):** Strict API/ABI boundaries in `quatiara` keep optional additive migration open toward a memory-safe **Rust Framekernel** (referencing the Asterinas/OSTD model, isolating `unsafe` to a compact OS framework crate while maintaining Linux ABI compatibility). See [Horizon 2: Rust Framekernel Evolution](https://fike.github.io/ibitus-os/docs/explanation/horizon-2-framekernel.html).

![IbitusOS Four-Repository Architecture and Least-Awareness Boundaries](../assets/four-repo-topology.svg)

## Component Taxonomy (16 First-Party Components)

| Component | Tupi Root | Architectural Role | Repository | Status |
| :--- | :--- | :--- | :--- | :--- |
| **IbitusOS** | *ybytu* | Complete immutable distribution (UKI + EROFS + dm-verity A/B) | All | **Dogfood MVP Boot Verified** |
| **Cotis** *(pl. Cotes)* | *koty* | Atomic isolation unit & private namespace (System/Tier 1 OCI & Debug active; MicroVM/WASI Phase 3) | `ibitus-os` | **Tier 1 Active / Ph. 3 VMM** |
| **ipisd** | *ypy* | Minimalist PID 1 supervisor (`rustix`, cgroup v2, `--cotis-exec` drop, watchdog, reaping) | `ibitus-os` | **Dogfood MVP Verified** |
| **ibitus-cotis-rt** | *(runtime library)* | Shared hardened UDS (`0600`/`0660`), `SO_PEERCRED` UID/cgroup policy & 4 MiB rotating audit logger | `ibitus-os` | **Dogfood MVP Verified** |
| **oquenad** | *okena* | System Cotis: PQ-mTLS TLS 1.3 gRPC gateway (`--require-pq`, `SIGHUP` reload) with Cedar PEP | `ibitus-os` | **Dogfood MVP Verified** |
| **arond** | *arõ* | System Cotis: Factotum key custody (`/dev/tpmrm0` CRB, TPM SRK-sealed ES256 JWT, `adjtimex(2)`) & Bottom Turtle HA (Ph. 2) | `ibitus-os` | **Dogfood MVP / Ph. 2 HA** |
| **ocad** | *oka* | System Cotis: Multi-tier execution orchestrator (2-stage Tier 1 trampoline, 40-syscall seccomp & Debug TTL; MicroVM/WASI Ph. 3) | `ibitus-os` | **Dogfood MVP / Ph. 3 VMM** |
| **pisand** | *pysã* | System Cotis: Network control (`NETLINK_ROUTE`, WireGuard store; `raicus` eBPF loader Ph. 2) | `ibitus-os` | **Dogfood MVP / Ph. 2 eBPF** |
| **maiand** | *maîána* | System Cotis: Zero-SSH observability (`/proc`, kmsg, `ustar` `.tar` bundles; KRSI/USDT Ph. 3) | `ibitus-os` | **Dogfood MVP / Ph. 3 KRSI** |
| **pisasud** | *pysasu* | System Cotis: A/B slot/storage persistence + TUF-signed updates & rollback (Ph. 2) | `ibitus-os` | **Dogfood MVP / Ph. 2 TUF** |
| **asoium** | *aso'í* | Per-node transparent L4 mTLS proxy (workload-to-workload encapsulation) | `ibitus-os` | **Planned (Phase 2)** |
| **raicus** | *raíka* | Rust eBPF suite (`aya`): `sockmap`/`sk_msg`, `connect*`, KRSI/LSM, capture | `ibitus-os` | **Skeleton (Ph. 2–3)** |
| **tecus** | *teko* | Transactional saga engine with durable WAL (`SCHEMA_VERSION = 1`) and compensation actions | `ibitus-os` | **Dogfood MVP Verified** |
| **quatiara** | *kuatiara* | Node-sovereign `.proto`, WIT, Cedar schema/policy, and ADR standard library | `quatiara` | **Contract v0 Verified** |
| **ibctl** | *IbitusOS* | Remote mTLS CLI replacing SSH and local interactive shells | `ibitus-os` | **Dogfood MVP Verified** |
| **monangar** | *monhangara* | Reproducible UKI + EROFS + dm-verity image pipeline & PoC harness | `monangar` | **Dogfood MVP Verified** |
| **boasaba** | *boasaba* | Optional external orchestrator bridge (CRI/Nomad) consuming only `quatiara` | `boasaba` | **Client & Mapper Verified** |

![IbitusOS PQ-mTLS Gateway, Cedar Default-Deny Engine, and arond Factotum Custody](../assets/authz-mtls-cedar-arond.svg)

## Multi-Tier Cotis Execution Model (`ocad`)

- **Tier 1 (`OCI Cotis` — `ocad` 2-stage trampoline today; `youki` / `crun` Ph. 2–3):** Trusted first-party workloads needing minimum host CPU overhead; `ocad` validates `CotisSpec` and spawns workloads via `--cotis-trampoline` / `--cotis-trampoline-stage2` (6 Linux namespaces + optional `CLONE_NEWUSER`, `pivot_root`, non-zero UID/GID, capability drop, `PR_SET_NO_NEW_PRIVS`, 40-syscall `seccompiler` BPF deny filter, cgroup v2 limits, and `1..=900s` Debug Cotis auto-reap), with zero SUID binaries and `io_uring_disabled=2`.
- **Tier 2A (`Ephemeral MicroVM Cotis` — Firecracker, Planned Phase 3):** Hardware KVM boundary for untrusted code, serverless, CI runners, and AI agent sandboxes; enforces `cache_type = Writeback` (never `Unsafe`) and guest clock resync post-snapshot restore.
- **Tier 2B (`Stateful / Production MicroVM Cotis` — Cloud Hypervisor, Planned Phase 3):** Low p99 tail latency under sustained load, CPU/memory hotplug, VFIO GPU passthrough, and `virtio-fs` DAX.
- **Tier 3 (`Capability Cotis` — WASI 0.3 / Wasmtime, Planned Phase 3):** Zero ambient authority via `ibitus:cotis@0.1.0` WIT capabilities; no `fork`/`exec`, sub-image footprint, optional Unikraft appliances via Tier 2A VMM.

## Hypotheses H1–H5 & PoC Validation Gates

- **H1:** Two-horizon Linux 6.12+ LTS -> Rust Framekernel transition preserves production viability and future memory-safety evolution.
- **H2:** Compartmentalized PID 1 (`ipisd`) isolated from `oquenad`/`arond`/`ocad`/`pisand`/`maiand`/`pisasud` prevents control-plane leaks from panicking PID 1 (**PoC-1**).
- **H3:** `raicus` (`sockmap`) + `asoium` (TLS 1.3 X.509-SVID) + WireGuard balances tail latency, CPU efficiency, and cryptographic identity (**PoC-2**, **PoC-4**).
- **H4:** Per-Cotis private namespaces over gRPC, `virtio-fs` DAX, and zero-copy shared memory deliver Plan 9 location transparency without 9P lockstep latency (**PoC-4**).
- **H5:** API-native `maiand` telemetry, support bundles, and TTL-bounded ephemeral Debug Cotes sustain zero-SSH operations (**PoC-5**).
