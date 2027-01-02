# Using `quatiara` as a Rust Crate

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide is for developers integrating with **IbitusOS** node-sovereign APIs from Rust (external orchestrators like `boasaba`, policy validators, or custom operator tooling). It covers Cargo feature flags, toolchain prerequisites, strict PQ-mTLS client setup, shared validation bounds, and offline release artifact verification.

---

## 1. Prerequisites & Cargo Feature Flags

- **Rust MSRV:** `1.98` (Edition `2024`, `#![forbid(unsafe_code)]`).
- **Build-time dependency:** `protoc` (Protocol Buffers compiler) for `tonic-prost-build`.

| Feature Flag | Default? | What It Enables |
| :--- | :--- | :--- |
| `policy` | Yes | `quatiara::policy` (`PolicyEvaluator`, Cedar `4.16`, `ValidationMode::Strict`, **25 Actions** & **5 roles** incl. `orchestrator`) |
| `grpc-transport` | Yes | `tonic` router and transport support for `quatiara::v0` stubs (**71 RPCs** across 7 services) |
| `client-transport` | No | `quatiara::transport` (PQ-TLS 1.3 mTLS connector with `TCP_NODELAY` & HTTP/2 keepalive, `GatewayEndpoint`, `MtlsClientMaterials`, key zeroization, `x509-parser`) |

```toml
[dependencies]
# Tagged release (v0.2.0); main carries additive v0.3.0 (pre-tag) ibitus.v0 contracts
quatiara = { git = "https://github.com/fike/quatiara", tag = "v0.2.0", features = ["client-transport"] }
```

---

## 2. Connecting with `quatiara::transport` (`client-transport`)

`GatewayEndpoint::parse` accepts only `unix:///abs/path` (`<= 107` bytes `sun_path`) or `https://host:port`. Default `TransportTimeouts`: `connect = 5 s`, `tls_handshake = 5 s`, `rpc = 30 s` (zero durations rejected). Client TCP connections explicitly enable `TCP_NODELAY` (`set_nodelay(true)`) and HTTP/2 keepalive so long-lived mTLS channels avoid Linux `40 ms` delayed-ACK stalls and survive peer restarts cleanly.

| Verification Mode | When to Use | Server Certificate Requirement |
| :--- | :--- | :--- |
| `ServerVerificationMode::WebPkiAndSpiffe` *(default)* | Certificates containing both DNS/IP SAN and `spiffe://` URI SAN | Must pass WebPKI hostname/IP check **and** single `spiffe://` SAN match |
| `ServerVerificationMode::SpiffeOnly` | **Pure SPIRE X.509-SVIDs** (no DNS/IP SAN) | Verified against CA bundle + exact `spiffe://` URI SAN via `build_mtls_client_config_reloadable()` |

> **Important:** Pure SPIRE X.509-SVIDs fail `WebPkiAndSpiffe` because they carry no DNS or IP SAN. Use `build_mtls_client_config_reloadable()` with `ServerVerificationMode::SpiffeOnly` whenever connecting to a pure-SPIFFE `oquenad` leaf.

```rust
use quatiara::transport::{
    GatewayEndpoint, MtlsClientMaterials, TransportTimeouts,
    build_mtls_client_config, connect_mtls_channel, expected_oquenad_spiffe,
};
use quatiara::v0::{GetNodeInfoRequest, node_service_client::NodeServiceClient};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let materials = MtlsClientMaterials::from_pem_files(
    "ca.pem".as_ref(),
    "operator.pem".as_ref(),
    "operator.key".as_ref(),
)?;
let expected = expected_oquenad_spiffe("ibitus.internal")?;
let tls = build_mtls_client_config(&materials, &expected)?;
let endpoint = GatewayEndpoint::parse("https://127.0.0.1:7443")?;
let channel = connect_mtls_channel(&endpoint, tls, Some("localhost"), TransportTimeouts::default()).await?;

let mut client = NodeServiceClient::new(channel);
let info = client.get_node_info(GetNodeInfoRequest {}).await?.into_inner();
println!("node={} trust_domain={}", info.node_id, info.trust_domain);
# Ok(())
# }
```

---

## 3. Cedar Policy Loading & Validation (`quatiara::policy`)

All policies are validated in `ValidationMode::Strict` against `ibitus.cedarschema`, and Cedar policy templates (`?principal` / `?resource`) are rejected. `immutable-forbid.cedar` is merged unconditionally in both loaders:

- `PolicyEvaluator::from_sources(...)` **replaces** baseline `default-deny.cedar` `permit` rules (keeps `immutable-forbid.cedar`).
- `PolicyEvaluator::with_additional_policies(...)` is **additive** on top of `default-deny.cedar` (keeps `immutable-forbid.cedar`).

---

## 4. Shared Validation Limits & `RESERVED_COTIS_NAMES`

Use `quatiara::validation` and `quatiara::spiffe` before sending `AllocateCotisRequest`:

- **Commands & loaders:** `77` forbidden basenames, `4` dynamic-loader prefixes (`ld-linux`, `ld-musl`, `ld.so`, `ld64.so`), `24` versioned stems.
- **Environment:** `11` forbidden prefixes (`LD_`, `DYLD_`, `PYTHON`, `NODE_`, `JAVA_`, etc.) and `38` exact forbidden keys (incl. `TMPDIR`, `TZDIR`, `ENV`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`).
- **Mounts (`MAX_MOUNTS = 64`):** `3` allowed source prefixes (`/var/lib/ibitus/{volumes,images,shared}/`; `images/` and `shared/` read-only only); `13` forbidden source prefixes and `5` forbidden destination prefixes.
- **Reserved names (`20` `RESERVED_COTIS_NAMES`):** Includes all `8` `SYSTEM_COTIS_NAMES` (`ipisd`, `arond`, `oquenad`, `ocad`, `pisand`, `maiand`, `pisasud`, `ntpd-rs`) plus `root`, `host`, `system`, `node`, `init.scope`, `workloads`, `admin`, `operator`, `auditor`, `updater`, `debugger`, `viewer`. Bare SPIFFE prefixes (`/role`, `/role/<r>`, `/workload`, `/system`, `/node`) are rejected.

---

## 5. Verifying `v0.2.0` Release Artifacts Offline

```bash
sha256sum -c SHA256SUMS.txt

gh attestation verify quatiara-v0.2.0-contracts.tar.gz --repo fike/quatiara
gh attestation verify quatiara-v0.2.0.cdx.json --repo fike/quatiara

cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/fike/quatiara/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS.txt
```

## Next Steps

- [Reference Architecture Overview](./architecture/overview.md)
- [Threat Model & Security Boundaries](./security/threat-model.md)
- [ADR-0008: `v0.2.0` Contracts, Dynamic Policy & Debug Sessions](./adr/ADR-0008-v020-contracts-dynamic-policy-and-debug-sessions.md)
