// SPDX-License-Identifier: Apache-2.0
//! Formal gRPC/Protobuf, WASI 0.3 WIT, SPIFFE, and Cedar default-deny contracts for IbitusOS.

#![forbid(unsafe_code)]

#[cfg(feature = "policy")]
pub mod policy;
pub mod spiffe;
pub use spiffe::{RESERVED_COTIS_NAMES, SYSTEM_COTIS_NAMES};
#[cfg(feature = "client-transport")]
pub mod transport;

/// WASI 0.3 (`ibitus:cotis@0.1.0`) WIT world specification for Tier 3 Capability Cotes.
pub const WIT_CONTRACT: &str = include_str!("../wit/ibitus-cotis/world.wit");

/// Generated `ibitus.v0` Protobuf messages and `tonic` gRPC client/server stubs.
#[allow(missing_docs)]
pub mod v0 {
    tonic::include_proto!("ibitus.v0");
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use crate::WIT_CONTRACT;
    use crate::v0::{CotisSpec, CotisTier, DiskCacheMode, GetNodeInfoResponse, SlotId};

    #[test]
    fn wit_contract_exposes_zero_ambient_world() {
        assert!(WIT_CONTRACT.contains("package ibitus:cotis@0.1.0;"));
        assert!(WIT_CONTRACT.contains("world workload-cotis"));
        assert!(WIT_CONTRACT.contains("import identity;"));
        assert!(WIT_CONTRACT.contains("record jwt-svid"));
        assert!(WIT_CONTRACT.contains("expires-unix-ms: u64"));
    }

    #[test]
    fn proto_roundtrip_preserves_cotis_and_node_fields() {
        let spec = CotisSpec {
            cotis_id: "cotis-db-01".to_owned(),
            tier: CotisTier::MicrovmStateful as i32,
            image_ref: "oci://registry.internal/postgres:17".to_owned(),
            trusted_workload: false,
            requires_io_uring: true,
            disk_cache_mode: DiskCacheMode::Writeback as i32,
            ..Default::default()
        };

        let encoded = spec.encode_to_vec();
        let decoded = CotisSpec::decode(encoded.as_slice()).expect("valid protobuf");
        assert_eq!(decoded.cotis_id, "cotis-db-01");
        assert_eq!(decoded.tier, CotisTier::MicrovmStateful as i32);
        assert_eq!(decoded.disk_cache_mode, DiskCacheMode::Writeback as i32);

        let info = GetNodeInfoResponse {
            node_id: "node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            active_slot: SlotId::A as i32,
            secure_boot_enabled: true,
            tpm_ready: true,
            ..Default::default()
        };
        let info_decoded =
            GetNodeInfoResponse::decode(info.encode_to_vec().as_slice()).expect("valid info");
        assert_eq!(info_decoded.active_slot, SlotId::A as i32);
    }

    #[test]
    fn proto_roundtrip_preserves_v020_core_contracts() {
        use crate::v0::{
            ApplyNodeConfigResponse, BreakGlassApproval, ConfigDriftItem, Day0NetworkDefaults,
            Day0OperatorBinding, Day0SeedPayload, Day0SeedSource, EdacEccHealth,
            ExportMetricsSnapshotResponse, GetHardwareHealthResponse, NodeConfig,
            NodeConfigInterface, NodeConfigVolume, NodeConfigWireGuardPeer, NodeEvent,
            NodeEventKind, NvmeHealth, PstoreCrashEntry, SignedDay0Seed, SignedPolicyBundle,
            SpiffeId as ProtoSpiffeId, SysctlEntry, TelemetryFormat, ThermalZoneReading,
        };

        let seed = SignedDay0Seed {
            source: Day0SeedSource::SmbiosOem as i32,
            payload: Some(Day0SeedPayload {
                schema_version: 1,
                node_id: "node-01".to_owned(),
                trust_domain: "ibitus.internal".to_owned(),
                network: Some(Day0NetworkDefaults {
                    interface_name: "eth0".to_owned(),
                    dhcp_v4: true,
                    slaac_v6: false,
                    cidr_addrs: vec!["10.0.2.15/24".to_owned()],
                    vlan_id: 100,
                    gateway: "10.0.2.2".to_owned(),
                    dns_servers: vec!["10.0.2.3".to_owned()],
                }),
                operator_bindings: vec![Day0OperatorBinding {
                    spiffe_id: Some(ProtoSpiffeId {
                        trust_domain: "ibitus.internal".to_owned(),
                        path: "/role/operator/alice".to_owned(),
                    }),
                    roles: vec!["operator".to_owned()],
                }],
                issued_unix_ms: 1000,
                expires_unix_ms: 2000,
            }),
            signer_key_id: "day0-k1".to_owned(),
            signature_algorithm: "ed25519".to_owned(),
            signature: vec![1, 2, 3],
        };
        let seed_dec =
            SignedDay0Seed::decode(seed.encode_to_vec().as_slice()).expect("valid SignedDay0Seed");
        assert_eq!(seed_dec.source, Day0SeedSource::SmbiosOem as i32);
        assert_eq!(seed_dec.payload.unwrap().network.unwrap().vlan_id, 100);

        let bundle = SignedPolicyBundle {
            revision: 7,
            policy_cedar: "permit(principal, action, resource);".to_owned(),
            signer_key_id: "pol-k1".to_owned(),
            signature_algorithm: "ed25519".to_owned(),
            signature: vec![9, 8, 7],
            issued_unix_ms: 100,
            expires_unix_ms: 900,
            break_glass_approvals: vec![BreakGlassApproval {
                approver: Some(ProtoSpiffeId {
                    trust_domain: "ibitus.internal".to_owned(),
                    path: "/role/operator/bob".to_owned(),
                }),
                key_id: "op-bob".to_owned(),
                ticket_id: "INC-42".to_owned(),
                approved_unix_ms: 110,
                signature: vec![4, 5],
            }],
        };
        let bundle_dec = SignedPolicyBundle::decode(bundle.encode_to_vec().as_slice())
            .expect("valid SignedPolicyBundle");
        assert_eq!(bundle_dec.revision, 7);
        assert_eq!(bundle_dec.break_glass_approvals.len(), 1);

        let cfg = NodeConfig {
            schema_version: 1,
            node_id: "node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            sysctls: vec![SysctlEntry {
                key: "kernel.io_uring_disabled".to_owned(),
                value: "2".to_owned(),
            }],
            interfaces: vec![NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1500,
                cidr_addrs: vec!["10.0.2.15/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: true,
                slaac_v6: true,
                dns_servers: vec!["1.1.1.1".to_owned()],
            }],
            wireguard_peers: vec![NodeConfigWireGuardPeer {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: "pub".to_owned(),
                endpoint: "10.0.0.1:51820".to_owned(),
                allowed_ips: vec!["10.99.0.0/16".to_owned()],
                persistent_keepalive_secs: 25,
            }],
            volumes: vec![NodeConfigVolume {
                volume_id: "data-01".to_owned(),
                size_bytes: 1024 * 1024,
            }],
            policy_bundle: Some(bundle),
        };
        let cfg_dec = NodeConfig::decode(cfg.encode_to_vec().as_slice()).expect("valid NodeConfig");
        assert_eq!(cfg_dec.sysctls.len(), 1);
        assert_eq!(cfg_dec.policy_bundle.unwrap().revision, 7);

        let apply = ApplyNodeConfigResponse {
            applied: true,
            saga_id: "saga-1".to_owned(),
            drifts: vec![ConfigDriftItem {
                field_path: "interfaces[0].mtu".to_owned(),
                current_value: "1400".to_owned(),
                desired_value: "1500".to_owned(),
                action: "update".to_owned(),
            }],
        };
        let apply_dec = ApplyNodeConfigResponse::decode(apply.encode_to_vec().as_slice())
            .expect("valid ApplyNodeConfigResponse");
        assert!(apply_dec.applied);
        assert_eq!(apply_dec.drifts.len(), 1);

        let ev = NodeEvent {
            sequence: 12,
            timestamp_unix_ms: 5000,
            kind: NodeEventKind::PolicyUpdated as i32,
            severity: "info".to_owned(),
            cotis_id: "oquenad".to_owned(),
            summary: "policy rev 7".to_owned(),
            attributes: [("revision".to_owned(), "7".to_owned())]
                .into_iter()
                .collect(),
        };
        let ev_dec = NodeEvent::decode(ev.encode_to_vec().as_slice()).expect("valid NodeEvent");
        assert_eq!(ev_dec.kind, NodeEventKind::PolicyUpdated as i32);

        let hw = GetHardwareHealthResponse {
            nvme_devices: vec![NvmeHealth {
                device_path: "/dev/nvme0n1".to_owned(),
                percentage_used: 3,
                media_errors: 0,
                temperature_celsius: 37,
                available_spare_percent: 100,
                critical_warning: false,
            }],
            edac_controllers: vec![EdacEccHealth {
                controller_name: "mc0".to_owned(),
                corrected_errors: 1,
                uncorrected_errors: 0,
            }],
            thermal_zones: vec![ThermalZoneReading {
                zone_name: "thermal_zone0".to_owned(),
                temperature_millicelsius: 42_000,
                critical_trip_millicelsius: 105_000,
            }],
            pstore_entries: vec![PstoreCrashEntry {
                entry_name: "dmesg-efi-1".to_owned(),
                collected_unix_ms: 1234,
                size_bytes: 512,
                sha256_digest: "a".repeat(64),
            }],
            sampled_unix_ms: 5001,
        };
        let hw_dec = GetHardwareHealthResponse::decode(hw.encode_to_vec().as_slice())
            .expect("valid GetHardwareHealthResponse");
        assert_eq!(hw_dec.nvme_devices.len(), 1);
        assert_eq!(hw_dec.pstore_entries.len(), 1);

        let snap = ExportMetricsSnapshotResponse {
            format: TelemetryFormat::Openmetrics as i32,
            content_type: "application/openmetrics-text; version=1.0.0".to_owned(),
            payload: b"ibitus_up 1\n".to_vec(),
            sampled_unix_ms: 5002,
        };
        let snap_dec = ExportMetricsSnapshotResponse::decode(snap.encode_to_vec().as_slice())
            .expect("valid ExportMetricsSnapshotResponse");
        assert_eq!(snap_dec.format, TelemetryFormat::Openmetrics as i32);
    }
}
