// SPDX-License-Identifier: Apache-2.0
//! Formal gRPC/Protobuf, WASI 0.3 WIT, SPIFFE, and Cedar default-deny contracts for IbitusOS.

#![forbid(unsafe_code)]

#[cfg(feature = "policy")]
pub mod policy;
pub mod spiffe;
pub use spiffe::{RESERVED_COTIS_NAMES, SYSTEM_COTIS_NAMES};
#[cfg(feature = "client-transport")]
pub mod transport;
pub mod validation;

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

    #[test]
    fn proto_roundtrip_preserves_v020_contract_gaps() {
        use crate::v0::{
            ConfigureInterfaceRequest, CosignVerificationPolicy, DebugSessionInput,
            DebugSessionOpen, DebugSessionOutput, DebugSessionResize, EscrowRecoveryKeyRequest,
            EscrowRecoveryKeyResponse, GetAttestationQuoteRequest, GetAttestationQuoteResponse,
            GetClockReadinessResponse, GetHealthResponse, GetStatePartitionStatusResponse,
            ImageRecord, MountSysextRequest, PullImageRequest, RemoveWireGuardPeerRequest,
            ResetNodeRequest, StaticRoute, SysextRecord, debug_session_input, debug_session_output,
        };

        let clock = GetClockReadinessResponse {
            synchronized: true,
            rtc_synced: true,
            estimated_offset_micros: -42,
            source_daemon: "ntpd-rs".to_owned(),
            nts_verified: true,
        };
        assert!(
            GetClockReadinessResponse::decode(clock.encode_to_vec().as_slice())
                .unwrap()
                .nts_verified
        );

        let qreq = GetAttestationQuoteRequest {
            nonce: vec![0xAB; 32],
            pcr_mask: (1 << 7) | (1 << 11) | (1 << 12),
            pcr_hash_alg: "sha256".to_owned(),
        };
        assert_eq!(
            GetAttestationQuoteRequest::decode(qreq.encode_to_vec().as_slice())
                .unwrap()
                .nonce
                .len(),
            32
        );
        let qresp = GetAttestationQuoteResponse {
            ak_public_der: vec![1, 2],
            ak_key_id: "ak-01".to_owned(),
            tpms_attest: vec![3, 4],
            signature: vec![5, 6],
            signature_algorithm: "ecdsa-p256-sha256".to_owned(),
            tcg_event_log: vec![7, 8],
            pcr_mask: 1 << 7,
            pcr_values: [(7u32, vec![9u8; 32])].into_iter().collect(),
            quoted_unix_ms: 999,
        };
        assert_eq!(
            GetAttestationQuoteResponse::decode(qresp.encode_to_vec().as_slice())
                .unwrap()
                .pcr_values
                .len(),
            1
        );

        let health = GetHealthResponse {
            watchdog_healthy: true,
            watchdog_last_pet_unix_ms: 1234,
            ..Default::default()
        };
        assert!(
            GetHealthResponse::decode(health.encode_to_vec().as_slice())
                .unwrap()
                .watchdog_healthy
        );

        let reset = ResetNodeRequest {
            wipe_state_partition: true,
            clear_tpm_seal: true,
            reboot_to_maintenance: false,
            confirmation_token: "confirm-token".to_owned(),
            reason: "decommission".to_owned(),
        };
        assert!(
            ResetNodeRequest::decode(reset.encode_to_vec().as_slice())
                .unwrap()
                .wipe_state_partition
        );

        let sysext = MountSysextRequest {
            name: "nic-firmware".to_owned(),
            image_path: "/var/lib/ibitus/sysext/nic.erofs".to_owned(),
            expected_verity_root_hash: "b".repeat(64),
            signature: vec![1, 2, 3],
        };
        assert_eq!(
            MountSysextRequest::decode(sysext.encode_to_vec().as_slice())
                .unwrap()
                .name,
            "nic-firmware"
        );
        let sysext_rec = SysextRecord {
            name: "nic-firmware".to_owned(),
            version: "1.0.0".to_owned(),
            verity_root_hash: "b".repeat(64),
            mount_path: "/run/ibitus/sysext/nic-firmware".to_owned(),
            verified: true,
            mounted: true,
        };
        assert!(
            SysextRecord::decode(sysext_rec.encode_to_vec().as_slice())
                .unwrap()
                .verified
        );

        let pull = PullImageRequest {
            image_ref: "oci://registry.internal/app:v1".to_owned(),
            expected_digest_sha256: "c".repeat(64),
            cosign_policy: Some(CosignVerificationPolicy {
                required: true,
                certificate_identity_regexp: ".*@ibitus.internal".to_owned(),
                certificate_oidc_issuer: "https://issuer.internal".to_owned(),
                trusted_public_key_pem: b"placeholder".to_vec(),
                require_rekor_tlog: true,
            }),
        };
        assert!(
            PullImageRequest::decode(pull.encode_to_vec().as_slice())
                .unwrap()
                .cosign_policy
                .unwrap()
                .required
        );
        let img = ImageRecord {
            image_ref: "oci://registry.internal/app:v1".to_owned(),
            digest_sha256: "c".repeat(64),
            size_bytes: 4096,
            pulled_unix_ms: 55,
            signature_verified: true,
            verified_signer: "ci@ibitus.internal".to_owned(),
            ..Default::default()
        };
        assert!(
            ImageRecord::decode(img.encode_to_vec().as_slice())
                .unwrap()
                .signature_verified
        );
        let state = GetStatePartitionStatusResponse {
            encrypted: true,
            tpm_pcr_sealed: true,
            total_bytes: 4096,
            free_bytes: 2048,
            filesystem: "luks2-ext4".to_owned(),
            tpm_pcr_indices: vec![7, 11, 12],
            recovery_key_escrowed: true,
            luks_uuid: "uuid-1".to_owned(),
        };
        assert_eq!(
            GetStatePartitionStatusResponse::decode(state.encode_to_vec().as_slice())
                .unwrap()
                .tpm_pcr_indices,
            vec![7, 11, 12]
        );
        let escrow_req = EscrowRecoveryKeyRequest {
            wrapping_public_key_pem: b"pub".to_vec(),
        };
        assert_eq!(
            EscrowRecoveryKeyRequest::decode(escrow_req.encode_to_vec().as_slice())
                .unwrap()
                .wrapping_public_key_pem,
            b"pub"
        );
        let escrow_resp = EscrowRecoveryKeyResponse {
            wrapped_recovery_key: vec![1, 2, 3, 4],
            key_fingerprint_sha256: "d".repeat(64),
            luks_keyslot: 1,
            created_unix_ms: 66,
        };
        assert_eq!(
            EscrowRecoveryKeyResponse::decode(escrow_resp.encode_to_vec().as_slice())
                .unwrap()
                .luks_keyslot,
            1
        );

        let iface = ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: vec!["10.0.0.2/24".to_owned()],
            vlan_id: 10,
            dhcp_v4: true,
            slaac_v6: true,
            dns_servers: vec!["10.0.0.1".to_owned()],
            static_routes: vec![StaticRoute {
                destination_cidr: "10.20.0.0/16".to_owned(),
                gateway: "10.0.0.1".to_owned(),
                metric: 100,
            }],
            ..Default::default()
        };
        assert_eq!(
            ConfigureInterfaceRequest::decode(iface.encode_to_vec().as_slice())
                .unwrap()
                .static_routes
                .len(),
            1
        );
        let rm_wg = RemoveWireGuardPeerRequest {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: "pub".to_owned(),
        };
        assert_eq!(
            RemoveWireGuardPeerRequest::decode(rm_wg.encode_to_vec().as_slice())
                .unwrap()
                .interface_name,
            "wg0"
        );

        let spec = CotisSpec {
            cotis_id: "app-01".to_owned(),
            trust_attestation: vec![0xDE, 0xAD],
            ..Default::default()
        };
        assert_eq!(
            CotisSpec::decode(spec.encode_to_vec().as_slice())
                .unwrap()
                .trust_attestation,
            vec![0xDE, 0xAD]
        );

        for frame in [
            DebugSessionInput {
                frame: Some(debug_session_input::Frame::Open(DebugSessionOpen {
                    debug_cotis_id: "dbg-1".to_owned(),
                    ttl_seconds: 120,
                    cols: 80,
                    rows: 24,
                })),
            },
            DebugSessionInput {
                frame: Some(debug_session_input::Frame::Resize(DebugSessionResize {
                    cols: 120,
                    rows: 40,
                })),
            },
            DebugSessionInput {
                frame: Some(debug_session_input::Frame::Stdin(b"id\n".to_vec())),
            },
            DebugSessionInput {
                frame: Some(debug_session_input::Frame::Close(true)),
            },
        ] {
            let dec = DebugSessionInput::decode(frame.encode_to_vec().as_slice()).unwrap();
            assert_eq!(dec, frame);
        }
        let out = DebugSessionOutput {
            frame: Some(debug_session_output::Frame::AuditEventId(
                "evt-1".to_owned(),
            )),
        };
        assert_eq!(
            DebugSessionOutput::decode(out.encode_to_vec().as_slice()).unwrap(),
            out
        );
    }

    #[test]
    fn proto_roundtrip_preserves_v030_cri_and_hardware_contracts() {
        use crate::v0::{
            AttachCotisInput, AttachCotisOpen, AttachCotisOutput, CotisBlkioStats, CotisCpuStats,
            CotisLogEntry, CotisLogStream, CotisMemoryStats, CotisNetworkStats, CotisStats,
            CpuInfo, ExecCotisInput, ExecCotisOpen, ExecCotisOutput, ExecCotisResize,
            GetCotisStatsResponse, GetHardwareInventoryResponse, GetStorageDiskUsageResponse,
            GetTopologyResponse, ImageRecord, LayerUsageRecord, ListCotisStatsResponse,
            MountPropagation, NicHardwareInfo, NumaDistance, NumaNodeTopology, NvmeDeviceInfo,
            PciDeviceInfo, PortForwardCotisInput, PortForwardCotisOpen, PortForwardCotisOutput,
            PrivateMount, PruneImagesRequest, PruneImagesResponse, SmbiosInfo,
            StreamCotisLogsRequest, attach_cotis_input, attach_cotis_output, exec_cotis_input,
            exec_cotis_output, port_forward_cotis_input, port_forward_cotis_output,
        };

        let spec = CotisSpec {
            cotis_id: "child-01".to_owned(),
            parent_cotis_id: "sandbox-01".to_owned(),
            mounts: vec![PrivateMount {
                source: "/var/lib/ibitus/volumes/csi/v1".to_owned(),
                destination: "/csi".to_owned(),
                read_only: false,
                virtio_fs_dax: false,
                propagation: MountPropagation::Rshared as i32,
            }],
            ..Default::default()
        };
        let dec_spec = CotisSpec::decode(spec.encode_to_vec().as_slice()).unwrap();
        assert_eq!(dec_spec.parent_cotis_id, "sandbox-01");
        assert_eq!(
            dec_spec.mounts[0].propagation,
            MountPropagation::Rshared as i32
        );

        let exec_in = ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "c1".to_owned(),
                command: vec!["/app".to_owned()],
                tty: true,
                stdin: true,
                stdout: true,
                stderr: false,
                timeout_seconds: 30,
                cols: 80,
                rows: 24,
            })),
        };
        assert_eq!(
            ExecCotisInput::decode(exec_in.encode_to_vec().as_slice()).unwrap(),
            exec_in
        );
        let exec_out = ExecCotisOutput {
            frame: Some(exec_cotis_output::Frame::ExitCode(0)),
        };
        assert_eq!(
            ExecCotisOutput::decode(exec_out.encode_to_vec().as_slice()).unwrap(),
            exec_out
        );

        let att_in = AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Open(AttachCotisOpen {
                cotis_id: "c1".to_owned(),
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                cols: 0,
                rows: 0,
            })),
        };
        assert_eq!(
            AttachCotisInput::decode(att_in.encode_to_vec().as_slice()).unwrap(),
            att_in
        );
        let att_rsz = AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Resize(ExecCotisResize {
                cols: 120,
                rows: 40,
            })),
        };
        assert_eq!(
            AttachCotisInput::decode(att_rsz.encode_to_vec().as_slice()).unwrap(),
            att_rsz
        );
        let att_out = AttachCotisOutput {
            frame: Some(attach_cotis_output::Frame::AuditEventId("ev1".to_owned())),
        };
        assert_eq!(
            AttachCotisOutput::decode(att_out.encode_to_vec().as_slice()).unwrap(),
            att_out
        );

        let log_req = StreamCotisLogsRequest {
            cotis_id: "c1".to_owned(),
            follow: true,
            tail_lines: 100,
            since_unix_ms: 42,
        };
        assert_eq!(
            StreamCotisLogsRequest::decode(log_req.encode_to_vec().as_slice()).unwrap(),
            log_req
        );
        let log_entry = CotisLogEntry {
            timestamp_unix_ms: 43,
            stream: CotisLogStream::Stdout as i32,
            message: b"ok\n".to_vec(),
            partial: false,
        };
        assert_eq!(
            CotisLogEntry::decode(log_entry.encode_to_vec().as_slice()).unwrap(),
            log_entry
        );

        let pf_in = PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: "c1".to_owned(),
                    target_port: 8080,
                },
            )),
        };
        assert_eq!(
            PortForwardCotisInput::decode(pf_in.encode_to_vec().as_slice()).unwrap(),
            pf_in
        );
        let pf_out = PortForwardCotisOutput {
            frame: Some(port_forward_cotis_output::Frame::Data(b"hi".to_vec())),
        };
        assert_eq!(
            PortForwardCotisOutput::decode(pf_out.encode_to_vec().as_slice()).unwrap(),
            pf_out
        );

        let stats = CotisStats {
            cotis_id: "c1".to_owned(),
            timestamp_unix_ms: 99,
            cpu: Some(CotisCpuStats {
                usage_nanos: 1000,
                user_nanos: 600,
                system_nanos: 400,
                throttled_periods: 1,
                throttled_nanos: 50,
            }),
            memory: Some(CotisMemoryStats {
                current_bytes: 4096,
                working_set_bytes: 2048,
                rss_bytes: 1024,
                cache_bytes: 512,
                oom_kills: 0,
            }),
            pids_current: 3,
            blkio: Some(CotisBlkioStats {
                read_bytes: 10,
                write_bytes: 20,
                read_ops: 1,
                write_ops: 2,
            }),
            network: Some(CotisNetworkStats {
                rx_bytes: 100,
                tx_bytes: 200,
                rx_packets: 1,
                tx_packets: 2,
                rx_errors: 0,
                tx_errors: 0,
            }),
        };
        let stats_resp = GetCotisStatsResponse {
            stats: Some(stats.clone()),
        };
        assert_eq!(
            GetCotisStatsResponse::decode(stats_resp.encode_to_vec().as_slice()).unwrap(),
            stats_resp
        );
        let list_stats = ListCotisStatsResponse { stats: vec![stats] };
        assert_eq!(
            ListCotisStatsResponse::decode(list_stats.encode_to_vec().as_slice()).unwrap(),
            list_stats
        );

        let img = ImageRecord {
            image_ref: "oci://r/a@sha256:00".to_owned(),
            digest_sha256: "a".repeat(64),
            size_bytes: 100,
            pulled_unix_ms: 1,
            signature_verified: true,
            verified_signer: "sig".to_owned(),
            layer_digests: vec!["b".repeat(64)],
            unique_size_bytes: 60,
            last_used_unix_ms: 2,
        };
        assert_eq!(
            ImageRecord::decode(img.encode_to_vec().as_slice()).unwrap(),
            img
        );
        let prune_req = PruneImagesRequest {
            unused_only: true,
            min_age_seconds: 3600,
            target_reclaim_bytes: 1024,
            high_threshold_percent: 85,
            low_threshold_percent: 70,
        };
        assert_eq!(
            PruneImagesRequest::decode(prune_req.encode_to_vec().as_slice()).unwrap(),
            prune_req
        );
        let prune_resp = PruneImagesResponse {
            reclaimed_bytes: 500,
            removed_count: 1,
            removed_digests: vec!["c".repeat(64)],
        };
        assert_eq!(
            PruneImagesResponse::decode(prune_resp.encode_to_vec().as_slice()).unwrap(),
            prune_resp
        );
        let du = GetStorageDiskUsageResponse {
            total_bytes: 1000,
            used_bytes: 400,
            free_bytes: 600,
            image_store_bytes: 200,
            unique_layer_bytes: 150,
            layers: vec![LayerUsageRecord {
                digest_sha256: "d".repeat(64),
                size_bytes: 150,
                ref_count: 2,
            }],
        };
        assert_eq!(
            GetStorageDiskUsageResponse::decode(du.encode_to_vec().as_slice()).unwrap(),
            du
        );

        let inv = GetHardwareInventoryResponse {
            smbios: Some(SmbiosInfo {
                manufacturer: "Acme".to_owned(),
                product_name: "Srv1".to_owned(),
                serial_number: "SN1".to_owned(),
                bios_version: "1.0".to_owned(),
                board_name: "B1".to_owned(),
            }),
            cpu: Some(CpuInfo {
                model_name: "EPYC".to_owned(),
                logical_cpus: 32,
                physical_cores: 16,
                sockets: 1,
                numa_nodes: 2,
            }),
            memory_total_bytes: 68_719_476_736,
            pci_devices: vec![PciDeviceInfo {
                address: "0000:01:00.0".to_owned(),
                vendor_id: "10de".to_owned(),
                device_id: "2684".to_owned(),
                class_code: "030000".to_owned(),
                driver: "vfio-pci".to_owned(),
                numa_node: 0,
                is_gpu: true,
                model_name: "GPU".to_owned(),
            }],
            nics: vec![NicHardwareInfo {
                name: "eth0".to_owned(),
                pci_address: "0000:02:00.0".to_owned(),
                mac_address: "02:00:00:00:00:01".to_owned(),
                speed_mbps: 25_000,
                link_up: true,
                sriov_total_vfs: 64,
                sriov_num_vfs: 8,
                numa_node: 0,
            }],
            nvme_devices: vec![NvmeDeviceInfo {
                controller_name: "nvme0".to_owned(),
                pci_address: "0000:03:00.0".to_owned(),
                model: "SSD".to_owned(),
                firmware_version: "FW1".to_owned(),
                serial: "NS1".to_owned(),
                capacity_bytes: 1_000_000_000_000,
                namespace_count: 1,
                numa_node: 1,
            }],
        };
        assert_eq!(
            GetHardwareInventoryResponse::decode(inv.encode_to_vec().as_slice()).unwrap(),
            inv
        );
        let topo = GetTopologyResponse {
            numa_nodes: vec![NumaNodeTopology {
                node_id: 0,
                cpu_ids: vec![0, 1],
                memory_bytes: 34_359_738_368,
                distances: vec![NumaDistance {
                    target_node: 1,
                    distance: 20,
                }],
                pci_addresses: vec!["0000:01:00.0".to_owned()],
            }],
        };
        assert_eq!(
            GetTopologyResponse::decode(topo.encode_to_vec().as_slice()).unwrap(),
            topo
        );

        {
            use crate::v0::{
                BondConfig, BondMode, BondXmitHashPolicy, BridgeConfig, ConfigureInterfaceRequest,
                LinkKind, VrfConfig,
            };

            let bond_req = ConfigureInterfaceRequest {
                name: "bond0".to_owned(),
                mtu: 9000,
                link_kind: LinkKind::Bond as i32,
                bond: Some(BondConfig {
                    mode: BondMode::Ieee8023ad as i32,
                    miimon_ms: 100,
                    xmit_hash_policy: BondXmitHashPolicy::Layer34 as i32,
                    lacp_rate_fast: true,
                    min_links: 1,
                }),
                slave_interfaces: vec!["eth0".to_owned(), "eth1".to_owned()],
                master_interface: "vrf-prod".to_owned(),
                bridge: Some(BridgeConfig {
                    stp_enabled: false,
                    vlan_filtering: true,
                }),
                vrf: Some(VrfConfig { table_id: 100 }),
                ..Default::default()
            };
            assert_eq!(
                ConfigureInterfaceRequest::decode(bond_req.encode_to_vec().as_slice()).unwrap(),
                bond_req
            );
        }
    }
}
