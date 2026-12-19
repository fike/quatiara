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
}
