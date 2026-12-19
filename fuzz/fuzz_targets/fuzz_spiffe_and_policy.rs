// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use quatiara::spiffe::SpiffeId;
use quatiara::transport::{
    GatewayEndpoint, MAX_UNIX_SOCKET_PATH_BYTES, MtlsClientMaterials, build_mtls_client_config,
    extract_single_spiffe_san,
};

static DEFAULT_EVALUATOR: LazyLock<PolicyEvaluator> =
    LazyLock::new(|| PolicyEvaluator::new_default().expect("default policy must compile"));

const ACTIONS: [Action; 16] = [
    Action::NodeRead,
    Action::NodeAdmin,
    Action::CotisRead,
    Action::CotisManage,
    Action::CotisDebug,
    Action::AronRead,
    Action::AronMintJwt,
    Action::PisanRead,
    Action::PisanManage,
    Action::InspectRead,
    Action::InspectCapture,
    Action::InspectExportUnsanitized,
    Action::PisasuRead,
    Action::PisasuUpdate,
    Action::StorageRead,
    Action::StorageManage,
];

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }

    let action = ACTIONS[usize::from(data[0]) % ACTIONS.len()];
    let target_is_node = (data[1] & 0x01) != 0;
    let is_system_cotis = (data[2] & 0x01) != 0;
    let is_host_root = (data[2] & 0x02) != 0;
    let ttl = i64::from(i16::from_le_bytes([data[3], data[4]]));
    let foreign_target_domain = (data[5] & 0x01) != 0;
    let payload = &data[6..];

    if let Ok(raw) = std::str::from_utf8(payload) {
        if let Ok(spiffe) = SpiffeId::parse(raw) {
            let round_trip = SpiffeId::parse(&spiffe.to_string()).expect("Display must re-parse");
            assert_eq!(round_trip, spiffe);

            let serialized = serde_json::to_string(&spiffe).expect("SpiffeId must serialize");
            let deserialized: SpiffeId =
                serde_json::from_str(&serialized).expect("serialized SpiffeId must deserialize");
            assert_eq!(deserialized, spiffe);

            let roles = spiffe
                .role_from_path()
                .map_or_else(Vec::new, |r| vec![r.to_owned()]);
            let target_domain = if foreign_target_domain {
                "foreign.example"
            } else {
                spiffe.trust_domain()
            };
            let target = if target_is_node {
                TargetResource::Node {
                    id: "fuzz-node".to_owned(),
                    trust_domain: target_domain.to_owned(),
                    is_host_root,
                }
            } else {
                TargetResource::Cotis {
                    id: "fuzz-cotis".to_owned(),
                    trust_domain: target_domain.to_owned(),
                    is_system_cotis,
                    is_host_root,
                }
            };

            let eval_res = DEFAULT_EVALUATOR.authorize(
                &spiffe,
                &roles,
                action,
                &target,
                RequestContext::with_ttl(ttl),
            );
            if matches!(
                action,
                Action::CotisDebug | Action::CotisManage | Action::AronMintJwt | Action::InspectCapture
            ) && target_is_node
            {
                assert!(
                    !matches!(eval_res, Ok(ref d) if d.allowed),
                    "{action:?} must never be allowed against Node targets"
                );
            }
            if let Ok(decision) = eval_res
                && decision.allowed
            {
                assert_eq!(
                    spiffe.trust_domain(),
                    target.trust_domain(),
                    "cross-trust-domain access must be denied"
                );
                assert!(!is_host_root, "host-root targets must never be allowed");
                if !target_is_node {
                    assert!(
                        !is_system_cotis,
                        "system cotis targets must never be allowed"
                    );
                }
                if action == Action::CotisDebug {
                    assert!(!target_is_node);
                    assert!((1..=900).contains(&ttl));
                }
                if roles.as_slice() == ["auditor"] {
                    assert!(!matches!(
                        action,
                        Action::NodeAdmin
                            | Action::PisasuUpdate
                            | Action::PisanManage
                            | Action::StorageManage
                            | Action::CotisManage
                            | Action::CotisDebug
                            | Action::AronMintJwt
                            | Action::InspectCapture
                            | Action::InspectExportUnsanitized
                    ));
                }
            }
        }

        if let Ok(from_json) = serde_json::from_str::<SpiffeId>(raw) {
            let re_parsed = SpiffeId::parse(&from_json.to_string())
                .expect("deserialized SpiffeId must pass SpiffeId::parse");
            assert_eq!(re_parsed, from_json);
        }

        if let Ok(ep) = GatewayEndpoint::parse(raw) {
            match ep {
                GatewayEndpoint::Unix(path) => {
                    assert!(path.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES);
                }
                GatewayEndpoint::Https { port, .. } => {
                    assert!(port > 0);
                }
            }
        }
    }

    if let Ok(from_slice) = serde_json::from_slice::<SpiffeId>(payload) {
        let re_parsed = SpiffeId::parse(&from_slice.to_string())
            .expect("binary-deserialized SpiffeId must pass SpiffeId::parse");
        assert_eq!(re_parsed, from_slice);
        if let Ok(scoped) = PolicyEvaluator::for_trust_domain(from_slice.trust_domain()) {
            let foreign = TargetResource::Node {
                id: "foreign-node".to_owned(),
                trust_domain: "foreign.example".to_owned(),
                is_host_root: false,
            };
            let roles = from_slice
                .role_from_path()
                .map_or_else(Vec::new, |r| vec![r.to_owned()]);
            if let Ok(decision) = scoped.authorize(
                &from_slice,
                &roles,
                action,
                &foreign,
                RequestContext::with_ttl(ttl),
            ) && from_slice.trust_domain() != "foreign.example"
            {
                assert!(!decision.allowed, "cross-domain access must be denied");
            }
        }
    }

    if let Ok(san_id) = extract_single_spiffe_san(payload) {
        let re_parsed = SpiffeId::parse(&san_id.to_string())
            .expect("extracted SAN SpiffeId must pass SpiffeId::parse");
        assert_eq!(re_parsed, san_id);
    }

    let third = payload.len() / 3;
    let (ca_pem, rest) = payload.split_at(third);
    let (cert_pem, key_pem) = rest.split_at(rest.len() / 2);
    let materials = MtlsClientMaterials::new(ca_pem.to_vec(), cert_pem.to_vec(), key_pem.to_vec());
    if let Ok(expected) = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad") {
        let _ = build_mtls_client_config(&materials, &expected);
    }
});
