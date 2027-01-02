// SPDX-License-Identifier: Apache-2.0
//! Replay regression test for checked-in `fuzz_spiffe_and_policy` corpus seeds across all 25 actions.

#[cfg(all(feature = "policy", feature = "client-transport"))]
mod replay {
    use std::fs;
    use std::path::Path;

    use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
    use quatiara::spiffe::SpiffeId;
    use quatiara::transport::GatewayEndpoint;
    use quatiara::v0::{PrivateMount, ResourceLimits};
    use quatiara::validation::{
        validate_attestation_nonce, validate_debug_ttl_seconds, validate_grace_seconds,
        validate_mtu, validate_pcr_mask, validate_port, validate_private_mounts,
        validate_prune_thresholds, validate_resource_limits, validate_sha256_hex,
        validate_tail_lines, validate_vlan_id, validate_workload_command, validate_workload_env,
    };

    const ALL_ACTIONS: [Action; 25] = [
        Action::NodeRead,
        Action::NodeAdmin,
        Action::NodeReset,
        Action::NodeConfigApply,
        Action::PolicyBundleInstall,
        Action::BreakGlassOverride,
        Action::HardwareRead,
        Action::CotisRead,
        Action::CotisManage,
        Action::CotisExec,
        Action::CotisDebug,
        Action::AronRead,
        Action::AronAttest,
        Action::AronMintJwt,
        Action::PisanRead,
        Action::PisanManage,
        Action::InspectRead,
        Action::InspectCapture,
        Action::InspectExportUnsanitized,
        Action::PisasuRead,
        Action::PisasuUpdate,
        Action::PisasuSysextManage,
        Action::StorageRead,
        Action::StorageManage,
        Action::StorageRecoveryEscrow,
    ];

    #[test]
    fn replays_checked_in_fuzz_corpus_across_all_25_actions() {
        let corpus_dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/fuzz_spiffe_and_policy");
        let eval = PolicyEvaluator::new_default().expect("default Cedar policy must compile");
        let mut count = 0usize;

        let entries = fs::read_dir(&corpus_dir).expect("corpus seed directory must exist");
        for entry in entries {
            let path = entry.expect("readable dir entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("seed") {
                continue;
            }
            let raw = fs::read_to_string(&path).expect("seed must be valid UTF-8");
            let trimmed = raw.trim();
            count += 1;

            if let Ok(spiffe) = SpiffeId::parse(trimmed) {
                let reparsed = SpiffeId::parse(&spiffe.to_string()).expect("Display round-trip");
                assert_eq!(reparsed, spiffe);
                let target_node = TargetResource::node("replay-node", spiffe.trust_domain());
                let target_cotis =
                    TargetResource::workload_cotis("replay-pod", spiffe.trust_domain());
                let host_node = TargetResource::Node {
                    id: "host".to_owned(),
                    trust_domain: spiffe.trust_domain().to_owned(),
                    is_host_root: true,
                };
                for action in ALL_ACTIONS {
                    let target = if matches!(
                        action,
                        Action::CotisManage
                            | Action::CotisExec
                            | Action::CotisDebug
                            | Action::AronMintJwt
                            | Action::InspectCapture
                    ) {
                        &target_cotis
                    } else {
                        &target_node
                    };
                    let _ = eval.authorize_spiffe_principal(
                        &spiffe,
                        action,
                        target,
                        RequestContext::with_ttl(60),
                    );
                    if let Ok(d) = eval.authorize_spiffe_principal(
                        &spiffe,
                        action,
                        &host_node,
                        RequestContext::with_ttl(60),
                    ) {
                        assert!(!d.allowed, "immutable forbid must hold on host_root");
                    }
                }
            }

            let _ = GatewayEndpoint::parse(trimmed);
            let _ = validate_sha256_hex(trimmed);
            let _ = validate_attestation_nonce(trimmed.as_bytes());
            let args: Vec<String> = trimmed.lines().map(str::to_owned).collect();
            let _ = validate_workload_command(&args);
            let envs: Vec<(&str, &str)> = trimmed
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            let _ = validate_workload_env(envs);
            if let Some((src, dst)) = trimmed.split_once(':') {
                let _ = validate_private_mounts(
                    &[PrivateMount {
                        source: src.to_owned(),
                        destination: dst.to_owned(),
                        read_only: false,
                        virtio_fs_dax: false,
                        propagation: 1,
                    }],
                    false,
                );
            }
            let _ = validate_grace_seconds(30);
            let _ = validate_tail_lines(100);
            let _ = validate_vlan_id(100);
            let _ = validate_mtu(1500);
            let _ = validate_debug_ttl_seconds(60);
            let _ = validate_pcr_mask(1 << 7);
            let _ = validate_port(443);
            let _ = validate_prune_thresholds(80, 60);
            let _ = validate_resource_limits(&ResourceLimits {
                memory_max_bytes: 64 * 1024 * 1024,
                cpu_quota_micros: 100_000,
                cpu_period_micros: 100_000,
                pids_max: 64,
                io_weight: 100,
            });
        }

        assert!(count >= 4, "expected at least 4 checked-in fuzz seeds");
    }
}
