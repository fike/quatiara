// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use quatiara::spiffe::SpiffeId;

static DEFAULT_EVALUATOR: LazyLock<PolicyEvaluator> =
    LazyLock::new(|| PolicyEvaluator::new_default().expect("default policy must compile"));

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data)
        && let Ok(spiffe) = SpiffeId::parse(raw)
    {
        let role = spiffe
            .role_from_path()
            .map_or_else(Vec::new, |r| vec![r.to_owned()]);
        let ttl = i64::from(data.first().copied().unwrap_or(0)) * 8;
        let _ = DEFAULT_EVALUATOR.authorize(
            &spiffe,
            &role,
            Action::CotisDebug,
            &TargetResource::workload_cotis("fuzz-cotis"),
            RequestContext { ttl_seconds: ttl },
        );
        let _ = DEFAULT_EVALUATOR.authorize(
            &spiffe,
            &role,
            Action::NodeRead,
            &TargetResource::node("fuzz-node"),
            RequestContext::default(),
        );
    }
});
