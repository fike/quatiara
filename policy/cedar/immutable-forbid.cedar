// SPDX-License-Identifier: Apache-2.0
// Non-negotiable immutable forbid invariants unconditionally pinned into every PolicyEvaluator.

// Cross-trust-domain principals are always denied.
forbid (
    principal,
    action,
    resource
) when {
    principal.trust_domain != resource.trust_domain
};

// Host-root namespace targets are always denied on both Node and Cotis resources.
forbid (
    principal,
    action,
    resource
) when {
    resource.is_host_root
};

// System Cotes are always denied on any Cotis-scoped action.
forbid (
    principal,
    action,
    resource is Ibitus::Cotis
) when {
    resource.is_system_cotis
};

// Debug Cotes must remain strictly within the 1..=900 second TTL bound.
forbid (
    principal,
    action == Ibitus::Action::"CotisDebug",
    resource is Ibitus::Cotis
) when {
    context.ttl_seconds > 900 || context.ttl_seconds <= 0
};

// Break-glass overrides require M-of-N dual-operator quorum (>= 2) and a 1..=900 second TTL.
forbid (
    principal,
    action == Ibitus::Action::"BreakGlassOverride",
    resource is Ibitus::Node
) when {
    context.break_glass_quorum < 2
        || context.break_glass_approvals < context.break_glass_quorum
        || context.ttl_seconds <= 0
        || context.ttl_seconds > 900
};
