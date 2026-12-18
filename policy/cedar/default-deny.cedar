// SPDX-License-Identifier: Apache-2.0
// Default-deny Cedar baseline policy for oquenad (API Gateway PEP).
// Cedar denies all requests unless explicitly permitted and not forbidden.

// Operator role: full node administration within matching trust domain.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"NodeAdmin",
        Ibitus::Action::"AronRead",
        Ibitus::Action::"AronMintJwt",
        Ibitus::Action::"PisanManage",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"InspectCapture",
        Ibitus::Action::"InspectExportUnsanitized",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"PisasuUpdate",
        Ibitus::Action::"StorageManage"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("operator") && principal.trust_domain == resource.trust_domain
};

// Operator role: workload Cotis lifecycle administration within matching trust domain
// (System Cotes & host root blocked by explicit forbid below).
permit (
    principal,
    action == Ibitus::Action::"CotisManage",
    resource is Ibitus::Cotis
) when {
    principal.roles.contains("operator") && principal.trust_domain == resource.trust_domain
};

// Auditor role: bounded read-only observability, node health, trust bundle, and A/B slot status
// (packet capture and unsanitized secret bundle export are excluded).
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"AronRead",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"PisasuRead"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("auditor") && principal.trust_domain == resource.trust_domain
};

// Updater role: scoped solely to A/B atomic updates via pisasu and node health reads.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"PisasuUpdate"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("updater") && principal.trust_domain == resource.trust_domain
};

// Debugger role: bounded read-only node inspection within matching trust domain.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"InspectRead"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("debugger") && principal.trust_domain == resource.trust_domain
};

// Debugger / Operator role: ephemeral Debug Cotis attachment strictly to workload Cotis resources.
permit (
    principal,
    action == Ibitus::Action::"CotisDebug",
    resource is Ibitus::Cotis
) when {
    (principal.roles.contains("debugger") || principal.roles.contains("operator"))
        && principal.trust_domain == resource.trust_domain
};

// Non-negotiable security invariant: federated/cross-trust-domain principals are always denied.
forbid (
    principal,
    action,
    resource
) when {
    principal.trust_domain != resource.trust_domain
};

// Non-negotiable security invariant: workload lifecycle mutations must NEVER target
// System Cotes or the host root namespace.
forbid (
    principal,
    action == Ibitus::Action::"CotisManage",
    resource is Ibitus::Cotis
) when {
    resource.is_system_cotis || resource.is_host_root
};

// Non-negotiable security invariant: Debug Cotes must NEVER attach to a System Cotis,
// host root namespace, or exceed the 900-second (15 minute) TTL bound.
forbid (
    principal,
    action == Ibitus::Action::"CotisDebug",
    resource is Ibitus::Cotis
) when {
    resource.is_system_cotis || resource.is_host_root || context.ttl_seconds > 900 || context.ttl_seconds <= 0
};
