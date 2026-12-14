// SPDX-License-Identifier: Apache-2.0
// Default-deny Cedar baseline policy for oquenad (API Gateway PEP).
// Cedar denies all requests unless explicitly permitted and not forbidden.

// Operator role: full node & workload Cotis lifecycle administration.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"NodeAdmin",
        Ibitus::Action::"CotisManage",
        Ibitus::Action::"AronRead",
        Ibitus::Action::"AronMintJwt",
        Ibitus::Action::"PisanManage",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"PisasuUpdate",
        Ibitus::Action::"StorageManage"
    ],
    resource
) when {
    principal.roles.contains("operator")
};

// Auditor role: read-only observability, node health, trust bundle, and A/B slot status.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"AronRead",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"PisasuRead"
    ],
    resource
) when {
    principal.roles.contains("auditor")
};

// Updater role: scoped solely to A/B atomic updates via pisasu and node health reads.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"PisasuUpdate"
    ],
    resource
) when {
    principal.roles.contains("updater")
};

// Debugger role: ephemeral Debug Cotis attachment & inspection (subject to explicit forbids below).
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"CotisDebug"
    ],
    resource
) when {
    principal.roles.contains("debugger") || principal.roles.contains("operator")
};

// Non-negotiable security invariant: Debug Cotes must NEVER attach to a System Cotis,
// host root namespace, or exceed the 900-second (15 minute) TTL bound.
forbid (
    principal,
    action == Ibitus::Action::"CotisDebug",
    resource
) when {
    resource.is_system_cotis || resource.is_host_root || context.ttl_seconds > 900 || context.ttl_seconds <= 0
};
