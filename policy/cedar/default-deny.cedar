// SPDX-License-Identifier: Apache-2.0
// Default-deny Cedar baseline policy for oquenad (API Gateway PEP).
// Cedar denies all requests unless explicitly permitted and not forbidden.
// Non-negotiable forbid invariants live in immutable-forbid.cedar and are always merged.

// Operator role: full node administration within matching trust domain.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"NodeAdmin",
        Ibitus::Action::"NodeReset",
        Ibitus::Action::"NodeConfigApply",
        Ibitus::Action::"PolicyBundleInstall",
        Ibitus::Action::"BreakGlassOverride",
        Ibitus::Action::"HardwareRead",
        Ibitus::Action::"AronRead",
        Ibitus::Action::"AronAttest",
        Ibitus::Action::"PisanRead",
        Ibitus::Action::"PisanManage",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"InspectExportUnsanitized",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"PisasuUpdate",
        Ibitus::Action::"PisasuSysextManage",
        Ibitus::Action::"StorageRead",
        Ibitus::Action::"StorageManage",
        Ibitus::Action::"StorageRecoveryEscrow",
        Ibitus::Action::"CotisRead"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("operator") && principal.trust_domain == resource.trust_domain
};

// Operator role: workload Cotis administration within matching trust domain
// (System Cotes & host root blocked by immutable-forbid.cedar).
permit (
    principal,
    action in [
        Ibitus::Action::"CotisRead",
        Ibitus::Action::"CotisManage",
        Ibitus::Action::"CotisExec",
        Ibitus::Action::"CotisDebug",
        Ibitus::Action::"AronMintJwt",
        Ibitus::Action::"InspectCapture",
        Ibitus::Action::"InspectExportUnsanitized"
    ],
    resource is Ibitus::Cotis
) when {
    principal.roles.contains("operator") && principal.trust_domain == resource.trust_domain
};

// Auditor role: bounded read-only observability, networking/storage/cotis inventory,
// node health, trust bundle, and A/B slot status.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"HardwareRead",
        Ibitus::Action::"AronRead",
        Ibitus::Action::"AronAttest",
        Ibitus::Action::"PisanRead",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"StorageRead",
        Ibitus::Action::"CotisRead"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("auditor") && principal.trust_domain == resource.trust_domain
};

// Auditor role: read-only inspection of workload Cotes.
permit (
    principal,
    action == Ibitus::Action::"CotisRead",
    resource is Ibitus::Cotis
) when {
    principal.roles.contains("auditor") && principal.trust_domain == resource.trust_domain
};

// Updater role: scoped solely to A/B atomic updates via pisasu and node health reads.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"PisasuRead",
        Ibitus::Action::"PisasuUpdate",
        Ibitus::Action::"PisasuSysextManage"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("updater") && principal.trust_domain == resource.trust_domain
};

// Debugger role: bounded read-only node inspection and cotis listing within matching trust domain.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"HardwareRead",
        Ibitus::Action::"InspectRead",
        Ibitus::Action::"CotisRead"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("debugger") && principal.trust_domain == resource.trust_domain
};

// Debugger role: read workload Cotis state and attach ephemeral Debug Cotes.
permit (
    principal,
    action in [
        Ibitus::Action::"CotisRead",
        Ibitus::Action::"CotisDebug"
    ],
    resource is Ibitus::Cotis
) when {
    principal.roles.contains("debugger") && principal.trust_domain == resource.trust_domain
};

// Orchestrator role: least-privilege CRI/external bridge scope (e.g. boasaba-cri).
// Explicitly excludes host power/reset, config, policy, break-glass, OTA, escrow, debug, and unsanitized exports.
permit (
    principal,
    action in [
        Ibitus::Action::"NodeRead",
        Ibitus::Action::"HardwareRead",
        Ibitus::Action::"CotisRead",
        Ibitus::Action::"StorageRead",
        Ibitus::Action::"StorageManage"
    ],
    resource is Ibitus::Node
) when {
    principal.roles.contains("orchestrator") && principal.trust_domain == resource.trust_domain
};

// Orchestrator role: workload Cotis lifecycle and streaming exec/attach/logs/port-forward
// (System Cotes & host root blocked by immutable-forbid.cedar).
permit (
    principal,
    action in [
        Ibitus::Action::"CotisRead",
        Ibitus::Action::"CotisManage",
        Ibitus::Action::"CotisExec"
    ],
    resource is Ibitus::Cotis
) when {
    principal.roles.contains("orchestrator") && principal.trust_domain == resource.trust_domain
};
