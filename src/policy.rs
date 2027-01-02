// SPDX-License-Identifier: Apache-2.0
//! Default-deny Cedar authorization evaluator enforcing IbitusOS access policies.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid, Policy,
    PolicyId, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use thiserror::Error;

use crate::spiffe::SpiffeId;

/// Embedded Cedar schema (`policy/cedar/ibitus.cedarschema`).
pub const DEFAULT_SCHEMA_SRC: &str = include_str!("../policy/cedar/ibitus.cedarschema");

/// Embedded default-deny Cedar policy (`policy/cedar/default-deny.cedar`).
pub const DEFAULT_POLICY_SRC: &str = include_str!("../policy/cedar/default-deny.cedar");

/// Embedded immutable Cedar `forbid` invariants unconditionally merged into every evaluator.
pub const IMMUTABLE_FORBID_POLICY_SRC: &str =
    include_str!("../policy/cedar/immutable-forbid.cedar");

/// Errors produced while loading, validating, or evaluating Cedar policies.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to parse the Cedar schema.
    #[error("failed to parse Cedar schema: {0}")]
    SchemaParse(String),
    /// Failed to parse the Cedar policy set.
    #[error("failed to parse Cedar policies: {0}")]
    PolicyParse(String),
    /// Cedar policy set failed strict schema validation.
    #[error("Cedar policy validation failed: {0}")]
    Validation(String),
    /// Failed to construct entities or request context for evaluation.
    #[error("Cedar evaluation setup error: {0}")]
    Evaluation(String),
}

/// Typed RPC authorization actions matching `Ibitus::Action::*` in `ibitus.cedarschema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Read sovereign node info, health, and system cotis status.
    NodeRead,
    /// Reboot or shut down the sovereign node.
    NodeAdmin,
    /// Cryptographically wipe state and factory-reset the sovereign node.
    NodeReset,
    /// Reconcile declarative node-local configuration via `tecus` sagas.
    NodeConfigApply,
    /// Install a signed dynamic Cedar policy bundle subordinate to immutable forbids.
    PolicyBundleInstall,
    /// Execute a quorum-approved M-of-N break-glass override on a sovereign node.
    BreakGlassOverride,
    /// Read NVMe SMART, EDAC ECC, thermal, and `pstore` crash telemetry.
    HardwareRead,
    /// Read workload Cotis inventory or individual Cotis status.
    CotisRead,
    /// Allocate, start, stop, freeze, thaw, or snapshot Workload Cotes.
    CotisManage,
    /// Attach an ephemeral Debug Cotis (strictly bounded by TTL and non-system guardrails).
    CotisDebug,
    /// Read trust bundle, attestation status, and clock readiness from `arond`.
    AronRead,
    /// Request a remote TPM 2.0 attestation quote and TCG measured-boot event log.
    AronAttest,
    /// Mint an audience-scoped JWT-SVID from `arond` for a target workload Cotis.
    AronMintJwt,
    /// Read network interfaces, mesh status, and datapath stats from `pisand`.
    PisanRead,
    /// Configure interfaces, WireGuard peers, and inspect mesh stats via `pisand`.
    PisanManage,
    /// Query `maiand` bounded telemetry, logs, LSM events, and sanitized support bundles.
    InspectRead,
    /// Capture live eBPF/network packets via `maiand` (`StartPacketCapture`).
    InspectCapture,
    /// Export unsanitized support bundles containing unredacted host or Cotis artifacts.
    InspectExportUnsanitized,
    /// Read A/B slot metadata and saga state from `pisasud`.
    PisasuRead,
    /// Stage, commit, rollback, or confirm boot health on A/B slots via `pisasud`.
    PisasuUpdate,
    /// List, mount, or unmount signed immutable `sysext` images via `pisasud`.
    PisasuSysextManage,
    /// Read encrypted state partition status, OCI image list, and volume list.
    StorageRead,
    /// Manage local encrypted state volumes and OCI image blobs.
    StorageManage,
    /// Wrap and export a LUKS2 recovery key escrow blob.
    StorageRecoveryEscrow,
    /// Execute commands, attach stdio, stream logs, or forward loopback ports inside a workload Cotis.
    CotisExec,
}

impl Action {
    #[must_use]
    const fn cedar_name(self) -> &'static str {
        match self {
            Self::NodeRead => "NodeRead",
            Self::NodeAdmin => "NodeAdmin",
            Self::NodeReset => "NodeReset",
            Self::NodeConfigApply => "NodeConfigApply",
            Self::PolicyBundleInstall => "PolicyBundleInstall",
            Self::BreakGlassOverride => "BreakGlassOverride",
            Self::HardwareRead => "HardwareRead",
            Self::CotisRead => "CotisRead",
            Self::CotisManage => "CotisManage",
            Self::CotisExec => "CotisExec",
            Self::CotisDebug => "CotisDebug",
            Self::AronRead => "AronRead",
            Self::AronAttest => "AronAttest",
            Self::AronMintJwt => "AronMintJwt",
            Self::PisanRead => "PisanRead",
            Self::PisanManage => "PisanManage",
            Self::InspectRead => "InspectRead",
            Self::InspectCapture => "InspectCapture",
            Self::InspectExportUnsanitized => "InspectExportUnsanitized",
            Self::PisasuRead => "PisasuRead",
            Self::PisasuUpdate => "PisasuUpdate",
            Self::PisasuSysextManage => "PisasuSysextManage",
            Self::StorageRead => "StorageRead",
            Self::StorageManage => "StorageManage",
            Self::StorageRecoveryEscrow => "StorageRecoveryEscrow",
        }
    }
}

/// Target resource entity evaluated by `PolicyEvaluator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetResource {
    /// Sovereign host node resource (`Ibitus::Node`).
    Node {
        /// Node identifier.
        id: String,
        /// Configured SPIFFE trust domain of the sovereign node.
        trust_domain: String,
        /// Whether this resource represents the host root namespace.
        is_host_root: bool,
    },
    /// Isolated Cotis compartment (`Ibitus::Cotis`).
    Cotis {
        /// Cotis identifier.
        id: String,
        /// Configured SPIFFE trust domain owning this Cotis.
        trust_domain: String,
        /// True for any of the six System Cotes (`oquenad`, `arond`, `ocad`, `pisand`, `maiand`, `pisasud`).
        is_system_cotis: bool,
        /// True if targeting the host root namespace.
        is_host_root: bool,
    },
}

impl TargetResource {
    /// Constructs a normal non-root node target.
    #[must_use]
    pub fn node(id: impl Into<String>, trust_domain: impl Into<String>) -> Self {
        Self::Node {
            id: id.into(),
            trust_domain: trust_domain.into(),
            is_host_root: false,
        }
    }

    /// Constructs a workload Cotis target (`is_system_cotis = false`, `is_host_root = false`).
    #[must_use]
    pub fn workload_cotis(id: impl Into<String>, trust_domain: impl Into<String>) -> Self {
        Self::Cotis {
            id: id.into(),
            trust_domain: trust_domain.into(),
            is_system_cotis: false,
            is_host_root: false,
        }
    }

    /// Constructs a System Cotis target (`is_system_cotis = true`).
    #[must_use]
    pub fn system_cotis(id: impl Into<String>, trust_domain: impl Into<String>) -> Self {
        Self::Cotis {
            id: id.into(),
            trust_domain: trust_domain.into(),
            is_system_cotis: true,
            is_host_root: false,
        }
    }

    /// Returns the target resource's SPIFFE trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        match self {
            Self::Node { trust_domain, .. } | Self::Cotis { trust_domain, .. } => trust_domain,
        }
    }
}

/// Evaluation context attributes passed to Cedar policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestContext {
    /// Requested TTL in seconds (used to bound `CotisDebug` and `BreakGlassOverride` to `1..=900`).
    pub ttl_seconds: i64,
    /// Count of verified distinct operator approvals attached to a break-glass request.
    pub break_glass_approvals: i64,
    /// Required M-of-N approval quorum for a break-glass request (must be `>= 2`).
    pub break_glass_quorum: i64,
}

impl RequestContext {
    /// Fail-closed empty context (`ttl_seconds = 0`, zero break-glass approvals and quorum).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            ttl_seconds: 0,
            break_glass_approvals: 0,
            break_glass_quorum: 0,
        }
    }

    /// Context carrying an explicit TTL in seconds for `CotisDebug` requests.
    #[must_use]
    pub const fn with_ttl(ttl_seconds: i64) -> Self {
        Self {
            ttl_seconds,
            break_glass_approvals: 0,
            break_glass_quorum: 0,
        }
    }

    /// Context carrying explicit TTL and M-of-N quorum attributes for `BreakGlassOverride`.
    #[must_use]
    pub const fn with_break_glass(
        ttl_seconds: i64,
        break_glass_approvals: i64,
        break_glass_quorum: i64,
    ) -> Self {
        Self {
            ttl_seconds,
            break_glass_approvals,
            break_glass_quorum,
        }
    }
}

/// Decision returned by `PolicyEvaluator::authorize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDecision {
    /// True when permitted and not explicitly forbidden.
    pub allowed: bool,
    /// Cedar policy IDs or diagnostics explaining the decision.
    pub reasons: Vec<String>,
}

/// Validated default-deny Cedar policy evaluator.
#[derive(Debug, Clone)]
pub struct PolicyEvaluator {
    schema: Schema,
    policies: PolicySet,
    expected_trust_domain: Option<String>,
}

impl PolicyEvaluator {
    /// Creates an evaluator backed by the built-in `quatiara` Cedar schema, default-deny policy,
    /// and pinned immutable `forbid` invariants.
    pub fn new_default() -> Result<Self, PolicyError> {
        Self::from_sources(DEFAULT_SCHEMA_SRC, DEFAULT_POLICY_SRC)
    }

    /// Creates a default-deny evaluator pinned to `trust_domain`.
    pub fn for_trust_domain(trust_domain: impl Into<String>) -> Result<Self, PolicyError> {
        Self::new_default()?.with_expected_trust_domain(trust_domain)
    }

    /// Parses and validates a custom Cedar schema and policy set, unconditionally merging
    /// [`IMMUTABLE_FORBID_POLICY_SRC`] so non-negotiable `forbid` invariants cannot be removed.
    pub fn from_sources(schema_src: &str, policy_src: &str) -> Result<Self, PolicyError> {
        let (schema, _) = Schema::from_cedarschema_str(schema_src)
            .map_err(|e| PolicyError::SchemaParse(e.to_string()))?;
        let mut policies = PolicySet::new();
        merge_static_policies(&mut policies, policy_src, "ibitus_policy")?;
        merge_static_policies(
            &mut policies,
            IMMUTABLE_FORBID_POLICY_SRC,
            "ibitus_immutable_forbid",
        )?;
        validate_policy_set(&schema, &policies)?;

        Ok(Self {
            schema,
            policies,
            expected_trust_domain: None,
        })
    }

    /// Returns a cloned evaluator with additional static Cedar policies merged and strictly
    /// validated against the active schema. Immutable `forbid` invariants remain enforced.
    pub fn with_additional_policies(&self, extra_policy_src: &str) -> Result<Self, PolicyError> {
        let mut policies = self.policies.clone();
        let prefix = format!("ibitus_extra_{}", self.policies.policies().count());
        merge_static_policies(&mut policies, extra_policy_src, &prefix)?;
        validate_policy_set(&self.schema, &policies)?;

        Ok(Self {
            schema: self.schema.clone(),
            policies,
            expected_trust_domain: self.expected_trust_domain.clone(),
        })
    }

    /// Pins this evaluator to a specific sovereign node SPIFFE trust domain, rejecting both
    /// principals and target resources outside `trust_domain`.
    pub fn with_expected_trust_domain(
        mut self,
        trust_domain: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let trust_domain = trust_domain.into();
        if trust_domain.contains('/') {
            return Err(PolicyError::Validation(format!(
                "invalid trust domain '{trust_domain}': unexpected path"
            )));
        }
        SpiffeId::parse(&format!("spiffe://{trust_domain}"))
            .map_err(|e| PolicyError::Validation(e.to_string()))?;
        self.expected_trust_domain = Some(trust_domain);
        Ok(self)
    }

    /// Evaluates whether `principal` may perform `action` on `target`, deriving roles strictly
    /// from [`SpiffeId::role_from_path`] so callers cannot supply decoupled role slices.
    pub fn authorize_spiffe_principal(
        &self,
        principal: &SpiffeId,
        action: Action,
        target: &TargetResource,
        ctx: RequestContext,
    ) -> Result<AuthDecision, PolicyError> {
        let roles: Vec<String> = principal
            .role_from_path()
            .into_iter()
            .map(str::to_owned)
            .collect();
        self.authorize(principal, &roles, action, target, ctx)
    }

    /// Evaluates whether `principal` holding `roles` may perform `action` on `target`.
    pub fn authorize(
        &self,
        principal: &SpiffeId,
        roles: &[String],
        action: Action,
        target: &TargetResource,
        ctx: RequestContext,
    ) -> Result<AuthDecision, PolicyError> {
        if target.trust_domain().is_empty() {
            return Ok(AuthDecision {
                allowed: false,
                reasons: vec!["target resource trust_domain is empty".to_owned()],
            });
        }
        if let Some(expected) = &self.expected_trust_domain
            && (principal.trust_domain() != expected || target.trust_domain() != expected)
        {
            return Ok(AuthDecision {
                allowed: false,
                reasons: vec![format!("trust domain mismatch against '{expected}'")],
            });
        }
        let principal_type = EntityTypeName::from_str("Ibitus::Principal")
            .map_err(|e| PolicyError::Evaluation(e.to_string()))?;
        let principal_uid =
            EntityUid::from_type_name_and_id(principal_type, EntityId::new(principal.to_string()));

        let role_exprs = roles
            .iter()
            .map(|r| RestrictedExpression::new_string(r.clone()))
            .collect::<Vec<_>>();
        let mut principal_attrs = HashMap::new();
        principal_attrs.insert(
            "spiffe_id".to_owned(),
            RestrictedExpression::new_string(principal.to_string()),
        );
        principal_attrs.insert(
            "trust_domain".to_owned(),
            RestrictedExpression::new_string(principal.trust_domain().to_owned()),
        );
        principal_attrs.insert(
            "roles".to_owned(),
            RestrictedExpression::new_set(role_exprs),
        );

        let principal_entity = Entity::new(principal_uid.clone(), principal_attrs, HashSet::new())
            .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let (resource_uid, resource_entity) = build_resource_entity(target)?;

        let action_type = EntityTypeName::from_str("Ibitus::Action")
            .map_err(|e| PolicyError::Evaluation(e.to_string()))?;
        let action_uid =
            EntityUid::from_type_name_and_id(action_type, EntityId::new(action.cedar_name()));

        let mut ctx_map = HashMap::new();
        ctx_map.insert(
            "ttl_seconds".to_owned(),
            RestrictedExpression::new_long(ctx.ttl_seconds),
        );
        ctx_map.insert(
            "break_glass_approvals".to_owned(),
            RestrictedExpression::new_long(ctx.break_glass_approvals),
        );
        ctx_map.insert(
            "break_glass_quorum".to_owned(),
            RestrictedExpression::new_long(ctx.break_glass_quorum),
        );
        let context =
            Context::from_pairs(ctx_map).map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let entities =
            Entities::from_entities([principal_entity, resource_entity], Some(&self.schema))
                .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let request = Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            context,
            Some(&self.schema),
        )
        .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

        let authorizer = Authorizer::new();
        let response = authorizer.is_authorized(&request, &self.policies, &entities);
        let diagnostics = response.diagnostics();
        let errors: Vec<String> = diagnostics.errors().map(ToString::to_string).collect();
        if !errors.is_empty() {
            return Err(PolicyError::Evaluation(errors.join("; ")));
        }
        let reasons: Vec<String> = diagnostics.reason().map(ToString::to_string).collect();

        Ok(AuthDecision {
            allowed: response.decision() == Decision::Allow,
            reasons,
        })
    }
}

fn merge_static_policies(
    target: &mut PolicySet,
    src: &str,
    id_prefix: &str,
) -> Result<(), PolicyError> {
    let parsed = PolicySet::from_str(src).map_err(|e| PolicyError::PolicyParse(e.to_string()))?;
    if parsed.templates().next().is_some() {
        return Err(PolicyError::PolicyParse(
            "Cedar policy templates are not supported".to_owned(),
        ));
    }
    for (idx, policy) in parsed.policies().enumerate() {
        let id = PolicyId::new(format!("{id_prefix}_{idx}"));
        let rekeyed = Policy::parse(Some(id), policy.to_string())
            .map_err(|e| PolicyError::PolicyParse(e.to_string()))?;
        target
            .add(rekeyed)
            .map_err(|e| PolicyError::PolicyParse(e.to_string()))?;
    }
    Ok(())
}

fn validate_policy_set(schema: &Schema, policies: &PolicySet) -> Result<(), PolicyError> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(policies, ValidationMode::Strict);
    if !result.validation_passed() {
        let errs = result
            .validation_errors()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(PolicyError::Validation(errs));
    }
    Ok(())
}

fn build_resource_entity(target: &TargetResource) -> Result<(EntityUid, Entity), PolicyError> {
    let (type_name, id, trust_domain, is_system_cotis, is_host_root) = match target {
        TargetResource::Node {
            id,
            trust_domain,
            is_host_root,
        } => (
            "Ibitus::Node",
            id.as_str(),
            trust_domain.as_str(),
            None,
            *is_host_root,
        ),
        TargetResource::Cotis {
            id,
            trust_domain,
            is_system_cotis,
            is_host_root,
        } => (
            "Ibitus::Cotis",
            id.as_str(),
            trust_domain.as_str(),
            Some(*is_system_cotis),
            *is_host_root,
        ),
    };

    let entity_type =
        EntityTypeName::from_str(type_name).map_err(|e| PolicyError::Evaluation(e.to_string()))?;
    let uid = EntityUid::from_type_name_and_id(entity_type, EntityId::new(id));

    let mut attrs = HashMap::new();
    attrs.insert(
        "trust_domain".to_owned(),
        RestrictedExpression::new_string(trust_domain.to_owned()),
    );
    if let Some(is_sys) = is_system_cotis {
        attrs.insert(
            "is_system_cotis".to_owned(),
            RestrictedExpression::new_bool(is_sys),
        );
    }
    attrs.insert(
        "is_host_root".to_owned(),
        RestrictedExpression::new_bool(is_host_root),
    );

    let entity = Entity::new(uid.clone(), attrs, HashSet::new())
        .map_err(|e| PolicyError::Evaluation(e.to_string()))?;

    Ok((uid, entity))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUST_DOMAIN: &str = "ibitus.internal";

    fn principal(path: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://{TRUST_DOMAIN}{path}")).expect("valid spiffe")
    }

    #[test]
    fn default_policy_validates_strictly_and_denies_unknown_roles() {
        let eval = PolicyEvaluator::new_default().expect("default policy compiles and validates");
        let unknown = principal("/workload/stranger");
        let decision = eval
            .authorize(
                &unknown,
                &[],
                Action::NodeRead,
                &TargetResource::node("node-01", TRUST_DOMAIN),
                RequestContext::none(),
            )
            .expect("evaluation succeeds");
        assert!(!decision.allowed);
    }

    #[test]
    fn operator_auditor_and_updater_permissions_follow_least_privilege() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let workload = TargetResource::workload_cotis("cotis-app-01", TRUST_DOMAIN);

        let op = principal("/role/operator/alice");
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::NodeAdmin,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::CotisManage,
                &workload,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::InspectCapture,
                &workload,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::AronMintJwt,
                &workload,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::InspectExportUnsanitized,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::InspectExportUnsanitized,
                &workload,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );

        let auditor = principal("/role/auditor/bob");
        for action in [
            Action::NodeRead,
            Action::AronRead,
            Action::PisanRead,
            Action::InspectRead,
            Action::PisasuRead,
            Action::StorageRead,
            Action::CotisRead,
        ] {
            assert!(
                eval.authorize(
                    &auditor,
                    &["auditor".to_owned()],
                    action,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed,
                "auditor must be allowed {action:?} on node"
            );
        }
        assert!(
            eval.authorize(
                &auditor,
                &["auditor".to_owned()],
                Action::CotisRead,
                &workload,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        for (action, target) in [
            (Action::InspectCapture, &workload),
            (Action::AronMintJwt, &workload),
            (Action::InspectExportUnsanitized, &node),
            (Action::InspectExportUnsanitized, &workload),
            (Action::CotisManage, &workload),
            (Action::NodeAdmin, &node),
            (Action::PisanManage, &node),
            (Action::StorageManage, &node),
            (Action::PisasuUpdate, &node),
        ] {
            assert!(
                !eval
                    .authorize(
                        &auditor,
                        &["auditor".to_owned()],
                        action,
                        target,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "auditor must be denied {action:?}"
            );
        }

        let updater = principal("/role/updater/pisasud-ci");
        for action in [Action::NodeRead, Action::PisasuRead, Action::PisasuUpdate] {
            assert!(
                eval.authorize(
                    &updater,
                    &["updater".to_owned()],
                    action,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
            );
        }
        for action in [Action::NodeAdmin, Action::PisanRead, Action::StorageRead] {
            assert!(
                !eval
                    .authorize(
                        &updater,
                        &["updater".to_owned()],
                        action,
                        &node,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed
            );
        }
    }

    #[test]
    fn debug_cotis_and_cotis_manage_enforce_non_system_and_ttl_invariants() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let debugger = principal("/role/debugger/oncall");
        let roles = vec!["debugger".to_owned()];

        // Allowed for workload Cotis within 900s TTL.
        assert!(
            eval.authorize(
                &debugger,
                &roles,
                Action::CotisDebug,
                &TargetResource::workload_cotis("cotis-pg-01", TRUST_DOMAIN),
                RequestContext::with_ttl(900),
            )
            .unwrap()
            .allowed
        );

        // Allowed for debugger to read node/inspect bounded telemetry and cotis inventory/status.
        for (action, target) in [
            (
                Action::InspectRead,
                TargetResource::node("node-01", TRUST_DOMAIN),
            ),
            (
                Action::CotisRead,
                TargetResource::node("node-01", TRUST_DOMAIN),
            ),
            (
                Action::CotisRead,
                TargetResource::workload_cotis("cotis-pg-01", TRUST_DOMAIN),
            ),
        ] {
            assert!(
                eval.authorize(&debugger, &roles, action, &target, RequestContext::none())
                    .unwrap()
                    .allowed
            );
        }

        // Forbidden for TTL > 900s, <= 0s, or RequestContext::none().
        for bad_ctx in [
            RequestContext::with_ttl(901),
            RequestContext::with_ttl(0),
            RequestContext::none(),
        ] {
            assert!(
                !eval
                    .authorize(
                        &debugger,
                        &roles,
                        Action::CotisDebug,
                        &TargetResource::workload_cotis("cotis-pg-01", TRUST_DOMAIN),
                        bad_ctx,
                    )
                    .unwrap()
                    .allowed
            );
        }

        // Forbidden for System Cotis (even by operator) on all Cotis-scoped actions.
        let op = principal("/role/operator/alice");
        let sys = TargetResource::system_cotis("oquenad", TRUST_DOMAIN);
        for action in [
            Action::CotisRead,
            Action::CotisManage,
            Action::CotisDebug,
            Action::AronMintJwt,
            Action::InspectCapture,
            Action::InspectExportUnsanitized,
        ] {
            let ctx = if action == Action::CotisDebug {
                RequestContext::with_ttl(60)
            } else {
                RequestContext::none()
            };
            assert!(
                !eval
                    .authorize(&op, &["operator".to_owned()], action, &sys, ctx)
                    .unwrap()
                    .allowed,
                "system cotis must be denied for {action:?}"
            );
        }

        // Forbidden for host root Cotis on all Cotis-scoped actions.
        let host_root_cotis = TargetResource::Cotis {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };
        for action in [
            Action::CotisRead,
            Action::CotisManage,
            Action::CotisDebug,
            Action::AronMintJwt,
            Action::InspectCapture,
            Action::InspectExportUnsanitized,
        ] {
            let ctx = if action == Action::CotisDebug {
                RequestContext::with_ttl(60)
            } else {
                RequestContext::none()
            };
            assert!(
                !eval
                    .authorize(&op, &["operator".to_owned()], action, &host_root_cotis, ctx)
                    .unwrap()
                    .allowed,
                "host-root cotis must be denied for {action:?}"
            );
        }

        // Forbidden for host root Node on Node-scoped actions.
        let host_root_node = TargetResource::Node {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_host_root: true,
        };
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::NodeAdmin,
                    &host_root_node,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );

        // Cotis-only actions targeting an Ibitus::Node fail schema request validation.
        for action in [
            Action::CotisDebug,
            Action::CotisManage,
            Action::AronMintJwt,
            Action::InspectCapture,
        ] {
            assert!(matches!(
                eval.authorize(
                    &op,
                    &["operator".to_owned()],
                    action,
                    &TargetResource::node("node-01", TRUST_DOMAIN),
                    RequestContext::with_ttl(60),
                ),
                Err(PolicyError::Evaluation(_))
            ));
        }
    }

    #[test]
    fn enforces_trust_domain_isolation_and_expected_domain_pinning() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let foreign_op =
            SpiffeId::parse("spiffe://evil-tenant.attacker/role/operator/mallory").unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let workload = TargetResource::workload_cotis("cotis-app-01", TRUST_DOMAIN);

        for (action, target) in [
            (Action::NodeRead, &node),
            (Action::NodeAdmin, &node),
            (Action::AronRead, &node),
            (Action::AronMintJwt, &workload),
            (Action::PisanRead, &node),
            (Action::PisanManage, &node),
            (Action::InspectRead, &node),
            (Action::InspectCapture, &workload),
            (Action::InspectExportUnsanitized, &node),
            (Action::InspectExportUnsanitized, &workload),
            (Action::PisasuRead, &node),
            (Action::PisasuUpdate, &node),
            (Action::StorageRead, &node),
            (Action::StorageManage, &node),
            (Action::CotisRead, &node),
            (Action::CotisRead, &workload),
            (Action::CotisManage, &workload),
        ] {
            assert!(
                !eval
                    .authorize(
                        &foreign_op,
                        &["operator".to_owned()],
                        action,
                        target,
                        RequestContext::none(),
                    )
                    .unwrap()
                    .allowed,
                "foreign trust domain operator must be denied for {action:?}"
            );
        }
        assert!(
            !eval
                .authorize(
                    &foreign_op,
                    &["operator".to_owned()],
                    Action::CotisDebug,
                    &workload,
                    RequestContext::with_ttl(60),
                )
                .unwrap()
                .allowed
        );

        // Pinning expected trust domain rejects matching foreign domain too, as well as single mismatches.
        let pinned = PolicyEvaluator::new_default()
            .unwrap()
            .with_expected_trust_domain(TRUST_DOMAIN)
            .unwrap();
        let local_op = principal("/role/operator/alice");
        let foreign_node = TargetResource::node("node-01", "evil-tenant.attacker");
        assert!(
            pinned
                .authorize(
                    &local_op,
                    &["operator".to_owned()],
                    Action::NodeAdmin,
                    &node,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !pinned
                .authorize(
                    &foreign_op,
                    &["operator".to_owned()],
                    Action::NodeAdmin,
                    &foreign_node,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !pinned
                .authorize(
                    &foreign_op,
                    &["operator".to_owned()],
                    Action::NodeAdmin,
                    &node,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !pinned
                .authorize(
                    &local_op,
                    &["operator".to_owned()],
                    Action::NodeAdmin,
                    &foreign_node,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );

        // Pinning expected trust domain must still block single-side mismatches even under a permissive policy.
        let pinned_permissive = PolicyEvaluator::from_sources(
            DEFAULT_SCHEMA_SRC,
            "permit(principal, action, resource);",
        )
        .unwrap()
        .with_expected_trust_domain(TRUST_DOMAIN)
        .unwrap();
        let foreign_principal_res = pinned_permissive
            .authorize(
                &foreign_op,
                &["operator".to_owned()],
                Action::NodeAdmin,
                &node,
                RequestContext::none(),
            )
            .unwrap();
        assert!(!foreign_principal_res.allowed);
        assert_eq!(
            foreign_principal_res.reasons,
            vec![format!("trust domain mismatch against '{TRUST_DOMAIN}'")]
        );
        let foreign_target_res = pinned_permissive
            .authorize(
                &local_op,
                &["operator".to_owned()],
                Action::NodeAdmin,
                &foreign_node,
                RequestContext::none(),
            )
            .unwrap();
        assert!(!foreign_target_res.allowed);
        assert_eq!(
            foreign_target_res.reasons,
            vec![format!("trust domain mismatch against '{TRUST_DOMAIN}'")]
        );

        // Empty resource trust_domain fails closed even under permissive custom policy.
        let permissive = PolicyEvaluator::from_sources(
            DEFAULT_SCHEMA_SRC,
            "permit(principal, action, resource);",
        )
        .unwrap();
        assert!(
            !permissive
                .authorize(
                    &local_op,
                    &[],
                    Action::NodeRead,
                    &TargetResource::node("node-01", ""),
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );

        // Invalid pinned trust domains fail validation.
        for bad_td in ["", "UPPER.CASE", "ibitus.internal/path"] {
            assert!(matches!(
                PolicyEvaluator::new_default()
                    .unwrap()
                    .with_expected_trust_domain(bad_td),
                Err(PolicyError::Validation(_))
            ));
        }
    }

    #[test]
    fn cedar_runtime_diagnostic_errors_fail_closed() {
        let overflow_policy = r#"
permit (
    principal,
    action == Ibitus::Action::"NodeRead",
    resource is Ibitus::Node
) when {
    context.ttl_seconds + 9223372036854775807 > 0
};
"#;
        let eval = PolicyEvaluator::from_sources(DEFAULT_SCHEMA_SRC, overflow_policy)
            .expect("overflow expression compiles and validates strictly");
        let op = principal("/role/operator/alice");
        let err = eval.authorize(
            &op,
            &["operator".to_owned()],
            Action::NodeRead,
            &TargetResource::node("node-01", TRUST_DOMAIN),
            RequestContext::with_ttl(1),
        );
        assert!(matches!(err, Err(PolicyError::Evaluation(_))));
    }

    #[test]
    fn invalid_schema_or_policy_returns_error() {
        assert!(matches!(
            PolicyEvaluator::from_sources("not valid schema", DEFAULT_POLICY_SRC),
            Err(PolicyError::SchemaParse(_))
        ));
        assert!(matches!(
            PolicyEvaluator::from_sources(DEFAULT_SCHEMA_SRC, "permit ("),
            Err(PolicyError::PolicyParse(_))
        ));
        assert!(matches!(
            PolicyEvaluator::from_sources(
                DEFAULT_SCHEMA_SRC,
                "permit(principal == Ibitus::Principal::?principal, action, resource);"
            ),
            Err(PolicyError::PolicyParse(_))
        ));
        assert!(matches!(
            PolicyEvaluator::from_sources(
                DEFAULT_SCHEMA_SRC,
                "permit(principal, action == Ibitus::Action::\"DoesNotExist\", resource);"
            ),
            Err(PolicyError::Validation(_))
        ));
    }

    #[test]
    fn immutable_forbid_invariants_cannot_be_overridden_by_custom_or_extra_policies() {
        let permissive = PolicyEvaluator::from_sources(
            DEFAULT_SCHEMA_SRC,
            "permit(principal, action, resource);",
        )
        .expect("permissive policy still merges immutable forbids");

        let op = principal("/role/operator/alice");
        let foreign_op =
            SpiffeId::parse("spiffe://evil-tenant.attacker/role/operator/mallory").unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let host_root_node = TargetResource::Node {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_host_root: true,
        };
        let workload = TargetResource::workload_cotis("cotis-app-01", TRUST_DOMAIN);
        let sys = TargetResource::system_cotis("oquenad", TRUST_DOMAIN);
        let host_root_cotis = TargetResource::Cotis {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };

        // Sanity check: same-domain normal targets are allowed under permissive custom policy.
        assert!(
            permissive
                .authorize(&op, &[], Action::NodeRead, &node, RequestContext::none())
                .unwrap()
                .allowed
        );
        assert!(
            permissive
                .authorize(
                    &op,
                    &[],
                    Action::AronMintJwt,
                    &workload,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        assert!(
            permissive
                .authorize(
                    &op,
                    &[],
                    Action::CotisDebug,
                    &workload,
                    RequestContext::with_ttl(60)
                )
                .unwrap()
                .allowed
        );

        // Non-negotiable forbids remain enforced.
        for (p, action, target, ctx) in [
            (&foreign_op, Action::NodeRead, &node, RequestContext::none()),
            (
                &op,
                Action::NodeRead,
                &host_root_node,
                RequestContext::none(),
            ),
            (&op, Action::CotisRead, &sys, RequestContext::none()),
            (&op, Action::CotisManage, &sys, RequestContext::none()),
            (&op, Action::AronMintJwt, &sys, RequestContext::none()),
            (&op, Action::InspectCapture, &sys, RequestContext::none()),
            (
                &op,
                Action::InspectExportUnsanitized,
                &sys,
                RequestContext::none(),
            ),
            (
                &op,
                Action::AronMintJwt,
                &host_root_cotis,
                RequestContext::none(),
            ),
            (
                &op,
                Action::InspectCapture,
                &host_root_cotis,
                RequestContext::none(),
            ),
            (
                &op,
                Action::CotisDebug,
                &workload,
                RequestContext::with_ttl(0),
            ),
            (
                &op,
                Action::CotisDebug,
                &workload,
                RequestContext::with_ttl(901),
            ),
        ] {
            assert!(
                !permissive
                    .authorize(p, &["operator".to_owned()], action, target, ctx)
                    .unwrap()
                    .allowed,
                "immutable forbid failed for {action:?} on {target:?}"
            );
        }

        // with_additional_policies preserves expected_trust_domain, supports chaining without ID collisions,
        // rejects bad syntax/templates/validation errors, and cannot override immutable forbids.
        let base = PolicyEvaluator::for_trust_domain(TRUST_DOMAIN).unwrap();
        let extended = base
            .with_additional_policies(
                r#"permit(principal, action == Ibitus::Action::"StorageRead", resource is Ibitus::Node) when { principal.roles.contains("viewer") };"#,
            )
            .unwrap()
            .with_additional_policies(
                r#"permit(principal, action == Ibitus::Action::"AronMintJwt", resource is Ibitus::Cotis);"#,
            )
            .unwrap();

        let viewer = principal("/role/viewer/carol");
        assert!(
            extended
                .authorize_spiffe_principal(
                    &viewer,
                    Action::StorageRead,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        // Expected trust domain remains pinned.
        let foreign_viewer = SpiffeId::parse("spiffe://other.domain/role/viewer/dave").unwrap();
        assert!(
            !extended
                .authorize_spiffe_principal(
                    &foreign_viewer,
                    Action::StorageRead,
                    &TargetResource::node("node-01", "other.domain"),
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        // Extra permit still cannot mint for System Cotis.
        assert!(
            !extended
                .authorize_spiffe_principal(&op, Action::AronMintJwt, &sys, RequestContext::none())
                .unwrap()
                .allowed
        );
        // Stranger with no role path derives empty roles and is denied by default policy.
        let stranger = principal("/workload/stranger");
        assert!(
            !base
                .authorize_spiffe_principal(
                    &stranger,
                    Action::NodeRead,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        // Operator derived directly from SPIFFE path succeeds.
        assert!(
            base.authorize_spiffe_principal(&op, Action::NodeAdmin, &node, RequestContext::none())
                .unwrap()
                .allowed
        );
        assert!(matches!(
            base.with_additional_policies("permit ("),
            Err(PolicyError::PolicyParse(_))
        ));
        assert!(matches!(
            base.with_additional_policies(
                "permit(principal == Ibitus::Principal::?p, action, resource);"
            ),
            Err(PolicyError::PolicyParse(_))
        ));
        assert!(matches!(
            base.with_additional_policies(
                "permit(principal, action == Ibitus::Action::\"Nope\", resource);"
            ),
            Err(PolicyError::Validation(_))
        ));
        assert!(matches!(
            PolicyEvaluator::for_trust_domain("INVALID"),
            Err(PolicyError::Validation(_))
        ));
    }

    #[test]
    fn v020_node_config_hardware_policy_bundle_and_break_glass_quorum() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let host_root = TargetResource::Node {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_host_root: true,
        };
        let op = principal("/role/operator/alice");
        let auditor = principal("/role/auditor/bob");
        let updater = principal("/role/updater/ci");
        let debugger = principal("/role/debugger/oncall");
        let stranger = principal("/workload/stranger");
        let foreign_op = SpiffeId::parse("spiffe://other.example/role/operator/mallory").unwrap();

        for action in [
            Action::NodeConfigApply,
            Action::PolicyBundleInstall,
            Action::HardwareRead,
        ] {
            assert!(
                eval.authorize_spiffe_principal(&op, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "operator must be allowed {action:?}"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&stranger, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "unknown principal must be denied {action:?}"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&foreign_op, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "cross-domain operator must be denied {action:?}"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&op, action, &host_root, RequestContext::none())
                    .unwrap()
                    .allowed,
                "host root must be denied {action:?}"
            );
        }

        // Auditor and debugger get HardwareRead only; updater gets none of the new actions.
        assert!(
            eval.authorize_spiffe_principal(
                &auditor,
                Action::HardwareRead,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize_spiffe_principal(
                &debugger,
                Action::HardwareRead,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        for action in [
            Action::NodeConfigApply,
            Action::PolicyBundleInstall,
            Action::BreakGlassOverride,
        ] {
            let ctx = RequestContext::with_break_glass(300, 2, 2);
            assert!(
                !eval
                    .authorize_spiffe_principal(&auditor, action, &node, ctx)
                    .unwrap()
                    .allowed
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&debugger, action, &node, ctx)
                    .unwrap()
                    .allowed
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&updater, action, &node, ctx)
                    .unwrap()
                    .allowed
            );
        }
        assert!(
            !eval
                .authorize_spiffe_principal(
                    &updater,
                    Action::HardwareRead,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );

        // BreakGlassOverride quorum & TTL boundaries.
        for (ttl, approvals, quorum, expected) in [
            (300, 1, 1, false),
            (300, 1, 2, false),
            (0, 2, 2, false),
            (-1, 2, 2, false),
            (901, 2, 2, false),
            (1, 2, 2, true),
            (900, 2, 2, true),
            (300, 2, 3, false),
            (300, 3, 3, true),
        ] {
            let got = eval
                .authorize_spiffe_principal(
                    &op,
                    Action::BreakGlassOverride,
                    &node,
                    RequestContext::with_break_glass(ttl, approvals, quorum),
                )
                .unwrap()
                .allowed;
            assert_eq!(
                got, expected,
                "BreakGlassOverride(ttl={ttl}, approvals={approvals}, quorum={quorum})"
            );
        }

        // Dynamic policy via with_additional_policies cannot bypass 1-of-1 break-glass or host_root forbids.
        let extended = eval
            .with_additional_policies(
                r#"permit(principal, action == Ibitus::Action::"BreakGlassOverride", resource is Ibitus::Node);"#,
            )
            .unwrap();
        assert!(
            !extended
                .authorize_spiffe_principal(
                    &op,
                    Action::BreakGlassOverride,
                    &node,
                    RequestContext::with_break_glass(300, 1, 1),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !extended
                .authorize_spiffe_principal(
                    &op,
                    Action::BreakGlassOverride,
                    &host_root,
                    RequestContext::with_break_glass(300, 2, 2),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !extended
                .authorize_spiffe_principal(
                    &foreign_op,
                    Action::BreakGlassOverride,
                    &node,
                    RequestContext::with_break_glass(300, 2, 2),
                )
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn v020_contract_gap_actions_enforce_least_privilege_and_forbids() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let host_root = TargetResource::Node {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_host_root: true,
        };
        let op = principal("/role/operator/alice");
        let auditor = principal("/role/auditor/bob");
        let updater = principal("/role/updater/ci");
        let debugger = principal("/role/debugger/oncall");
        let foreign_op = SpiffeId::parse("spiffe://other.example/role/operator/mallory").unwrap();

        for action in [
            Action::NodeReset,
            Action::AronAttest,
            Action::StorageRecoveryEscrow,
            Action::PisasuSysextManage,
        ] {
            assert!(
                eval.authorize_spiffe_principal(&op, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "operator must be allowed {action:?}"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&debugger, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "debugger must be denied {action:?}"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&foreign_op, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "cross-domain operator must be denied {action:?}"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(&op, action, &host_root, RequestContext::none())
                    .unwrap()
                    .allowed,
                "host root must be denied {action:?}"
            );
        }

        // Auditor gets AronAttest only.
        assert!(
            eval.authorize_spiffe_principal(
                &auditor,
                Action::AronAttest,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        for action in [
            Action::NodeReset,
            Action::StorageRecoveryEscrow,
            Action::PisasuSysextManage,
        ] {
            assert!(
                !eval
                    .authorize_spiffe_principal(&auditor, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed
            );
        }

        // Updater gets PisasuSysextManage only among the 4 new actions.
        assert!(
            eval.authorize_spiffe_principal(
                &updater,
                Action::PisasuSysextManage,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        for action in [
            Action::NodeReset,
            Action::AronAttest,
            Action::StorageRecoveryEscrow,
        ] {
            assert!(
                !eval
                    .authorize_spiffe_principal(&updater, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed
            );
        }
    }

    #[test]
    fn v030_cotis_exec_and_hardware_read_enforce_least_privilege_and_forbids() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let allow_all = PolicyEvaluator::from_sources(
            DEFAULT_SCHEMA_SRC,
            "permit(principal, action, resource);",
        )
        .unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let host_node = TargetResource::Node {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_host_root: true,
        };
        let workload = TargetResource::workload_cotis("app-01", TRUST_DOMAIN);
        let system = TargetResource::system_cotis("arond", TRUST_DOMAIN);
        let host_cotis = TargetResource::Cotis {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };
        let op = principal("/role/operator/alice");
        let auditor = principal("/role/auditor/bob");
        let updater = principal("/role/updater/ci");
        let debugger = principal("/role/debugger/oncall");
        let unknown = principal("/workload/app-01");
        let foreign_op = SpiffeId::parse("spiffe://other.example/role/operator/mallory").unwrap();

        // CotisExec: operator only on workload Cotis; forbidden on SystemCotis, host_root, foreign.
        assert!(
            eval.authorize_spiffe_principal(
                &op,
                Action::CotisExec,
                &workload,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        for denied in [&auditor, &updater, &debugger, &unknown, &foreign_op] {
            assert!(
                !eval
                    .authorize_spiffe_principal(
                        denied,
                        Action::CotisExec,
                        &workload,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "principal {denied} must be denied CotisExec"
            );
        }
        for target in [&system, &host_cotis] {
            assert!(
                !allow_all
                    .authorize_spiffe_principal(
                        &op,
                        Action::CotisExec,
                        target,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "immutable forbid must block CotisExec on {target:?}"
            );
        }
        assert!(
            !allow_all
                .authorize_spiffe_principal(
                    &foreign_op,
                    Action::CotisExec,
                    &workload,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );

        // HardwareRead: operator, auditor, debugger allowed on Node; updater, unknown, foreign, host_root denied.
        for allowed in [&op, &auditor, &debugger] {
            assert!(
                eval.authorize_spiffe_principal(
                    allowed,
                    Action::HardwareRead,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed,
                "principal {allowed} must be allowed HardwareRead"
            );
        }
        for denied in [&updater, &unknown, &foreign_op] {
            assert!(
                !eval
                    .authorize_spiffe_principal(
                        denied,
                        Action::HardwareRead,
                        &node,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "principal {denied} must be denied HardwareRead"
            );
        }
        assert!(
            !allow_all
                .authorize_spiffe_principal(
                    &op,
                    Action::HardwareRead,
                    &host_node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn orchestrator_role_follows_least_privilege() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let allow_all = PolicyEvaluator::from_sources(
            DEFAULT_SCHEMA_SRC,
            "permit(principal, action, resource);",
        )
        .unwrap();
        let node = TargetResource::node("node-01", TRUST_DOMAIN);
        let host_node = TargetResource::Node {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_host_root: true,
        };
        let workload = TargetResource::workload_cotis("pod-01", TRUST_DOMAIN);
        let system = TargetResource::system_cotis("arond", TRUST_DOMAIN);
        let host_cotis = TargetResource::Cotis {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };
        let foreign_node = TargetResource::node("node-99", "other.example");
        let foreign_workload = TargetResource::workload_cotis("pod-99", "other.example");
        let orch = principal("/role/orchestrator/boasaba-cri");

        for action in [
            Action::NodeRead,
            Action::HardwareRead,
            Action::CotisRead,
            Action::StorageRead,
            Action::StorageManage,
        ] {
            assert!(
                eval.authorize_spiffe_principal(&orch, action, &node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "orchestrator must be allowed {action:?} on matching Node"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(
                        &orch,
                        action,
                        &foreign_node,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "orchestrator must be denied {action:?} on cross-domain Node"
            );
            assert!(
                !allow_all
                    .authorize_spiffe_principal(&orch, action, &host_node, RequestContext::none())
                    .unwrap()
                    .allowed,
                "immutable forbid must block {action:?} on host_root Node"
            );
        }

        for action in [Action::CotisRead, Action::CotisManage, Action::CotisExec] {
            assert!(
                eval.authorize_spiffe_principal(&orch, action, &workload, RequestContext::none())
                    .unwrap()
                    .allowed,
                "orchestrator must be allowed {action:?} on workload Cotis"
            );
            assert!(
                !eval
                    .authorize_spiffe_principal(
                        &orch,
                        action,
                        &foreign_workload,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "orchestrator must be denied {action:?} on cross-domain Cotis"
            );
            for blocked in [&system, &host_cotis] {
                assert!(
                    !allow_all
                        .authorize_spiffe_principal(&orch, action, blocked, RequestContext::none())
                        .unwrap()
                        .allowed,
                    "immutable forbid must block {action:?} on {blocked:?}"
                );
            }
        }

        for denied_node_action in [
            Action::NodeAdmin,
            Action::NodeReset,
            Action::NodeConfigApply,
            Action::PolicyBundleInstall,
            Action::BreakGlassOverride,
            Action::PisasuUpdate,
            Action::PisasuSysextManage,
            Action::StorageRecoveryEscrow,
            Action::PisanManage,
            Action::InspectExportUnsanitized,
        ] {
            assert!(
                !eval
                    .authorize_spiffe_principal(
                        &orch,
                        denied_node_action,
                        &node,
                        RequestContext::none()
                    )
                    .unwrap()
                    .allowed,
                "orchestrator must be denied {denied_node_action:?} on Node"
            );
        }

        for denied_cotis_action in [
            Action::CotisDebug,
            Action::AronMintJwt,
            Action::InspectCapture,
            Action::InspectExportUnsanitized,
        ] {
            assert!(
                !eval
                    .authorize_spiffe_principal(
                        &orch,
                        denied_cotis_action,
                        &workload,
                        RequestContext::with_ttl(60)
                    )
                    .unwrap()
                    .allowed,
                "orchestrator must be denied {denied_cotis_action:?} on Cotis"
            );
        }
    }
}
