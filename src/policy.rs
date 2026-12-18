// SPDX-License-Identifier: Apache-2.0
//! Default-deny Cedar authorization evaluator enforcing IbitusOS access policies.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use thiserror::Error;

use crate::spiffe::SpiffeId;

/// Embedded Cedar schema (`policy/cedar/ibitus.cedarschema`).
pub const DEFAULT_SCHEMA_SRC: &str = include_str!("../policy/cedar/ibitus.cedarschema");

/// Embedded default-deny Cedar policy (`policy/cedar/default-deny.cedar`).
pub const DEFAULT_POLICY_SRC: &str = include_str!("../policy/cedar/default-deny.cedar");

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
    /// Allocate, start, stop, freeze, thaw, or snapshot Workload Cotes.
    CotisManage,
    /// Attach an ephemeral Debug Cotis (strictly bounded by TTL and non-system guardrails).
    CotisDebug,
    /// Read trust bundle, attestation status, and clock readiness from `arond`.
    AronRead,
    /// Mint an audience-scoped JWT-SVID from `arond`.
    AronMintJwt,
    /// Configure interfaces, WireGuard peers, and inspect mesh stats via `pisand`.
    PisanManage,
    /// Query `maiand` bounded telemetry, logs, LSM events, and sanitized support bundles.
    InspectRead,
    /// Capture live eBPF/network packets via `maiand` (`StartPacketCapture`).
    InspectCapture,
    /// Export unsanitized support bundles containing unredacted host artifacts.
    InspectExportUnsanitized,
    /// Read A/B slot metadata and saga state from `pisasud`.
    PisasuRead,
    /// Stage, commit, rollback, or confirm boot health on A/B slots via `pisasud`.
    PisasuUpdate,
    /// Manage local encrypted state volumes and OCI image blobs.
    StorageManage,
}

impl Action {
    #[must_use]
    const fn cedar_name(self) -> &'static str {
        match self {
            Self::NodeRead => "NodeRead",
            Self::NodeAdmin => "NodeAdmin",
            Self::CotisManage => "CotisManage",
            Self::CotisDebug => "CotisDebug",
            Self::AronRead => "AronRead",
            Self::AronMintJwt => "AronMintJwt",
            Self::PisanManage => "PisanManage",
            Self::InspectRead => "InspectRead",
            Self::InspectCapture => "InspectCapture",
            Self::InspectExportUnsanitized => "InspectExportUnsanitized",
            Self::PisasuRead => "PisasuRead",
            Self::PisasuUpdate => "PisasuUpdate",
            Self::StorageManage => "StorageManage",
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
    /// Requested TTL in seconds (used to bound `CotisDebug` to `1..=900`).
    pub ttl_seconds: i64,
}

impl RequestContext {
    /// Fail-closed empty context (`ttl_seconds = 0`, rejected by `CotisDebug` TTL rules).
    #[must_use]
    pub const fn none() -> Self {
        Self { ttl_seconds: 0 }
    }

    /// Context carrying an explicit TTL in seconds for `CotisDebug` requests.
    #[must_use]
    pub const fn with_ttl(ttl_seconds: i64) -> Self {
        Self { ttl_seconds }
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
    /// Creates an evaluator backed by the built-in `quatiara` Cedar schema and default-deny policy.
    pub fn new_default() -> Result<Self, PolicyError> {
        Self::from_sources(DEFAULT_SCHEMA_SRC, DEFAULT_POLICY_SRC)
    }

    /// Parses and validates a custom Cedar schema and policy set.
    pub fn from_sources(schema_src: &str, policy_src: &str) -> Result<Self, PolicyError> {
        let (schema, _) = Schema::from_cedarschema_str(schema_src)
            .map_err(|e| PolicyError::SchemaParse(e.to_string()))?;
        let policies =
            PolicySet::from_str(policy_src).map_err(|e| PolicyError::PolicyParse(e.to_string()))?;

        let validator = Validator::new(schema.clone());
        let result = validator.validate(&policies, ValidationMode::Strict);
        if !result.validation_passed() {
            let errs = result
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(PolicyError::Validation(errs));
        }

        Ok(Self {
            schema,
            policies,
            expected_trust_domain: None,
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
            false,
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
            *is_system_cotis,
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
    attrs.insert(
        "is_system_cotis".to_owned(),
        RestrictedExpression::new_bool(is_system_cotis),
    );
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
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );

        let auditor = principal("/role/auditor/bob");
        assert!(
            eval.authorize(
                &auditor,
                &["auditor".to_owned()],
                Action::NodeRead,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            eval.authorize(
                &auditor,
                &["auditor".to_owned()],
                Action::InspectRead,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            !eval
                .authorize(
                    &auditor,
                    &["auditor".to_owned()],
                    Action::InspectCapture,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        assert!(
            !eval
                .authorize(
                    &auditor,
                    &["auditor".to_owned()],
                    Action::InspectExportUnsanitized,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        assert!(
            !eval
                .authorize(
                    &auditor,
                    &["auditor".to_owned()],
                    Action::NodeAdmin,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
        assert!(
            !eval
                .authorize(
                    &auditor,
                    &["auditor".to_owned()],
                    Action::PisasuUpdate,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );

        let updater = principal("/role/updater/pisasud-ci");
        assert!(
            eval.authorize(
                &updater,
                &["updater".to_owned()],
                Action::PisasuUpdate,
                &node,
                RequestContext::none()
            )
            .unwrap()
            .allowed
        );
        assert!(
            !eval
                .authorize(
                    &updater,
                    &["updater".to_owned()],
                    Action::NodeAdmin,
                    &node,
                    RequestContext::none()
                )
                .unwrap()
                .allowed
        );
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

        // Allowed for debugger to read node/inspect bounded telemetry.
        assert!(
            eval.authorize(
                &debugger,
                &roles,
                Action::InspectRead,
                &TargetResource::node("node-01", TRUST_DOMAIN),
                RequestContext::none(),
            )
            .unwrap()
            .allowed
        );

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

        // Forbidden for System Cotis (even by operator) on both CotisDebug and CotisManage.
        let op = principal("/role/operator/alice");
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::CotisDebug,
                    &TargetResource::system_cotis("oquenad", TRUST_DOMAIN),
                    RequestContext::with_ttl(60),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::CotisManage,
                    &TargetResource::system_cotis("oquenad", TRUST_DOMAIN),
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );

        // Forbidden for host root Cotis on both CotisDebug and CotisManage.
        let host_root_cotis = TargetResource::Cotis {
            id: "host".to_owned(),
            trust_domain: TRUST_DOMAIN.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::CotisDebug,
                    &host_root_cotis,
                    RequestContext::with_ttl(60),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::CotisManage,
                    &host_root_cotis,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );

        // CotisDebug targeting an Ibitus::Node fails schema request validation (never allowed).
        assert!(matches!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::CotisDebug,
                &TargetResource::Node {
                    id: "host".to_owned(),
                    trust_domain: TRUST_DOMAIN.to_owned(),
                    is_host_root: true,
                },
                RequestContext::with_ttl(60),
            ),
            Err(PolicyError::Evaluation(_))
        ));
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
            (Action::AronMintJwt, &node),
            (Action::PisanManage, &node),
            (Action::InspectRead, &node),
            (Action::InspectCapture, &node),
            (Action::InspectExportUnsanitized, &node),
            (Action::PisasuRead, &node),
            (Action::PisasuUpdate, &node),
            (Action::StorageManage, &node),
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
        assert!(
            !pinned_permissive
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
            !pinned_permissive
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
                "permit(principal, action == Ibitus::Action::\"DoesNotExist\", resource);"
            ),
            Err(PolicyError::Validation(_))
        ));
    }
}
