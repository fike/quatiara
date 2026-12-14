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
    /// Query `maiand` telemetry, LSM streams, captures, and support bundles.
    InspectRead,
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
        /// Whether this resource represents the host root namespace.
        is_host_root: bool,
    },
    /// Isolated Cotis compartment (`Ibitus::Cotis`).
    Cotis {
        /// Cotis identifier.
        id: String,
        /// True for any of the six System Cotes (`oquenad`, `arond`, `ocad`, `pisand`, `maiand`, `pisasud`).
        is_system_cotis: bool,
        /// True if targeting the host root namespace.
        is_host_root: bool,
    },
}

impl TargetResource {
    /// Constructs a normal non-root node target.
    #[must_use]
    pub fn node(id: impl Into<String>) -> Self {
        Self::Node {
            id: id.into(),
            is_host_root: false,
        }
    }

    /// Constructs a workload Cotis target (`is_system_cotis = false`, `is_host_root = false`).
    #[must_use]
    pub fn workload_cotis(id: impl Into<String>) -> Self {
        Self::Cotis {
            id: id.into(),
            is_system_cotis: false,
            is_host_root: false,
        }
    }

    /// Constructs a System Cotis target (`is_system_cotis = true`).
    #[must_use]
    pub fn system_cotis(id: impl Into<String>) -> Self {
        Self::Cotis {
            id: id.into(),
            is_system_cotis: true,
            is_host_root: false,
        }
    }
}

/// Evaluation context attributes passed to Cedar policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestContext {
    /// Requested TTL in seconds (used to bound `CotisDebug` to `1..=900`).
    pub ttl_seconds: i64,
}

impl Default for RequestContext {
    fn default() -> Self {
        Self { ttl_seconds: 300 }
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

        Ok(Self { schema, policies })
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
        let mut reasons: Vec<String> = diagnostics.reason().map(ToString::to_string).collect();
        for err in diagnostics.errors() {
            reasons.push(err.to_string());
        }

        Ok(AuthDecision {
            allowed: response.decision() == Decision::Allow,
            reasons,
        })
    }
}

fn build_resource_entity(target: &TargetResource) -> Result<(EntityUid, Entity), PolicyError> {
    let (type_name, id, is_system_cotis, is_host_root) = match target {
        TargetResource::Node { id, is_host_root } => {
            ("Ibitus::Node", id.as_str(), false, *is_host_root)
        }
        TargetResource::Cotis {
            id,
            is_system_cotis,
            is_host_root,
        } => (
            "Ibitus::Cotis",
            id.as_str(),
            *is_system_cotis,
            *is_host_root,
        ),
    };

    let entity_type =
        EntityTypeName::from_str(type_name).map_err(|e| PolicyError::Evaluation(e.to_string()))?;
    let uid = EntityUid::from_type_name_and_id(entity_type, EntityId::new(id));

    let mut attrs = HashMap::new();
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

    fn principal(path: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://ibitus.internal{path}")).expect("valid spiffe")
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
                &TargetResource::node("node-01"),
                RequestContext::default(),
            )
            .expect("evaluation succeeds");
        assert!(!decision.allowed);
    }

    #[test]
    fn operator_auditor_and_updater_permissions_follow_least_privilege() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let node = TargetResource::node("node-01");
        let workload = TargetResource::workload_cotis("cotis-app-01");

        let op = principal("/role/operator/alice");
        assert!(
            eval.authorize(
                &op,
                &["operator".to_owned()],
                Action::NodeAdmin,
                &node,
                RequestContext::default()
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
                RequestContext::default()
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
                RequestContext::default()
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
                    RequestContext::default()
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
                    RequestContext::default()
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
                RequestContext::default()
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
                    RequestContext::default()
                )
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn debug_cotis_forbids_system_cotes_host_root_and_excessive_ttl() {
        let eval = PolicyEvaluator::new_default().unwrap();
        let debugger = principal("/role/debugger/oncall");
        let roles = vec!["debugger".to_owned()];

        // Allowed for workload Cotis within 900s TTL.
        assert!(
            eval.authorize(
                &debugger,
                &roles,
                Action::CotisDebug,
                &TargetResource::workload_cotis("cotis-pg-01"),
                RequestContext { ttl_seconds: 900 },
            )
            .unwrap()
            .allowed
        );

        // Forbidden for TTL > 900s or <= 0s.
        assert!(
            !eval
                .authorize(
                    &debugger,
                    &roles,
                    Action::CotisDebug,
                    &TargetResource::workload_cotis("cotis-pg-01"),
                    RequestContext { ttl_seconds: 901 },
                )
                .unwrap()
                .allowed
        );
        assert!(
            !eval
                .authorize(
                    &debugger,
                    &roles,
                    Action::CotisDebug,
                    &TargetResource::workload_cotis("cotis-pg-01"),
                    RequestContext { ttl_seconds: 0 },
                )
                .unwrap()
                .allowed
        );

        // Forbidden for System Cotis (even by operator).
        let op = principal("/role/operator/alice");
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::CotisDebug,
                    &TargetResource::system_cotis("oquenad"),
                    RequestContext { ttl_seconds: 60 },
                )
                .unwrap()
                .allowed
        );

        // Forbidden for host root namespace.
        assert!(
            !eval
                .authorize(
                    &op,
                    &["operator".to_owned()],
                    Action::CotisDebug,
                    &TargetResource::Node {
                        id: "host".to_owned(),
                        is_host_root: true,
                    },
                    RequestContext { ttl_seconds: 60 },
                )
                .unwrap()
                .allowed
        );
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
