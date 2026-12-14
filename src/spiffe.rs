// SPDX-License-Identifier: Apache-2.0
//! Strict SPIFFE URI parser and validator compliant with the SPIFFE ID specification.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

const SPIFFE_SCHEME: &str = "spiffe://";
const MAX_TRUST_DOMAIN_LEN: usize = 255;
const MAX_SPIFFE_URI_LEN: usize = 2048;

/// Validation error returned when parsing a SPIFFE ID URI.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SpiffeError {
    /// URI exceeds the maximum SPIFFE length (2048 bytes).
    #[error("SPIFFE ID exceeds maximum length of {MAX_SPIFFE_URI_LEN} bytes")]
    TooLong,
    /// URI does not begin with `spiffe://`.
    #[error("SPIFFE ID must start with 'spiffe://'")]
    MissingScheme,
    /// URI contains disallowed query (`?`) or fragment (`#`) components.
    #[error("SPIFFE ID must not contain query parameters or fragments")]
    QueryOrFragmentNotAllowed,
    /// URI contains userinfo (`@`).
    #[error("SPIFFE ID must not contain userinfo")]
    UserinfoNotAllowed,
    /// Trust domain is empty, too long, or contains invalid characters.
    #[error("invalid SPIFFE trust domain: {0}")]
    InvalidTrustDomain(String),
    /// Workload path is empty, invalid, or contains `.` / `..` / empty segments.
    #[error("invalid SPIFFE workload path: {0}")]
    InvalidPath(String),
}

/// Validated SPIFFE ID (`spiffe://<trust-domain>/<path>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpiffeId {
    trust_domain: String,
    path: String,
}

impl SpiffeId {
    /// Parses and validates a SPIFFE ID string.
    pub fn parse(raw: &str) -> Result<Self, SpiffeError> {
        if raw.len() > MAX_SPIFFE_URI_LEN {
            return Err(SpiffeError::TooLong);
        }
        if raw.contains('?') || raw.contains('#') {
            return Err(SpiffeError::QueryOrFragmentNotAllowed);
        }

        let rest = raw
            .strip_prefix(SPIFFE_SCHEME)
            .ok_or(SpiffeError::MissingScheme)?;

        let (trust_domain, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        if trust_domain.contains('@') {
            return Err(SpiffeError::UserinfoNotAllowed);
        }

        validate_trust_domain(trust_domain)?;
        validate_path(path)?;

        Ok(Self {
            trust_domain: trust_domain.to_owned(),
            path: path.to_owned(),
        })
    }

    /// Returns the validated SPIFFE trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Returns the validated SPIFFE path (starting with `/` if present).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Extracts an IbitusOS RBAC role from `/role/<role_name>/...` paths if present.
    #[must_use]
    pub fn role_from_path(&self) -> Option<&str> {
        let mut segments = self.path.strip_prefix('/')?.split('/');
        if segments.next()? == "role" {
            let role = segments.next()?;
            if !role.is_empty() {
                return Some(role);
            }
        }
        None
    }

    /// Converts into the Protobuf `ibitus.v0.SpiffeId` representation.
    #[must_use]
    pub fn to_proto(&self) -> crate::v0::SpiffeId {
        crate::v0::SpiffeId {
            trust_domain: self.trust_domain.clone(),
            path: self.path.clone(),
        }
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SPIFFE_SCHEME}{}{}", self.trust_domain, self.path)
    }
}

impl FromStr for SpiffeId {
    type Err = SpiffeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn validate_trust_domain(domain: &str) -> Result<(), SpiffeError> {
    if domain.is_empty() || domain.len() > MAX_TRUST_DOMAIN_LEN {
        return Err(SpiffeError::InvalidTrustDomain(domain.to_owned()));
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(SpiffeError::InvalidTrustDomain(domain.to_owned()));
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), SpiffeError> {
    if path.is_empty() {
        return Ok(());
    }
    if path.ends_with('/') {
        return Err(SpiffeError::InvalidPath(path.to_owned()));
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SpiffeError::InvalidPath(path.to_owned()));
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(SpiffeError::InvalidPath(path.to_owned()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_spiffe_ids_and_roles() {
        let op = SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
            .expect("valid operator id");
        assert_eq!(op.trust_domain(), "ibitus.internal");
        assert_eq!(op.path(), "/role/operator/alice");
        assert_eq!(op.role_from_path(), Some("operator"));
        assert_eq!(
            op.to_string(),
            "spiffe://ibitus.internal/role/operator/alice"
        );

        let proto = op.to_proto();
        assert_eq!(proto.trust_domain, "ibitus.internal");
        assert_eq!(proto.path, "/role/operator/alice");

        let bare = "spiffe://prod_1.example-domain"
            .parse::<SpiffeId>()
            .unwrap();
        assert_eq!(bare.path(), "");
        assert_eq!(bare.role_from_path(), None);

        let exact_domain = format!("spiffe://{}/ok", "a".repeat(MAX_TRUST_DOMAIN_LEN));
        assert!(SpiffeId::parse(&exact_domain).is_ok());

        let prefix = "spiffe://a.b/";
        let exact_uri = format!("{prefix}{}", "x".repeat(MAX_SPIFFE_URI_LEN - prefix.len()));
        assert_eq!(exact_uri.len(), MAX_SPIFFE_URI_LEN);
        assert!(SpiffeId::parse(&exact_uri).is_ok());
    }

    #[test]
    fn rejects_invalid_spiffe_ids() {
        assert_eq!(
            SpiffeId::parse("https://ibitus.internal/a"),
            Err(SpiffeError::MissingScheme)
        );
        assert_eq!(
            SpiffeId::parse("spiffe://"),
            Err(SpiffeError::InvalidTrustDomain(String::new()))
        );
        assert_eq!(
            SpiffeId::parse("spiffe://UPPER.CASE/a"),
            Err(SpiffeError::InvalidTrustDomain("UPPER.CASE".to_owned()))
        );
        assert_eq!(
            SpiffeId::parse("spiffe://user@ibitus.internal/a"),
            Err(SpiffeError::UserinfoNotAllowed)
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/a?foo=1"),
            Err(SpiffeError::QueryOrFragmentNotAllowed)
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/a#frag"),
            Err(SpiffeError::QueryOrFragmentNotAllowed)
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/../etc/passwd"),
            Err(SpiffeError::InvalidPath("/../etc/passwd".to_owned()))
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/role//op"),
            Err(SpiffeError::InvalidPath("/role//op".to_owned()))
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/trailing/"),
            Err(SpiffeError::InvalidPath("/trailing/".to_owned()))
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/./x"),
            Err(SpiffeError::InvalidPath("/./x".to_owned()))
        );
        assert_eq!(
            SpiffeId::parse("spiffe://ibitus.internal/bad$char"),
            Err(SpiffeError::InvalidPath("/bad$char".to_owned()))
        );
        let over_domain = format!("spiffe://{}/ok", "a".repeat(256));
        assert!(matches!(
            SpiffeId::parse(&over_domain),
            Err(SpiffeError::InvalidTrustDomain(_))
        ));
        let over_uri = format!("spiffe://a.b/{}", "x".repeat(2050));
        assert_eq!(SpiffeId::parse(&over_uri), Err(SpiffeError::TooLong));
    }
}
