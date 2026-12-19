// SPDX-License-Identifier: Apache-2.0
//! Strict SPIFFE URI parser and validator compliant with the SPIFFE ID specification.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

const SPIFFE_SCHEME: &str = "spiffe://";
const MAX_TRUST_DOMAIN_LEN: usize = 255;
const MAX_SPIFFE_URI_LEN: usize = 2048;

/// Reserved System Cotis names that must never be treated as workload Cotes.
pub const SYSTEM_COTIS_NAMES: &[&str] = &[
    "ipisd", "arond", "oquenad", "ocad", "pisand", "maiand", "pisasud", "ntpd-rs",
];

/// Reserved Cotis identifiers and role/control-plane namespaces blocked from workload use and JWT minting.
pub const RESERVED_COTIS_NAMES: &[&str] = &[
    "ipisd",
    "arond",
    "oquenad",
    "ocad",
    "pisand",
    "maiand",
    "pisasud",
    "root",
    "host",
    "system",
    "node",
    "init.scope",
    "workloads",
    "ntpd-rs",
    "admin",
    "operator",
    "auditor",
    "updater",
    "debugger",
    "viewer",
];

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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SpiffeId {
    trust_domain: String,
    path: String,
}

impl SpiffeId {
    /// Constructs and validates a `SpiffeId` from separate `trust_domain` and `path` parts
    /// without allocating a combined URI buffer before enforcing length limits.
    pub fn from_parts(trust_domain: String, path: String) -> Result<Self, SpiffeError> {
        if SPIFFE_SCHEME
            .len()
            .saturating_add(trust_domain.len())
            .saturating_add(path.len())
            > MAX_SPIFFE_URI_LEN
        {
            return Err(SpiffeError::TooLong);
        }
        if trust_domain.contains('@') {
            return Err(SpiffeError::UserinfoNotAllowed);
        }
        if trust_domain.contains(['?', '#']) || path.contains(['?', '#']) {
            return Err(SpiffeError::QueryOrFragmentNotAllowed);
        }
        if !path.is_empty() && !path.starts_with('/') {
            return Err(SpiffeError::InvalidPath(path));
        }
        validate_trust_domain(&trust_domain)?;
        validate_path(&path)?;
        Ok(Self { trust_domain, path })
    }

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

    /// Extracts an IbitusOS RBAC role from `/role/<role_name>/<subject>` paths if present.
    #[must_use]
    pub fn role_from_path(&self) -> Option<&str> {
        let rest = self.path.strip_prefix("/role/")?;
        let (role, _subject) = rest.split_once('/')?;
        Some(role)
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

impl TryFrom<&crate::v0::SpiffeId> for SpiffeId {
    type Error = SpiffeError;

    fn try_from(proto: &crate::v0::SpiffeId) -> Result<Self, Self::Error> {
        Self::from_parts(proto.trust_domain.clone(), proto.path.clone())
    }
}

impl<'de> Deserialize<'de> for SpiffeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(SpiffeIdVisitor)
        } else {
            deserializer.deserialize_struct("SpiffeId", &["trust_domain", "path"], SpiffeIdVisitor)
        }
    }
}

struct SpiffeIdVisitor;

impl<'de> de::Visitor<'de> for SpiffeIdVisitor {
    type Value = SpiffeId;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid SPIFFE URI string or SpiffeId struct")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        SpiffeId::parse(value).map_err(de::Error::custom)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        let trust_domain = seq
            .next_element::<String>()?
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let path = seq
            .next_element::<String>()?
            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
        if seq.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_length(3, &self));
        }
        SpiffeId::from_parts(trust_domain, path).map_err(de::Error::custom)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            TrustDomain,
            Path,
        }

        let mut trust_domain: Option<String> = None;
        let mut path: Option<String> = None;

        while let Some(key) = map.next_key::<Field>()? {
            match key {
                Field::TrustDomain => {
                    if trust_domain.is_some() {
                        return Err(de::Error::duplicate_field("trust_domain"));
                    }
                    trust_domain = Some(map.next_value()?);
                }
                Field::Path => {
                    if path.is_some() {
                        return Err(de::Error::duplicate_field("path"));
                    }
                    path = Some(map.next_value()?);
                }
            }
        }

        let trust_domain = trust_domain.ok_or_else(|| de::Error::missing_field("trust_domain"))?;
        let path = path.ok_or_else(|| de::Error::missing_field("path"))?;
        SpiffeId::from_parts(trust_domain, path).map_err(de::Error::custom)
    }
}

fn validate_trust_domain(domain: &str) -> Result<(), SpiffeError> {
    if domain.is_empty()
        || domain.len() > MAX_TRUST_DOMAIN_LEN
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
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
    let segments: Vec<&str> = path[1..].split('/').collect();
    for &segment in &segments {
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
    if matches!(
        segments.as_slice(),
        ["role"] | ["role", _] | ["workload"] | ["system"] | ["node"]
    ) {
        return Err(SpiffeError::InvalidPath(path.to_owned()));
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

        // Reject dot trust domains, leading/trailing/consecutive dots, control/whitespace chars, and empty subjects.
        for bad_domain in [
            "spiffe://.",
            "spiffe://..",
            "spiffe://...",
            "spiffe://.a/ok",
            "spiffe://a./ok",
            "spiffe://a..b/ok",
            "spiffe://.ibitus.internal/ok",
            "spiffe://ibitus.internal./ok",
            "spiffe://a b/ok",
            "spiffe://a\t/ok",
        ] {
            assert!(
                matches!(
                    SpiffeId::parse(bad_domain),
                    Err(SpiffeError::InvalidTrustDomain(_))
                ),
                "expected InvalidTrustDomain for {bad_domain:?}"
            );
        }
        for bad_path in [
            "spiffe://ibitus.internal/role",
            "spiffe://ibitus.internal/role/operator",
            "spiffe://ibitus.internal/workload",
            "spiffe://ibitus.internal/system",
            "spiffe://ibitus.internal/node",
            "spiffe://ibitus.internal/role/operator/alice\n",
            "spiffe://ibitus.internal/workload/a b",
            "spiffe://ibitus.internal/workload/a\0",
        ] {
            assert!(
                matches!(SpiffeId::parse(bad_path), Err(SpiffeError::InvalidPath(_))),
                "expected InvalidPath for {bad_path:?}"
            );
        }
    }

    #[test]
    fn serde_roundtrips_and_rejects_malformed_payloads() {
        let valid = SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap();
        let json = serde_json::to_string(&valid).expect("serializes");
        let from_struct: SpiffeId = serde_json::from_str(&json).expect("deserializes struct");
        assert_eq!(from_struct, valid);

        let from_str: SpiffeId =
            serde_json::from_str(r#""spiffe://ibitus.internal/role/operator/alice""#)
                .expect("deserializes URI string");
        assert_eq!(from_str, valid);

        let from_seq: SpiffeId =
            serde_json::from_str(r#"["ibitus.internal","/role/operator/alice"]"#)
                .expect("deserializes seq");
        assert_eq!(from_seq, valid);

        let bare_from_struct: SpiffeId =
            serde_json::from_str(r#"{"trust_domain":"ibitus.internal","path":""}"#)
                .expect("bare empty path struct deserializes");
        assert_eq!(bare_from_struct.path(), "");

        for bad_payload in [
            r#"{"trust_domain":"ibitus.internal","path":"no-leading-slash"}"#,
            r#"{"trust_domain":"a/b","path":""}"#,
            r#"{"trust_domain":"UPPER","path":"/ok"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/../etc/passwd"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/role"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/role/operator"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/workload"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/system"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/node"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/ok","extra":1}"#,
            r#"{"trust_domain":"ibitus.internal","trust_domain":"ibitus.internal","path":"/ok"}"#,
            r#"{"trust_domain":"ibitus.internal","path":"/ok","path":"/ok"}"#,
            r#"{"trust_domain":"ibitus.internal"}"#,
            r#"{"path":"/ok"}"#,
            r#"["ibitus.internal"]"#,
            r#"["ibitus.internal","/ok","extra"]"#,
            r#""spiffe://ibitus.internal/role/operator\n""#,
            r#""spiffe://ibitus.internal/workload/a b""#,
        ] {
            assert!(
                serde_json::from_str::<SpiffeId>(bad_payload).is_err(),
                "expected deserialization failure for {bad_payload}"
            );
        }

        let type_err = serde_json::from_str::<SpiffeId>("123")
            .expect_err("integer is not a SpiffeId")
            .to_string();
        assert!(
            type_err.contains("SPIFFE"),
            "unexpected expecting error message: {type_err}"
        );

        // Exercise non-human-readable (`deserialize_struct`) branch directly.
        struct NonHumanPairDe<'a>(&'a str, &'a str);
        struct PairSeq<'a>(Option<&'a str>, Option<&'a str>);

        impl<'de> de::SeqAccess<'de> for PairSeq<'_> {
            type Error = serde::de::value::Error;

            fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
            where
                T: de::DeserializeSeed<'de>,
            {
                let next = self.0.take().or_else(|| self.1.take());
                match next {
                    Some(v) => seed
                        .deserialize(de::value::StrDeserializer::<Self::Error>::new(v))
                        .map(Some),
                    None => Ok(None),
                }
            }
        }

        impl<'de> Deserializer<'de> for NonHumanPairDe<'_> {
            type Error = serde::de::value::Error;

            fn is_human_readable(&self) -> bool {
                false
            }

            fn deserialize_any<V>(self, _visitor: V) -> Result<V::Value, Self::Error>
            where
                V: de::Visitor<'de>,
            {
                Err(de::Error::custom("must use deserialize_struct"))
            }

            fn deserialize_struct<V>(
                self,
                _name: &'static str,
                _fields: &'static [&'static str],
                visitor: V,
            ) -> Result<V::Value, Self::Error>
            where
                V: de::Visitor<'de>,
            {
                visitor.visit_seq(PairSeq(Some(self.0), Some(self.1)))
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map enum identifier ignored_any
            }
        }

        let binary_ok =
            SpiffeId::deserialize(NonHumanPairDe("ibitus.internal", "/role/operator/alice"))
                .expect("binary struct deserializes");
        assert_eq!(binary_ok, valid);
        assert!(SpiffeId::deserialize(NonHumanPairDe("ibitus.internal", "no-slash")).is_err());
    }

    #[test]
    fn from_parts_try_from_proto_and_reserved_names() {
        let proto = crate::v0::SpiffeId {
            trust_domain: "ibitus.internal".to_owned(),
            path: "/workload/api".to_owned(),
        };
        let parsed = SpiffeId::try_from(&proto).expect("valid proto SpiffeId");
        assert_eq!(parsed.to_string(), "spiffe://ibitus.internal/workload/api");

        // Exact MAX_SPIFFE_URI_LEN boundary succeeds; +1 fails with TooLong before formatting.
        let td = "a.b".to_owned();
        let max_path_len = MAX_SPIFFE_URI_LEN - SPIFFE_SCHEME.len() - td.len() - 1;
        let exact_path = format!("/{}", "x".repeat(max_path_len));
        assert!(SpiffeId::from_parts(td.clone(), exact_path).is_ok());

        let over_path = format!("/{}", "x".repeat(max_path_len + 1));
        assert_eq!(
            SpiffeId::from_parts(td, over_path),
            Err(SpiffeError::TooLong)
        );

        assert_eq!(
            SpiffeId::from_parts("user@ibitus.internal".to_owned(), "/a".to_owned()),
            Err(SpiffeError::UserinfoNotAllowed)
        );
        for (td, path) in [
            ("ibitus.internal?x=1", "/a"),
            ("ibitus.internal#frag", "/a"),
            ("ibitus.internal", "/a?x=1"),
            ("ibitus.internal", "/a#frag"),
        ] {
            assert_eq!(
                SpiffeId::from_parts(td.to_owned(), path.to_owned()),
                Err(SpiffeError::QueryOrFragmentNotAllowed),
                "expected QueryOrFragmentNotAllowed for ({td}, {path})"
            );
        }
        assert!(matches!(
            SpiffeId::from_parts("a".repeat(256), "/ok".to_owned()),
            Err(SpiffeError::InvalidTrustDomain(_))
        ));
        assert!(matches!(
            SpiffeId::from_parts("a/b".to_owned(), "/ok".to_owned()),
            Err(SpiffeError::InvalidTrustDomain(_))
        ));
        assert!(matches!(
            SpiffeId::from_parts("a..b".to_owned(), "/ok".to_owned()),
            Err(SpiffeError::InvalidTrustDomain(_))
        ));
        assert!(matches!(
            SpiffeId::from_parts("ibitus.internal".to_owned(), "no-slash".to_owned()),
            Err(SpiffeError::InvalidPath(_))
        ));
        assert!(SpiffeId::from_parts("ibitus.internal".to_owned(), String::new()).is_ok());

        for name in [
            "ipisd", "arond", "oquenad", "ocad", "pisand", "maiand", "pisasud", "ntpd-rs",
        ] {
            assert!(SYSTEM_COTIS_NAMES.contains(&name), "missing {name}");
            assert!(RESERVED_COTIS_NAMES.contains(&name), "missing {name}");
        }
        for name in [
            "root",
            "host",
            "system",
            "init.scope",
            "workloads",
            "ntpd-rs",
        ] {
            assert!(RESERVED_COTIS_NAMES.contains(&name), "missing {name}");
        }
    }
}
