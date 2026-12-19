// SPDX-License-Identifier: Apache-2.0
//! Shared field-bound validation helpers ensuring consistent enforcement across `boasaba`, `ocad`,
//! and `ibitus-os` services without pulling transport or Cedar dependencies.

use thiserror::Error;

use crate::v0::ResourceLimits;

/// Maximum permitted graceful stop timeout (`StopCotisRequest.grace_seconds`).
pub const MAX_GRACE_SECONDS: u32 = 300;
/// Maximum permitted kernel log tail count (`StreamKernelLogsRequest.tail_lines`).
pub const MAX_KMSG_TAIL_LINES: u32 = 4096;
/// Maximum valid IEEE 802.1Q VLAN identifier (`0` means untagged).
pub const MAX_VLAN_ID: u32 = 4094;
/// Minimum permitted nonzero network interface MTU (RFC 791 IPv4 minimum).
pub const MIN_MTU: u32 = 576;
/// Maximum permitted network interface MTU (jumbo frames).
pub const MAX_MTU: u32 = 9216;
/// Maximum permitted ephemeral Debug Cotis TTL in seconds.
pub const MAX_DEBUG_TTL_SECONDS: u32 = 900;
/// Minimum nonzero cgroup v2 `cpu.max` quota in microseconds.
pub const MIN_CPU_QUOTA_MICROS: u64 = 1_000;
/// Minimum nonzero cgroup v2 `cpu.max` period in microseconds.
pub const MIN_CPU_PERIOD_MICROS: u64 = 1_000;
/// Maximum nonzero cgroup v2 `cpu.max` period in microseconds.
pub const MAX_CPU_PERIOD_MICROS: u64 = 1_000_000;
/// Minimum nonzero cgroup v2 `io.weight`.
pub const MIN_IO_WEIGHT: u64 = 1;
/// Maximum nonzero cgroup v2 `io.weight`.
pub const MAX_IO_WEIGHT: u64 = 10_000;
/// Minimum length in bytes of a remote attestation nonce.
pub const MIN_ATTESTATION_NONCE_BYTES: usize = 8;
/// Maximum length in bytes of a remote attestation nonce.
pub const MAX_ATTESTATION_NONCE_BYTES: usize = 64;
/// Bitmask covering the 24 standard TPM 2.0 PCR indices (`0..=23`).
pub const MAX_TPM_PCR_MASK: u32 = 0x00FF_FFFF;

/// Error returned when a protobuf contract field violates shared safety or protocol bounds.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// A numeric field fell outside its permitted range.
    #[error("field '{field}' value {value} is outside allowed range {range}")]
    OutOfRange {
        /// Name of the rejected field.
        field: &'static str,
        /// Rejected numeric value formatted for diagnostics.
        value: String,
        /// Inclusive allowed range description.
        range: &'static str,
    },
    /// Resource limits failed positivity or paired cgroup v2 constraints.
    #[error("invalid resource limits: {0}")]
    InvalidResourceLimits(&'static str),
    /// A byte slice field had an invalid length.
    #[error("field '{field}' length {len} is outside allowed range {range}")]
    InvalidLength {
        /// Name of the rejected field.
        field: &'static str,
        /// Observed length in bytes.
        len: usize,
        /// Inclusive allowed range description.
        range: &'static str,
    },
    /// A SHA-256 hex digest string was malformed.
    #[error("invalid lowercase 64-character SHA-256 hex digest")]
    InvalidSha256Hex,
}

/// Validates `grace_seconds` is within `0..=MAX_GRACE_SECONDS`.
pub fn validate_grace_seconds(secs: u32) -> Result<u32, ValidationError> {
    if secs > MAX_GRACE_SECONDS {
        return Err(ValidationError::OutOfRange {
            field: "grace_seconds",
            value: secs.to_string(),
            range: "0..=300",
        });
    }
    Ok(secs)
}

/// Validates `tail_lines` is within `0..=MAX_KMSG_TAIL_LINES`.
pub fn validate_tail_lines(lines: u32) -> Result<u32, ValidationError> {
    if lines > MAX_KMSG_TAIL_LINES {
        return Err(ValidationError::OutOfRange {
            field: "tail_lines",
            value: lines.to_string(),
            range: "0..=4096",
        });
    }
    Ok(lines)
}

/// Validates `vlan_id` is `0` (untagged) or an IEEE 802.1Q VLAN ID in `1..=MAX_VLAN_ID`.
pub fn validate_vlan_id(vlan_id: u32) -> Result<u32, ValidationError> {
    if vlan_id > MAX_VLAN_ID {
        return Err(ValidationError::OutOfRange {
            field: "vlan_id",
            value: vlan_id.to_string(),
            range: "0..=4094",
        });
    }
    Ok(vlan_id)
}

/// Validates `mtu` is `0` (default/unchanged) or within `MIN_MTU..=MAX_MTU`.
pub fn validate_mtu(mtu: u32) -> Result<u32, ValidationError> {
    if mtu != 0 && !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(ValidationError::OutOfRange {
            field: "mtu",
            value: mtu.to_string(),
            range: "0 or 576..=9216",
        });
    }
    Ok(mtu)
}

/// Validates `ttl_seconds` for ephemeral Debug Cotes is within `1..=MAX_DEBUG_TTL_SECONDS`.
pub fn validate_debug_ttl_seconds(ttl: u32) -> Result<u32, ValidationError> {
    if !(1..=MAX_DEBUG_TTL_SECONDS).contains(&ttl) {
        return Err(ValidationError::OutOfRange {
            field: "ttl_seconds",
            value: ttl.to_string(),
            range: "1..=900",
        });
    }
    Ok(ttl)
}

/// Validates cgroup v2 `ResourceLimits` positivity, paired CPU quota/period, and `io.weight` bounds.
pub fn validate_resource_limits(limits: &ResourceLimits) -> Result<(), ValidationError> {
    if limits.memory_max_bytes == 0 || limits.pids_max == 0 {
        return Err(ValidationError::InvalidResourceLimits(
            "memory_max_bytes and pids_max must be positive",
        ));
    }
    if (limits.cpu_quota_micros > 0 || limits.cpu_period_micros > 0)
        && (limits.cpu_quota_micros < MIN_CPU_QUOTA_MICROS
            || !(MIN_CPU_PERIOD_MICROS..=MAX_CPU_PERIOD_MICROS).contains(&limits.cpu_period_micros))
    {
        return Err(ValidationError::InvalidResourceLimits(
            "cpu_quota_micros must be >= 1000 and cpu_period_micros in 1000..=1000000 when set",
        ));
    }
    if limits.io_weight > 0 && !(MIN_IO_WEIGHT..=MAX_IO_WEIGHT).contains(&limits.io_weight) {
        return Err(ValidationError::InvalidResourceLimits(
            "io_weight must be in 1..=10000 when set",
        ));
    }
    Ok(())
}

/// Validates a TPM 2.0 attestation nonce length is within `MIN_ATTESTATION_NONCE_BYTES..=MAX_ATTESTATION_NONCE_BYTES`.
pub fn validate_attestation_nonce(nonce: &[u8]) -> Result<(), ValidationError> {
    if !(MIN_ATTESTATION_NONCE_BYTES..=MAX_ATTESTATION_NONCE_BYTES).contains(&nonce.len()) {
        return Err(ValidationError::InvalidLength {
            field: "nonce",
            len: nonce.len(),
            range: "8..=64",
        });
    }
    Ok(())
}

/// Validates a TPM 2.0 PCR selection mask selects at least one PCR strictly within indices `0..=23`.
pub fn validate_pcr_mask(mask: u32) -> Result<u32, ValidationError> {
    if mask == 0 || (mask & !MAX_TPM_PCR_MASK) != 0 {
        return Err(ValidationError::OutOfRange {
            field: "pcr_mask",
            value: format!("0x{mask:x}"),
            range: "non-zero subset of 0x00ffffff (PCRs 0..=23)",
        });
    }
    Ok(mask)
}

/// Validates a SHA-256 digest string is exactly 64 lowercase hexadecimal ASCII characters.
pub fn validate_sha256_hex(digest: &str) -> Result<(), ValidationError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ValidationError::InvalidSha256Hex);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_numeric_bounds_at_exact_edges() {
        assert_eq!(validate_grace_seconds(0), Ok(0));
        assert_eq!(validate_grace_seconds(300), Ok(300));
        assert!(matches!(
            validate_grace_seconds(301),
            Err(ValidationError::OutOfRange {
                field: "grace_seconds",
                ..
            })
        ));

        assert_eq!(validate_tail_lines(0), Ok(0));
        assert_eq!(validate_tail_lines(4096), Ok(4096));
        assert!(matches!(
            validate_tail_lines(4097),
            Err(ValidationError::OutOfRange {
                field: "tail_lines",
                ..
            })
        ));

        assert_eq!(validate_vlan_id(0), Ok(0));
        assert_eq!(validate_vlan_id(1), Ok(1));
        assert_eq!(validate_vlan_id(4094), Ok(4094));
        assert!(matches!(
            validate_vlan_id(4095),
            Err(ValidationError::OutOfRange {
                field: "vlan_id",
                ..
            })
        ));

        assert_eq!(validate_mtu(0), Ok(0));
        assert_eq!(validate_mtu(576), Ok(576));
        assert_eq!(validate_mtu(9216), Ok(9216));
        assert!(validate_mtu(575).is_err());
        assert!(validate_mtu(9217).is_err());

        assert!(validate_debug_ttl_seconds(0).is_err());
        assert_eq!(validate_debug_ttl_seconds(1), Ok(1));
        assert_eq!(validate_debug_ttl_seconds(900), Ok(900));
        assert!(validate_debug_ttl_seconds(901).is_err());
    }

    #[test]
    fn validates_resource_limits_edges() {
        let valid_minimal = ResourceLimits {
            memory_max_bytes: 1,
            cpu_quota_micros: 0,
            cpu_period_micros: 0,
            pids_max: 1,
            io_weight: 0,
        };
        assert_eq!(validate_resource_limits(&valid_minimal), Ok(()));

        let valid_full_min = ResourceLimits {
            memory_max_bytes: 1,
            cpu_quota_micros: 1_000,
            cpu_period_micros: 1_000,
            pids_max: 1,
            io_weight: 1,
        };
        assert_eq!(validate_resource_limits(&valid_full_min), Ok(()));

        let valid_full_max = ResourceLimits {
            memory_max_bytes: 1024,
            cpu_quota_micros: 1_000_000,
            cpu_period_micros: 1_000_000,
            pids_max: 64,
            io_weight: 10_000,
        };
        assert_eq!(validate_resource_limits(&valid_full_max), Ok(()));

        for bad in [
            ResourceLimits {
                memory_max_bytes: 0,
                ..valid_minimal
            },
            ResourceLimits {
                pids_max: 0,
                ..valid_minimal
            },
            ResourceLimits {
                cpu_quota_micros: 1_000,
                cpu_period_micros: 0,
                ..valid_minimal
            },
            ResourceLimits {
                cpu_quota_micros: 0,
                cpu_period_micros: 100_000,
                ..valid_minimal
            },
            ResourceLimits {
                cpu_quota_micros: 999,
                cpu_period_micros: 100_000,
                ..valid_minimal
            },
            ResourceLimits {
                cpu_quota_micros: 1_000,
                cpu_period_micros: 999,
                ..valid_minimal
            },
            ResourceLimits {
                cpu_quota_micros: 1_000,
                cpu_period_micros: 1_000_001,
                ..valid_minimal
            },
            ResourceLimits {
                io_weight: 10_001,
                ..valid_minimal
            },
        ] {
            assert!(matches!(
                validate_resource_limits(&bad),
                Err(ValidationError::InvalidResourceLimits(_))
            ));
        }
    }

    fn sample_bytes(len: usize) -> Vec<u8> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        use std::time::{SystemTime, UNIX_EPOCH};

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        (0..len)
            .map(|idx| {
                let mut hasher = DefaultHasher::new();
                seed.hash(&mut hasher);
                idx.hash(&mut hasher);
                hasher.finish().to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn validates_nonce_pcr_mask_and_sha256_hex() {
        assert!(validate_attestation_nonce(&sample_bytes(7)).is_err());
        assert_eq!(validate_attestation_nonce(&sample_bytes(8)), Ok(()));
        assert_eq!(validate_attestation_nonce(&sample_bytes(64)), Ok(()));
        assert!(validate_attestation_nonce(&sample_bytes(65)).is_err());

        assert!(validate_pcr_mask(0).is_err());
        assert_eq!(validate_pcr_mask(1 << 7), Ok(1 << 7));
        assert_eq!(validate_pcr_mask(1 << 23), Ok(1 << 23));
        assert_eq!(validate_pcr_mask(MAX_TPM_PCR_MASK), Ok(MAX_TPM_PCR_MASK));
        assert!(validate_pcr_mask(1 << 24).is_err());
        assert!(validate_pcr_mask(MAX_TPM_PCR_MASK | (1 << 24)).is_err());

        let valid = "0123456789abcdef".repeat(4);
        assert_eq!(validate_sha256_hex(&valid), Ok(()));
        assert_eq!(
            validate_sha256_hex(&"0".repeat(63)),
            Err(ValidationError::InvalidSha256Hex)
        );
        assert_eq!(
            validate_sha256_hex(&"0".repeat(65)),
            Err(ValidationError::InvalidSha256Hex)
        );
        assert_eq!(
            validate_sha256_hex(&"A".repeat(64)),
            Err(ValidationError::InvalidSha256Hex)
        );
        assert_eq!(
            validate_sha256_hex(&"g".repeat(64)),
            Err(ValidationError::InvalidSha256Hex)
        );
    }
}
