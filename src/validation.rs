// SPDX-License-Identifier: Apache-2.0
//! Shared field-bound validation helpers ensuring consistent enforcement across `boasaba`, `ocad`,
//! and `ibitus-os` services without pulling transport or Cedar dependencies.

use std::collections::HashSet;
use std::path::Path;

use thiserror::Error;

use crate::v0::{MountPropagation, PrivateMount, ResourceLimits};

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
/// Maximum permitted number of command arguments (including executable path).
pub const MAX_COMMAND_ARGS: usize = 256;
/// Maximum permitted byte length of any single command argument.
pub const MAX_ARG_BYTES: usize = 8192;
/// Maximum permitted number of environment variable entries.
pub const MAX_ENV_ENTRIES: usize = 128;
/// Maximum permitted byte length of any environment variable key.
pub const MAX_ENV_KEY_BYTES: usize = 256;
/// Maximum permitted byte length of any environment variable value.
pub const MAX_ENV_VALUE_BYTES: usize = 8192;
/// Maximum permitted number of private mounts per workload Cotis.
pub const MAX_MOUNTS: usize = 64;
/// Maximum permitted byte length of a workload mount source or destination path (`PATH_MAX`).
pub const MAX_MOUNT_PATH_BYTES: usize = 4096;
/// Minimum permitted cgroup v2 `memory.max` limit (`4 MiB`).
pub const MIN_MEMORY_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum permitted cgroup v2 `memory.max` limit (`1 TiB`).
pub const MAX_MEMORY_MAX_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
/// Maximum permitted cgroup v2 `pids.max` limit.
pub const MAX_PIDS_MAX: u32 = 65_536;

/// Executable basenames unconditionally prohibited inside Cotis commands regardless of path prefix.
pub const FORBIDDEN_BASENAMES: &[&str] = &[
    "sh", "bash", "rbash", "ash", "dash", "zsh", "ksh", "mksh", "pdksh", "csh", "tcsh", "fish",
    "nu", "nushell", "pwsh", "oil", "osh", "yash", "elvish", "busybox", "toybox", "env", "ssh",
    "sshd", "sudo", "su", "doas", "pkexec", "chroot", "unshare", "nsenter", "setpriv", "mount",
    "umount", "kmod", "insmod", "modprobe", "kexec", "ld.so", "ld-linux", "ld-musl", "timeout",
    "nice", "nohup", "xargs", "stdbuf", "strace", "ltrace", "gdb", "lldb", "script", "find", "awk",
    "gawk", "mawk", "nawk", "sed", "expect", "socat", "nc", "ncat", "netcat", "python", "python2",
    "python3", "perl", "ruby", "irb", "node", "nodejs", "deno", "bun", "php", "lua", "luajit",
    "tclsh", "wish",
];

/// Dynamic-loader executable basename prefixes prohibited inside Cotis commands.
pub const FORBIDDEN_LOADER_PREFIXES: &[&str] = &["ld-linux", "ld-musl", "ld.so", "ld64.so"];

/// Versioned executable stems prohibited when suffixed by `.`, `-`, `_`, or ASCII digits.
pub const FORBIDDEN_VERSIONED_STEMS: &[&str] = &[
    "sh", "bash", "rbash", "ash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "busybox",
    "toybox", "python", "perl", "ruby", "node", "php", "lua", "tclsh", "awk", "gawk", "sed", "gdb",
];

/// Uppercase environment-variable key prefixes prohibited inside workload Cotes.
pub const FORBIDDEN_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "PERL5",
    "RUBY",
    "NODE_",
    "JAVA_",
    "_JAVA_",
    "GCONV_",
    "GLIBC_",
    "BASH_FUNC_",
];

/// Uppercase environment-variable keys prohibited inside workload Cotes.
pub const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERLOPT",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "BASH_ENV",
    "ENV",
    "IFS",
    "CDPATH",
    "GLOBIGNORE",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "HOSTALIASES",
    "LOCPATH",
    "NLSPATH",
    "TMPDIR",
    "MALLOC_CHECK_",
    "GETCONF_DIR",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "LOCALDOMAIN",
    "TZDIR",
    "ZDOTDIR",
    "FPATH",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "DOTNET_STARTUP_HOOKS",
    "CORECLR_PROFILER_PATH",
    "LUA_INIT",
    "LUA_CPATH",
    "PHPRC",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Host source directory prefixes permitted for external workload private mounts.
pub const ALLOWED_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/var/lib/ibitus/volumes/",
    "/var/lib/ibitus/images/",
    "/var/lib/ibitus/shared/",
];

/// Host source directory prefixes that must always be mounted read-only.
pub const READ_ONLY_MOUNT_SOURCE_PREFIXES: &[&str] =
    &["/var/lib/ibitus/images/", "/var/lib/ibitus/shared/"];

/// Host source directory prefixes eligible for `RSLAVE`/`RSHARED` CSI mount propagation.
pub const ALLOWED_CSI_PROPAGATION_PREFIXES: &[&str] = &["/var/lib/ibitus/volumes/csi/"];

/// Sensitive host source path prefixes unconditionally prohibited for workload mounts.
pub const PROHIBITED_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/run/ibitus",
    "/etc",
    "/boot",
    "/root",
    "/usr/lib/ibitus/certs",
    "/var/lib/ibitus/aron",
    "/var/lib/ibitus/tecus",
    "/var/lib/ibitus/pisasu",
    "/var/lib/ibitus/pisan",
];

/// Sensitive container destination path prefixes managed internally by the Cotis runtime.
pub const PROHIBITED_MOUNT_DEST_PREFIXES: &[&str] =
    &["/proc", "/sys", "/dev", "/.old_root", "/run"];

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
    /// A workload command or argument violated safety or length bounds.
    #[error("invalid workload command: {0}")]
    InvalidCommand(String),
    /// A workload environment variable violated syntax, length, or security rules.
    #[error("invalid or prohibited environment variable: {0}")]
    InvalidEnv(String),
    /// A workload private mount violated path, prefix, read-only, DAX, or uniqueness rules.
    #[error("invalid or prohibited workload mount: {0}")]
    InvalidMount(String),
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

/// Validates cgroup v2 `ResourceLimits` bounds (`4 MiB..=1 TiB`, `pids_max` `1..=65_536`),
/// paired CPU quota/period, and `io.weight` bounds.
pub fn validate_resource_limits(limits: &ResourceLimits) -> Result<(), ValidationError> {
    if !(MIN_MEMORY_MAX_BYTES..=MAX_MEMORY_MAX_BYTES).contains(&limits.memory_max_bytes) {
        return Err(ValidationError::InvalidResourceLimits(
            "memory_max_bytes must be in 4 MiB..=1 TiB",
        ));
    }
    if !(1..=MAX_PIDS_MAX).contains(&limits.pids_max) {
        return Err(ValidationError::InvalidResourceLimits(
            "pids_max must be in 1..=65536",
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

/// Validates a TCP/UDP target port is within `1..=65535`.
pub fn validate_port(port: u32) -> Result<u16, ValidationError> {
    if port == 0 || port > u32::from(u16::MAX) {
        return Err(ValidationError::OutOfRange {
            field: "target_port",
            value: port.to_string(),
            range: "1..=65535",
        });
    }
    u16::try_from(port).map_err(|_| ValidationError::OutOfRange {
        field: "target_port",
        value: port.to_string(),
        range: "1..=65535",
    })
}

/// Validates OCI image GC disk-pressure percentage thresholds (`0..=100`, `low <= high`, and
/// `high` must be set whenever `low` is non-zero).
pub fn validate_prune_thresholds(
    high_percent: u32,
    low_percent: u32,
) -> Result<(), ValidationError> {
    if high_percent > 100 {
        return Err(ValidationError::OutOfRange {
            field: "high_threshold_percent",
            value: high_percent.to_string(),
            range: "0..=100",
        });
    }
    if low_percent > 100 {
        return Err(ValidationError::OutOfRange {
            field: "low_threshold_percent",
            value: low_percent.to_string(),
            range: "0..=100",
        });
    }
    if low_percent > 0 && high_percent == 0 {
        return Err(ValidationError::OutOfRange {
            field: "high_threshold_percent",
            value: high_percent.to_string(),
            range: "1..=100 when low_threshold_percent > 0",
        });
    }
    if low_percent > high_percent {
        return Err(ValidationError::OutOfRange {
            field: "low_threshold_percent",
            value: low_percent.to_string(),
            range: "0..=high_threshold_percent",
        });
    }
    Ok(())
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

/// Returns `true` when `raw` is a canonical, non-root absolute path with no control chars or `\`/`..`/`.`.
#[must_use]
pub fn is_canonical_nonroot_abs_path(raw: &str) -> bool {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return false;
    }
    !raw.split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Returns `true` when `basename` matches a prohibited shell, loader, interpreter, or privilege binary.
#[must_use]
pub fn is_forbidden_executable_basename(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    if FORBIDDEN_BASENAMES.contains(&lower.as_str()) {
        return true;
    }
    if FORBIDDEN_LOADER_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    FORBIDDEN_VERSIONED_STEMS.iter().any(|stem| {
        lower
            .strip_prefix(stem)
            .and_then(|rest| rest.bytes().next())
            .is_some_and(|b| matches!(b, b'.' | b'-' | b'_') || b.is_ascii_digit())
    })
}

/// Returns `true` when `key` is a valid POSIX environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn is_valid_posix_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Returns `true` when `key` matches a prohibited dynamic-loader or runtime-injection env var.
#[must_use]
pub fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    FORBIDDEN_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || FORBIDDEN_ENV_KEYS.contains(&upper.as_str())
}

/// Validates a workload command vector against argument bounds, absolute path hygiene, and forbidden binaries.
pub fn validate_workload_command(command: &[String]) -> Result<(), ValidationError> {
    if command.len() > MAX_COMMAND_ARGS {
        return Err(ValidationError::InvalidCommand(
            "<too many args>".to_owned(),
        ));
    }
    let Some(bin) = command.first() else {
        return Err(ValidationError::InvalidCommand("<empty>".to_owned()));
    };
    if !is_canonical_nonroot_abs_path(bin) {
        return Err(ValidationError::InvalidCommand(bin.clone()));
    }
    let Some(basename) = Path::new(bin).file_name().and_then(|s| s.to_str()) else {
        return Err(ValidationError::InvalidCommand(bin.clone()));
    };
    if is_forbidden_executable_basename(basename) {
        return Err(ValidationError::InvalidCommand(bin.clone()));
    }
    for arg in command {
        if arg.len() > MAX_ARG_BYTES || arg.bytes().any(|b| b == 0) {
            return Err(ValidationError::InvalidCommand(bin.clone()));
        }
    }
    Ok(())
}

/// Validates workload environment entries against count, size, POSIX syntax, control chars, and denylist rules.
pub fn validate_workload_env<'a, I>(entries: I) -> Result<(), ValidationError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut count = 0usize;
    for (k, v) in entries {
        count = count.saturating_add(1);
        if count > MAX_ENV_ENTRIES {
            return Err(ValidationError::InvalidEnv(
                "<too many env entries>".to_owned(),
            ));
        }
        if k.len() > MAX_ENV_KEY_BYTES
            || v.len() > MAX_ENV_VALUE_BYTES
            || !is_valid_posix_env_key(k)
            || v.chars().any(char::is_control)
            || is_forbidden_env_key(k)
        {
            return Err(ValidationError::InvalidEnv(k.to_owned()));
        }
    }
    Ok(())
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

/// Validates private workload mounts for count, path hygiene, prefix policy, read-only, DAX, and destination uniqueness.
pub fn validate_private_mounts(
    mounts: &[PrivateMount],
    is_microvm: bool,
) -> Result<(), ValidationError> {
    if mounts.len() > MAX_MOUNTS {
        return Err(ValidationError::InvalidMount(
            "<too many mounts>".to_owned(),
        ));
    }
    let mut seen_destinations = HashSet::with_capacity(mounts.len());
    for mount in mounts {
        let err =
            || ValidationError::InvalidMount(format!("{}:{}", mount.source, mount.destination));
        if mount.source.len() > MAX_MOUNT_PATH_BYTES
            || mount.destination.len() > MAX_MOUNT_PATH_BYTES
            || !is_canonical_nonroot_abs_path(&mount.source)
            || !is_canonical_nonroot_abs_path(&mount.destination)
            || mount.source.contains(':')
            || mount.source.contains(',')
            || mount.destination.contains(':')
            || mount.destination.contains(',')
        {
            return Err(err());
        }
        if PROHIBITED_MOUNT_SOURCE_PREFIXES
            .iter()
            .any(|prefix| path_matches_prefix(&mount.source, prefix))
            || !ALLOWED_MOUNT_SOURCE_PREFIXES
                .iter()
                .any(|prefix| mount.source.starts_with(prefix))
        {
            return Err(err());
        }
        if READ_ONLY_MOUNT_SOURCE_PREFIXES
            .iter()
            .any(|prefix| mount.source.starts_with(prefix))
            && !mount.read_only
        {
            return Err(err());
        }
        if PROHIBITED_MOUNT_DEST_PREFIXES
            .iter()
            .any(|prefix| path_matches_prefix(&mount.destination, prefix))
        {
            return Err(err());
        }
        if mount.virtio_fs_dax && (!mount.read_only || !is_microvm) {
            return Err(err());
        }
        let propagation = MountPropagation::try_from(mount.propagation).map_err(|_| err())?;
        if matches!(
            propagation,
            MountPropagation::Rslave | MountPropagation::Rshared
        ) {
            let csi_allowed = ALLOWED_CSI_PROPAGATION_PREFIXES
                .iter()
                .any(|prefix| mount.source.starts_with(prefix));
            if !csi_allowed || is_microvm || mount.virtio_fs_dax {
                return Err(err());
            }
        }
        if !seen_destinations.insert(mount.destination.as_str()) {
            return Err(ValidationError::InvalidMount(format!(
                "duplicate destination '{}'",
                mount.destination
            )));
        }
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
        assert_eq!(MIN_MEMORY_MAX_BYTES, 4_194_304);
        assert_eq!(MAX_MEMORY_MAX_BYTES, 1_099_511_627_776);
        let valid_minimal = ResourceLimits {
            memory_max_bytes: MIN_MEMORY_MAX_BYTES,
            cpu_quota_micros: 0,
            cpu_period_micros: 0,
            pids_max: 1,
            io_weight: 0,
        };
        assert_eq!(validate_resource_limits(&valid_minimal), Ok(()));

        let valid_full_min = ResourceLimits {
            memory_max_bytes: MIN_MEMORY_MAX_BYTES,
            cpu_quota_micros: 1_000,
            cpu_period_micros: 1_000,
            pids_max: 1,
            io_weight: 1,
        };
        assert_eq!(validate_resource_limits(&valid_full_min), Ok(()));

        let valid_full_max = ResourceLimits {
            memory_max_bytes: MAX_MEMORY_MAX_BYTES,
            cpu_quota_micros: 1_000_000,
            cpu_period_micros: 1_000_000,
            pids_max: MAX_PIDS_MAX,
            io_weight: 10_000,
        };
        assert_eq!(validate_resource_limits(&valid_full_max), Ok(()));

        for bad in [
            ResourceLimits {
                memory_max_bytes: 0,
                ..valid_minimal
            },
            ResourceLimits {
                memory_max_bytes: MIN_MEMORY_MAX_BYTES - 1,
                ..valid_minimal
            },
            ResourceLimits {
                memory_max_bytes: MAX_MEMORY_MAX_BYTES + 1,
                ..valid_minimal
            },
            ResourceLimits {
                pids_max: 0,
                ..valid_minimal
            },
            ResourceLimits {
                pids_max: MAX_PIDS_MAX + 1,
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

    #[test]
    fn validates_workload_command_env_and_paths() {
        assert!(is_canonical_nonroot_abs_path("/usr/bin/app"));
        assert!(is_canonical_nonroot_abs_path("/usr/bin/my app"));
        for bad_path in [
            "",
            "/",
            "relative/bin",
            "/usr//bin/app",
            "/usr/./bin",
            "/usr/../bin",
            "/usr/bin\\bad",
            "/usr/bin\napp",
            "/usr/bin\x7fapp",
        ] {
            assert!(!is_canonical_nonroot_abs_path(bad_path), "{bad_path:?}");
        }

        assert_eq!(
            validate_workload_command(&["/usr/local/bin/worker".to_owned(), "--ok".to_owned()]),
            Ok(())
        );
        assert!(validate_workload_command(&[]).is_err());
        assert!(validate_workload_command(&["worker".to_owned()]).is_err());
        for forbidden in [
            "/bin/sh",
            "/usr/bin/bash",
            "/usr/bin/python3.12",
            "/lib64/ld-linux-x86-64.so.2",
            "/usr/bin/ld-musl-x86_64.so.1",
            "/usr/bin/busybox",
            "/usr/bin/gdb-15",
            "/usr/bin/NODE_22",
            "/usr/bin/lua5.4",
        ] {
            assert!(
                matches!(
                    validate_workload_command(&[forbidden.to_owned()]),
                    Err(ValidationError::InvalidCommand(_))
                ),
                "expected forbidden command: {forbidden}"
            );
        }

        let mut max_cmd: Vec<String> = (0..MAX_COMMAND_ARGS)
            .map(|i| {
                if i == 0 {
                    "/usr/bin/app".to_owned()
                } else {
                    "a".to_owned()
                }
            })
            .collect();
        assert_eq!(validate_workload_command(&max_cmd), Ok(()));
        max_cmd.push("overflow".to_owned());
        assert!(validate_workload_command(&max_cmd).is_err());

        let max_arg = "x".repeat(MAX_ARG_BYTES);
        assert_eq!(
            validate_workload_command(&["/usr/bin/app".to_owned(), max_arg]),
            Ok(())
        );
        assert!(
            validate_workload_command(&["/usr/bin/app".to_owned(), "x".repeat(MAX_ARG_BYTES + 1)])
                .is_err()
        );
        assert!(
            validate_workload_command(&["/usr/bin/app".to_owned(), "bad\0arg".to_owned()]).is_err()
        );

        assert!(is_valid_posix_env_key("APP_MODE"));
        assert!(is_valid_posix_env_key("_PRIVATE_1"));
        assert!(!is_valid_posix_env_key(""));
        assert!(!is_valid_posix_env_key("1BAD"));
        assert!(!is_valid_posix_env_key("BAD-KEY"));

        assert_eq!(
            validate_workload_env([("APP_MODE", "prod"), ("LOG_LEVEL", "info")]),
            Ok(())
        );
        for key in FORBIDDEN_ENV_KEYS {
            assert!(is_forbidden_env_key(key), "expected forbidden key: {key}");
            assert!(
                matches!(
                    validate_workload_env([(*key, "val")]),
                    Err(ValidationError::InvalidEnv(_))
                ),
                "expected rejection for key: {key}"
            );
        }
        for prefix_key in [
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONWARNINGS",
            "PERL5_CUSTOM",
            "RUBY_GC",
            "NODE_ENV_CUSTOM",
            "JAVA_HOME_OVERRIDE",
            "_JAVA_FOO",
            "GCONV_PATH",
            "GLIBC_TUNABLES",
            "BASH_FUNC_ls%%",
        ] {
            if !is_valid_posix_env_key(prefix_key) {
                assert!(validate_workload_env([(prefix_key, "x")]).is_err());
            } else {
                assert!(is_forbidden_env_key(prefix_key), "{prefix_key}");
                assert!(validate_workload_env([(prefix_key, "x")]).is_err());
            }
        }
        assert!(validate_workload_env([("OK_KEY", "bad\nval")]).is_err());
        let exact_key = "K".repeat(MAX_ENV_KEY_BYTES);
        let exact_val = "v".repeat(MAX_ENV_VALUE_BYTES);
        assert_eq!(
            validate_workload_env([(exact_key.as_str(), exact_val.as_str())]),
            Ok(())
        );
        let long_key = "K".repeat(MAX_ENV_KEY_BYTES + 1);
        let long_val = "v".repeat(MAX_ENV_VALUE_BYTES + 1);
        assert!(validate_workload_env([(long_key.as_str(), "v")]).is_err());
        assert!(validate_workload_env([("K", long_val.as_str())]).is_err());

        let max_env_owned: Vec<(String, String)> = (0..MAX_ENV_ENTRIES)
            .map(|i| (format!("APP_VAR_{i}"), "ok".to_owned()))
            .collect();
        let max_env_refs: Vec<(&str, &str)> = max_env_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(validate_workload_env(max_env_refs.iter().copied()), Ok(()));
        let mut too_many = max_env_refs;
        too_many.push(("APP_OVERFLOW", "1"));
        assert!(validate_workload_env(too_many).is_err());
    }

    #[test]
    fn validates_private_mounts_and_deduplicates_destinations() {
        let valid_vol = PrivateMount {
            source: "/var/lib/ibitus/volumes/data".to_owned(),
            destination: "/data".to_owned(),
            read_only: false,
            virtio_fs_dax: false,
            propagation: MountPropagation::Private as i32,
        };
        let valid_shared_dax = PrivateMount {
            source: "/var/lib/ibitus/shared/models".to_owned(),
            destination: "/models".to_owned(),
            read_only: true,
            virtio_fs_dax: true,
            propagation: MountPropagation::Unspecified as i32,
        };
        assert_eq!(
            validate_private_mounts(&[valid_vol.clone(), valid_shared_dax.clone()], true),
            Ok(())
        );
        // DAX rejected on non-MicroVM and when writable.
        assert!(validate_private_mounts(std::slice::from_ref(&valid_shared_dax), false).is_err());
        assert!(
            validate_private_mounts(
                &[PrivateMount {
                    read_only: false,
                    ..valid_shared_dax.clone()
                }],
                true
            )
            .is_err()
        );
        // Images/shared require read_only.
        assert!(
            validate_private_mounts(
                &[PrivateMount {
                    source: "/var/lib/ibitus/images/app".to_owned(),
                    destination: "/img".to_owned(),
                    read_only: false,
                    virtio_fs_dax: false,
                    propagation: MountPropagation::Unspecified as i32,
                }],
                true
            )
            .is_err()
        );
        // Prohibited sources, disallowed prefixes, prohibited destinations, separators.
        for (src, dst) in [
            ("/etc/passwd", "/cfg"),
            ("/var/lib/ibitus/aron/key", "/key"),
            ("/opt/custom/data", "/custom"),
            ("/var/lib/ibitus/volumes/a:b", "/ab"),
            ("/var/lib/ibitus/volumes/a", "/proc/self"),
            ("/var/lib/ibitus/volumes/a", "/dev/null"),
            ("/var/lib/ibitus/volumes/../aron", "/escape"),
            ("/var/lib/ibitus/volumes/a", "/a:b"),
            ("/var/lib/ibitus/volumes/a", "/a,b"),
        ] {
            assert!(
                matches!(
                    validate_private_mounts(
                        &[PrivateMount {
                            source: src.to_owned(),
                            destination: dst.to_owned(),
                            read_only: true,
                            virtio_fs_dax: false,
                            propagation: MountPropagation::Unspecified as i32,
                        }],
                        true
                    ),
                    Err(ValidationError::InvalidMount(_))
                ),
                "expected mount rejection for {src}:{dst}"
            );
        }
        // Duplicate destinations rejected.
        assert!(matches!(
            validate_private_mounts(&[valid_vol.clone(), valid_vol], true),
            Err(ValidationError::InvalidMount(msg)) if msg.contains("duplicate destination")
        ));
        // Exact MAX_MOUNTS boundary.
        let max_mounts: Vec<PrivateMount> = (0..MAX_MOUNTS)
            .map(|i| PrivateMount {
                source: format!("/var/lib/ibitus/volumes/v{i}"),
                destination: format!("/mnt/v{i}"),
                read_only: true,
                virtio_fs_dax: false,
                propagation: MountPropagation::Unspecified as i32,
            })
            .collect();
        assert_eq!(validate_private_mounts(&max_mounts, false), Ok(()));
        let mut overflow = max_mounts;
        overflow.push(PrivateMount {
            source: "/var/lib/ibitus/volumes/extra".to_owned(),
            destination: "/mnt/extra".to_owned(),
            read_only: true,
            virtio_fs_dax: false,
            propagation: MountPropagation::Unspecified as i32,
        });
        assert!(validate_private_mounts(&overflow, false).is_err());

        // CSI mount propagation checks (RSLAVE/RSHARED restricted to non-microVM CSI prefixes).
        for prop in [
            MountPropagation::Rslave as i32,
            MountPropagation::Rshared as i32,
        ] {
            let csi_mount = PrivateMount {
                source: "/var/lib/ibitus/volumes/csi/vol-1".to_owned(),
                destination: "/csi".to_owned(),
                read_only: false,
                virtio_fs_dax: false,
                propagation: prop,
            };
            assert_eq!(
                validate_private_mounts(std::slice::from_ref(&csi_mount), false),
                Ok(())
            );
            assert!(validate_private_mounts(std::slice::from_ref(&csi_mount), true).is_err());
            assert!(
                validate_private_mounts(
                    &[PrivateMount {
                        source: "/var/lib/ibitus/volumes/regular".to_owned(),
                        ..csi_mount.clone()
                    }],
                    false
                )
                .is_err()
            );
            assert!(
                validate_private_mounts(
                    &[PrivateMount {
                        read_only: true,
                        virtio_fs_dax: true,
                        ..csi_mount
                    }],
                    false
                )
                .is_err()
            );
        }
        assert!(
            validate_private_mounts(
                &[PrivateMount {
                    source: "/var/lib/ibitus/volumes/data".to_owned(),
                    destination: "/bad-prop".to_owned(),
                    read_only: true,
                    virtio_fs_dax: false,
                    propagation: 99,
                }],
                false
            )
            .is_err()
        );

        // Exact PATH_MAX (4096) mount source & destination boundaries.
        let src_prefix = "/var/lib/ibitus/volumes/";
        let exact_src = format!(
            "{src_prefix}{}",
            "a".repeat(MAX_MOUNT_PATH_BYTES - src_prefix.len())
        );
        let exact_dst = format!("/{}", "b".repeat(MAX_MOUNT_PATH_BYTES - 1));
        assert_eq!(
            validate_private_mounts(
                &[PrivateMount {
                    source: exact_src.clone(),
                    destination: exact_dst.clone(),
                    read_only: true,
                    virtio_fs_dax: false,
                    propagation: MountPropagation::Private as i32,
                }],
                false
            ),
            Ok(())
        );
        assert!(
            validate_private_mounts(
                &[PrivateMount {
                    source: format!("{exact_src}a"),
                    destination: "/ok".to_owned(),
                    read_only: true,
                    virtio_fs_dax: false,
                    propagation: MountPropagation::Unspecified as i32,
                }],
                false
            )
            .is_err()
        );
        assert!(
            validate_private_mounts(
                &[PrivateMount {
                    source: "/var/lib/ibitus/volumes/ok".to_owned(),
                    destination: format!("{exact_dst}b"),
                    read_only: true,
                    virtio_fs_dax: false,
                    propagation: MountPropagation::Unspecified as i32,
                }],
                false
            )
            .is_err()
        );
    }

    #[test]
    fn validates_port_and_prune_thresholds() {
        assert!(validate_port(0).is_err());
        assert_eq!(validate_port(1), Ok(1));
        assert_eq!(validate_port(65_535), Ok(65_535));
        assert!(validate_port(65_536).is_err());

        assert_eq!(validate_prune_thresholds(0, 0), Ok(()));
        assert_eq!(validate_prune_thresholds(85, 0), Ok(()));
        assert_eq!(validate_prune_thresholds(85, 85), Ok(()));
        assert_eq!(validate_prune_thresholds(85, 70), Ok(()));
        assert_eq!(validate_prune_thresholds(100, 100), Ok(()));
        assert!(validate_prune_thresholds(101, 50).is_err());
        assert!(validate_prune_thresholds(85, 101).is_err());
        assert!(matches!(
            validate_prune_thresholds(0, 50),
            Err(ValidationError::OutOfRange {
                field: "high_threshold_percent",
                ..
            })
        ));
        assert!(validate_prune_thresholds(70, 71).is_err());
    }
}
