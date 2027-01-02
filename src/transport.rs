// SPDX-License-Identifier: Apache-2.0
//! Shared PQ-TLS 1.3 mutual-TLS / UDS client connector for `quatiara.v0` services.
//!
//! Enforces strict endpoint parsing, non-empty PEM credential validation with key zeroization,
//! TLS 1.3-only post-quantum `aws-lc-rs` cryptography, mandatory `h2` ALPN negotiation,
//! endpoint-derived SNI, peer `spiffe://<trust_domain>/system/oquenad` SAN pinning, and explicit
//! connect/handshake/RPC timeouts.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::Ipv6Addr;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ResolvesClientCert, verify_server_cert_signed_by_trust_anchor, verify_server_name,
};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use thiserror::Error;
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::spiffe::{SpiffeError, SpiffeId};

/// Maximum accepted PEM credential file size read from disk (`1 MiB`).
pub const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum Linux Unix Domain Socket `sun_path` length excluding the NUL terminator (`107` bytes).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

/// Errors produced while parsing gateway endpoints, validating mTLS credentials, or connecting.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Endpoint URI is malformed or uses an unsupported scheme.
    #[error("invalid gateway endpoint '{0}' (expected unix:///abs/path or https://host:port)")]
    InvalidEndpoint(String),
    /// PEM CA bundle, client certificate, or client private key failed validation.
    #[error("PEM credential error: {0}")]
    Pem(String),
    /// TLS 1.3 configuration, ALPN, SNI, or certificate verification failed.
    #[error("TLS error: {0}")]
    Tls(String),
    /// Peer SPIFFE ID failed validation or did not match the expected identity.
    #[error("SPIFFE identity error: {0}")]
    Spiffe(#[from] SpiffeError),
    /// Underlying `tonic` gRPC transport connection failed.
    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
}

/// Supported `oquenad` gateway transport endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayEndpoint {
    /// Local Unix Domain Socket (`unix:///run/ibitus/oquenad.sock`).
    Unix(PathBuf),
    /// Remote TLS TCP endpoint (`https://host:port` or `https://[ipv6]:port`).
    Https {
        /// Validated hostname or IP address literal (without brackets for IPv6).
        host: String,
        /// Non-zero TCP port.
        port: u16,
    },
}

impl GatewayEndpoint {
    /// Parses and strictly validates a `unix:///abs/path` or `https://host:port` endpoint URI.
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        if raw.chars().any(is_disallowed_endpoint_char) {
            return Err(TransportError::InvalidEndpoint(raw.to_owned()));
        }

        if let Some(path_str) = raw.strip_prefix("unix://") {
            if !path_str.starts_with('/')
                || path_str.ends_with('/')
                || path_str.len() > MAX_UNIX_SOCKET_PATH_BYTES
                || path_str.contains('?')
                || path_str.contains('#')
                || path_str[1..]
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err(TransportError::InvalidEndpoint(raw.to_owned()));
            }
            return Ok(Self::Unix(PathBuf::from(path_str)));
        }

        if let Some(rest) = raw.strip_prefix("https://") {
            let authority = rest.strip_suffix('/').unwrap_or(rest);
            if authority.starts_with('[') {
                let Some((ip_str, port_str)) =
                    authority.strip_prefix('[').and_then(|s| s.split_once("]:"))
                else {
                    return Err(TransportError::InvalidEndpoint(raw.to_owned()));
                };
                if ip_str.parse::<Ipv6Addr>().is_err() {
                    return Err(TransportError::InvalidEndpoint(raw.to_owned()));
                }
                let port = parse_nonzero_port(port_str, raw)?;
                return Ok(Self::Https {
                    host: ip_str.to_owned(),
                    port,
                });
            }

            let Some((host, port_str)) = authority.split_once(':') else {
                return Err(TransportError::InvalidEndpoint(raw.to_owned()));
            };
            if ServerName::try_from(host.to_owned()).is_err() {
                return Err(TransportError::InvalidEndpoint(raw.to_owned()));
            }
            let port = parse_nonzero_port(port_str, raw)?;
            return Ok(Self::Https {
                host: host.to_owned(),
                port,
            });
        }

        Err(TransportError::InvalidEndpoint(raw.to_owned()))
    }

    /// Returns the default TLS SNI value derived from this endpoint.
    #[must_use]
    pub fn default_sni(&self) -> &str {
        match self {
            Self::Unix(_) => "localhost",
            Self::Https { host, .. } => host,
        }
    }

    /// Returns the TCP `host:port` (or `[ipv6]:port`) target for HTTPS endpoints, or `None` for UDS.
    #[must_use]
    pub fn tcp_connect_addr(&self) -> Option<String> {
        match self {
            Self::Unix(_) => None,
            Self::Https { host, port } => Some(format_host_port(host, *port)),
        }
    }

    /// Returns the canonical `https://...` URI used by `tonic::transport::Endpoint`.
    #[must_use]
    pub fn endpoint_uri(&self) -> String {
        match self {
            Self::Unix(_) => "https://localhost".to_owned(),
            Self::Https { host, port } => format!("https://{}", format_host_port(host, *port)),
        }
    }
}

fn is_disallowed_endpoint_char(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

fn parse_nonzero_port(port_str: &str, raw: &str) -> Result<u16, TransportError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(TransportError::InvalidEndpoint(raw.to_owned()));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| TransportError::InvalidEndpoint(raw.to_owned()))?;
    if port == 0 {
        return Err(TransportError::InvalidEndpoint(raw.to_owned()));
    }
    Ok(port)
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Explicit transport deadlines applied to mTLS connections and gRPC calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTimeouts {
    /// Maximum duration allowed for establishing the underlying TCP or UDS stream.
    pub connect: Duration,
    /// Maximum duration allowed for completing the TLS 1.3 mutual handshake.
    pub tls_handshake: Duration,
    /// Default per-RPC timeout enforced by the `tonic` channel.
    pub rpc: Duration,
}

impl TransportTimeouts {
    /// Rejects zero-duration transport timeouts so callers never disable deadlines accidentally.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.connect.is_zero() || self.tls_handshake.is_zero() || self.rpc.is_zero() {
            return Err(TransportError::Tls(
                "transport timeouts must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Default for TransportTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            tls_handshake: Duration::from_secs(5),
            rpc: Duration::from_secs(30),
        }
    }
}

/// Owned PEM-encoded mTLS client credentials whose private key buffer is zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MtlsClientMaterials {
    ca_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

impl fmt::Debug for MtlsClientMaterials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsClientMaterials")
            .field("ca_pem_len", &self.ca_pem.len())
            .field("client_cert_pem_len", &self.client_cert_pem.len())
            .field("client_key_pem", &"[REDACTED]")
            .finish()
    }
}

fn read_bounded_pem_file(
    path: &Path,
    label: &str,
    enforce_private_mode: bool,
) -> Result<Vec<u8>, TransportError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path).map_err(|e| {
        TransportError::Pem(format!("failed to read {label} '{}': {e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        TransportError::Pem(format!("failed to stat {label} '{}': {e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(TransportError::Pem(format!(
            "{label} '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    if enforce_private_mode && (meta.mode() & 0o077) != 0 {
        return Err(TransportError::Pem(format!(
            "{label} '{}' must not be group- or world-accessible (mode {:04o})",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    #[cfg(not(unix))]
    let _ = enforce_private_mode;
    if meta.len() > MAX_PEM_FILE_BYTES {
        return Err(TransportError::Pem(format!(
            "{label} '{}' exceeds {MAX_PEM_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    let limit = MAX_PEM_FILE_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        TransportError::Pem(format!("failed to read {label} '{}': {e}", path.display()))
    })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PEM_FILE_BYTES {
        return Err(TransportError::Pem(format!(
            "{label} '{}' exceeds {MAX_PEM_FILE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(std::mem::take(&mut *buf))
}

impl MtlsClientMaterials {
    /// Constructs owned mTLS client materials from raw PEM byte buffers.
    #[must_use]
    pub fn new(ca_pem: Vec<u8>, client_cert_pem: Vec<u8>, client_key_pem: Vec<u8>) -> Self {
        Self {
            ca_pem,
            client_cert_pem,
            client_key_pem,
        }
    }

    /// Reads PEM-encoded CA bundle, client certificate chain, and private key from disk
    /// enforcing `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `0600` (no group/world bits) on
    /// `client_key_path`, [`MAX_PEM_FILE_BYTES`], and regular-file checks.
    pub fn from_pem_files(
        ca_path: &Path,
        client_cert_path: &Path,
        client_key_path: &Path,
    ) -> Result<Self, TransportError> {
        let ca_pem = read_bounded_pem_file(ca_path, "CA", false)?;
        let client_cert_pem = read_bounded_pem_file(client_cert_path, "client cert", false)?;
        let client_key_pem = read_bounded_pem_file(client_key_path, "client key", true)?;
        Ok(Self::new(ca_pem, client_cert_pem, client_key_pem))
    }
}

/// Builds the canonical expected server SPIFFE ID (`spiffe://<trust_domain>/system/oquenad`).
pub fn expected_oquenad_spiffe(trust_domain: &str) -> Result<SpiffeId, TransportError> {
    if trust_domain.contains('/') {
        return Err(SpiffeError::InvalidTrustDomain(trust_domain.to_owned()).into());
    }
    Ok(SpiffeId::parse(&format!(
        "spiffe://{trust_domain}/system/oquenad"
    ))?)
}

/// Extracts and validates the single `spiffe://` URI SAN from a DER-encoded X.509 certificate,
/// rejecting trailing DER bytes, extra URI SANs of any scheme (SPIFFE X.509-SVID §4.1), and
/// non-lowercase `spiffe://` scheme variants.
pub fn extract_single_spiffe_san(cert_der: &[u8]) -> Result<SpiffeId, TransportError> {
    let (rem, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| TransportError::Tls(format!("invalid X.509 certificate: {e}")))?;
    if !rem.is_empty() {
        return Err(TransportError::Tls(
            "trailing bytes after X.509 DER certificate".to_owned(),
        ));
    }

    let san = cert
        .subject_alternative_name()
        .map_err(|e| TransportError::Tls(format!("invalid X.509 SAN extension: {e}")))?
        .ok_or_else(|| {
            TransportError::Tls("server certificate missing SubjectAlternativeName".to_owned())
        })?;

    let mut uri_sans = san.value.general_names.iter().filter_map(|gn| match gn {
        GeneralName::URI(uri) => Some(*uri),
        _ => None,
    });

    let first = uri_sans.next().ok_or_else(|| {
        TransportError::Tls("server certificate contains no spiffe:// URI SAN".to_owned())
    })?;

    if uri_sans.next().is_some() {
        return Err(TransportError::Tls(
            "server certificate must contain exactly one URI SAN (SPIFFE X.509-SVID §4.1)"
                .to_owned(),
        ));
    }

    if !first.starts_with("spiffe://") {
        return Err(TransportError::Tls(
            "server certificate URI SAN must use lowercase 'spiffe://' scheme".to_owned(),
        ));
    }

    Ok(SpiffeId::parse(first)?)
}

/// Server certificate verification mode enforced by the client TLS verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerVerificationMode {
    /// Verify both WebPKI DNS/IP SAN (`server_name`) and exact single SPIFFE URI SAN.
    WebPkiAndSpiffe,
    /// Verify CA chain, validity, and exact single SPIFFE URI SAN without requiring DNS/IP SANs
    /// (pure SPIRE X.509-SVID).
    SpiffeOnly,
}

/// Options controlling post-quantum key exchange and server certificate verification policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTlsOptions {
    /// Restrict TLS 1.3 key exchange strictly to hybrid Post-Quantum ML-KEM groups
    /// (`X25519MLKEM768`, `SECP256R1MLKEM768`).
    pub require_pq: bool,
    /// Server certificate verification mode.
    pub server_verification: ServerVerificationMode,
}

impl Default for ClientTlsOptions {
    fn default() -> Self {
        Self {
            require_pq: true,
            server_verification: ServerVerificationMode::WebPkiAndSpiffe,
        }
    }
}

/// Reloadable client certificate resolver allowing long-lived clients to rotate X.509-SVIDs
/// atomically without reconnecting or dropping active credentials on invalid reloads.
#[derive(Debug)]
pub struct ReloadableClientCertResolver {
    provider: Arc<CryptoProvider>,
    active: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableClientCertResolver {
    /// Constructs a resolver initialized with validated PEM certificate chain and private key.
    pub fn from_pem(
        provider: Arc<CryptoProvider>,
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self, TransportError> {
        let key = load_certified_key(&provider, client_cert_pem, client_key_pem)?;
        Ok(Self {
            provider,
            active: RwLock::new(Arc::new(key)),
        })
    }

    /// Validates and atomically replaces the active client X.509-SVID from PEM buffers.
    pub fn reload_pem(
        &self,
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<(), TransportError> {
        let next = load_certified_key(&self.provider, client_cert_pem, client_key_pem)?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| TransportError::Tls("client cert resolver lock poisoned".to_owned()))?;
        *guard = Arc::new(next);
        Ok(())
    }

    /// Validates and atomically replaces the active client X.509-SVID from bounded PEM files,
    /// enforcing `0600` (no group/world bits) on `client_key_path`.
    pub fn reload_pem_files(
        &self,
        client_cert_path: &Path,
        client_key_path: &Path,
    ) -> Result<(), TransportError> {
        let cert_pem = read_bounded_pem_file(client_cert_path, "client cert", false)?;
        let key_pem = Zeroizing::new(read_bounded_pem_file(client_key_path, "client key", true)?);
        self.reload_pem(&cert_pem, &key_pem)
    }
}

fn parse_root_cert_store(ca_pem: &[u8]) -> Result<rustls::RootCertStore, TransportError> {
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = item.map_err(|e| TransportError::Pem(e.to_string()))?;
        roots
            .add(cert)
            .map_err(|e| TransportError::Tls(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(TransportError::Pem(
            "CA certificate bundle contains no valid certificates".to_owned(),
        ));
    }
    Ok(roots)
}

/// Reloadable CA trust store allowing long-lived clients to rotate trust bundles
/// atomically without reconnecting or dropping active roots on invalid reloads.
#[derive(Debug)]
pub struct ReloadableRootCertStore {
    active: RwLock<Arc<rustls::RootCertStore>>,
}

impl ReloadableRootCertStore {
    /// Constructs a reloadable CA trust store initialized from PEM-encoded certificates.
    pub fn from_pem(ca_pem: &[u8]) -> Result<Self, TransportError> {
        let roots = parse_root_cert_store(ca_pem)?;
        Ok(Self {
            active: RwLock::new(Arc::new(roots)),
        })
    }

    /// Validates and atomically replaces the active CA trust store from PEM bytes.
    pub fn reload_pem(&self, ca_pem: &[u8]) -> Result<(), TransportError> {
        let next = parse_root_cert_store(ca_pem)?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| TransportError::Tls("CA trust store lock poisoned".to_owned()))?;
        *guard = Arc::new(next);
        Ok(())
    }

    /// Validates and atomically replaces the active CA trust store from a bounded PEM file.
    pub fn reload_pem_file(&self, ca_path: &Path) -> Result<(), TransportError> {
        let ca_pem = read_bounded_pem_file(ca_path, "CA", false)?;
        self.reload_pem(&ca_pem)
    }

    /// Returns a snapshot handle to the active `rustls::RootCertStore`.
    pub fn current(&self) -> Result<Arc<rustls::RootCertStore>, RustlsError> {
        let guard = self
            .active
            .read()
            .map_err(|_| RustlsError::General("CA trust store lock poisoned".to_owned()))?;
        Ok(Arc::clone(&guard))
    }
}

impl ResolvesClientCert for ReloadableClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.active.read().ok().map(|guard| Arc::clone(&guard))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

fn load_certified_key(
    provider: &CryptoProvider,
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<CertifiedKey, TransportError> {
    let client_certs = CertificateDer::pem_slice_iter(client_cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Pem(e.to_string()))?;
    if client_certs.is_empty() {
        return Err(TransportError::Pem(
            "client certificate bundle contains no valid certificates".to_owned(),
        ));
    }

    let client_key = Zeroizing::new(
        PrivateKeyDer::from_pem_slice(client_key_pem)
            .map_err(|e| TransportError::Pem(e.to_string()))?,
    );
    let signing_key = provider
        .key_provider
        .load_private_key(client_key.clone_key())
        .map_err(|e| TransportError::Tls(format!("invalid client private key: {e}")))?;
    let certified = CertifiedKey::new(client_certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| TransportError::Tls(format!("client certificate/key mismatch: {e}")))?;
    Ok(certified)
}

#[derive(Debug)]
struct SpiffeServerCertVerifier {
    roots: Arc<ReloadableRootCertStore>,
    supported_algs: WebPkiSupportedAlgorithms,
    expected_spiffe: SpiffeId,
    mode: ServerVerificationMode,
}

impl ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let roots = self.roots.current()?;
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &roots,
            intermediates,
            now,
            self.supported_algs.all,
        )?;
        if self.mode == ServerVerificationMode::WebPkiAndSpiffe {
            verify_server_name(&parsed, server_name)?;
        }
        let actual = extract_single_spiffe_san(end_entity.as_ref())
            .map_err(|e| RustlsError::General(e.to_string()))?;
        if actual != self.expected_spiffe {
            return Err(RustlsError::General(format!(
                "peer SPIFFE SAN '{actual}' does not match expected '{}'",
                self.expected_spiffe
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn build_crypto_provider(require_pq: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ];
    }
    Arc::new(provider)
}

/// Handle bundle returned by [`build_mtls_client_config_reloadable_all`].
pub type ReloadableMtlsClient = (
    Arc<ClientConfig>,
    Arc<ReloadableClientCertResolver>,
    Arc<ReloadableRootCertStore>,
);

/// Builds a TLS 1.3-only `rustls::ClientConfig` returning both a [`ReloadableClientCertResolver`]
/// and a [`ReloadableRootCertStore`] for zero-downtime X.509-SVID and CA bundle rotation.
/// Does not install a global crypto provider.
pub fn build_mtls_client_config_reloadable_all(
    materials: &MtlsClientMaterials,
    expected_server_spiffe: &SpiffeId,
    options: ClientTlsOptions,
) -> Result<ReloadableMtlsClient, TransportError> {
    let provider = build_crypto_provider(options.require_pq);
    let root_store = Arc::new(ReloadableRootCertStore::from_pem(&materials.ca_pem)?);

    let spiffe_verifier = Arc::new(SpiffeServerCertVerifier {
        roots: Arc::clone(&root_store),
        supported_algs: provider.signature_verification_algorithms,
        expected_spiffe: expected_server_spiffe.clone(),
        mode: options.server_verification,
    });

    let resolver = Arc::new(ReloadableClientCertResolver::from_pem(
        Arc::clone(&provider),
        &materials.client_cert_pem,
        &materials.client_key_pem,
    )?);

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(spiffe_verifier)
        .with_client_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesClientCert>);
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    Ok((Arc::new(cfg), resolver, root_store))
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` returning a [`ReloadableClientCertResolver`]
/// handle for zero-downtime X.509-SVID rotation. Does not install a global crypto provider.
pub fn build_mtls_client_config_reloadable(
    materials: &MtlsClientMaterials,
    expected_server_spiffe: &SpiffeId,
    options: ClientTlsOptions,
) -> Result<(Arc<ClientConfig>, Arc<ReloadableClientCertResolver>), TransportError> {
    let (cfg, resolver, _) =
        build_mtls_client_config_reloadable_all(materials, expected_server_spiffe, options)?;
    Ok((cfg, resolver))
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` enforcing WebPKI + SPIFFE SAN pinning and
/// optionally restricting key exchange strictly to hybrid Post-Quantum ML-KEM groups.
pub fn build_mtls_client_config_with_options(
    materials: &MtlsClientMaterials,
    expected_server_spiffe: &SpiffeId,
    require_pq: bool,
) -> Result<Arc<ClientConfig>, TransportError> {
    let (cfg, _) = build_mtls_client_config_reloadable(
        materials,
        expected_server_spiffe,
        ClientTlsOptions {
            require_pq,
            server_verification: ServerVerificationMode::WebPkiAndSpiffe,
        },
    )?;
    Ok(cfg)
}

/// Builds a strict PQ-TLS 1.3 `rustls::ClientConfig` (`require_pq = true`), mandatory `h2` ALPN,
/// non-empty CA/client PEM validation, and server WebPKI + SPIFFE SAN pinning.
pub fn build_mtls_client_config(
    materials: &MtlsClientMaterials,
    expected_server_spiffe: &SpiffeId,
) -> Result<Arc<ClientConfig>, TransportError> {
    build_mtls_client_config_with_options(materials, expected_server_spiffe, true)
}

/// Shared helper building a strict PQ-TLS 1.3 client configuration pinned to
/// `spiffe://<trust_domain>/system/oquenad`.
pub fn build_oquenad_client_config(
    materials: &MtlsClientMaterials,
    trust_domain: &str,
) -> Result<Arc<ClientConfig>, TransportError> {
    let expected = expected_oquenad_spiffe(trust_domain)?;
    build_mtls_client_config(materials, &expected)
}

/// Default HTTP/2 keepalive ping interval on mTLS client channels.
const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// Default HTTP/2 keepalive ping timeout on mTLS client channels.
const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default TCP keepalive probe interval on remote mTLS client channels.
const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

fn build_tonic_endpoint(
    endpoint: &GatewayEndpoint,
    client_tls: Arc<ClientConfig>,
    sni_override: Option<&str>,
    timeouts: TransportTimeouts,
    channel_rpc_timeout: Option<Duration>,
) -> Result<(Endpoint, TlsConnector, ServerName<'static>), TransportError> {
    if timeouts.connect.is_zero() || timeouts.tls_handshake.is_zero() {
        return Err(TransportError::Tls(
            "transport connect and TLS handshake timeouts must be non-zero".to_owned(),
        ));
    }
    if let Some(rpc) = channel_rpc_timeout
        && rpc.is_zero()
    {
        return Err(TransportError::Tls(
            "transport RPC timeout must be non-zero when specified".to_owned(),
        ));
    }
    let sni_host = sni_override.unwrap_or_else(|| endpoint.default_sni());
    let sni = ServerName::try_from(sni_host.to_owned())
        .map_err(|e| TransportError::Tls(format!("invalid TLS SNI '{sni_host}': {e}")))?;
    let connector = TlsConnector::from(client_tls);

    let total_connect_timeout = timeouts.connect.saturating_add(timeouts.tls_handshake);
    let mut tonic_endpoint = Endpoint::from_shared(endpoint.endpoint_uri())?
        .connect_timeout(total_connect_timeout)
        .http2_keep_alive_interval(DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .tcp_keepalive(Some(DEFAULT_TCP_KEEPALIVE));
    if let Some(rpc) = channel_rpc_timeout {
        tonic_endpoint = tonic_endpoint.timeout(rpc);
    }
    Ok((tonic_endpoint, connector, sni))
}

/// Connects an mTLS HTTP/2 `tonic::transport::Channel` to `endpoint` enforcing `sni_override`
/// (or endpoint-derived SNI), non-zero connect/handshake/RPC timeouts, HTTP/2 + TCP keepalives,
/// UDS symlink rejection, and `h2` ALPN negotiation.
pub async fn connect_mtls_channel(
    endpoint: &GatewayEndpoint,
    client_tls: Arc<ClientConfig>,
    sni_override: Option<&str>,
    timeouts: TransportTimeouts,
) -> Result<Channel, TransportError> {
    timeouts.validate()?;
    let (tonic_endpoint, connector, sni) = build_tonic_endpoint(
        endpoint,
        client_tls,
        sni_override,
        timeouts,
        Some(timeouts.rpc),
    )?;

    let channel = match endpoint {
        GatewayEndpoint::Unix(path) => {
            let path = path.clone();
            tonic_endpoint
                .connect_with_connector(service_fn(move |_| {
                    let path = path.clone();
                    let connector = connector.clone();
                    let sni = sni.clone();
                    async move {
                        let check_path = path.clone();
                        tokio::task::spawn_blocking(move || {
                            ensure_uds_target_not_symlink(&check_path)
                        })
                        .await
                        .map_err(|e| {
                            std::io::Error::other(format!("UDS path validation join error: {e}"))
                        })??;
                        let raw =
                            tokio::time::timeout(timeouts.connect, UnixStream::connect(&path))
                                .await
                                .map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "UDS transport connect timed out",
                                    )
                                })??;
                        let tls = tokio::time::timeout(
                            timeouts.tls_handshake,
                            connector.connect(sni, raw),
                        )
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "TLS handshake timed out",
                            )
                        })??;
                        verify_h2_alpn(tls.get_ref().1.alpn_protocol())?;
                        Ok::<_, std::io::Error>(TokioIo::new(tls))
                    }
                }))
                .await?
        }
        GatewayEndpoint::Https { .. } => {
            let addr = endpoint
                .tcp_connect_addr()
                .ok_or_else(|| TransportError::InvalidEndpoint(endpoint.endpoint_uri()))?;
            tonic_endpoint
                .connect_with_connector(service_fn(move |_| {
                    let addr = addr.clone();
                    let connector = connector.clone();
                    let sni = sni.clone();
                    async move {
                        let raw = tokio::time::timeout(timeouts.connect, TcpStream::connect(&addr))
                            .await
                            .map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TCP transport connect timed out",
                                )
                            })??;
                        let _ = raw.set_nodelay(true);
                        let tls = tokio::time::timeout(
                            timeouts.tls_handshake,
                            connector.connect(sni, raw),
                        )
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "TLS handshake timed out",
                            )
                        })??;
                        verify_h2_alpn(tls.get_ref().1.alpn_protocol())?;
                        Ok::<_, std::io::Error>(TokioIo::new(tls))
                    }
                }))
                .await?
        }
    };

    Ok(channel)
}

/// Lazily constructs an mTLS HTTP/2 `tonic::transport::Channel` with HTTP/2 + TCP keepalives,
/// UDS symlink rejection, `TCP_NODELAY`, mandatory `h2` ALPN negotiation, and optional
/// channel-wide RPC timeout (pass `None` when enforcing per-RPC deadlines).
pub fn connect_mtls_channel_lazy(
    endpoint: &GatewayEndpoint,
    client_tls: Arc<ClientConfig>,
    sni_override: Option<&str>,
    timeouts: TransportTimeouts,
    channel_rpc_timeout: Option<Duration>,
) -> Result<Channel, TransportError> {
    let (tonic_endpoint, connector, sni) = build_tonic_endpoint(
        endpoint,
        client_tls,
        sni_override,
        timeouts,
        channel_rpc_timeout,
    )?;

    let channel = match endpoint {
        GatewayEndpoint::Unix(path) => {
            let path = path.clone();
            tonic_endpoint.connect_with_connector_lazy(service_fn(move |_| {
                let path = path.clone();
                let connector = connector.clone();
                let sni = sni.clone();
                async move {
                    let check_path = path.clone();
                    tokio::task::spawn_blocking(move || ensure_uds_target_not_symlink(&check_path))
                        .await
                        .map_err(|e| {
                            std::io::Error::other(format!("UDS path validation join error: {e}"))
                        })??;
                    let raw = tokio::time::timeout(timeouts.connect, UnixStream::connect(&path))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "UDS transport connect timed out",
                            )
                        })??;
                    let tls =
                        tokio::time::timeout(timeouts.tls_handshake, connector.connect(sni, raw))
                            .await
                            .map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TLS handshake timed out",
                                )
                            })??;
                    verify_h2_alpn(tls.get_ref().1.alpn_protocol())?;
                    Ok::<_, std::io::Error>(TokioIo::new(tls))
                }
            }))
        }
        GatewayEndpoint::Https { .. } => {
            let addr = endpoint
                .tcp_connect_addr()
                .ok_or_else(|| TransportError::InvalidEndpoint(endpoint.endpoint_uri()))?;
            tonic_endpoint.connect_with_connector_lazy(service_fn(move |_| {
                let addr = addr.clone();
                let connector = connector.clone();
                let sni = sni.clone();
                async move {
                    let raw = tokio::time::timeout(timeouts.connect, TcpStream::connect(&addr))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "TCP transport connect timed out",
                            )
                        })??;
                    let _ = raw.set_nodelay(true);
                    let tls =
                        tokio::time::timeout(timeouts.tls_handshake, connector.connect(sni, raw))
                            .await
                            .map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TLS handshake timed out",
                                )
                            })??;
                    verify_h2_alpn(tls.get_ref().1.alpn_protocol())?;
                    Ok::<_, std::io::Error>(TokioIo::new(tls))
                }
            }))
        }
    };

    Ok(channel)
}

fn ensure_uds_target_not_symlink(path: &Path) -> Result<(), std::io::Error> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        let meta = std::fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing symlink component '{}' in UDS path", cur.display()),
            ));
        }
    }
    let meta = std::fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing symlink or non-socket UDS path",
            ));
        }
    }
    Ok(())
}

fn verify_h2_alpn(negotiated: Option<&[u8]>) -> Result<(), std::io::Error> {
    if negotiated != Some(b"h2") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "server did not negotiate mandatory 'h2' ALPN protocol",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::ServerConfig;
    use rustls::server::WebPkiClientVerifier;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, UnixListener};
    use tokio::sync::mpsc;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream;
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::transport::Server;
    use tonic::transport::server::Connected;
    use tonic::{Request, Response, Status};

    use crate::v0::node_service_client::NodeServiceClient;
    use crate::v0::node_service_server::{NodeService, NodeServiceServer};
    use crate::v0::{
        GetHealthRequest, GetHealthResponse, GetNodeInfoRequest, GetNodeInfoResponse,
        ListSystemCotesRequest, ListSystemCotesResponse, RebootRequest, RebootResponse,
        ShutdownRequest, ShutdownResponse,
    };

    use super::*;

    struct TestPki {
        ca_key: KeyPair,
        ca_params: CertificateParams,
        ca_pem: Vec<u8>,
    }

    impl TestPki {
        fn new() -> Self {
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "Quatiara Test CA");
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            Self {
                ca_key,
                ca_params,
                ca_pem: ca_cert.pem().into_bytes(),
            }
        }

        fn issue_server(
            &self,
            spiffe_uris: &[&str],
            dns_names: &[&str],
            ips: &[IpAddr],
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
            for dns in dns_names {
                params
                    .subject_alt_names
                    .push(SanType::DnsName((*dns).try_into().unwrap()));
            }
            for ip in ips {
                params.subject_alt_names.push(SanType::IpAddress(*ip));
            }
            for uri in spiffe_uris {
                params
                    .subject_alt_names
                    .push(SanType::URI((*uri).try_into().unwrap()));
            }
            let cert = params.signed_by(&key, &issuer).unwrap();
            (
                cert.pem().into_bytes(),
                key.serialize_pem().into_bytes(),
                cert.der().to_vec(),
            )
        }

        fn issue_client(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
            params
                .subject_alt_names
                .push(SanType::URI(spiffe_uri.try_into().unwrap()));
            let cert = params.signed_by(&key, &issuer).unwrap();
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        }
    }

    struct MockTlsStream<IO>(TlsStream<IO>);

    impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for MockTlsStream<IO> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MockTlsStream<IO> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> Connected for MockTlsStream<IO> {
        type ConnectInfo = ();
        fn connect_info(&self) -> Self::ConnectInfo {}
    }

    struct MockNodeService {
        delay: Duration,
    }

    #[tonic::async_trait]
    impl NodeService for MockNodeService {
        async fn get_node_info(
            &self,
            _request: Request<GetNodeInfoRequest>,
        ) -> Result<Response<GetNodeInfoResponse>, Status> {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            Ok(Response::new(GetNodeInfoResponse {
                node_id: "node-test-01".to_owned(),
                trust_domain: "ibitus.internal".to_owned(),
                ..Default::default()
            }))
        }
        async fn get_health(
            &self,
            _request: Request<GetHealthRequest>,
        ) -> Result<Response<GetHealthResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn list_system_cotes(
            &self,
            _request: Request<ListSystemCotesRequest>,
        ) -> Result<Response<ListSystemCotesResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn reboot(
            &self,
            _request: Request<RebootRequest>,
        ) -> Result<Response<RebootResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn shutdown(
            &self,
            _request: Request<ShutdownRequest>,
        ) -> Result<Response<ShutdownResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn get_day0_seed_status(
            &self,
            _request: Request<crate::v0::GetDay0SeedStatusRequest>,
        ) -> Result<Response<crate::v0::GetDay0SeedStatusResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn diff_node_config(
            &self,
            _request: Request<crate::v0::DiffNodeConfigRequest>,
        ) -> Result<Response<crate::v0::DiffNodeConfigResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn apply_node_config(
            &self,
            _request: Request<crate::v0::ApplyNodeConfigRequest>,
        ) -> Result<Response<crate::v0::ApplyNodeConfigResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn install_policy_bundle(
            &self,
            _request: Request<crate::v0::InstallPolicyBundleRequest>,
        ) -> Result<Response<crate::v0::InstallPolicyBundleResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn get_hardware_inventory(
            &self,
            _request: Request<crate::v0::GetHardwareInventoryRequest>,
        ) -> Result<Response<crate::v0::GetHardwareInventoryResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn get_topology(
            &self,
            _request: Request<crate::v0::GetTopologyRequest>,
        ) -> Result<Response<crate::v0::GetTopologyResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn reset_node(
            &self,
            _request: Request<crate::v0::ResetNodeRequest>,
        ) -> Result<Response<crate::v0::ResetNodeResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    fn build_test_server_tls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        with_h2_alpn: bool,
    ) -> Arc<ServerConfig> {
        build_test_server_tls_with_pq(ca_pem, cert_pem, key_pem, with_h2_alpn, false)
    }

    fn build_test_server_tls_with_pq(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        with_h2_alpn: bool,
        classical_only: bool,
    ) -> Arc<ServerConfig> {
        let mut base = rustls::crypto::aws_lc_rs::default_provider();
        if classical_only {
            base.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        }
        let provider = Arc::new(base);
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(cert.unwrap()).unwrap();
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .map(|c| c.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .unwrap();
        if with_h2_alpn {
            cfg.alpn_protocols = vec![b"h2".to_vec()];
        }
        Arc::new(cfg)
    }

    async fn spawn_tcp_node_server(
        server_tls: Arc<ServerConfig>,
        delay: Duration,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(server_tls);
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        let _ = tx.send(Ok::<_, std::io::Error>(MockTlsStream(tls))).await;
                    }
                });
            }
        });
        let handle = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(NodeServiceServer::new(MockNodeService { delay }))
                .serve_with_incoming(ReceiverStream::new(rx))
                .await;
        });
        (port, handle)
    }

    #[test]
    fn parses_valid_and_rejects_malformed_endpoints() {
        let unix = GatewayEndpoint::parse("unix:///run/ibitus/oquenad.sock").unwrap();
        assert_eq!(
            unix,
            GatewayEndpoint::Unix(PathBuf::from("/run/ibitus/oquenad.sock"))
        );
        assert_eq!(unix.default_sni(), "localhost");
        assert_eq!(unix.tcp_connect_addr(), None);
        assert_eq!(unix.endpoint_uri(), "https://localhost");

        let https = GatewayEndpoint::parse("https://node-01.internal:7443/").unwrap();
        assert_eq!(
            https,
            GatewayEndpoint::Https {
                host: "node-01.internal".to_owned(),
                port: 7443,
            }
        );
        assert_eq!(https.default_sni(), "node-01.internal");
        assert_eq!(
            https.tcp_connect_addr().as_deref(),
            Some("node-01.internal:7443")
        );
        assert_eq!(https.endpoint_uri(), "https://node-01.internal:7443");

        let ipv6 = GatewayEndpoint::parse("https://[::1]:7443").unwrap();
        assert_eq!(
            ipv6,
            GatewayEndpoint::Https {
                host: "::1".to_owned(),
                port: 7443,
            }
        );
        assert_eq!(ipv6.default_sni(), "::1");
        assert_eq!(ipv6.tcp_connect_addr().as_deref(), Some("[::1]:7443"));
        assert_eq!(ipv6.endpoint_uri(), "https://[::1]:7443");

        let exact_unix_path = format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES - 1));
        assert_eq!(exact_unix_path.len(), MAX_UNIX_SOCKET_PATH_BYTES);
        assert_eq!(
            GatewayEndpoint::parse(&format!("unix://{exact_unix_path}")).unwrap(),
            GatewayEndpoint::Unix(PathBuf::from(exact_unix_path))
        );
        let too_long_unix = format!("unix:///{}", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES));
        for bad in [
            "",
            "http://localhost:7443",
            "https://[::1]",
            "https://[::1]:0",
            "https://[not-ipv6]:7443",
            "https://:7443",
            "https://host",
            "https://host:0",
            "https://host:+7443",
            "https://host:007443",
            "https://host:99999",
            "https://host:7443/extra",
            "https://host:7443//",
            "https://user@host:7443",
            "https://host:7443?q=1",
            "https://host:7443#frag",
            "https://a:b:7443",
            "https://host]:7443",
            "https://bad host:7443",
            "https://host\u{202e}:7443",
            "https://host\u{00a0}:7443",
            "unix://rel/sock",
            "unix:///",
            "unix:///run/ibitus/",
            "unix:///run/../etc/sock",
            "unix:///run/./sock",
            "unix:///run/ibitus/sock?q=1",
            "unix:///run/ibitus/sock#frag",
            "unix:///run/ibitus/bad sock",
            "unix:///run/ibitus/bad\x07",
            "https://host:7443\n",
            too_long_unix.as_str(),
        ] {
            assert!(
                matches!(
                    GatewayEndpoint::parse(bad),
                    Err(TransportError::InvalidEndpoint(_))
                ),
                "expected InvalidEndpoint for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_pem_materials_spiffe_sans_and_debug_redaction() {
        let pki = TestPki::new();
        let (srv_cert, srv_key, srv_der) = pki.issue_server(
            &["spiffe://ibitus.internal/system/oquenad"],
            &["localhost"],
            &[],
        );
        let (cli_cert, cli_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");

        let expected = expected_oquenad_spiffe("ibitus.internal").unwrap();
        assert_eq!(
            expected.to_string(),
            "spiffe://ibitus.internal/system/oquenad"
        );
        assert!(expected_oquenad_spiffe("a/b").is_err());

        let mats = MtlsClientMaterials::new(pki.ca_pem.clone(), cli_cert.clone(), cli_key.clone());
        let dbg = format!("{mats:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("PRIVATE KEY"));
        assert!(build_mtls_client_config(&mats, &expected).is_ok());

        // Empty CA, empty cert, or empty/bad key must fail closed.
        assert!(matches!(
            build_mtls_client_config(
                &MtlsClientMaterials::new(Vec::new(), cli_cert.clone(), cli_key.clone()),
                &expected,
            ),
            Err(TransportError::Pem(_))
        ));
        assert!(matches!(
            build_mtls_client_config(
                &MtlsClientMaterials::new(pki.ca_pem.clone(), Vec::new(), cli_key.clone()),
                &expected,
            ),
            Err(TransportError::Pem(_))
        ));
        assert!(matches!(
            build_mtls_client_config(
                &MtlsClientMaterials::new(pki.ca_pem.clone(), cli_cert.clone(), Vec::new()),
                &expected,
            ),
            Err(TransportError::Pem(_))
        ));
        assert!(matches!(
            build_mtls_client_config(
                &MtlsClientMaterials::new(b"not pem".to_vec(), cli_cert.clone(), cli_key.clone()),
                &expected,
            ),
            Err(TransportError::Pem(_))
        ));

        // Direct PEM file loader test using isolated tempdir + bounded file + O_NOFOLLOW + 0600 checks.
        let tmp_dir = tempfile::tempdir().unwrap();
        let tmp = tmp_dir.path();
        let ca_p = tmp.join("ca.pem");
        let cert_p = tmp.join("cert.pem");
        let key_p = tmp.join("key.pem");
        std::fs::write(&ca_p, &pki.ca_pem).unwrap();
        std::fs::write(&cert_p, &cli_cert).unwrap();
        std::fs::write(&key_p, &cli_key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = MtlsClientMaterials::from_pem_files(&ca_p, &cert_p, &key_p).unwrap();
        assert!(build_oquenad_client_config(&loaded, "ibitus.internal").is_ok());
        assert!(build_oquenad_client_config(&loaded, "bad/domain").is_err());
        assert!(
            MtlsClientMaterials::from_pem_files(&tmp.join("missing"), &cert_p, &key_p).is_err()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sym_ca = tmp.join("ca-sym.pem");
            std::os::unix::fs::symlink(&ca_p, &sym_ca).unwrap();
            assert!(matches!(
                MtlsClientMaterials::from_pem_files(&sym_ca, &cert_p, &key_p),
                Err(TransportError::Pem(_))
            ));
            let loose_key = tmp.join("loose.key");
            std::fs::write(&loose_key, &cli_key).unwrap();
            std::fs::set_permissions(&loose_key, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(matches!(
                MtlsClientMaterials::from_pem_files(&ca_p, &cert_p, &loose_key),
                Err(TransportError::Pem(_))
            ));
            let world_key = tmp.join("world.key");
            std::fs::write(&world_key, &cli_key).unwrap();
            std::fs::set_permissions(&world_key, std::fs::Permissions::from_mode(0o604)).unwrap();
            assert!(matches!(
                MtlsClientMaterials::from_pem_files(&ca_p, &cert_p, &world_key),
                Err(TransportError::Pem(_))
            ));
            let fifo_p = tmp.join("fifo.pem");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo_p)
                .status()
                .unwrap();
            assert!(status.success());
            assert!(matches!(
                MtlsClientMaterials::from_pem_files(&fifo_p, &cert_p, &key_p),
                Err(TransportError::Pem(_))
            ));
        }
        let exact_max_pem = tmp.join("exact-max.pem");
        assert_eq!(MAX_PEM_FILE_BYTES, 1_048_576);
        std::fs::write(&exact_max_pem, vec![b'A'; MAX_PEM_FILE_BYTES as usize]).unwrap();
        assert_eq!(
            read_bounded_pem_file(&exact_max_pem, "CA", false)
                .unwrap()
                .len(),
            MAX_PEM_FILE_BYTES as usize
        );
        let oversized = tmp.join("oversized.pem");
        std::fs::write(&oversized, vec![b'A'; (MAX_PEM_FILE_BYTES as usize) + 1]).unwrap();
        assert!(matches!(
            MtlsClientMaterials::from_pem_files(&oversized, &cert_p, &key_p),
            Err(TransportError::Pem(_))
        ));

        // SPIFFE SAN extraction edge cases (SPIFFE X.509-SVID §4.1 strict single URI SAN + DER EOF).
        assert_eq!(extract_single_spiffe_san(&srv_der).unwrap(), expected);
        let mut trailing = srv_der.clone();
        trailing.push(0x00);
        assert!(extract_single_spiffe_san(&trailing).is_err());
        let (_, _, mixed_uri_der) = pki.issue_server(
            &[
                "https://node-01.internal/metadata",
                "spiffe://ibitus.internal/system/oquenad",
            ],
            &["localhost"],
            &[],
        );
        assert!(extract_single_spiffe_san(&mixed_uri_der).is_err());
        let (_, _, upper_spiffe_der) = pki.issue_server(
            &["SPIFFE://ibitus.internal/system/oquenad"],
            &["localhost"],
            &[],
        );
        assert!(extract_single_spiffe_san(&upper_spiffe_der).is_err());
        assert!(extract_single_spiffe_san(b"not-der").is_err());
        let (_, _, no_spiffe_der) = pki.issue_server(&[], &["localhost"], &[]);
        assert!(extract_single_spiffe_san(&no_spiffe_der).is_err());
        let (_, _, multi_spiffe_der) = pki.issue_server(
            &[
                "spiffe://ibitus.internal/system/oquenad",
                "spiffe://ibitus.internal/system/arond",
            ],
            &["localhost"],
            &[],
        );
        assert!(extract_single_spiffe_san(&multi_spiffe_der).is_err());

        let _ = (srv_cert, srv_key, srv_der);
    }

    #[tokio::test]
    async fn mtls_channel_succeeds_over_tcp_and_uds_and_enforces_san_alpn_and_timeouts() {
        let pki = TestPki::new();
        let (srv_cert, srv_key, _) = pki.issue_server(
            &["spiffe://ibitus.internal/system/oquenad"],
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let (cli_cert, cli_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");
        let mats = MtlsClientMaterials::new(pki.ca_pem.clone(), cli_cert, cli_key);
        let expected = expected_oquenad_spiffe("ibitus.internal").unwrap();
        let client_tls = build_mtls_client_config(&mats, &expected).unwrap();

        // 1. Valid HTTPS IPv4 connection deriving SNI ("127.0.0.1") from endpoint.
        let srv_tls = build_test_server_tls(&pki.ca_pem, &srv_cert, &srv_key, true);
        let (port, handle) = spawn_tcp_node_server(srv_tls.clone(), Duration::ZERO).await;
        let ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap();
        let ch = connect_mtls_channel(&ep, client_tls.clone(), None, TransportTimeouts::default())
            .await
            .expect("valid HTTPS mTLS connect");
        let info = NodeServiceClient::new(ch)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .expect("RPC succeeds")
            .into_inner();
        assert_eq!(info.node_id, "node-test-01");
        handle.abort();

        // 2. Valid UDS connection (isolated tempdir) + reject symlink UDS path.
        let uds_tmp = tempfile::tempdir().unwrap();
        let uds_dir = uds_tmp.path();
        let sock_path = uds_dir.join("oquenad.sock");
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
        let sym_sock = uds_dir.join("sym.sock");
        std::os::unix::fs::symlink(&sock_path, &sym_sock).unwrap();
        let sym_ep = GatewayEndpoint::parse(&format!("unix://{}", sym_sock.display())).unwrap();
        assert!(
            connect_mtls_channel(
                &sym_ep,
                client_tls.clone(),
                None,
                TransportTimeouts::default(),
            )
            .await
            .is_err(),
            "must reject symlink UDS path"
        );
        let sym_parent = uds_dir.join("sym-parent");
        std::os::unix::fs::symlink(uds_dir, &sym_parent).unwrap();
        assert!(
            ensure_uds_target_not_symlink(&sym_parent.join("oquenad.sock")).is_err(),
            "must reject symlinked ancestor dir in UDS path"
        );
        let non_sock = uds_dir.join("regular.sock");
        std::fs::write(&non_sock, b"not a socket").unwrap();
        assert!(
            ensure_uds_target_not_symlink(&non_sock).is_err(),
            "must reject non-socket regular file in UDS path"
        );
        assert!(ensure_uds_target_not_symlink(&sock_path).is_ok());
        let acceptor = TlsAcceptor::from(srv_tls);
        let (tx, rx) = mpsc::channel(8);
        let uds_accept = tokio::spawn(async move {
            while let Ok((stream, _)) = uds_listener.accept().await {
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        let _ = tx.send(Ok::<_, std::io::Error>(MockTlsStream(tls))).await;
                    }
                });
            }
        });
        let uds_srv = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(NodeServiceServer::new(MockNodeService {
                    delay: Duration::ZERO,
                }))
                .serve_with_incoming(ReceiverStream::new(rx))
                .await;
        });
        let uds_ep = GatewayEndpoint::parse(&format!("unix://{}", sock_path.display())).unwrap();
        let uds_ch = connect_mtls_channel(
            &uds_ep,
            client_tls.clone(),
            None,
            TransportTimeouts::default(),
        )
        .await
        .expect("valid UDS mTLS connect");
        let info = NodeServiceClient::new(uds_ch)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(info.node_id, "node-test-01");
        uds_accept.abort();
        uds_srv.abort();

        // 3. Reject wrong server SPIFFE SAN (e.g. workload/other or foreign trust domain).
        for wrong_uri in [
            "spiffe://ibitus.internal/system/arond",
            "spiffe://evil.attacker/system/oquenad",
        ] {
            let (bad_cert, bad_key, _) = pki.issue_server(
                &[wrong_uri],
                &["localhost"],
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            );
            let bad_tls = build_test_server_tls(&pki.ca_pem, &bad_cert, &bad_key, true);
            let (bad_port, bad_handle) = spawn_tcp_node_server(bad_tls, Duration::ZERO).await;
            let bad_ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{bad_port}")).unwrap();
            assert!(
                connect_mtls_channel(
                    &bad_ep,
                    client_tls.clone(),
                    None,
                    TransportTimeouts::default(),
                )
                .await
                .is_err(),
                "must reject server SPIFFE SAN {wrong_uri}"
            );
            bad_handle.abort();
        }

        // 4. Reject server missing `h2` ALPN.
        let no_alpn_tls = build_test_server_tls(&pki.ca_pem, &srv_cert, &srv_key, false);
        let (no_alpn_port, no_alpn_handle) =
            spawn_tcp_node_server(no_alpn_tls, Duration::ZERO).await;
        let no_alpn_ep =
            GatewayEndpoint::parse(&format!("https://127.0.0.1:{no_alpn_port}")).unwrap();
        assert!(
            connect_mtls_channel(
                &no_alpn_ep,
                client_tls.clone(),
                None,
                TransportTimeouts::default(),
            )
            .await
            .is_err()
        );
        no_alpn_handle.abort();

        // 5. Enforce TLS handshake timeout against silent TCP peer.
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent_listener.local_addr().unwrap().port();
        let silent_task = tokio::spawn(async move {
            let (_sock, _) = silent_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let silent_ep =
            GatewayEndpoint::parse(&format!("https://127.0.0.1:{silent_port}")).unwrap();
        let fast_timeouts = TransportTimeouts {
            connect: Duration::from_millis(500),
            tls_handshake: Duration::from_millis(60),
            rpc: Duration::from_millis(500),
        };
        assert!(
            connect_mtls_channel(&silent_ep, client_tls.clone(), None, fast_timeouts)
                .await
                .is_err()
        );
        silent_task.abort();

        // 6. Enforce per-RPC timeout when server stalls response.
        let slow_tls = build_test_server_tls(&pki.ca_pem, &srv_cert, &srv_key, true);
        let (slow_port, slow_handle) =
            spawn_tcp_node_server(slow_tls, Duration::from_millis(400)).await;
        let slow_ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{slow_port}")).unwrap();
        let rpc_timeout = TransportTimeouts {
            connect: Duration::from_secs(2),
            tls_handshake: Duration::from_secs(2),
            rpc: Duration::from_millis(40),
        };
        let slow_ch = connect_mtls_channel(&slow_ep, client_tls, Some("localhost"), rpc_timeout)
            .await
            .expect("connects before RPC timeout");
        let err = NodeServiceClient::new(slow_ch)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .expect_err("RPC must exceed 40ms timeout");
        assert!(
            matches!(
                err.code(),
                tonic::Code::Cancelled | tonic::Code::DeadlineExceeded
            ),
            "unexpected status code on RPC timeout: {err:?}"
        );
        assert!(
            err.message().contains("Timeout") || err.code() == tonic::Code::DeadlineExceeded,
            "unexpected timeout message: {err:?}"
        );
        slow_handle.abort();
    }

    #[tokio::test]
    async fn enforces_pq_strictness_spiffe_only_mode_timeout_validation_and_cert_reload() {
        let pki = TestPki::new();
        let (srv_cert, srv_key, _) = pki.issue_server(
            &["spiffe://ibitus.internal/system/oquenad"],
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let (pure_cert, pure_key, _) =
            pki.issue_server(&["spiffe://ibitus.internal/system/oquenad"], &[], &[]);
        let (cli_cert1, cli_key1) = pki.issue_client("spiffe://ibitus.internal/role/operator/one");
        let (cli_cert2, cli_key2) = pki.issue_client("spiffe://ibitus.internal/role/operator/two");
        let expected = expected_oquenad_spiffe("ibitus.internal").unwrap();
        let mats = MtlsClientMaterials::new(pki.ca_pem.clone(), cli_cert1.clone(), cli_key1);

        // Zero timeout on any individual field rejected fail-closed.
        let dummy_ep = GatewayEndpoint::parse("https://127.0.0.1:7443").unwrap();
        let pq_tls = build_mtls_client_config(&mats, &expected).unwrap();
        for bad_timeout in [
            TransportTimeouts {
                connect: Duration::ZERO,
                ..TransportTimeouts::default()
            },
            TransportTimeouts {
                tls_handshake: Duration::ZERO,
                ..TransportTimeouts::default()
            },
            TransportTimeouts {
                rpc: Duration::ZERO,
                ..TransportTimeouts::default()
            },
        ] {
            assert!(bad_timeout.validate().is_err());
            assert!(
                connect_mtls_channel(&dummy_ep, pq_tls.clone(), None, bad_timeout)
                    .await
                    .is_err()
            );
        }

        // require_pq=true rejects classical-only TLS 1.3 server; require_pq=false allows it.
        let classical_srv =
            build_test_server_tls_with_pq(&pki.ca_pem, &srv_cert, &srv_key, true, true);
        let (cl_port, cl_handle) = spawn_tcp_node_server(classical_srv, Duration::ZERO).await;
        let cl_ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{cl_port}")).unwrap();
        assert!(
            connect_mtls_channel(&cl_ep, pq_tls, None, TransportTimeouts::default())
                .await
                .is_err()
        );
        let compat_tls = build_mtls_client_config_with_options(&mats, &expected, false).unwrap();
        let ch = connect_mtls_channel(&cl_ep, compat_tls, None, TransportTimeouts::default())
            .await
            .expect("require_pq=false permits classical TLS 1.3");
        assert_eq!(
            NodeServiceClient::new(ch)
                .get_node_info(GetNodeInfoRequest {})
                .await
                .unwrap()
                .into_inner()
                .node_id,
            "node-test-01"
        );
        cl_handle.abort();

        // Pure SPIRE X.509-SVID (no DNS/IP SANs) fails WebPkiAndSpiffe and passes SpiffeOnly.
        let pure_srv = build_test_server_tls(&pki.ca_pem, &pure_cert, &pure_key, true);
        let (pure_port, pure_handle) = spawn_tcp_node_server(pure_srv, Duration::ZERO).await;
        let pure_ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{pure_port}")).unwrap();
        let webpki_tls = build_mtls_client_config(&mats, &expected).unwrap();
        assert!(
            connect_mtls_channel(&pure_ep, webpki_tls, None, TransportTimeouts::default())
                .await
                .is_err()
        );

        let (spiffe_only_tls, resolver, root_store) = build_mtls_client_config_reloadable_all(
            &mats,
            &expected,
            ClientTlsOptions {
                require_pq: true,
                server_verification: ServerVerificationMode::SpiffeOnly,
            },
        )
        .unwrap();
        let ch_pure = connect_mtls_channel(
            &pure_ep,
            spiffe_only_tls.clone(),
            None,
            TransportTimeouts::default(),
        )
        .await
        .expect("SpiffeOnly accepts pure URI-SAN SVID");
        assert_eq!(
            NodeServiceClient::new(ch_pure)
                .get_node_info(GetNodeInfoRequest {})
                .await
                .unwrap()
                .into_inner()
                .node_id,
            "node-test-01"
        );

        // ReloadableClientCertResolver rejects mismatched cert/key without overwriting active cert,
        // and accepts hot reload via both PEM buffers and files.
        let cert1_before = resolver.resolve(&[], &[]).expect("active cert present");
        let cert1_der = cert1_before.cert[0].clone();
        assert!(resolver.reload_pem(&cli_cert1, &cli_key2).is_err());
        assert_eq!(resolver.resolve(&[], &[]).unwrap().cert[0], cert1_der);
        assert!(resolver.reload_pem(&cli_cert2, &cli_key2).is_ok());
        let cert2_der = resolver.resolve(&[], &[]).unwrap().cert[0].clone();
        assert_ne!(cert2_der, cert1_der);
        let tmp = tempfile::tempdir().unwrap();
        let c1 = tmp.path().join("cli1.pem");
        let c2 = tmp.path().join("cli2.pem");
        let k2 = tmp.path().join("cli2.key");
        std::fs::write(&c1, &cli_cert1).unwrap();
        std::fs::write(&c2, &cli_cert2).unwrap();
        std::fs::write(&k2, &cli_key2).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&k2, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(resolver.reload_pem_files(&c1, &k2).is_err());
        assert_eq!(resolver.resolve(&[], &[]).unwrap().cert[0], cert2_der);
        assert!(resolver.reload_pem_files(&c2, &k2).is_ok());
        assert!(resolver.has_certs());
        let resolved = resolver.resolve(&[], &[]).expect("active cert present");
        assert_eq!(resolved.cert.len(), 1);
        let ch_rotated = connect_mtls_channel(
            &pure_ep,
            spiffe_only_tls.clone(),
            None,
            TransportTimeouts::default(),
        )
        .await
        .expect("connect succeeds with rotated client cert");
        assert_eq!(
            NodeServiceClient::new(ch_rotated)
                .get_node_info(GetNodeInfoRequest {})
                .await
                .unwrap()
                .into_inner()
                .node_id,
            "node-test-01"
        );
        pure_handle.abort();

        // ReloadableRootCertStore rotates CA trust bundle live without dropping active CA on error.
        let pki2 = TestPki::new();
        let (srv2_cert, srv2_key, _) = pki2.issue_server(
            &["spiffe://ibitus.internal/system/oquenad"],
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let srv2_tls = build_test_server_tls(&pki.ca_pem, &srv2_cert, &srv2_key, true);
        let (srv2_port, srv2_handle) = spawn_tcp_node_server(srv2_tls, Duration::ZERO).await;
        let srv2_ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{srv2_port}")).unwrap();
        assert!(
            connect_mtls_channel(
                &srv2_ep,
                spiffe_only_tls.clone(),
                None,
                TransportTimeouts::default(),
            )
            .await
            .is_err(),
            "server signed by CA-2 must be rejected before trust reload"
        );
        assert!(root_store.reload_pem(b"not-a-ca").is_err());
        let ca2_p = tmp.path().join("ca2.pem");
        std::fs::write(&ca2_p, &pki2.ca_pem).unwrap();
        assert!(root_store.reload_pem_file(&ca2_p).is_ok());
        let ch_ca2 = connect_mtls_channel(
            &srv2_ep,
            spiffe_only_tls,
            None,
            TransportTimeouts::default(),
        )
        .await
        .expect("server signed by CA-2 must succeed after reload_pem_file");
        assert_eq!(
            NodeServiceClient::new(ch_ca2)
                .get_node_info(GetNodeInfoRequest {})
                .await
                .unwrap()
                .into_inner()
                .node_id,
            "node-test-01"
        );
        srv2_handle.abort();
    }

    #[tokio::test]
    async fn connect_mtls_channel_lazy_validates_timeouts_and_connects_after_server_start() {
        let pki = TestPki::new();
        let (srv_cert, srv_key, _) = pki.issue_server(
            &["spiffe://ibitus.internal/system/oquenad"],
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let (cli_cert, cli_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/lazy");
        let materials = MtlsClientMaterials::new(pki.ca_pem.clone(), cli_cert, cli_key);
        let client_tls = build_oquenad_client_config(&materials, "ibitus.internal").unwrap();

        // Reserve an ephemeral port and close the listener so server is initially absent.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ep = GatewayEndpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap();

        // Zero connect/handshake/explicit-rpc timeouts must fail closed.
        assert!(
            connect_mtls_channel_lazy(
                &ep,
                client_tls.clone(),
                None,
                TransportTimeouts {
                    connect: Duration::ZERO,
                    ..TransportTimeouts::default()
                },
                None,
            )
            .is_err()
        );
        assert!(
            connect_mtls_channel_lazy(
                &ep,
                client_tls.clone(),
                None,
                TransportTimeouts::default(),
                Some(Duration::ZERO),
            )
            .is_err()
        );

        // Constructing lazy channel succeeds before server accepts.
        let lazy_ch = connect_mtls_channel_lazy(
            &ep,
            client_tls,
            Some("localhost"),
            TransportTimeouts::default(),
            None,
        )
        .expect("lazy channel must construct while server is down");

        // Now bind the reserved port with the real PQ-mTLS server and invoke an RPC.
        let srv_tls = build_test_server_tls(&pki.ca_pem, &srv_cert, &srv_key, true);
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_tls);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let Ok(tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                if tx
                    .send(Ok::<_, std::io::Error>(MockTlsStream(tls)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let router = tonic::transport::Server::builder()
            .add_service(crate::v0::node_service_server::NodeServiceServer::new(
                MockNodeService {
                    delay: Duration::ZERO,
                },
            ))
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx));
        let srv_task = tokio::spawn(router);

        let info = NodeServiceClient::new(lazy_ch)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .expect("lazy channel must connect once server starts")
            .into_inner();
        assert_eq!(info.node_id, "node-test-01");

        accept_task.abort();
        srv_task.abort();
    }
}
