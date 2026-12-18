// SPDX-License-Identifier: Apache-2.0
//! Shared PQ-TLS 1.3 mutual-TLS / UDS client connector for `quatiara.v0` services.
//!
//! Enforces strict endpoint parsing, non-empty PEM credential validation with key zeroization,
//! TLS 1.3-only post-quantum `aws-lc-rs` cryptography, mandatory `h2` ALPN negotiation,
//! endpoint-derived SNI, peer `spiffe://<trust_domain>/system/oquenad` SAN pinning, and explicit
//! connect/handshake/RPC timeouts.

use std::fmt;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use thiserror::Error;
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::spiffe::{SpiffeError, SpiffeId};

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
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(TransportError::InvalidEndpoint(raw.to_owned()));
        }

        if let Some(path_str) = raw.strip_prefix("unix://") {
            if !path_str.starts_with('/')
                || path_str.ends_with('/')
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

fn parse_nonzero_port(port_str: &str, raw: &str) -> Result<u16, TransportError> {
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

    /// Reads PEM-encoded CA bundle, client certificate chain, and private key from disk.
    pub fn from_pem_files(
        ca_path: &Path,
        client_cert_path: &Path,
        client_key_path: &Path,
    ) -> Result<Self, TransportError> {
        let ca_pem = std::fs::read(ca_path).map_err(|e| {
            TransportError::Pem(format!("failed to read CA '{}': {e}", ca_path.display()))
        })?;
        let client_cert_pem = std::fs::read(client_cert_path).map_err(|e| {
            TransportError::Pem(format!(
                "failed to read client cert '{}': {e}",
                client_cert_path.display()
            ))
        })?;
        let client_key_pem = std::fs::read(client_key_path).map_err(|e| {
            TransportError::Pem(format!(
                "failed to read client key '{}': {e}",
                client_key_path.display()
            ))
        })?;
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

/// Extracts and validates the single `spiffe://` URI SAN from a DER-encoded X.509 certificate.
pub fn extract_single_spiffe_san(cert_der: &[u8]) -> Result<SpiffeId, TransportError> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| TransportError::Tls(format!("invalid X.509 certificate: {e}")))?;

    let san = cert
        .subject_alternative_name()
        .map_err(|e| TransportError::Tls(format!("invalid X.509 SAN extension: {e}")))?
        .ok_or_else(|| {
            TransportError::Tls("server certificate missing SubjectAlternativeName".to_owned())
        })?;

    let mut spiffe_uris = san.value.general_names.iter().filter_map(|gn| match gn {
        GeneralName::URI(uri) if uri.starts_with("spiffe://") => Some(*uri),
        _ => None,
    });

    let first = spiffe_uris.next().ok_or_else(|| {
        TransportError::Tls("server certificate contains no spiffe:// URI SAN".to_owned())
    })?;

    if spiffe_uris.next().is_some() {
        return Err(TransportError::Tls(
            "server certificate contains multiple spiffe:// URI SANs".to_owned(),
        ));
    }

    Ok(SpiffeId::parse(first)?)
}

#[derive(Debug)]
struct SpiffeServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_spiffe: SpiffeId,
}

impl ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let actual = extract_single_spiffe_san(end_entity.as_ref())
            .map_err(|e| RustlsError::General(e.to_string()))?;
        if actual != self.expected_spiffe {
            return Err(RustlsError::General(format!(
                "peer SPIFFE SAN '{actual}' does not match expected '{}'",
                self.expected_spiffe
            )));
        }
        Ok(verified)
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
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` configured for post-quantum `aws-lc-rs`,
/// mandatory `h2` ALPN, non-empty CA/client PEM validation, and server SPIFFE SAN pinning.
pub fn build_mtls_client_config(
    materials: &MtlsClientMaterials,
    expected_server_spiffe: &SpiffeId,
) -> Result<Arc<ClientConfig>, TransportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(&materials.ca_pem) {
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

    let webpki_verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| TransportError::Tls(e.to_string()))?;
    let spiffe_verifier = Arc::new(SpiffeServerCertVerifier {
        inner: webpki_verifier,
        expected_spiffe: expected_server_spiffe.clone(),
    });

    let client_certs = CertificateDer::pem_slice_iter(&materials.client_cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Pem(e.to_string()))?;
    if client_certs.is_empty() {
        return Err(TransportError::Pem(
            "client certificate bundle contains no valid certificates".to_owned(),
        ));
    }

    let client_key = PrivateKeyDer::from_pem_slice(&materials.client_key_pem)
        .map_err(|e| TransportError::Pem(e.to_string()))?;

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(spiffe_verifier)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    Ok(Arc::new(cfg))
}

/// Connects an mTLS HTTP/2 `tonic::transport::Channel` to `endpoint` enforcing `sni_override`
/// (or endpoint-derived SNI), TLS 1.3 handshake deadline, `h2` ALPN, and per-RPC timeout.
pub async fn connect_mtls_channel(
    endpoint: &GatewayEndpoint,
    client_tls: Arc<ClientConfig>,
    sni_override: Option<&str>,
    timeouts: TransportTimeouts,
) -> Result<Channel, TransportError> {
    let sni_host = sni_override.unwrap_or_else(|| endpoint.default_sni());
    let sni = ServerName::try_from(sni_host.to_owned())
        .map_err(|e| TransportError::Tls(format!("invalid TLS SNI '{sni_host}': {e}")))?;
    let connector = TlsConnector::from(client_tls);

    let tonic_endpoint = Endpoint::from_shared(endpoint.endpoint_uri())?
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.rpc);

    let channel = match endpoint {
        GatewayEndpoint::Unix(path) => {
            let path = path.clone();
            tonic_endpoint
                .connect_with_connector(service_fn(move |_| {
                    let path = path.clone();
                    let connector = connector.clone();
                    let sni = sni.clone();
                    async move {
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
    }

    fn build_test_server_tls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        with_h2_alpn: bool,
    ) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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

        for bad in [
            "",
            "http://localhost:7443",
            "https://[::1]",
            "https://[::1]:0",
            "https://[not-ipv6]:7443",
            "https://:7443",
            "https://host",
            "https://host:0",
            "https://host:99999",
            "https://host:7443/extra",
            "https://host:7443//",
            "https://user@host:7443",
            "https://host:7443?q=1",
            "https://host:7443#frag",
            "https://a:b:7443",
            "https://host]:7443",
            "https://bad host:7443",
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

        // Direct PEM file loader test.
        let tmp = std::env::temp_dir().join(format!("quatiara-transport-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let ca_p = tmp.join("ca.pem");
        let cert_p = tmp.join("cert.pem");
        let key_p = tmp.join("key.pem");
        std::fs::write(&ca_p, &pki.ca_pem).unwrap();
        std::fs::write(&cert_p, &cli_cert).unwrap();
        std::fs::write(&key_p, &cli_key).unwrap();
        let loaded = MtlsClientMaterials::from_pem_files(&ca_p, &cert_p, &key_p).unwrap();
        assert!(build_mtls_client_config(&loaded, &expected).is_ok());
        assert!(
            MtlsClientMaterials::from_pem_files(&tmp.join("missing"), &cert_p, &key_p).is_err()
        );
        let _ = std::fs::remove_dir_all(&tmp);

        // SPIFFE SAN extraction edge cases.
        assert_eq!(extract_single_spiffe_san(&srv_der).unwrap(), expected);
        let (_, _, mixed_uri_der) = pki.issue_server(
            &[
                "https://node-01.internal/metadata",
                "spiffe://ibitus.internal/system/oquenad",
            ],
            &["localhost"],
            &[],
        );
        assert_eq!(extract_single_spiffe_san(&mixed_uri_der).unwrap(), expected);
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

        // 2. Valid UDS connection.
        let uds_dir = std::env::temp_dir().join(format!("quatiara-uds-{}", std::process::id()));
        std::fs::create_dir_all(&uds_dir).unwrap();
        let sock_path = uds_dir.join("oquenad.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds_listener = UnixListener::bind(&sock_path).unwrap();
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
        let _ = std::fs::remove_dir_all(&uds_dir);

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
}
