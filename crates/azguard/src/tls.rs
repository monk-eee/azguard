//! TLS listener and certificate preparation over `azuniverse-tls` (`=0.3.0`) and `tokio-rustls`.

use axum::serve::Listener;
use azuniverse_tls::{PreparedTls, Settings};
use ohno::{AppError, IntoAppError as _};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::warn;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Prepared `ring`-backed TLS acceptor and optional local CA PEM for Azguard HTTPS serving.
pub struct TlsBundle {
    pub http_acceptor: TlsAcceptor,
    pub ca_certificate_pem: Option<String>,
    pub ca_pem_path: Option<PathBuf>,
    /// DNS names in a certificate the operator supplied; empty for a generated one.
    pub certificate_names: Vec<String>,
    pub(crate) _temp_dir: Option<TempDir>,
}

/// Synchronously loads or generates TLS identities using `azuniverse-tls`.
///
/// Must be called off async executor threads (e.g. via `azuniverse_runtime::exec::spawn_blocking`).
///
/// # Errors
///
/// Returns [`AppError`] if certificate generation, loading, or PEM export fails.
pub fn prepare_tls(
    settings: &Settings,
    data_dir: Option<&Path>,
    bind_ip: IpAddr,
    extra_hosts: &[String],
    now: SystemTime,
) -> Result<TlsBundle, AppError> {
    let (dir_path, temp_dir) = match data_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)
                .into_app_err("failed to create Azguard data directory for TLS")?;
            (dir.to_path_buf(), None)
        }
        None => {
            let tmp = TempDir::new().into_app_err("failed to create ephemeral TLS directory")?;
            let canonical = std::fs::canonicalize(tmp.path())
                .into_app_err("failed to canonicalize ephemeral TLS directory")?;
            (canonical, Some(tmp))
        }
    };

    let bind_str = bind_ip.to_string();
    let mut sans: Vec<&str> = Vec::with_capacity(extra_hosts.len() + 2);
    sans.push(bind_str.as_str());
    sans.push("azguard");
    for h in extra_hosts {
        sans.push(h.as_str());
    }

    let PreparedTls {
        mut config,
        ca_certificate_pem,
    } = settings
        .build(&dir_path, &sans, now)
        .into_app_err("failed to prepare TLS identity via azuniverse-tls")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let certificate_names = settings
        .certificate_names()
        .into_app_err("failed to read the names in the TLS certificate")?;

    let ca_pem_path = if let Some(pem) = &ca_certificate_pem {
        let path = dir_path.join("azguard-ca.pem");
        std::fs::write(&path, pem).into_app_err("failed to write azguard-ca.pem")?;
        Some(path)
    } else {
        None
    };

    Ok(TlsBundle {
        http_acceptor: TlsAcceptor::from(Arc::new(config)),
        ca_certificate_pem,
        ca_pem_path,
        certificate_names,
        _temp_dir: temp_dir,
    })
}

/// [`axum::serve::Listener`] wrapper over [`TcpListener`] + [`TlsAcceptor`] for `serve_arty`.
pub struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl TlsListener {
    /// Creates a new TLS listener wrapping an already-bound TCP listener.
    #[must_use]
    pub const fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self { tcp, acceptor }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.tcp.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "TCP accept error on Azguard HTTPS listener");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, self.acceptor.accept(stream)).await {
                Ok(Ok(tls_stream)) => return (tls_stream, addr),
                Ok(Err(err)) => {
                    warn!(peer = %addr, error = %err, "HTTPS TLS handshake failed");
                }
                Err(_) => {
                    warn!(peer = %addr, "HTTPS TLS handshake timed out");
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
