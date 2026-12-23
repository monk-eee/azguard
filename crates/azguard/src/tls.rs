//! Certificate preparation over `azuniverse-tls`.

use azuniverse_runtime::{keep_private_or_warn, prepare_data_dir, write_public_file};
use azuniverse_tls::{PreparedTls, Settings};
use ohno::{AppError, IntoAppError as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tempfile::TempDir;
use tokio_rustls::TlsAcceptor;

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
            prepare_data_dir(dir)
                .into_app_err("failed to create Azguard data directory for TLS")?;
            (dir.to_path_buf(), None)
        }
        None => {
            let tmp = TempDir::new().into_app_err("failed to create ephemeral TLS directory")?;
            keep_private_or_warn(tmp.path());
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
        write_public_file(&path, pem.as_bytes()).into_app_err("failed to write azguard-ca.pem")?;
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
