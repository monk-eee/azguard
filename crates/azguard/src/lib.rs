//! Azguard server runtime, Entra OIDC/OAuth2/MI HTTP server, and CLI entrypoints.

pub mod admin_directory;
pub mod admin_ext;
pub mod cli;
pub mod cli_ops;
mod client_auth;
pub mod conformance;
pub mod faults;
pub mod graph_directory;
pub mod graph_shim;
pub mod host_reg;
pub mod http;
pub mod http_grants;
pub mod http_guard;
pub mod http_identity;
pub mod http_obo;
pub mod login_ui;
pub mod seed;
pub mod store;
pub mod store_directory;
pub mod store_enterprise;
pub mod store_grants;
pub mod store_keys;
pub mod tls;

use crate::admin_ext::{AdminExtState, admin_ext_router};
use crate::faults::faults_admin_router;
pub use crate::host_reg::HostAdmin;
use crate::host_reg::HostRegistration;
use crate::http::{HttpState, build_http_router};
use crate::store::GuardStore;
use crate::tls::{TlsBundle, prepare_tls};
use azuniverse_clock::{Clock, SystemClock, TestClock};
use azuniverse_runtime::{
    Admin, AdminAccess, AdminAuth, AdminTokenSource, AllowedHost, HealthRegistry, PanicGuard,
    RuntimeConfig, Shutdown, TlsListener, bind_admin, exec, serve_admin_guarded,
    serve_arty_guarded, shutdown_on_signal,
};
use azuniverse_store::{DiskLayout, Location};
use ohno::{AppError, IntoAppError as _};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tracing::{info, warn};

/// Default Entra OIDC/OAuth2/MI HTTP(S) port in the Azuniverse `10050` block.
pub const DEFAULT_PORT: u16 = 10050;
/// Default Azuniverse admin port in the Azuniverse `10050` block.
pub const DEFAULT_ADMIN_PORT: u16 = 10051;
/// Default local Managed Identity secret when `--managed-identity-secret` is omitted.
pub const DEFAULT_MANAGED_IDENTITY_SECRET: &str = "azguard-local-identity-secret";

/// From here on, a start mentions the old keys that are never deleted automatically.
const MANY_OLD_KEYS: i64 = 50;

/// Server configuration resolved from CLI flags or programmatic callers.
pub struct ServerOptions {
    pub runtime: RuntimeConfig,
    pub port: u16,
    pub public_url: Option<String>,
    pub tls: Option<azuniverse_tls::Settings>,
    pub tls_hosts: Vec<String>,
    pub managed_identity: bool,
    pub managed_identity_secret: Option<String>,
    pub managed_identity_roles: Vec<String>,
    pub graph_shim: bool,
    /// Extra names the sign-in and token listener answers to.
    pub allow_hosts: Vec<AllowedHost>,
    /// Who may call the admin listener.
    pub admin_access: AdminAccess,
    /// The bearer token every admin route except `/healthz` and `/readyz` requires, from
    /// [`RuntimeConfig::load_admin_token`]; for `--in-memory` it also owns the temporary
    /// token folder.
    pub admin_auth: AdminAuth,
    pub allow_remote_admin_mint: bool,
    /// Optional supervising `azuniverse` host to register with (`AZUNIVERSE_ADMIN_URL`).
    pub host_admin: Option<HostAdmin>,
    pub shutdown_on_stdin_eof: bool,
}

/// Running Azguard HTTP(S) and admin listeners.
pub struct RunningServer {
    pub http_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub is_tls: bool,
    pub base_url: String,
    pub ca_certificate_pem: Option<String>,
    pub ca_pem_path: Option<PathBuf>,
    pub managed_identity_secret: Option<String>,
    pub store: GuardStore,
    pub test_clock: Option<Arc<TestClock>>,
    pub shutdown: Shutdown,
    host_reg: Option<HostRegistration>,
    http_task: exec::JoinHandle<()>,
    admin_task: exec::JoinHandle<Result<(), std::io::Error>>,
    _tls_temp_dir: Option<TempDir>,
}

impl RunningServer {
    /// Triggers graceful shutdown, deregisters from any supervising host, and awaits listener tasks.
    pub async fn stop(self) {
        if let Some(reg) = &self.host_reg {
            reg.deregister().await;
        }
        self.shutdown.trigger();
        let _ = self.http_task.await;
        let _ = self.admin_task.await;
    }
}

/// Starts Azguard's SQLite WAL store, Entra HTTP(S) listener, and Azuniverse admin server on `arty`.
///
/// # Errors
///
/// Returns [`AppError`] if storage, seeding, TLS preparation, or socket binding fails, or if
/// `--allow-remote-admin-mint` is given with a non-loopback `--bind` but no `--admin-bind`.
pub async fn start_server(
    options: &ServerOptions,
    clock: Arc<dyn Clock>,
    test_clock: Option<Arc<TestClock>>,
) -> Result<RunningServer, AppError> {
    check_remote_admin_mint(&options.runtime, options.allow_remote_admin_mint)?;
    let location = match &options.runtime.location {
        Some(dir) => Location::Disk(DiskLayout {
            directory: dir.clone(),
            database: "azguard.db".to_owned(),
            lock: "azguard.lock".to_owned(),
        }),
        None => Location::Memory,
    };
    let store = GuardStore::open(location, Arc::clone(&clock), exec::spawner())
        .await
        .into_app_err("failed to open Azguard SQLite store")?;

    if let Some(seed_path) = &options.runtime.seed {
        let summary = crate::seed::apply_seed_file(&store, seed_path).await?;
        info!(
            tenants = summary.tenants,
            apps = summary.apps,
            users = summary.users,
            assignments = summary.assignments,
            path = %seed_path.display(),
            "Applied Azguard seed file"
        );
    }

    let tls_bundle: Option<TlsBundle> = match &options.tls {
        Some(settings) => {
            let owned = match settings {
                azuniverse_tls::Settings::Generate => azuniverse_tls::Settings::Generate,
                azuniverse_tls::Settings::Pem { cert, key } => azuniverse_tls::Settings::Pem {
                    cert: cert.clone(),
                    key: key.clone(),
                },
                azuniverse_tls::Settings::Pfx { path, password } => azuniverse_tls::Settings::Pfx {
                    path: path.clone(),
                    password: password.clone(),
                },
            };
            // Clients check the certificate with the real time, whatever the test clock says.
            let now = SystemTime::now();
            let bind_ip = options.runtime.bind;
            let data_dir = options.runtime.location.clone();
            let extra_hosts = options.tls_hosts.clone();
            let prepared = exec::spawn_blocking(move || {
                prepare_tls(&owned, data_dir.as_deref(), bind_ip, &extra_hosts, now)
            })
            .await
            .into_app_err("TLS preparation task failed")??;
            Some(prepared)
        }
        None => None,
    };

    let is_tls = tls_bundle.is_some();
    let (http_tls, ca_certificate_pem, ca_pem_path, certificate_names, tls_temp_dir) =
        match tls_bundle {
            Some(bundle) => (
                Some(bundle.http_acceptor),
                bundle.ca_certificate_pem,
                bundle.ca_pem_path,
                bundle.certificate_names,
                bundle._temp_dir,
            ),
            None => (None, None, None, Vec::new(), None),
        };

    let http_bind = SocketAddr::new(options.runtime.bind, options.port);
    let http_listener = TcpListener::bind(http_bind)
        .await
        .into_app_err("failed to bind Azguard Entra listener")?;
    let http_addr = http_listener
        .local_addr()
        .into_app_err("failed to inspect Azguard listener address")?;

    let scheme = if is_tls { "https" } else { "http" };
    let base_url = options
        .public_url
        .clone()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| format!("{scheme}://{http_addr}"));

    let faults = options.runtime.fault_injection.then(|| {
        Arc::new(azuniverse_faults::Faults::new(
            options.runtime.fault_seed.unwrap_or(0),
        ))
    });

    let mi_secret = options.managed_identity.then(|| {
        options
            .managed_identity_secret
            .clone()
            .unwrap_or_else(|| DEFAULT_MANAGED_IDENTITY_SECRET.to_owned())
    });

    let http_router = build_http_router(HttpState {
        store: store.clone(),
        clock: Arc::clone(&clock),
        default_base_url: base_url.clone(),
        managed_identity_secret: mi_secret.clone(),
        managed_identity_roles: options.managed_identity_roles.clone(),
        graph_shim: options.graph_shim,
        faults: faults.clone(),
        own_address: http_guard::OwnAddress::new(is_tls, http_addr.port())
            .with_names(http_guard::configured_names(options, &certificate_names)),
    });
    let http_router = http_guard::protect(http_router, options, &certificate_names);

    let shutdown = Shutdown::new();

    // A panic ends only its own request. Codes and tokens are used up last, and each change
    // is one transaction, so nothing is left half done.
    let panics = PanicGuard::new(|panic| tracing::error!("{panic}"));
    let health = HealthRegistry::new();
    health.register(Arc::new(panics.clone()));

    // Serve Entra OIDC/OAuth2/MI router directly on `arty` via `serve_arty_guarded`.
    let http_shutdown = shutdown.clone();
    let http_task = match http_tls {
        Some(acceptor) => exec::spawn(serve_arty_guarded(
            TlsListener::new(http_listener, acceptor),
            http_router,
            http_shutdown,
            panics.clone(),
        )),
        None => exec::spawn(serve_arty_guarded(
            http_listener,
            http_router,
            http_shutdown,
            panics.clone(),
        )),
    };

    // Bind and serve the Azuniverse admin server on port 10051.
    let admin_listener = bind_admin(options.runtime.admin_addr)
        .await
        .into_app_err("failed to bind Azguard admin listener")?;
    let admin_addr = admin_listener
        .local_addr()
        .into_app_err("failed to inspect Azguard admin address")?;
    options.runtime.log_admin_address(admin_addr);
    // Remote admin changes follow the admin address, not `--bind` (azuniverse ADR-0018).
    let admin_on_loopback = options.runtime.admin_addr.ip().is_loopback();
    if options.allow_remote_admin_mint && admin_on_loopback {
        info!(
            %admin_addr,
            "--allow-remote-admin-mint has no effect: the admin API listens on loopback only"
        );
    }

    let unknown = store.keys_of_unknown_use().await;
    let unknown = unknown.into_app_err("failed to count the signing keys")?;
    if unknown >= MANY_OLD_KEYS {
        warn!(
            "{unknown} old signing keys are kept and sent to every client, because an earlier \
             version of Azguard made them and didn't record how long their tokens are valid. \
             Delete those you no longer need: GET http://{admin_addr}/admin/keys lists them, \
             and DELETE http://{admin_addr}/admin/keys/<kid> removes one"
        );
    }

    let mut admin = Admin::new(
        "azguard",
        env!("CARGO_PKG_VERSION"),
        options.admin_auth.clone(),
    )
    .with_access(options.admin_access.clone())
    .with_clock(Arc::clone(&clock))
    .with_health(health)
    .with_routes(admin_ext_router(AdminExtState {
        store: store.clone(),
        clock: Arc::clone(&clock),
        test_clock: test_clock.clone(),
        issuer_base_url: base_url.clone(),
        entra_port: http_addr.port(),
        is_tls,
        allow_token_mint: admin_on_loopback || options.allow_remote_admin_mint,
    }));
    if let Some(f) = faults {
        admin = admin.with_routes(faults_admin_router(f));
    }
    let readiness = admin.readiness();
    readiness.set_ready(true);

    let admin_shutdown = shutdown.clone();
    let admin_task = exec::spawn(async move {
        serve_admin_guarded(admin_listener, admin, admin_shutdown, panics).await
    });

    let host_reg = match &options.host_admin {
        Some(host) => {
            HostRegistration::register(
                host,
                options.admin_auth.token(),
                admin_addr,
                http_addr,
                is_tls,
                mi_secret.as_deref(),
            )
            .await
        }
        None => None,
    };

    Ok(RunningServer {
        http_addr,
        admin_addr,
        is_tls,
        base_url,
        ca_certificate_pem,
        ca_pem_path,
        managed_identity_secret: mi_secret,
        store,
        test_clock,
        shutdown,
        host_reg,
        http_task,
        admin_task,
        _tls_temp_dir: tls_temp_dir,
    })
}

/// Refuses `--allow-remote-admin-mint` with a non-loopback `--bind` until the user chose
/// `--admin-bind`: the default keeps the admin API on loopback, where the option does nothing
/// (azuniverse ADR-0018).
///
/// # Errors
///
/// Returns [`AppError`] naming `--admin-bind same` and `--admin-bind loopback`.
pub fn check_remote_admin_mint(
    runtime: &RuntimeConfig,
    allow_remote_admin_mint: bool,
) -> Result<(), AppError> {
    if allow_remote_admin_mint {
        runtime
            .require_admin_bind_choice("--allow-remote-admin-mint")
            .into_app_err("unsafe admin configuration")?;
    }
    Ok(())
}

/// Runs `azguard serve` until SIGINT/SIGTERM (or stdin EOF when `--shutdown-on-stdin-eof` is set).
///
/// # Errors
///
/// Returns [`AppError`] on startup failure.
pub async fn run_serve(options: ServerOptions) -> Result<(), AppError> {
    let shutdown_on_stdin_eof = options.shutdown_on_stdin_eof;
    let (clock, test_clock): (Arc<dyn Clock>, Option<Arc<TestClock>>) =
        match options.runtime.test_clock.to_clock() {
            Some(tc) => {
                let tc = Arc::new(tc);
                let dyn_clock: Arc<dyn Clock> = tc.clone();
                (dyn_clock, Some(tc))
            }
            None => (Arc::new(SystemClock), None),
        };

    let running = start_server(&options, clock, test_clock).await?;
    let admin_token = match (options.admin_auth.file(), &options.runtime.admin_token) {
        (Some(path), _) => std::path::absolute(path)
            .unwrap_or_else(|_| path.to_owned())
            .display()
            .to_string(),
        (None, AdminTokenSource::Variable { name, .. }) => format!("the {name} variable"),
        (None, _) => "the admin token variable".to_owned(),
    };
    info!(
        entra_url = %running.base_url,
        admin_url = %format!("http://{}", running.admin_addr),
        admin_token_from = %admin_token,
        tls = running.is_tls,
        "Azguard listening; admin API calls need Authorization: Bearer <the token from admin_token_from>"
    );
    if let Some(ca_path) = &running.ca_pem_path {
        info!(ca_pem = %ca_path.display(), "Exported local development CA certificate");
    }
    // Scripts, such as the replay of documented commands, read these lines to learn ephemeral
    // ports. One may close standard output once it has what it needs, which must not end the
    // server as `println!` would.
    let mut out = std::io::stdout();
    let scheme = if running.is_tls { "https" } else { "http" };
    let _ = writeln!(out, "azguard entra: {scheme}://{}", running.http_addr);
    let _ = writeln!(out, "azguard admin: http://{}", running.admin_addr);
    let _ = match (options.admin_auth.file(), &options.runtime.admin_token) {
        (Some(_), _) => writeln!(out, "azguard admin token file: {admin_token}"),
        (None, AdminTokenSource::Variable { name, .. }) => {
            writeln!(out, "azguard admin token variable: {name}")
        }
        (None, _) => writeln!(out, "azguard admin token: {admin_token}"),
    };

    let _ = shutdown_on_signal(running.shutdown.clone(), shutdown_on_stdin_eof).await;
    running.stop().await;
    Ok(())
}
