//! `azguard` command-line interface built directly on `azuniverse-runtime`.

use crate::conformance;
use crate::store::{DEFAULT_TENANT_ID, GUARD_SCHEMA};
use crate::{
    DEFAULT_ADMIN_PORT, DEFAULT_MANAGED_IDENTITY_SECRET, DEFAULT_PORT, ServerOptions, run_serve,
};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{
    ConformanceCommand, ConformanceFormat, RuntimeArgs, RuntimeDefaults, admin_get, init_logging,
    validate_bind_safety,
};
use azuniverse_store::{DiskLayout, inspect, require_directory};
use clap::{Args, Parser, Subcommand};
use ohno::{AppError, IntoAppError as _};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "azguard",
    version,
    about = "Local Microsoft Entra ID authentication emulator built on Azuniverse"
)]
struct Cli {
    #[command(flatten)]
    runtime: RuntimeArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the Azguard Entra OIDC/OAuth2/MI and admin servers.
    Serve(Box<ServeCmd>),
    /// Check the status or readiness of a running Azguard instance via its admin port.
    Status(StatusCmd),
    /// Inspect the local data directory and SQLite schema version.
    Doctor,
    /// Remove the Azguard SQLite database files under `--location` (requires `--yes`).
    Reset(ResetCmd),
    /// Print ready-to-use local Entra / Managed Identity environment variables.
    Env(EnvCmd),
    /// Export the canonical Azguard conformance manifest (`json` or `markdown`).
    Conformance {
        #[command(subcommand)]
        command: ConformanceCommand,
    },
}

#[derive(Args, Debug)]
struct StatusCmd {
    /// Query `/readyz` instead of `/status` and exit non-zero unless ready (for container HEALTHCHECK).
    #[arg(long)]
    ready: bool,
}

#[derive(Args, Debug)]
struct ResetCmd {
    /// Confirm destructive deletion of local Azguard state.
    #[arg(long)]
    yes: bool,
}

#[derive(Args, Debug)]
struct EnvCmd {
    /// Entra listener port to format in printed URLs.
    #[arg(long, default_value_t = DEFAULT_PORT)]
    port: u16,
    /// Use `https://` scheme in printed URLs.
    #[arg(long)]
    https: bool,
    /// Managed-identity header secret to print in `IDENTITY_HEADER`.
    #[arg(long, default_value = DEFAULT_MANAGED_IDENTITY_SECRET)]
    managed_identity_secret: String,
}

#[derive(Args, Debug)]
struct ServeCmd {
    /// Entra OIDC/OAuth2/MI listener port (0 picks an ephemeral port; use 443 in HTTPS containers).
    #[arg(long, default_value_t = DEFAULT_PORT)]
    port: u16,
    /// Optional public issuer base URL (e.g. `http://azguard:10050` inside containers).
    #[arg(long, value_name = "URL")]
    public_url: Option<String>,
    /// Generate a local development CA and server certificate via `azuniverse-tls`.
    #[arg(long)]
    tls_generate: bool,
    /// Additional DNS SAN hostname(s) to include in generated TLS certificates (repeatable).
    #[arg(long = "tls-host", value_name = "HOST")]
    tls_hosts: Vec<String>,
    /// PEM server certificate chain path (must be paired with `--tls-key`).
    #[arg(long, value_name = "PATH")]
    tls_cert: Option<PathBuf>,
    /// PEM private key path (must be paired with `--tls-cert`).
    #[arg(long, value_name = "PATH")]
    tls_key: Option<PathBuf>,
    /// PKCS#12 (.pfx/.p12) server identity bundle path.
    #[arg(long, value_name = "PATH")]
    tls_pfx: Option<PathBuf>,
    /// Password for `--tls-pfx` (only valid with `--tls-pfx`).
    #[arg(long, value_name = "PASSWORD")]
    tls_pfx_password: Option<String>,
    /// Disable the App Service Managed Identity endpoint (`GET /metadata/identity/oauth2/token`).
    #[arg(long)]
    no_managed_identity: bool,
    /// Expected `X-IDENTITY-HEADER` secret for Managed Identity requests.
    #[arg(long, value_name = "SECRET")]
    managed_identity_secret: Option<String>,
    /// Extra role(s) stamped onto Managed Identity tokens (repeatable).
    #[arg(long = "managed-identity-role", value_name = "ROLE")]
    managed_identity_roles: Vec<String>,
    /// Enable the opt-in minimal Microsoft Graph shim (`/v1.0/me`, `/v1.0/users/{id}/memberOf`).
    #[arg(long)]
    graph_shim: bool,
    /// Explicitly allow `/admin/tokens/mint` when binding a non-loopback address (e.g., isolated containers).
    #[arg(long)]
    allow_remote_admin_mint: bool,
    /// Gracefully stop when standard input closes (used by `azuniverse up --with azguard`).
    #[arg(long)]
    shutdown_on_stdin_eof: bool,
}

/// CLI entrypoint called from `main.rs`.
pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    let defaults = RuntimeDefaults {
        admin_port: DEFAULT_ADMIN_PORT,
        location: PathBuf::from("./data"),
    };
    let runtime = cli
        .runtime
        .resolve(&defaults)
        .into_app_err("invalid Azguard runtime flags")?;

    match cli.command {
        Command::Serve(cmd) => {
            validate_bind_safety(
                &[runtime.bind, runtime.admin_addr.ip()],
                runtime.test_clock.is_enabled(),
                runtime.fault_injection,
            )
            .into_app_err("unsafe bind configuration")?;
            let _ = init_logging(&runtime.log);
            if !runtime.seismograph_monitor {
                disable_seismograph_recording();
            }
            let tls = azuniverse_tls::Settings::resolve(
                azuniverse_tls::TlsOptions {
                    cert: cmd.tls_cert,
                    key: cmd.tls_key,
                    pfx: cmd.tls_pfx,
                    pfx_password: cmd.tls_pfx_password,
                    generate: cmd.tls_generate.then_some(true),
                },
                azuniverse_tls::TlsOptions::default(),
            )
            .into_app_err("invalid TLS configuration")?;
            let host_admin_url = std::env::var(crate::host_reg::ADMIN_URL_ENV)
                .ok()
                .filter(|v| !v.trim().is_empty());
            let boot =
                BootOptions::new("azguard").with_seismograph_monitor(runtime.seismograph_monitor);
            let options = ServerOptions {
                runtime,
                port: cmd.port,
                public_url: cmd.public_url,
                tls,
                tls_hosts: cmd.tls_hosts,
                managed_identity: !cmd.no_managed_identity,
                managed_identity_secret: cmd.managed_identity_secret,
                managed_identity_roles: cmd.managed_identity_roles,
                graph_shim: cmd.graph_shim,
                allow_remote_admin_mint: cmd.allow_remote_admin_mint,
                host_admin_url,
                shutdown_on_stdin_eof: cmd.shutdown_on_stdin_eof,
            };
            block_on_with(&boot, move |_| async move { run_serve(options).await })?
        }
        Command::Status(cmd) => {
            let url = format!("http://{}", runtime.admin_addr);
            let path = if cmd.ready { "/readyz" } else { "/status" };
            let resp =
                admin_get(&url, path).into_app_err("failed to query Azguard admin server")?;
            if resp.status != 200 {
                return Err(ohno::app_err!(
                    "Azguard {path} returned HTTP {}: {}",
                    resp.status,
                    resp.body
                ));
            }
            println!("{}", resp.body);
            Ok(())
        }
        Command::Doctor => {
            let Some(dir) = runtime.location else {
                println!(
                    "mode=in-memory supported_schema={}",
                    GUARD_SCHEMA.supported()
                );
                return Ok(());
            };
            let layout = DiskLayout {
                directory: dir.clone(),
                database: "azguard.db".to_owned(),
                lock: "azguard.lock".to_owned(),
            };
            let found =
                inspect(&layout, &GUARD_SCHEMA).into_app_err("Azguard SQLite inspection failed")?;
            match found {
                Some(version) => println!(
                    "ok: {} (schema v{}, supported v{})",
                    layout.database_path().display(),
                    version,
                    GUARD_SCHEMA.supported()
                ),
                None => println!("ok: {} (not yet initialized)", dir.display()),
            }
            Ok(())
        }
        Command::Reset(cmd) => {
            if !cmd.yes {
                return Err(ohno::app_err!("refusing destructive reset without `--yes`"));
            }
            let Some(dir) = runtime.location else {
                return Err(ohno::app_err!(
                    "--in-memory has no persistent state to reset"
                ));
            };
            if !dir.exists() {
                println!("nothing to reset: {} does not exist", dir.display());
                return Ok(());
            }
            require_directory(&dir).into_app_err("unsafe Azguard data directory")?;
            for file in [
                "azguard.db",
                "azguard.db-wal",
                "azguard.db-shm",
                "azguard.lock",
            ] {
                let path = dir.join(file);
                if path.exists() {
                    std::fs::remove_file(&path)
                        .into_app_err("failed to remove Azguard state file")?;
                }
            }
            println!("removed Azguard database files in {}", dir.display());
            Ok(())
        }
        Command::Env(cmd) => {
            let scheme = if cmd.https { "https" } else { "http" };
            let base = format!("{scheme}://{}:{}", runtime.bind, cmd.port);
            println!("export AZGUARD_INSTANCE=\"{base}/\"");
            println!("export AZGUARD_TENANT_ID=\"{DEFAULT_TENANT_ID}\"");
            println!(
                "export IDENTITY_ENDPOINT=\"{base}{}\"",
                azguard_oidc::oauth::MANAGED_IDENTITY_PATH
            );
            println!("export IDENTITY_HEADER=\"{}\"", cmd.managed_identity_secret);
            println!("export AZGUARD_ADMIN_URL=\"http://{}\"", runtime.admin_addr);
            Ok(())
        }
        Command::Conformance { command } => match command {
            ConformanceCommand::Export { format } => {
                let rendered = match format {
                    ConformanceFormat::Json => conformance::export_json()?,
                    ConformanceFormat::Markdown => conformance::export_markdown()?,
                };
                println!("{rendered}");
                Ok(())
            }
        },
    }
}
