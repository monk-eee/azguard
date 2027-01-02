//! `azguard` command-line interface built directly on `azuniverse-runtime`.

use crate::cli_ops::{
    AdminTarget, TokenFederatedOptions, TokenMintOptions, run_ca_export, run_keys_rotate,
    run_token_federated, run_token_mint,
};
use crate::conformance;
use crate::host_reg::{HOST_TOKEN_ENV, HOST_TOKEN_FILE_ENV, HostAdmin, host_token};
use crate::http_guard::{ALLOW_ADMIN_HOST_ENV, ALLOW_HOST_ENV};
use crate::store::{DEFAULT_TENANT_ID, GUARD_SCHEMA};
use crate::{
    DEFAULT_ADMIN_PORT, DEFAULT_MANAGED_IDENTITY_SECRET, DEFAULT_PORT, ServerOptions,
    check_remote_admin_mint, run_serve,
};
use azguard_oidc::claims::IdentityType;
use azguard_oidc::oauth::WORKLOAD_IDENTITY_AUDIENCE;
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{
    AdminAccessArgs, AllowedHost, ConformanceCommand, ConformanceFormat, RuntimeArgs,
    RuntimeConfig, RuntimeDefaults, admin_get, init_logging, print_error, validate_bind_safety,
};
use azuniverse_store::{DiskLayout, inspect, require_directory};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ohno::{AppError, IntoAppError as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "azguard",
    version,
    about = "Local Microsoft Entra ID authentication emulator built on Azuniverse",
    // Without this, `--help` shows the flattened `RuntimeArgs` doc comment as the description.
    long_about = None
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
    /// Mint Entra access tokens or federated OIDC assertions via a running Azguard admin server.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Manage signing keys on a running Azguard instance.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Export the public local development CA certificate created by `--tls-generate`.
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
    /// Export the canonical Azguard conformance manifest (`json` or `markdown`).
    Conformance {
        #[command(subcommand)]
        command: ConformanceCommand,
    },
}

#[derive(Subcommand, Debug)]
enum TokenCommand {
    /// Mint a signed RS256 Entra token via `POST /admin/tokens/mint`.
    Mint(TokenMintCmd),
    /// Mint a signed RS256 Workload Identity federated assertion (for `AZURE_FEDERATED_TOKEN_FILE`).
    Federated(TokenFederatedCmd),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliIdentityType {
    App,
    User,
}

impl From<CliIdentityType> for IdentityType {
    fn from(value: CliIdentityType) -> Self {
        match value {
            CliIdentityType::App => Self::App,
            CliIdentityType::User => Self::User,
        }
    }
}

#[derive(Args, Debug)]
struct TokenMintCmd {
    /// Target audience (`aud` claim, e.g. resource client ID or `api://<guid>`).
    #[arg(long, value_name = "AUD")]
    audience: String,
    /// Tenant GUID, name, or domain (defaults to the first/default tenant).
    #[arg(long, value_name = "TENANT")]
    tenant: Option<String>,
    /// Application or user roles to include in the `roles` claim (repeatable or comma-separated).
    #[arg(long = "roles", value_name = "ROLE", value_delimiter = ',')]
    roles: Vec<String>,
    /// Delegated scope string (`scp` claim).
    #[arg(long, value_name = "SCOPE")]
    scp: Option<String>,
    /// User Principal Name (`upn` / `preferred_username` claim).
    #[arg(long, value_name = "UPN")]
    upn: Option<String>,
    /// Object ID (`oid` / `sub` claim).
    #[arg(long, value_name = "OID")]
    oid: Option<String>,
    /// Token identity type (`app` or `user`).
    #[arg(long, value_enum)]
    idtyp: Option<CliIdentityType>,
    /// Token lifetime in seconds.
    #[arg(long, value_name = "SECS")]
    ttl: Option<i64>,
    /// Output full JSON response instead of the raw JWT string.
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct TokenFederatedCmd {
    /// Federated workload subject (`sub` claim, e.g. `system:serviceaccount:default:my-sa`).
    #[arg(long, value_name = "SUB")]
    subject: String,
    /// Target audience (`aud` claim, defaults to `api://AzureADTokenExchange`).
    #[arg(long, value_name = "AUD", default_value = WORKLOAD_IDENTITY_AUDIENCE)]
    audience: String,
    /// Optional explicit OIDC issuer URL (`iss` claim).
    #[arg(long, value_name = "URL")]
    issuer: Option<String>,
    /// Tenant GUID, name, or domain (defaults to the first/default tenant).
    #[arg(long, value_name = "TENANT")]
    tenant: Option<String>,
    /// Token lifetime in seconds.
    #[arg(long, value_name = "SECS")]
    ttl: Option<i64>,
    /// Optional file path to write the assertion atomically (for `AZURE_FEDERATED_TOKEN_FILE`).
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum KeysCommand {
    /// Rotate the active RSA-2048 signing key via `POST /admin/keys/rotate`.
    Rotate,
}

#[derive(Subcommand, Debug)]
enum CaCommand {
    /// Export ONLY the public CA certificate PEM generated under `--location` (refuses overwrite).
    Export(CaExportCmd),
}

#[derive(Args, Debug)]
struct CaExportCmd {
    /// Output format (only `pem` is supported).
    #[arg(long, default_value = "pem", value_name = "FORMAT")]
    format: String,
    /// Destination file path (refuses to overwrite an existing file).
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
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
    /// Azguard also answers requests addressed to these names. A wildcard covers one label, so
    /// `*.com` would trust every name directly under `.com`. Use names you control.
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
    /// Trust an extra Host name on the sign-in and token listener (no port, repeatable). Adds to
    /// `AZGUARD_ALLOW_HOST`. Local, private and `--public-url`/`--tls-host` names need no flag.
    #[arg(long, value_name = "NAME")]
    allow_host: Vec<AllowedHost>,
    #[command(flatten)]
    access: AdminAccessArgs,
    /// Allow admin changes, including `/admin/tokens/mint`, when the admin listener is on a
    /// non-loopback address (`--bind` with `--admin-bind same`, e.g. isolated containers).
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
            print_error(format_args!("error: {err}"));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    let defaults = RuntimeDefaults {
        product: "azguard",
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
            // Someone who asked for a log shouldn't run without one.
            init_logging(&runtime.log).map_err(|error| ohno::app_err!("{error}"))?;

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
            let host_admin = std::env::var(crate::host_reg::ADMIN_URL_ENV)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(|url| HostAdmin {
                    url,
                    token: host_token(
                        std::env::var(HOST_TOKEN_ENV).ok().as_deref(),
                        std::env::var_os(HOST_TOKEN_FILE_ENV).as_deref(),
                    ),
                });
            let env = |name| std::env::var(name).unwrap_or_default();
            let mut allow_hosts = cmd.allow_host;
            allow_hosts.extend(
                AllowedHost::parse_list(&env(ALLOW_HOST_ENV))
                    .into_app_err_with(|| format!("invalid {ALLOW_HOST_ENV}"))?,
            );
            let admin_access = cmd
                .access
                .resolve(Some(&env(ALLOW_ADMIN_HOST_ENV)))
                .into_app_err_with(|| format!("invalid {ALLOW_ADMIN_HOST_ENV}"))?;
            check_remote_admin_mint(&runtime, cmd.allow_remote_admin_mint)?;
            // Last, so a refused start leaves no generated token behind.
            let admin_auth = runtime
                .load_admin_token()
                .into_app_err("could not load the admin API token")?;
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
                allow_hosts,
                admin_access,
                admin_auth,
                allow_remote_admin_mint: cmd.allow_remote_admin_mint,
                host_admin,
                shutdown_on_stdin_eof: cmd.shutdown_on_stdin_eof,
            };
            block_on_with(&boot, move |_| async move { run_serve(options).await })?
        }
        Command::Status(cmd) => {
            let url = runtime.admin_url();
            let path = if cmd.ready { "/readyz" } else { "/status" };
            let resp = if cmd.ready {
                admin_get(&url, path)
            } else {
                runtime
                    .admin_client()
                    .into_app_err("could not read the admin API token")?
                    .get(path)
            }
            .into_app_err("failed to query Azguard admin server")?;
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
            println!("export AZGUARD_ADMIN_URL=\"{}\"", runtime.admin_url());
            Ok(())
        }
        Command::Token { command } => match command {
            TokenCommand::Mint(cmd) => run_token_mint(
                &admin_target(&runtime)?,
                &TokenMintOptions {
                    audience: cmd.audience,
                    tenant: cmd.tenant,
                    roles: cmd.roles,
                    scp: cmd.scp,
                    upn: cmd.upn,
                    oid: cmd.oid,
                    idtyp: cmd.idtyp.map(Into::into),
                    ttl: cmd.ttl,
                    json: cmd.json,
                },
            ),
            TokenCommand::Federated(cmd) => run_token_federated(
                &admin_target(&runtime)?,
                &TokenFederatedOptions {
                    subject: cmd.subject,
                    audience: cmd.audience,
                    issuer: cmd.issuer,
                    tenant: cmd.tenant,
                    ttl: cmd.ttl,
                    out: cmd.out,
                },
            ),
        },
        Command::Keys { command } => match command {
            KeysCommand::Rotate => run_keys_rotate(&admin_target(&runtime)?),
        },
        Command::Ca { command } => match command {
            CaCommand::Export(cmd) => {
                run_ca_export(runtime.location.as_deref(), &cmd.format, &cmd.output)
            }
        },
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

/// The admin listener `serve` binds with the same flags and variables, and its token, found the
/// way `serve` finds it but never created (azuniverse ADR-0018, ADR-0031).
fn admin_target(runtime: &RuntimeConfig) -> Result<AdminTarget, AppError> {
    let url = runtime.admin_url();
    let addr = url
        .strip_prefix("http://")
        .and_then(|authority| authority.parse::<SocketAddr>().ok())
        .ok_or_else(|| ohno::app_err!("invalid Azguard admin URL {url}"))?;
    let token = runtime
        .find_admin_token()
        .into_app_err("could not read the admin API token")?;
    Ok(AdminTarget { addr, token })
}
