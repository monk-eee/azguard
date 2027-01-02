//! Implementations of Azguard operational CLI subcommands (`token`, `keys`, `ca`).

use azguard_oidc::claims::IdentityType;
use azguard_oidc::oauth::WORKLOAD_IDENTITY_AUDIENCE;
use azuniverse_runtime::{AdminToken, prepare_data_dir, write_private_file, write_public_file};
use ohno::{AppError, IntoAppError as _};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ADMIN_RESPONSE_BYTES: usize = 256 * 1024;

/// The running Azguard admin listener a command calls, and the token it sends.
pub struct AdminTarget {
    /// A connectable admin address: an unspecified address becomes loopback.
    pub addr: SocketAddr,
    /// The admin API token, if one was found (azuniverse ADR-0031).
    pub token: Option<AdminToken>,
}

/// Arguments for `azguard token mint`.
pub struct TokenMintOptions {
    pub audience: String,
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub scp: Option<String>,
    pub upn: Option<String>,
    pub oid: Option<String>,
    pub idtyp: Option<IdentityType>,
    pub ttl: Option<i64>,
    pub json: bool,
}

/// Arguments for `azguard token federated`.
pub struct TokenFederatedOptions {
    pub subject: String,
    pub audience: String,
    pub issuer: Option<String>,
    pub tenant: Option<String>,
    pub ttl: Option<i64>,
    pub out: Option<std::path::PathBuf>,
}

/// Calls `POST /admin/tokens/mint` on the running Azguard admin listener and prints the token or JSON.
///
/// # Errors
///
/// Returns [`AppError`] if the admin server is unreachable or returns a non-200 status.
pub fn run_token_mint(admin: &AdminTarget, opts: &TokenMintOptions) -> Result<(), AppError> {
    let mut payload = json!({
        "audience": opts.audience,
        "roles": opts.roles,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(t) = &opts.tenant {
            obj.insert("tenant".to_owned(), json!(t));
        }
        if let Some(s) = &opts.scp {
            obj.insert("scp".to_owned(), json!(s));
        }
        if let Some(u) = &opts.upn {
            obj.insert("upn".to_owned(), json!(u));
        }
        if let Some(o) = &opts.oid {
            obj.insert("oid".to_owned(), json!(o));
        }
        if let Some(idtyp) = opts.idtyp {
            obj.insert("idtyp".to_owned(), json!(idtyp));
        }
        if let Some(ttl) = opts.ttl {
            obj.insert("ttl_secs".to_owned(), json!(ttl));
        }
    }

    let (status, body) = admin_post_json(admin, "/admin/tokens/mint", Some(&payload))?;
    if status != 200 {
        return Err(ohno::app_err!(
            "Azguard /admin/tokens/mint returned HTTP {status}: {body}"
        ));
    }
    if opts.json {
        println!("{body}");
        return Ok(());
    }
    let parsed: Value =
        serde_json::from_str(&body).into_app_err("invalid JSON from /admin/tokens/mint")?;
    let token = parsed
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| ohno::app_err!("missing access_token in /admin/tokens/mint response"))?;
    println!("{token}");
    Ok(())
}

/// Mints a signed RS256 OIDC federated assertion via `POST /admin/tokens/mint` and prints it or
/// writes it atomically to `--out` for `AZURE_FEDERATED_TOKEN_FILE`. Only the current user can
/// open that file.
///
/// # Errors
///
/// Returns [`AppError`] on admin HTTP error or file write failure.
pub fn run_token_federated(
    admin: &AdminTarget,
    opts: &TokenFederatedOptions,
) -> Result<(), AppError> {
    if opts.subject.trim().is_empty() {
        return Err(ohno::app_err!("--subject must not be empty"));
    }
    let audience = if opts.audience.trim().is_empty() {
        WORKLOAD_IDENTITY_AUDIENCE.to_owned()
    } else {
        opts.audience.clone()
    };
    let mut payload = json!({
        "audience": audience,
        "sub": opts.subject,
        "oid": opts.subject,
        "idtyp": "app",
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(iss) = &opts.issuer {
            obj.insert("issuer".to_owned(), json!(iss));
        }
        if let Some(t) = &opts.tenant {
            obj.insert("tenant".to_owned(), json!(t));
        }
        if let Some(ttl) = opts.ttl {
            obj.insert("ttl_secs".to_owned(), json!(ttl));
        }
    }

    let (status, body) = admin_post_json(admin, "/admin/tokens/mint", Some(&payload))?;
    if status != 200 {
        return Err(ohno::app_err!(
            "Azguard /admin/tokens/mint returned HTTP {status}: {body}"
        ));
    }
    let parsed: Value =
        serde_json::from_str(&body).into_app_err("invalid JSON from /admin/tokens/mint")?;
    let token = parsed
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| ohno::app_err!("missing access_token in /admin/tokens/mint response"))?;

    if let Some(dest) = &opts.out {
        write_atomic_file(dest, token.as_bytes())?;
        println!("wrote federated token to {}", dest.display());
    } else {
        println!("{token}");
    }
    Ok(())
}

/// Calls `POST /admin/keys/rotate` on the running Azguard admin listener and prints the JSON response.
///
/// # Errors
///
/// Returns [`AppError`] if the admin server is unreachable or returns a non-200 status.
pub fn run_keys_rotate(admin: &AdminTarget) -> Result<(), AppError> {
    let (status, body) = admin_post_json(admin, "/admin/keys/rotate", None)?;
    if status != 200 {
        return Err(ohno::app_err!(
            "Azguard /admin/keys/rotate returned HTTP {status}: {body}"
        ));
    }
    println!("{body}");
    Ok(())
}

/// Exports ONLY the public CA certificate PEM written by `--tls-generate` under `--location`,
/// refusing to overwrite an existing output file or leak any private key material.
///
/// # Errors
///
/// Returns [`AppError`] if format is unsupported, CA file is missing/unsafe, or `--output` exists.
pub fn run_ca_export(location: Option<&Path>, format: &str, output: &Path) -> Result<(), AppError> {
    if !format.eq_ignore_ascii_case("pem") {
        return Err(ohno::app_err!(
            "unsupported CA export format '{format}' (only 'pem' is supported)"
        ));
    }
    let dir = location.ok_or_else(|| {
        ohno::app_err!("--in-memory has no persisted CA certificate; pass --location <DIR>")
    })?;
    let source = dir.join("azguard-ca.pem");
    let meta = fs::symlink_metadata(&source).map_err(|_| {
        ohno::app_err!(
            "CA certificate not found at {} (start `azguard serve --tls-generate --location {}` first)",
            source.display(),
            dir.display()
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(ohno::app_err!(
            "refusing to read non-regular CA file {}",
            source.display()
        ));
    }

    let raw = fs::read_to_string(&source).into_app_err("failed to read azguard-ca.pem")?;
    let public_only = extract_public_certificates_pem(&raw)?;

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .into_app_err("failed to create parent directory for CA export")?;
    }

    // Claims the name, so that an existing file is never replaced.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                ohno::app_err!(
                    "refusing to overwrite existing file at {}",
                    output.display()
                )
            } else {
                ohno::app_err!("failed to create {}: {err}", output.display())
            }
        })?;
    if let Err(error) = write_public_file(output, public_only.as_bytes()) {
        let _ = fs::remove_file(output);
        return Err(ohno::app_err!(
            "failed to write {}: {error}",
            output.display()
        ));
    }
    println!("exported public CA certificate to {}", output.display());
    Ok(())
}

fn extract_public_certificates_pem(raw: &str) -> Result<String, AppError> {
    if raw.contains("PRIVATE KEY") {
        return Err(ohno::app_err!(
            "refusing to export CA file containing private key material"
        ));
    }
    let mut out = String::new();
    let mut in_cert = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
        }
        if in_cert {
            out.push_str(trimmed);
            out.push('\n');
        }
        if trimmed == "-----END CERTIFICATE-----" {
            in_cert = false;
        }
    }
    if out.is_empty() || in_cert {
        return Err(ohno::app_err!(
            "no complete public X.509 CERTIFICATE PEM block found in azguard-ca.pem"
        ));
    }
    Ok(out)
}

fn write_atomic_file(dest: &Path, content: &[u8]) -> Result<(), AppError> {
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(ohno::app_err!(
            "refusing to write federated token through symlink {}",
            dest.display()
        ));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Only for a new folder: this also warns about a shared one, and that may well be `/tmp`.
    if !parent.is_dir() {
        prepare_data_dir(parent)
            .into_app_err("failed to create parent directory for federated token")?;
    }
    write_private_file(dest, content)
        .map_err(|error| ohno::app_err!("failed to write {}: {error}", dest.display()))?;
    Ok(())
}

fn admin_post_json(
    admin: &AdminTarget,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, String), AppError> {
    let payload = match body {
        Some(v) => serde_json::to_vec(v).into_app_err("failed to serialize admin request JSON")?,
        None => Vec::new(),
    };
    let admin_addr = admin.addr;
    let mut stream = TcpStream::connect_timeout(&admin_addr, ADMIN_IO_TIMEOUT).map_err(|err| {
        ohno::app_err!("failed to connect to Azguard admin server at http://{admin_addr}: {err}")
    })?;
    let _ = stream.set_read_timeout(Some(ADMIN_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(ADMIN_IO_TIMEOUT));

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {admin_addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(token) = &admin.token {
        req.push_str(&format!("Authorization: {}\r\n", token.bearer()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .into_app_err("failed to send admin request headers")?;
    if !payload.is_empty() {
        stream
            .write_all(&payload)
            .into_app_err("failed to send admin request body")?;
    }

    let mut raw = Vec::new();
    stream
        .take(MAX_ADMIN_RESPONSE_BYTES as u64)
        .read_to_end(&mut raw)
        .into_app_err("failed to read admin server response")?;
    let text = String::from_utf8(raw).into_app_err("non-UTF-8 response from admin server")?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| ohno::app_err!("malformed HTTP response from admin server"))?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ohno::app_err!("malformed HTTP status line from admin server"))?;
    let is_chunked = head.lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded = if is_chunked {
        decode_chunked_body(resp_body)?
    } else {
        resp_body.to_owned()
    };
    Ok((status, decoded))
}

fn decode_chunked_body(raw: &str) -> Result<String, AppError> {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let Some((size_line, after_size)) = rest.split_once("\r\n") else {
            return Err(ohno::app_err!("malformed chunked HTTP body"));
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ohno::app_err!("invalid chunk size '{size_hex}'"))?;
        if size == 0 {
            break;
        }
        if after_size.len() < size + 2 {
            return Err(ohno::app_err!("truncated chunked HTTP body"));
        }
        out.push_str(&after_size[..size]);
        rest = &after_size[size + 2..];
    }
    Ok(out)
}
