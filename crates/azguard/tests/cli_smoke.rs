//! Real-binary CLI integration tests executing the compiled `azguard` binary end-to-end.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn azguard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_azguard")
}

/// An admin token passed in `AZGUARD_ADMIN_TOKEN`.
const ADMIN_TOKEN: &str = "azadm_cli_0123456789abcdef0123456789abcdef";

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
}

/// Lets others change `path`, as on a second drive, or gives it the permissions of umask 022.
#[cfg(windows)]
fn open_up(path: &Path) {
    let inherit = if path.is_dir() { "(OI)(CI)" } else { "" };
    let status = Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg(format!("*S-1-5-32-545:{inherit}M"))
        .stdout(Stdio::null())
        .status();
    assert!(status.expect("icacls").success());
}

#[cfg(unix)]
fn open_up(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = if path.is_dir() { 0o755 } else { 0o644 };
    let mode = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, mode).expect("open up");
}

/// `icacls` saves all local users as `BU`, and the right to read as `FR`.
#[cfg(windows)]
fn permissions(file: &Path) -> String {
    let folder = tempfile::tempdir().expect("tempdir");
    let saved = folder.path().join("saved");
    let status = Command::new("icacls")
        .args([file.as_os_str(), "/save".as_ref(), saved.as_os_str()])
        .stdout(Stdio::null())
        .status();
    assert!(status.expect("icacls").success());
    let text = std::fs::read(saved).expect("saved permissions");
    let text: String = text
        .into_iter()
        .filter(|b| *b != 0)
        .map(char::from)
        .collect();
    assert!(text.contains("D:"), "{text}");
    text
}

#[cfg(windows)]
fn open_to_others(file: &Path) -> bool {
    permissions(file).contains(";;;BU)")
}

#[cfg(windows)]
fn changed_by_others(file: &Path) -> bool {
    permissions(file)
        .replace(";;FR;;;BU)", "")
        .contains(";;;BU)")
}

#[cfg(unix)]
fn open_to_others(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = std::fs::metadata(file).expect("metadata");
    metadata.permissions().mode() & 0o077 != 0
}

#[cfg(unix)]
fn changed_by_others(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = std::fs::metadata(file).expect("metadata");
    metadata.permissions().mode() & 0o022 != 0
}

#[test]
fn cli_version_env_doctor_conformance_and_reset_guard() {
    let ver = Command::new(azguard_bin())
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver.status.success());
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    assert_eq!(
        ver_str.trim(),
        format!("azguard {}", env!("CARGO_PKG_VERSION"))
    );

    let env_out = Command::new(azguard_bin())
        .arg("env")
        .output()
        .expect("run env");
    assert!(env_out.status.success());
    let env_str = String::from_utf8_lossy(&env_out.stdout);
    assert!(env_str.contains("AZGUARD_INSTANCE="));
    assert!(env_str.contains("IDENTITY_ENDPOINT="));
    assert!(env_str.contains("IDENTITY_HEADER="));

    let doc_out = Command::new(azguard_bin())
        .args(["--in-memory", "doctor"])
        .output()
        .expect("run doctor");
    assert!(doc_out.status.success());
    assert!(String::from_utf8_lossy(&doc_out.stdout).contains("supported_schema=5"));

    let conf_json = Command::new(azguard_bin())
        .args(["conformance", "export", "--format", "json"])
        .output()
        .expect("run conformance json");
    assert!(conf_json.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&conf_json.stdout).expect("valid conformance json");
    assert_eq!(parsed["product"], "Azguard");

    let conf_md = Command::new(azguard_bin())
        .args(["conformance", "export", "--format", "markdown"])
        .output()
        .expect("run conformance markdown");
    assert!(conf_md.status.success());
    assert!(String::from_utf8_lossy(&conf_md.stdout).contains("# Azguard Conformance"));

    // Reset without `--yes` must fail closed.
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_reset = Command::new(azguard_bin())
        .args(["--location", tmp.path().to_str().expect("utf8"), "reset"])
        .output()
        .expect("run reset without --yes");
    assert!(!bad_reset.status.success());
}

#[test]
fn cli_serve_status_ready_and_shutdown_on_stdin_eof() {
    let entra_port = free_port();
    let admin_port = free_port();

    let mut child = Command::new(azguard_bin())
        .args([
            "--in-memory",
            "--admin-port",
            &admin_port.to_string(),
            "serve",
            "--port",
            &entra_port.to_string(),
            "--shutdown-on-stdin-eof",
        ])
        .env("AZGUARD_ADMIN_TOKEN", ADMIN_TOKEN)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn azguard serve");

    let deadline = Instant::now() + Duration::from_secs(45);
    let mut ready = false;
    while Instant::now() < deadline {
        let out = Command::new(azguard_bin())
            .args(["--admin-port", &admin_port.to_string(), "status", "--ready"])
            .output()
            .expect("run status --ready");
        if out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "ready" {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }

    let status = |token: Option<&str>| {
        let mut command = Command::new(azguard_bin());
        command.args([
            "--in-memory",
            "--admin-port",
            &admin_port.to_string(),
            "status",
        ]);
        if let Some(token) = token {
            command.env("AZGUARD_ADMIN_TOKEN", token);
        }
        command.output().expect("run status")
    };
    let (status_out, refused) = if ready {
        (Some(status(Some(ADMIN_TOKEN))), Some(status(None)))
    } else {
        (None, None)
    };

    // Dropping stdin triggers clean `--shutdown-on-stdin-eof`; always reap child unconditionally.
    drop(child.stdin.take());
    let exit_status = if ready {
        child.wait().expect("wait for clean stdin-eof exit")
    } else {
        let _ = child.kill();
        child.wait().expect("reap killed child")
    };

    assert!(ready, "azguard status --ready did not succeed within 15s");
    let status_out = status_out.expect("status output");
    assert!(status_out.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_out.stdout).expect("valid status json");
    assert_eq!(status_json["product"], "azguard");
    assert_eq!(status_json["ready"], true);
    // Without the token, `/status` is refused and the reason says where the token is.
    let refused = refused.expect("refused status");
    assert!(!refused.status.success());
    let reason = String::from_utf8_lossy(&refused.stderr);
    assert!(
        reason.contains("HTTP 401") && reason.contains("AZGUARD_ADMIN_TOKEN"),
        "{reason}"
    );
    assert!(exit_status.success(), "unexpected exit: {exit_status}");
}

#[test]
fn cli_serve_announces_ephemeral_listeners_and_the_token_on_stdout() {
    let mut child = Command::new(azguard_bin())
        .args(["--in-memory", "--admin-port", "0", "serve", "--port", "0"])
        .arg("--shutdown-on-stdin-eof")
        .env("AZGUARD_ADMIN_TOKEN", ADMIN_TOKEN)
        .env_remove("AZGUARD_ADMIN_TOKEN_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn azguard serve");
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let (sender, announced) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let next = || announced.recv_timeout(Duration::from_secs(45));
    let (entra, admin, token) = match (next(), next(), next()) {
        (Ok(entra), Ok(admin), Ok(token)) => (entra, admin, token),
        missing => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("azguard serve did not announce its listeners: {missing:?}");
        }
    };

    let port = |line: &str, prefix: &str| -> u16 {
        let rest = line
            .strip_prefix(prefix)
            .unwrap_or_else(|| panic!("{line}"));
        rest.rsplit(':')
            .next()
            .expect("port")
            .parse()
            .expect("number")
    };
    let entra_port = port(&entra, "azguard entra: http://127.0.0.1:");
    let admin_port = port(&admin, "azguard admin: http://127.0.0.1:");
    let mut stream = TcpStream::connect(("127.0.0.1", admin_port)).expect("connect admin");
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .expect("send");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("answer");
    let entra_open = TcpStream::connect(("127.0.0.1", entra_port)).is_ok();

    drop(child.stdin.take());
    let status = child.wait().expect("wait for stdin-eof exit");
    assert_ne!(entra_port, 0);
    assert!(entra_open, "{entra}");
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.trim_end().ends_with("ready"),
        "{answer}"
    );
    assert_eq!(token, "azguard admin token variable: AZGUARD_ADMIN_TOKEN");
    assert!(status.success(), "unexpected exit: {status}");
}

#[test]
fn long_help_describes_azguard_itself() {
    let output = Command::new(azguard_bin())
        .arg("--help")
        .output()
        .expect("run azguard --help");
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(
        help.starts_with("Local Microsoft Entra ID authentication emulator built on Azuniverse"),
        "{help}"
    );
    assert!(!help.contains("Flags shared by every product"), "{help}");
}

#[test]
fn cli_token_keys_and_ca_subcommands() {
    // 1. `--help` smoke checks for all new subcommands.
    for args in [
        &["token", "mint", "--help"][..],
        &["token", "federated", "--help"][..],
        &["keys", "rotate", "--help"][..],
        &["ca", "export", "--help"][..],
    ] {
        let out = Command::new(azguard_bin())
            .args(args)
            .output()
            .expect("run --help");
        assert!(
            out.status.success(),
            "help failed for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. End-to-end execution against a live TLS-enabled server.
    let tmp = tempfile::tempdir().expect("tempdir");
    let loc_path = std::fs::canonicalize(tmp.path()).expect("canonicalize tmp");
    let loc = loc_path.to_str().expect("utf8");
    let entra_port = free_port();
    let admin_port = free_port();
    let admin_port_str = admin_port.to_string();

    let mut child = Command::new(azguard_bin())
        .args([
            "--location",
            loc,
            "--admin-port",
            &admin_port_str,
            "serve",
            "--port",
            &entra_port.to_string(),
            "--tls-generate",
            "--shutdown-on-stdin-eof",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn azguard serve --tls-generate");

    let deadline = Instant::now() + Duration::from_secs(45);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        let out = Command::new(azguard_bin())
            .args(["--admin-port", &admin_port_str, "status", "--ready"])
            .output()
            .expect("status --ready");
        if out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "ready" {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }

    let mint_raw = if ready {
        Some(
            Command::new(azguard_bin())
                .args([
                    "--location",
                    loc,
                    "--admin-port",
                    &admin_port_str,
                    "token",
                    "mint",
                    "--audience",
                    "api://orders",
                    "--roles",
                    "Orders.Read",
                    "--idtyp",
                    "app",
                ])
                .output()
                .expect("token mint"),
        )
    } else {
        None
    };

    let mint_json = if ready {
        Some(
            Command::new(azguard_bin())
                .args([
                    "--location",
                    loc,
                    "--admin-port",
                    &admin_port_str,
                    "token",
                    "mint",
                    "--audience",
                    "api://orders",
                    "--json",
                ])
                .output()
                .expect("token mint --json"),
        )
    } else {
        None
    };

    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).expect("shared folder");
    open_up(&shared);
    let fed_path = shared.join("federated.jwt");
    std::fs::write(&fed_path, "an older token").expect("older token");
    open_up(&fed_path);
    assert!(open_to_others(&fed_path));
    let new_folder = shared.join("new");
    let fed_paths = [fed_path, new_folder.join("federated.jwt")];
    let fed_outs: Vec<_> = fed_paths
        .iter()
        .filter(|_| ready)
        .map(|path| {
            Command::new(azguard_bin())
                .args([
                    "--location",
                    loc,
                    "--admin-port",
                    &admin_port_str,
                    "token",
                    "federated",
                    "--subject",
                    "system:serviceaccount:default:worker",
                    "--out",
                    path.to_str().expect("utf8"),
                ])
                .output()
                .expect("token federated")
        })
        .collect();

    let rot_out = if ready {
        Some(
            Command::new(azguard_bin())
                .args([
                    "--location",
                    loc,
                    "--admin-port",
                    &admin_port_str,
                    "keys",
                    "rotate",
                ])
                .output()
                .expect("keys rotate"),
        )
    } else {
        None
    };

    let ca_dest = shared.join("exported-ca.pem");
    let ca_out = if ready {
        Some(
            Command::new(azguard_bin())
                .args([
                    "--location",
                    loc,
                    "ca",
                    "export",
                    "--format",
                    "pem",
                    "--output",
                    ca_dest.to_str().expect("utf8"),
                ])
                .output()
                .expect("ca export"),
        )
    } else {
        None
    };
    let ca_overwrite = if ready {
        Some(
            Command::new(azguard_bin())
                .args([
                    "--location",
                    loc,
                    "ca",
                    "export",
                    "--format",
                    "pem",
                    "--output",
                    ca_dest.to_str().expect("utf8"),
                ])
                .output()
                .expect("ca export overwrite"),
        )
    } else {
        None
    };

    drop(child.stdin.take());
    if ready {
        let _ = child.wait();
    } else {
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut log = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut log);
    }

    assert!(ready, "server did not become ready");

    // The generated token is private, and the log names its file, never the token.
    let token_file = loc_path.join("admin-token");
    let token = std::fs::read_to_string(&token_file).expect("generated admin token");
    assert!(
        token.trim().starts_with("azadm_"),
        "unexpected token format"
    );
    assert!(
        !open_to_others(&token_file),
        "others can read the admin token"
    );
    assert!(log.contains("admin-token"), "{log}");
    assert!(!log.contains(token.trim()), "the log shows the admin token");

    let mint_raw = mint_raw.expect("mint_raw");
    assert!(mint_raw.status.success());
    assert_eq!(
        String::from_utf8_lossy(&mint_raw.stdout)
            .trim()
            .split('.')
            .count(),
        3
    );

    let mint_json = mint_json.expect("mint_json");
    assert!(mint_json.status.success());
    let parsed_mint: serde_json::Value =
        serde_json::from_slice(&mint_json.stdout).expect("mint json");
    assert_eq!(parsed_mint["aud"], "api://orders");

    for (path, out) in fed_paths.iter().zip(&fed_outs) {
        assert!(out.status.success());
        let fed_jwt = std::fs::read_to_string(path).expect("read fed jwt");
        assert_eq!(fed_jwt.trim().split('.').count(), 3);
        assert!(!open_to_others(path), "others can read the token");
    }
    // On Unix a new folder has the usual permissions, and only the token is closed.
    assert!(cfg!(unix) || !open_to_others(&new_folder));
    assert!(
        !open_to_others(&tmp.path().join("azguard.db")),
        "others can read the database"
    );

    let rot_out = rot_out.expect("rot_out");
    assert!(rot_out.status.success());
    let parsed_rot: serde_json::Value = serde_json::from_slice(&rot_out.stdout).expect("rot json");
    assert_eq!(parsed_rot["active_verification_keys"], 2);

    let ca_out = ca_out.expect("ca_out");
    assert!(
        ca_out.status.success(),
        "ca export failed: {}",
        String::from_utf8_lossy(&ca_out.stderr)
    );
    let ca_pem = std::fs::read_to_string(&ca_dest).expect("read exported ca");
    assert!(ca_pem.contains("-----BEGIN CERTIFICATE-----"));
    assert!(!ca_pem.contains("PRIVATE KEY"));
    assert!(!changed_by_others(&ca_dest), "others can replace it");

    let ca_overwrite = ca_overwrite.expect("ca_overwrite");
    assert!(
        !ca_overwrite.status.success(),
        "ca export must refuse overwriting an existing file"
    );
}

#[test]
fn a_log_that_nobody_reads_stops_neither_answers_nor_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = dir.path().join("seed.toml");
    std::fs::write(
        &seed,
        "[[tenants]]\nid = \"72f988bf-86f1-41af-91ab-2d7cd011db47\"\nname = \"contoso-local\"\n\
         domain = \"contoso.local\"\n\n[[apps]]\ntenant = \"contoso-local\"\n\
         client_id = \"88888888-8888-4888-8888-888888888888\"\ndisplay_name = \"noisy\"\n\
         identifier_uris = [\"api://noisy\"]\nclient_secret = \"synthetic-secret\"\n",
    )
    .expect("write seed");
    let (port, admin_port) = (free_port(), free_port().to_string());
    let mut child = Command::new(azguard_bin())
        .args(["--in-memory", "--admin-port", &admin_port, "--seed"])
        .arg(&seed)
        .args(["serve", "--port", &port.to_string()])
        .arg("--shutdown-on-stdin-eof")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn azguard");
    let ready = || {
        Command::new(azguard_bin())
            .args(["--admin-port", &admin_port, "status", "--ready"])
            .output()
            .is_ok_and(|output| output.status.success())
    };
    let deadline = Instant::now() + Duration::from_secs(45);
    while !ready() {
        assert!(Instant::now() < deadline, "azguard did not start");
        thread::sleep(Duration::from_millis(100));
    }

    // Azguard logs each token it issues. This is several times what a pipe holds.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("timeout");
    let mut answers = BufReader::new(stream.try_clone().expect("clone"));
    let form = "grant_type=client_credentials&client_id=88888888-8888-4888-8888-888888888888\
                &client_secret=synthetic-secret&scope=api%3A%2F%2Fnoisy%2F.default";
    let request = format!(
        "POST /contoso.local/oauth2/v2.0/token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    for number in 1..=2_000 {
        stream.write_all(request.as_bytes()).expect("send");
        let (mut line, mut head, mut length) = (String::new(), String::new(), 0);
        while line != "\r\n" {
            line.clear();
            let read = answers.read_line(&mut line);
            assert!(read.is_ok_and(|read| read > 0), "no answer to {number}");
            head.push_str(&line);
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().expect("length");
            }
        }
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        answers.read_exact(&mut vec![0; length]).expect("body");
    }
    assert!(ready());

    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "azguard did not stop");
        thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success());
}

#[test]
fn a_log_file_that_cannot_be_opened_stops_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(azguard_bin())
        .args(["--in-memory", "--admin-port", "0", "--log-file"])
        .arg(dir.path().join("missing").join("azguard.log"))
        .args(["serve", "--port", "0", "--shutdown-on-stdin-eof"])
        .stdin(Stdio::null())
        .output()
        .expect("run azguard");
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{message}");
    assert!(
        message.contains("could not open the log file: ") && message.contains("os error"),
        "{message}"
    );
}

#[test]
fn a_failed_start_ends_even_when_nobody_reads_why() {
    let (unread, mut pipe) = std::io::pipe().expect("pipe");
    let stderr = pipe.try_clone().expect("clone");
    // Byte by byte, so that not even a short message fits any more.
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    thread::spawn(move || {
        while pipe.write_all(b"x").is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut before = usize::MAX;
    while before != written.load(Ordering::SeqCst) || before == 0 {
        before = written.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(300));
    }

    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("address").port().to_string();
    let mut child = Command::new(azguard_bin())
        .args(["--in-memory", "--admin-port", "0", "serve", "--port", &port])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("spawn azguard");
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    drop(unread);
    assert_eq!(
        status.expect("the failed start did not end").code(),
        Some(1)
    );
}

#[test]
fn an_unusable_admin_token_stops_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let blank = dir.path().join("blank-token");
    std::fs::write(&blank, "  \n").expect("blank token file");
    let valid = dir.path().join("token");
    std::fs::write(&valid, ADMIN_TOKEN).expect("token file");
    let blank = blank.to_str().expect("utf8");
    let valid = valid.to_str().expect("utf8");
    for (variables, flags, reason) in [
        (
            &[
                ("AZGUARD_ADMIN_TOKEN", ADMIN_TOKEN),
                ("AZGUARD_ADMIN_TOKEN_FILE", valid),
            ][..],
            &[][..],
            "not both",
        ),
        (&[("AZGUARD_ADMIN_TOKEN", "")], &[], "AZGUARD_ADMIN_TOKEN"),
        (
            &[("AZGUARD_ADMIN_TOKEN", "too-short")],
            &[],
            "AZGUARD_ADMIN_TOKEN",
        ),
        (
            &[("AZGUARD_ADMIN_TOKEN_FILE", "")],
            &[],
            "AZGUARD_ADMIN_TOKEN_FILE",
        ),
        (&[], &["--admin-token-file", blank], "blank-token"),
        (
            &[("AZGUARD_ADMIN_BIND", "everywhere")],
            &[],
            "AZGUARD_ADMIN_BIND",
        ),
    ] {
        let output = Command::new(azguard_bin())
            .args(["--in-memory", "--admin-port", "0"])
            .args(flags)
            .args(["serve", "--port", "0", "--shutdown-on-stdin-eof"])
            .env_remove("AZGUARD_ADMIN_TOKEN")
            .env_remove("AZGUARD_ADMIN_TOKEN_FILE")
            .envs(variables.iter().copied())
            .stdin(Stdio::null())
            .output()
            .expect("run azguard");
        let message = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{variables:?} {flags:?}: {message}"
        );
        assert!(
            message.contains(reason),
            "{variables:?} {flags:?}: {message}"
        );
        assert!(!message.contains(ADMIN_TOKEN), "{message}");
    }
}
