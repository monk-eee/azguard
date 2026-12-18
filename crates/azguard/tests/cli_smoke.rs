//! Real-binary CLI integration tests executing the compiled `azguard` binary end-to-end.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn azguard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_azguard")
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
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
    assert!(String::from_utf8_lossy(&doc_out.stdout).contains("supported_schema=3"));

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
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn azguard serve");

    let deadline = Instant::now() + Duration::from_secs(15);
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

    let status_out = if ready {
        Some(
            Command::new(azguard_bin())
                .args(["--admin-port", &admin_port.to_string(), "status"])
                .output()
                .expect("run status"),
        )
    } else {
        None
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
    assert!(exit_status.success(), "unexpected exit: {exit_status}");
}
