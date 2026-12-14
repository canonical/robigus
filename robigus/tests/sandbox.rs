//! Runner-gated isolation tests for both sandbox backends: WP-1.7/WP-2.1
//! bubblewrap (`bwrap`) and WP-3.5 native Linux (`Landlock` + `seccomp` +
//! namespaces + resource limits).
//!
//! Each test prints a skip reason when its backend cannot be established on the
//! current runner. Set `ROB_REQUIRE_BWRAP=1` to fail rather than skip bubblewrap
//! tests, and `ROB_REQUIRE_NATIVE=1` to fail rather than skip native tests.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use robigus::fetch::fetch_path;
use robigus::registry::{IndexUrlPolicy, RegistrySpec, parse_exact_version};
use robigus::{
    Cache, CommandSpec, CredentialSource, ExpandConfig, NetworkAccess, ProcessOutput,
    ProcessStatus, ProxyPolicy, ResourceLimits, ResourceLimitsMode, Sandbox, SandboxError,
    SandboxMode, SandboxPreference, SourceMount, Store, establish_sandbox,
    establish_sandbox_with_limits, expand,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

fn skip_for(pref: SandboxPreference, test: &str, reason: &str) {
    let require_var = match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    };
    assert!(
        std::env::var_os(require_var).as_deref() != Some(std::ffi::OsStr::new("1")),
        "{test}: required sandbox test ({pref:?}) cannot run: {reason}"
    );
    let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {reason}");
}

async fn acquire_backend(pref: SandboxPreference, test: &str) -> Option<Box<dyn Sandbox>> {
    match establish_sandbox(pref).await {
        Ok(sandbox) => Some(sandbox),
        Err(error) => {
            skip_for(
                pref,
                test,
                &format!("{error}; attempts: {:?}", error.attempts),
            );
            None
        }
    }
}

struct Fixture {
    dir: TempDir,
    db_path: PathBuf,
    spec: CommandSpec,
}

impl Fixture {
    async fn new(script: &str) -> Self {
        let dir = tempfile::tempdir().expect("create workspace");
        let workspace = dir.path().join("workspace");
        let source = dir.path().join("source");
        std::fs::create_dir_all(&workspace).expect("create workspace directory");
        std::fs::create_dir_all(&source).expect("create source directory");
        let db_path = dir.path().join("analysis.db");
        let store = Store::open(&db_path).await.expect("open store");
        let spec = CommandSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), script.into()],
            source,
            source_mount: SourceMount::ReadOnly,
            source_subdir: PathBuf::new(),
            env: BTreeMap::new(),
            timeout: Duration::from_secs(10),
            network: NetworkAccess::Offline,
            workspace,
            log_dir: PathBuf::from("logs"),
            store,
            package_id: None,
            tool_version: Some("sandbox-test-version".into()),
        };
        Self { dir, db_path, spec }
    }
}

fn read_output(path: &Path, workspace: &Path, log_dir: &Path) -> String {
    assert!(path.is_absolute(), "capture path is not absolute: {path:?}");
    assert!(
        path.starts_with(workspace.join(log_dir)),
        "capture is outside the workspace log directory: {path:?}"
    );
    std::fs::read_to_string(path).expect("read captured output")
}

fn assert_success(output: &ProcessOutput) {
    assert!(
        matches!(output.status, ProcessStatus::Exited(0)),
        "unexpected process status: {:?}",
        output.status
    );
}

fn invocation_count(db_path: &Path) -> i64 {
    let db = rusqlite::Connection::open(db_path).expect("open raw database");
    db.query_row("SELECT COUNT(*) FROM tool_invocation", [], |row| row.get(0))
        .expect("count invocations")
}

fn expected_mode_str(pref: SandboxPreference) -> &'static str {
    match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "bwrap",
        SandboxPreference::Native => "native",
    }
}

fn require_env_for(pref: SandboxPreference) -> &'static str {
    match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    }
}

fn probe_pref_from_env() -> SandboxPreference {
    match std::env::var("ROB_SANDBOX_PREF").as_deref() {
        Ok("native") => SandboxPreference::Native,
        _ => SandboxPreference::Bwrap,
    }
}

fn pref_env_tag(pref: SandboxPreference) -> &'static str {
    match pref {
        SandboxPreference::Native => "native",
        _ => "bwrap",
    }
}

async fn check_runs_command_captures_output_and_records_invocation(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new(
        "test \"$PWD\" = /source || exit 1; printf 'hello stdout'; printf 'hello stderr' >&2",
    )
    .await;
    fixture
        .spec
        .env
        .insert("RUST_BACKTRACE".into(), "visible".into());

    let output = sandbox.run(&fixture.spec).await.expect("run shell");
    assert_success(&output);
    assert_ne!(output.stdout_path, output.stderr_path);
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "hello stdout"
    );
    assert_eq!(
        read_output(
            &output.stderr_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "hello stderr"
    );

    assert_eq!(invocation_count(&fixture.db_path), 1);
    let db = rusqlite::Connection::open(&fixture.db_path).expect("open raw database");
    let (tool, argv, env, version, mode, package_id): (
        String,
        String,
        String,
        Option<String>,
        String,
        Option<i64>,
    ) = db
        .query_row(
            "SELECT tool, argv, env, tool_version, sandbox_mode, package_id FROM tool_invocation",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .expect("read invocation");
    assert!(tool.ends_with("sh"), "unexpected tool: {tool}");
    let argv: Vec<String> = serde_json::from_str(&argv).expect("invocation argv is JSON");
    assert!(
        argv.contains(&"-c".to_string()),
        "missing shell argument: {argv:?}"
    );
    assert!(
        argv.contains(&fixture.spec.args[1]),
        "missing script: {argv:?}"
    );
    let env: BTreeMap<String, String> = serde_json::from_str(&env).expect("invocation env is JSON");
    assert_eq!(
        env.get("RUST_BACKTRACE").map(String::as_str),
        Some("visible")
    );
    assert_eq!(version.as_deref(), Some("sandbox-test-version"));
    assert_eq!(mode, expected_mode_str(pref));
    assert_eq!(package_id, None);
}

#[cfg(unix)]
async fn check_recorded_environment_matches_python_for_canonical_workdirs(
    pref: SandboxPreference,
    test: &str,
) {
    use std::os::unix::ffi::OsStringExt;

    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    if !Path::new("/usr/bin/python3").is_file() {
        skip_for(pref, test, "/usr/bin/python3 is required");
        return;
    }

    let mut fixture = Fixture::new("").await;
    let non_utf8_source = fixture
        .dir
        .path()
        .join(std::ffi::OsString::from_vec(b"source-\xff".to_vec()));
    std::fs::rename(&fixture.spec.source, &non_utf8_source).expect("rename source directory");
    fixture.spec.source = non_utf8_source;
    std::fs::create_dir_all(fixture.spec.source.join("real dir/child"))
        .expect("create nested source directory");
    std::os::unix::fs::symlink("real dir", fixture.spec.source.join("alias"))
        .expect("create source symlink");
    let non_utf8_alias = std::ffi::OsString::from_vec(b"alias-\xff".to_vec());
    std::os::unix::fs::symlink("real dir", fixture.spec.source.join(&non_utf8_alias))
        .expect("create non-UTF-8 source symlink");
    fixture.spec.program = "/usr/bin/python3".into();
    fixture.spec.args = vec![
        "-c".into(),
        "import json, os; print(json.dumps({'cwd': os.getcwd(), 'env': dict(os.environ)}))".into(),
    ];
    fixture.spec.env.insert("LC_ALL".into(), "C".into());
    fixture
        .spec
        .env
        .insert("RUST_BACKTRACE".into(), "visible".into());

    for (subdir, expected_cwd) in [
        (PathBuf::new(), "/source"),
        (PathBuf::from("real dir/child"), "/source/real dir/child"),
        (PathBuf::from("alias/child"), "/source/real dir/child"),
        (
            PathBuf::from(non_utf8_alias).join("child"),
            "/source/real dir/child",
        ),
    ] {
        fixture.spec.source_subdir = subdir.clone();
        let output = sandbox.run(&fixture.spec).await.expect("run Python probe");
        assert_success(&output);
        let report: serde_json::Value = serde_json::from_str(&read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir,
        ))
        .expect("Python report is JSON");
        assert_eq!(report["cwd"], expected_cwd, "subdir: {subdir:?}");
        let actual_env: BTreeMap<String, String> =
            serde_json::from_value(report["env"].clone()).expect("Python environment is an object");
        let db = rusqlite::Connection::open(&fixture.db_path).expect("open raw database");
        let recorded: String = db
            .query_row(
                "SELECT env FROM tool_invocation ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("read invocation environment");
        let recorded_env: BTreeMap<String, String> =
            serde_json::from_str(&recorded).expect("invocation env is JSON");
        let expected_env = BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), "/home/sandbox".into()),
            ("CARGO_HOME".into(), "/cargo".into()),
            ("CARGO_TARGET_DIR".into(), "/output/target".into()),
            ("TMPDIR".into(), "/tmp".into()),
            ("PWD".into(), expected_cwd.into()),
            ("LC_ALL".into(), "C".into()),
            ("RUST_BACKTRACE".into(), "visible".into()),
        ]);
        assert_eq!(actual_env, expected_env, "subdir: {subdir:?}");
        assert_eq!(recorded_env, actual_env, "subdir: {subdir:?}");
    }
    assert_eq!(invocation_count(&fixture.db_path), 4);
}

async fn check_source_is_read_only_and_output_and_cargo_home_are_writable(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new(
        r#"set -eu
        test "$PWD" = /source/subdir
        test "$(cat /source/subdir/input)" = original
        if (printf changed > /source/subdir/input) 2>/dev/null; then exit 11; fi
        if (printf new > /source/subdir/new) 2>/dev/null; then exit 12; fi
        printf output > /output/check
        test "$(cat /output/check)" = output
        test -n "${CARGO_HOME:-}"
        printf cargo > "$CARGO_HOME/check"
        test "$(cat "$CARGO_HOME/check")" = cargo
        printf isolated"#,
    )
    .await;
    fixture.spec.source_subdir = PathBuf::from("subdir");
    std::fs::create_dir(fixture.spec.source.join("subdir")).expect("create source subdir");
    std::fs::write(fixture.spec.source.join("subdir/input"), "original").expect("write source");

    let output = sandbox.run(&fixture.spec).await.expect("run shell");
    assert_success(&output);
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "isolated"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.spec.source.join("subdir/input")).expect("read source"),
        "original"
    );
    assert!(!fixture.spec.source.join("subdir/new").exists());
}

async fn check_scratch_source_mount_discards_writes_without_touching_host(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new(
        r#"set -eu
        test "$(cat /source/input)" = original
        printf rewritten > /source/input
        printf generated > /source/Cargo.lock
        test "$(cat /source/input)" = rewritten
        test "$(cat /source/Cargo.lock)" = generated
        printf ok"#,
    )
    .await;
    fixture.spec.source_mount = SourceMount::Scratch;
    std::fs::write(fixture.spec.source.join("input"), "original").expect("write source");

    let output = sandbox.run(&fixture.spec).await.expect("run shell");
    assert_success(&output);
    assert_eq!(
        std::fs::read_to_string(fixture.spec.source.join("input")).expect("read source"),
        "original",
        "scratch writes must not reach the host source tree"
    );
    assert!(
        !fixture.spec.source.join("Cargo.lock").exists(),
        "files created in the scratch mount must be discarded"
    );
}

async fn check_host_environment_and_home_are_hidden(pref: SandboxPreference, test: &str) {
    let Some(_sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let home = tempfile::tempdir().expect("create fake host home");
    std::fs::write(home.path().join("secret"), "host-secret-file").expect("write host secret");
    let output = tokio::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "host_environment_probe",
            "--ignored",
            "--nocapture",
        ])
        .env(require_env_for(pref), "1")
        .env("ROB_SANDBOX_PREF", pref_env_tag(pref))
        .env("ROB_SANDBOX_PROBE_CHILD", "yes")
        .env("ROB_HOST_SECRET", "host-secret-value")
        .env("SSH_AUTH_SOCK", home.path().join("agent.sock"))
        .env("HOME", home.path())
        .output()
        .await
        .expect("run environment probe");
    let _ = std::io::stderr().write_all(&output.stderr);
    assert_eq!(
        std::fs::read_to_string(home.path().join("secret")).expect("read host secret"),
        "host-secret-file"
    );
    assert!(
        output.status.success(),
        "environment probe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ROB_HOST_ENVIRONMENT_PROBE_COMPLETED"),
        "environment probe did not run: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

async fn check_offline_network_cannot_reach_host_loopback(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    if !Path::new("/bin/bash").is_file() {
        skip_for(pref, test, "/bin/bash is required for the TCP probe");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind host listener");
    let port = listener.local_addr().expect("listener address").port();
    let probe = format!(
        "if (printf probe > /dev/tcp/127.0.0.1/{port}) 2>/dev/null; then printf connected; else printf blocked; fi"
    );
    let control = tokio::process::Command::new("/bin/bash")
        .args(["-c", &probe])
        .output()
        .await
        .expect("run host TCP control");
    assert!(control.status.success());
    assert_eq!(control.stdout, b"connected", "host TCP control failed");
    tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("host control connection timed out")
        .expect("accept host control");

    let mut fixture =
        Fixture::new("test -c /dev/null && test -w /dev/null || exit 1; exec /bin/bash -c \"$1\"")
            .await;
    fixture.spec.args.extend(["probe".into(), probe]);
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run offline TCP probe");
    assert_success(&output);
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "blocked"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err(),
        "sandbox connected to the host listener"
    );
    TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect after sandbox probe");
}

async fn run_python(
    pref: SandboxPreference,
    sandbox: &dyn Sandbox,
    fixture: &mut Fixture,
    test: &str,
    script: &str,
) -> Option<String> {
    if !Path::new("/usr/bin/python3").is_file() {
        skip_for(pref, test, "/usr/bin/python3 is required");
        return None;
    }
    fixture.spec.program = "/usr/bin/python3".into();
    fixture.spec.args = vec!["-c".into(), script.into()];
    let output = sandbox.run(&fixture.spec).await.expect("run Python probe");
    let stdout = read_output(
        &output.stdout_path,
        &fixture.spec.workspace,
        &fixture.spec.log_dir,
    );
    let stderr = std::fs::read_to_string(&output.stderr_path).unwrap_or_default();
    assert!(
        matches!(output.status, ProcessStatus::Exited(0)),
        "probe failed with {:?}\nstdout: {stdout}\nstderr: {stderr}",
        output.status
    );
    Some(stdout.trim().to_owned())
}

#[cfg(unix)]
struct HostUnixListener {
    listener: std::os::unix::net::UnixListener,
}

#[cfg(unix)]
impl HostUnixListener {
    fn bind(path: &Path) -> Self {
        use std::io::Read;
        let listener = std::os::unix::net::UnixListener::bind(path).expect("bind host socket");
        let mut client = std::os::unix::net::UnixStream::connect(path).expect("host control");
        client.write_all(b"control").expect("write host control");
        drop(client);
        let (mut accepted, _) = listener.accept().expect("accept host control");
        let mut control = Vec::new();
        accepted
            .read_to_end(&mut control)
            .expect("read host control");
        assert_eq!(control, b"control", "host Unix-socket control failed");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        Self { listener }
    }

    fn assert_unreached(&self) {
        match self.listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("sandbox reached the host Unix listener: {other:?}"),
        }
    }
}

#[cfg(unix)]
async fn check_offline_cannot_connect_to_unix_socket_in_source(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    std::fs::create_dir(fixture.spec.source.join("nested")).expect("create nested dir");
    let top = HostUnixListener::bind(&fixture.spec.source.join("host.sock"));
    let nested = HostUnixListener::bind(&fixture.spec.source.join("nested/host.sock"));
    let script = r#"
import socket
results = []
for path in ['/source/host.sock', '/source/nested/host.sock']:
    for kind in [socket.SOCK_STREAM, socket.SOCK_SEQPACKET]:
        try:
            s = socket.socket(socket.AF_UNIX, kind)
            s.connect(path)
            s.send(b'escaped')
            results.append('connected')
        except OSError:
            results.append('blocked')
print(' '.join(results))
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(
        stdout, "blocked blocked blocked blocked",
        "offline sandbox reached a host service through the source mount"
    );
    top.assert_unreached();
    nested.assert_unreached();
}

#[cfg(unix)]
async fn check_offline_cannot_send_datagrams_to_host_unix_socket(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    let path = fixture.spec.source.join("host.dgram");
    let host = std::os::unix::net::UnixDatagram::bind(&path).expect("bind host datagram");
    std::os::unix::net::UnixDatagram::unbound()
        .expect("host datagram client")
        .send_to(b"control", &path)
        .expect("host datagram control");
    let mut buffer = [0u8; 64];
    assert_eq!(host.recv(&mut buffer).expect("receive control"), 7);
    host.set_nonblocking(true).expect("nonblocking datagram");
    let script = r#"
import socket
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(b'escaped', '/source/host.dgram')
    print('sent')
except OSError:
    print('blocked')
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(stdout, "blocked");
    match host.recv(&mut buffer) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("sandbox delivered a datagram to the host: {other:?}"),
    }
}

#[cfg(unix)]
async fn check_offline_cannot_use_host_fifos_in_source(pref: SandboxPreference, test: &str) {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    if !Path::new("/usr/bin/mkfifo").is_file() {
        skip_for(
            pref,
            test,
            "/usr/bin/mkfifo is required to create a host FIFO",
        );
        return;
    }
    let mut fixture = Fixture::new("").await;
    let inbound = fixture.spec.source.join("to-host.fifo");
    let outbound = fixture.spec.source.join("from-host.fifo");
    for fifo in [&inbound, &outbound] {
        let status = std::process::Command::new("/usr/bin/mkfifo")
            .arg(fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed");
    }
    let mut host_reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nonblock())
        .open(&inbound)
        .expect("open host FIFO reader");
    let host_read_end = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nonblock())
        .open(&outbound)
        .expect("hold outbound FIFO open for the host writer");
    let mut host_writer = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc_o_nonblock())
        .open(&outbound)
        .expect("open host FIFO writer");
    host_writer
        .write_all(b"host-secret")
        .expect("write host FIFO");
    let script = r#"
import os
results = []
try:
    fd = os.open('/source/to-host.fifo', os.O_WRONLY | os.O_NONBLOCK)
    os.write(fd, b'escaped')
    results.append('wrote')
except OSError:
    results.append('write-blocked')
try:
    fd = os.open('/source/from-host.fifo', os.O_RDONLY | os.O_NONBLOCK)
    data = os.read(fd, 64)
    results.append('read:' + data.decode() if data else 'read-empty')
except OSError:
    results.append('read-blocked')
print(' '.join(results))
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert!(
        !stdout.contains("wrote") && !stdout.contains("host-secret"),
        "sandbox communicated through a host FIFO: {stdout}"
    );
    let mut received = Vec::new();
    match host_reader.read_to_end(&mut received) {
        Ok(_) => assert!(received.is_empty(), "host received FIFO data: {received:?}"),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => panic!("read host FIFO: {error}"),
    }
    drop(host_read_end);
}

#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    0o4000
}

#[cfg(unix)]
async fn check_only_stdio_descriptors_reach_the_workload(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    if std::env::var_os("ROB_SANDBOX_FD_CHILD").is_some() {
        return;
    }
    let output = tokio::process::Command::new("/usr/bin/bash")
        .arg("-c")
        .arg(r#"exec 47<>"$1"; exec "$2" --exact inherited_descriptor_probe --ignored --nocapture"#)
        .arg("robigus-fd-test")
        .arg("/dev/null")
        .arg(std::env::current_exe().expect("test executable"))
        .env(require_env_for(pref), "1")
        .env("ROB_SANDBOX_PREF", pref_env_tag(pref))
        .env("ROB_SANDBOX_FD_CHILD", "yes")
        .output()
        .await
        .expect("run descriptor probe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("ROB_FD_PROBE_COMPLETED"),
        "descriptor probe failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(sandbox);
}

#[cfg(unix)]
async fn check_fixed_peer_socket_pairs_work_and_unix_sockets_are_denied(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    let script = r#"
import errno, socket
for kind in [socket.SOCK_STREAM, socket.SOCK_SEQPACKET]:
    a, b = socket.socketpair(socket.AF_UNIX, kind)
    a.send(b'ipc')
    assert b.recv(3) == b'ipc'
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
except OSError as e:
    assert e.errno == errno.EPERM, e
else:
    raise AssertionError('AF_UNIX socket() allowed')
try:
    socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
except OSError as e:
    assert e.errno == errno.EPERM, e
else:
    raise AssertionError('reconnectable datagram pair allowed')
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('127.0.0.1', 0))
print('ok')
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(stdout, "ok");
}

#[cfg(target_os = "linux")]
async fn check_nested_user_namespaces_and_capabilities_are_unavailable(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    let script = r#"
import os
status = dict(line.split(':', 1) for line in open('/proc/self/status'))
fields = {key: status[key].strip() for key in ['CapEff', 'CapBnd', 'NoNewPrivs', 'Seccomp']}
try:
    os.unshare(os.CLONE_NEWUSER)
    nested = 'allowed'
except OSError:
    nested = 'denied'
print(fields['CapEff'], fields['CapBnd'], fields['NoNewPrivs'], fields['Seccomp'], nested)
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(
        stdout, "0000000000000000 0000000000000000 1 2 denied",
        "unexpected workload privileges"
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
async fn check_host_keyrings_are_unreachable(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    let script = r#"
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
results = []
for name, args in [
    ('keyctl', (250, 0, -3, 0)),
    ('add_key', (248, b'user', b'robigus-probe', b'x', 1, -3)),
    ('request_key', (249, b'user', b'robigus-probe', None, 0)),
]:
    rc = libc.syscall(*args)
    results.append(f'{name}:' + ('EPERM' if rc == -1 and ctypes.get_errno() == errno.EPERM else f'allowed({rc})'))
print(' '.join(results))
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(stdout, "keyctl:EPERM add_key:EPERM request_key:EPERM");
}

async fn check_cargo_toolchain_runs_inside_the_sandbox(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    if let Some(missing) = ["/usr/bin/cargo", "/usr/bin/rustc"]
        .into_iter()
        .find(|tool| !Path::new(tool).exists())
    {
        skip_for(
            pref,
            test,
            &format!(
                "{missing} is required for the toolchain smoke test; install the \
                 distribution `cargo` and `rustc` packages"
            ),
        );
        return;
    }
    let mut fixture = Fixture::new("/usr/bin/cargo --version && /usr/bin/rustc --version").await;
    fixture
        .spec
        .env
        .insert("CARGO_NET_OFFLINE".into(), "true".into());
    let output = sandbox.run(&fixture.spec).await.expect("run cargo");
    let stdout = read_output(
        &output.stdout_path,
        &fixture.spec.workspace,
        &fixture.spec.log_dir,
    );
    assert!(
        matches!(output.status, ProcessStatus::Exited(0))
            && stdout.contains("cargo ")
            && stdout.contains("rustc "),
        "cargo failed: {:?}\nstdout: {stdout}\nstderr: {}",
        output.status,
        std::fs::read_to_string(&output.stderr_path).unwrap_or_default()
    );
}

fn proxy_records(output: &ProcessOutput) -> Vec<serde_json::Value> {
    let log = output
        .stdout_path
        .parent()
        .expect("invocation log directory")
        .join("proxy.jsonl");
    std::fs::read_to_string(&log)
        .unwrap_or_else(|error| panic!("read {}: {error}", log.display()))
        .lines()
        .map(|line| serde_json::from_str(line).expect("proxy log line is JSON"))
        .collect()
}

fn loopback_policy(port: u16) -> ProxyPolicy {
    let allowed: robigus::HostName = "allowed.test".parse().unwrap();
    let denied: robigus::HostName = "blocked.allowed.test".parse().unwrap();
    let mut allowlist = robigus::Allowlist::empty();
    allowlist.allow(allowed.clone());
    allowlist.deny(denied.clone());
    ProxyPolicy {
        allowlist,
        ports: [port].into(),
        header_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(5),
        resolve: [
            (allowed, vec!["127.0.0.1".parse().unwrap()]),
            (denied, vec!["127.0.0.1".parse().unwrap()]),
        ]
        .into(),
        ..ProxyPolicy::default()
    }
}

async fn check_allowlisted_network_is_mediated_by_the_proxy(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = origin.local_addr().expect("origin address").port();
    let served = tokio::spawn(async move {
        let mut count = 0;
        while let Ok(Ok((mut stream, _))) =
            tokio::time::timeout(Duration::from_secs(20), origin.accept()).await
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            count += 1;
            let mut head = vec![0_u8; 4096];
            let _ = stream.read(&mut head).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin",
                )
                .await;
        }
        count
    });
    let mut fixture = Fixture::new("").await;
    fixture.spec.network = NetworkAccess::Allowlist(loopback_policy(port));
    let script = format!(
        r#"
import os, socket, ssl, urllib.request, urllib.error
port = {port}
results = []
results.append("env=" + os.environ.get("https_proxy", "") + "," + os.environ.get("CARGO_HTTP_PROXY", ""))
def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return f"{{response.status}}:{{response.read().decode()}}"
    except urllib.error.HTTPError as error:
        return f"{{error.code}}"
    except Exception as error:
        return "error:" + type(error).__name__
results.append("allowed=" + fetch(f"http://allowed.test:{{port}}/index"))
results.append("subdomain-denied=" + fetch(f"http://blocked.allowed.test:{{port}}/"))
results.append("unlisted=" + fetch(f"http://example.org:{{port}}/"))
results.append("ip-literal=" + fetch(f"http://127.0.0.1:{{port}}/"))
try:
    socket.create_connection(("127.0.0.1", port), timeout=3)
    results.append("direct=connected")
except OSError:
    results.append("direct=blocked")
try:
    socket.socket().bind(("127.0.0.1", 3128))
    results.append("rebind=allowed")
except OSError:
    results.append("rebind=blocked")
ca_loaded = ssl.create_default_context().cert_store_stats()["x509_ca"] > 0
try:
    open("/etc/ssl/certs/robigus-write-probe", "wb").close()
    ca_ro = False
except OSError:
    ca_ro = True
results.append("ca=" + ("ok" if ca_loaded and ca_ro else f"bad({{ca_loaded}},{{ca_ro}})"))
results.append("fds=" + " ".join(sorted(os.listdir("/proc/self/fd"))))
print("|".join(results))
"#
    );
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, &script).await else {
        return;
    };
    assert_eq!(
        stdout,
        "env=http://127.0.0.1:3128,http://127.0.0.1:3128|allowed=200:origin|subdomain-denied=403|\
         unlisted=403|ip-literal=403|direct=blocked|rebind=blocked|ca=ok|fds=0 1 2 3"
    );
    assert_eq!(
        served.await.expect("origin task"),
        1,
        "origin saw unexpected connections"
    );

    let output_dir = fixture.spec.workspace.join(&fixture.spec.log_dir);
    let invocation = std::fs::read_dir(&output_dir)
        .expect("log directory")
        .next()
        .expect("invocation directory")
        .expect("read log directory")
        .path();
    let output = ProcessOutput {
        status: ProcessStatus::Exited(0),
        stdout_path: invocation.join("stdout.log"),
        stderr_path: invocation.join("stderr.log"),
    };
    let records = proxy_records(&output);
    let close = records
        .iter()
        .find(|record| record["event"] == "close")
        .unwrap_or_else(|| panic!("no close record: {records:#?}"));
    assert_eq!(close["host"], "allowed.test");
    assert!(
        close["bytes_from_upstream"].as_u64().unwrap_or(0) > 0,
        "{close}"
    );
    let decisions: Vec<(String, String)> = records
        .iter()
        .filter(|record| record["event"] == "request")
        .map(|record| {
            (
                record["host"].as_str().unwrap_or("").to_owned(),
                record["decision"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        decisions,
        [
            ("allowed.test".to_owned(), "allowed".to_owned()),
            ("blocked.allowed.test".to_owned(), "denied".to_owned()),
            ("example.org".to_owned(), "denied".to_owned()),
            ("127.0.0.1".to_owned(), "denied".to_owned()),
        ],
        "{records:#?}"
    );
    let env: String = rusqlite::Connection::open(&fixture.db_path)
        .expect("open raw database")
        .query_row("SELECT env FROM tool_invocation", [], |row| row.get(0))
        .expect("recorded env");
    assert!(
        env.contains("\"https_proxy\":\"http://127.0.0.1:3128\""),
        "{env}"
    );
}

async fn check_networked_missing_program_is_an_ordinary_exit_127(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    fixture.spec.network = NetworkAccess::Allowlist(loopback_policy(9));
    fixture.spec.program = "/nonexistent/program".into();
    fixture.spec.args.clear();
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run missing program");
    assert_eq!(output.status, ProcessStatus::Exited(127));
    assert!(proxy_records(&output).is_empty());
}

async fn check_cargo_metadata_reaches_crates_io_through_the_proxy(
    pref: SandboxPreference,
    test: &str,
) {
    if std::env::var_os("ROB_NETWORK_TESTS").as_deref() != Some(std::ffi::OsStr::new("1")) {
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}: set ROB_NETWORK_TESTS=1 to run tests that need internet access"
        );
        return;
    }
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    if !Path::new("/usr/bin/cargo").exists() {
        skip_for(
            pref,
            test,
            "/usr/bin/cargo is required for the proxy smoke test",
        );
        return;
    }
    let mut fixture = Fixture::new("").await;
    std::fs::create_dir(fixture.spec.source.join("src")).expect("create src");
    std::fs::write(fixture.spec.source.join("src/lib.rs"), "").expect("write lib.rs");
    std::fs::write(
        fixture.spec.source.join("Cargo.toml"),
        "[package]\nname = \"smoke\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nitoa = \"=1.0.11\"\n",
    )
    .expect("write manifest");
    std::fs::write(
        fixture.spec.source.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"itoa\"\nversion = \"1.0.11\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b\"\n\n\
         [[package]]\nname = \"smoke\"\nversion = \"0.1.0\"\ndependencies = [\n \"itoa\",\n]\n",
    )
    .expect("write lockfile");
    fixture.spec.program = "/usr/bin/cargo".into();
    fixture.spec.args = ["metadata", "--format-version", "1", "--locked"]
        .map(String::from)
        .to_vec();
    fixture.spec.timeout = Duration::from_secs(180);
    fixture.spec.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run cargo metadata");
    let stdout = std::fs::read_to_string(&output.stdout_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&output.stderr_path).unwrap_or_default();
    assert!(
        matches!(output.status, ProcessStatus::Exited(0)) && stdout.contains("\"name\":\"itoa\""),
        "cargo metadata failed: {:?}\nstderr: {stderr}",
        output.status
    );
    let records = proxy_records(&output);
    let hosts: std::collections::BTreeSet<&str> = records
        .iter()
        .filter(|record| record["event"] == "request")
        .map(|record| {
            assert_eq!(record["decision"], "allowed", "{record}");
            record["host"].as_str().expect("host")
        })
        .collect();
    assert!(
        hosts.iter().all(|host| host.ends_with("crates.io")),
        "cargo reached hosts outside crates.io: {hosts:?}"
    );
    assert!(hosts.contains("index.crates.io"), "{hosts:?}");
    let closes = records
        .iter()
        .filter(|record| record["event"] == "close")
        .count();
    assert_eq!(
        closes,
        records.len() - closes,
        "every forwarded connection is logged when it closes: {records:#?}"
    );
}

async fn check_timeout_terminates_the_command(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("printf started; /bin/sleep 3; printf survived").await;
    fixture.spec.timeout = Duration::from_secs(1);
    let started = Instant::now();
    let output = tokio::time::timeout(Duration::from_secs(15), sandbox.run(&fixture.spec))
        .await
        .expect("sandbox did not return after timeout")
        .expect("run timed command");
    assert!(
        matches!(output.status, ProcessStatus::TimedOut),
        "unexpected status: {:?}",
        output.status
    );
    assert!(started.elapsed() < Duration::from_secs(15));
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "started"
    );
    assert_eq!(invocation_count(&fixture.db_path), 1);
}

async fn check_invalid_network_policy_is_rejected_before_launch(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("printf ROB_UNEXPECTED_LAUNCH_MARKER").await;
    for bad_connections in [0, usize::MAX] {
        fixture.spec.network = NetworkAccess::Allowlist(ProxyPolicy {
            max_connections: bad_connections,
            ..ProxyPolicy::default()
        });
        for program in [
            fixture.dir.path().join("does-not-exist"),
            PathBuf::from("/bin/sh"),
        ] {
            fixture.spec.program = program;
            let error = match sandbox.run(&fixture.spec).await {
                Ok(_) => panic!("an invalid proxy policy must fail closed before launch"),
                Err(error) => error,
            };
            assert!(
                matches!(&error, SandboxError::InvalidCommand(message) if message.contains("proxy")),
                "expected an explicit proxy-policy error, got: {error}"
            );
        }
    }
    fixture.spec.network = NetworkAccess::Offline;
    fixture.spec.timeout = Duration::MAX;
    fixture.spec.program = PathBuf::from("/bin/sh");
    assert!(matches!(
        sandbox.run(&fixture.spec).await,
        Err(SandboxError::InvalidCommand(message)) if message.contains("overflows")
    ));
    tokio::time::sleep(Duration::from_millis(250)).await;
    for entry in walkdir::WalkDir::new(&fixture.spec.workspace) {
        let entry = entry.expect("inspect workspace");
        if entry.file_type().is_file() {
            let contents = std::fs::read(entry.path()).expect("read workspace file");
            assert!(
                !contents
                    .windows(b"ROB_UNEXPECTED_LAUNCH_MARKER".len())
                    .any(|window| window == b"ROB_UNEXPECTED_LAUNCH_MARKER"),
                "rejected command produced output in {:?}",
                entry.path()
            );
        }
    }
    assert_eq!(
        invocation_count(&fixture.db_path),
        0,
        "rejected command was recorded as executed"
    );
}

async fn check_command_exit_42_is_not_setup_failure_and_stdin_is_eof(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let fixture = Fixture::new(
        r#"if IFS= read -r input; then printf unexpected-stdin; exit 91; fi
        printf stdin-eof
        printf 'bwrap: Failed to chdir: Permission denied\n' >&2
        exit 42"#,
    )
    .await;
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run command exiting 42");
    assert_eq!(output.status, ProcessStatus::Exited(42));
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "stdin-eof"
    );
    assert_eq!(
        read_output(
            &output.stderr_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "bwrap: Failed to chdir: Permission denied\n"
    );
    assert_eq!(invocation_count(&fixture.db_path), 1);
}

#[cfg(unix)]
async fn check_real_setup_failure_is_diagnostic_and_recorded(pref: SandboxPreference, test: &str) {
    use std::os::unix::fs::PermissionsExt;

    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let fixture = Fixture::new("printf ROB_SETUP_UNEXPECTED_COMMAND_EXECUTION").await;
    let permissions = std::fs::metadata(&fixture.spec.source)
        .expect("read source permissions")
        .permissions();
    std::fs::set_permissions(&fixture.spec.source, std::fs::Permissions::from_mode(0o000))
        .expect("make source inaccessible after establishment");
    let result = sandbox.run(&fixture.spec).await;
    std::fs::set_permissions(&fixture.spec.source, permissions)
        .expect("restore source permissions");
    let error = result.expect_err("inaccessible source must fail sandbox setup");
    let diagnostic = error.to_string();
    let (cause, stderr_path, expected_prefix) = match (pref, error) {
        (SandboxPreference::Bwrap, SandboxError::BwrapSetup { cause, stderr_path }) => {
            (cause, stderr_path, "bwrap:")
        }
        (SandboxPreference::Native, SandboxError::NativeSetup { cause, stderr_path }) => {
            (cause, stderr_path, "native sandbox:")
        }
        (_, other) => panic!("unexpected setup error variant for {pref:?}: {other:?}"),
    };
    assert!(!cause.trim().is_empty(), "missing setup cause");
    assert!(
        diagnostic.contains(&cause),
        "diagnostic omits cause: {diagnostic}"
    );
    let stderr = read_output(&stderr_path, &fixture.spec.workspace, &fixture.spec.log_dir);
    assert!(
        stderr.contains(expected_prefix),
        "missing {expected_prefix} diagnostic: {stderr}"
    );
    assert!(
        stderr.to_lowercase().contains("permission denied"),
        "unexpected setup diagnostic: {stderr}"
    );
    assert_eq!(invocation_count(&fixture.db_path), 1);
    let db = rusqlite::Connection::open(&fixture.db_path).expect("open raw database");
    let (status, log_path): (String, String) = db
        .query_row(
            "SELECT exit_status, log_path FROM tool_invocation",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read setup failure invocation");
    assert!(
        status.starts_with("setup_error:"),
        "unexpected invocation status: {status}"
    );
    assert_eq!(
        stderr_path,
        fixture.spec.workspace.join(&log_path).join("stderr.log")
    );
    assert_eq!(
        read_output(
            &fixture.spec.workspace.join(log_path).join("stdout.log"),
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        ""
    );
}

async fn check_missing_requested_program_is_command_exit_127(pref: SandboxPreference, test: &str) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    fixture.spec.program = PathBuf::from("/robigus-nonexistent-requested-program");
    fixture.spec.args.clear();
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("missing program is a wrapper command failure");
    assert_eq!(output.status, ProcessStatus::Exited(127));
    let stderr = read_output(
        &output.stderr_path,
        &fixture.spec.workspace,
        &fixture.spec.log_dir,
    );
    assert!(
        stderr.contains("robigus-nonexistent-requested-program"),
        "missing program diagnostic: {stderr}"
    );
    assert_eq!(invocation_count(&fixture.db_path), 1);
}

#[cfg(unix)]
async fn check_command_cannot_forge_status_through_pid_one_stdin(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let fixture = Fixture::new(
        r#"if (printf '{"child-pid":1}\n{"exit-code":0}\n' > /proc/1/fd/0) 2>/dev/null; then
            printf status-write-succeeded
            exit 92
        fi
        printf status-write-blocked
        exit 42"#,
    )
    .await;
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("status forgery must not corrupt supervision");
    assert_eq!(output.status, ProcessStatus::Exited(42));
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "status-write-blocked"
    );
    let db = rusqlite::Connection::open(&fixture.db_path).expect("open raw database");
    let status: String = db
        .query_row("SELECT exit_status FROM tool_invocation", [], |row| {
            row.get(0)
        })
        .expect("read actual command status");
    assert_eq!(status, "exit:42");
    assert_eq!(invocation_count(&fixture.db_path), 1);
}

// ============================================================================
// Subprocess helper probes (shared across both `bwrap` and `native` suites)
// ============================================================================

#[tokio::test]
#[ignore = "invoked in a subprocess by host_environment_and_home_are_hidden"]
async fn host_environment_probe() {
    let pref = probe_pref_from_env();
    if std::env::var_os("ROB_SANDBOX_PROBE_CHILD").is_none() {
        skip_for(
            pref,
            "host_environment_probe",
            "requires the parent test's isolated environment",
        );
        return;
    }
    let Some(sandbox) = acquire_backend(pref, "host_environment_and_home_are_hidden").await else {
        return;
    };
    let host_home = PathBuf::from(std::env::var_os("HOME").expect("probe HOME"));
    let mut fixture = Fixture::new(
        r#"set -eu
        test "${RUST_BACKTRACE:-}" = visible
        test -z "${ROB_HOST_SECRET+x}"
        test -z "${ROB_SANDBOX_PROBE_CHILD+x}"
        test -z "${SSH_AUTH_SOCK+x}"
        test "${HOME:-}" != "$1"
        test ! -e "$1/secret"
        if (printf changed > "$1/secret") 2>/dev/null; then exit 13; fi
        printf scrubbed"#,
    )
    .await;
    fixture
        .spec
        .args
        .extend(["probe".into(), host_home.to_string_lossy().into_owned()]);
    fixture
        .spec
        .env
        .insert("RUST_BACKTRACE".into(), "visible".into());

    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run environment probe");
    assert_success(&output);
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "scrubbed"
    );
    let db = rusqlite::Connection::open(&fixture.db_path).expect("open raw database");
    let env: String = db
        .query_row("SELECT env FROM tool_invocation", [], |row| row.get(0))
        .expect("read invocation environment");
    assert!(
        !env.contains("host-secret-value"),
        "host secret recorded: {env}"
    );
    assert!(!env.contains("SSH_AUTH_SOCK"), "host agent recorded: {env}");
    println!("ROB_HOST_ENVIRONMENT_PROBE_COMPLETED");
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "invoked in a subprocess by only_stdio_descriptors_reach_the_workload"]
async fn inherited_descriptor_probe() {
    let pref = probe_pref_from_env();
    let test = "inherited_descriptor_probe";
    if std::env::var_os("ROB_SANDBOX_FD_CHILD").is_none() {
        skip_for(
            pref,
            test,
            "requires the parent test's inherited descriptor",
        );
        return;
    }
    assert!(
        Path::new("/proc/self/fd/47").exists(),
        "the parent did not supply the inherited descriptor"
    );
    let Some(sandbox) = acquire_backend(pref, test).await else {
        return;
    };
    let mut fixture = Fixture::new("").await;
    let script = r#"
import os
fds = sorted(int(fd) for fd in os.listdir('/proc/self/fd'))
print(' '.join(map(str, fds)))
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(stdout, "0 1 2 3", "unexpected workload descriptors");
    println!("ROB_FD_PROBE_COMPLETED");
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "invoked in a subprocess by native::non_dumpable_host_process_establishes_and_runs_without_dumpable_window"]
async fn non_dumpable_host_probe() {
    use robigus::FetchOptions;
    use robigus::fetch::{DownloadLimits, RegistrySource, SourceInput, fetch};
    use std::os::unix::fs::MetadataExt;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let test = "non_dumpable_host_probe";
    if std::env::var_os("ROB_NON_DUMPABLE_CHILD").is_none() {
        skip_for(
            SandboxPreference::Native,
            test,
            "requires the parent test's isolated process",
        );
        return;
    }

    // Trigger `robigus`'s real `CoreDumpGuard` (`PR_SET_DUMPABLE(0)` +
    // `RLIMIT_CORE = 0`) by reading a registry token against a local mock index.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/config.json"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("WWW-Authenticate", "Cargo login_url=\"https://corp.test\""),
        )
        .mount(&server)
        .await;

    let spec = RegistrySpec::named_with_policy(
        "corp",
        &format!("sparse+{}/", server.uri()),
        CredentialSource::Env {
            registry: "corp".into(),
        },
        IndexUrlPolicy::InsecureHttpWithCredentialsForTests,
    )
    .expect("registry spec");
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache = Cache::new(tmp.path().join("cache"));
    let _ = fetch(
        SourceInput::Registry(RegistrySource {
            registry: spec,
            name: "privcrate".into(),
            version: parse_exact_version("1.0.0").expect("version"),
            digest: None,
            allow_yanked: false,
        }),
        &cache,
        &FetchOptions {
            download: DownloadLimits::default(),
            ..FetchOptions::default()
        },
    )
    .await;

    // On Linux, `PR_GET_DUMPABLE == 0` causes `/proc/self/status` to be owned
    // by global `uid 0` rather than our unprivileged `geteuid()`.
    assert_eq!(
        std::fs::metadata("/proc/self/status")
            .expect("stat /proc/self/status")
            .uid(),
        0,
        "expected host process to be non-dumpable after reading registry token"
    );

    let Some(sandbox) = acquire_backend(SandboxPreference::Native, test).await else {
        return;
    };
    let fixture = Fixture::new("printf non-dumpable-ok").await;
    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run native sandbox from non-dumpable host");
    assert_success(&output);
    assert_eq!(
        read_output(
            &output.stdout_path,
            &fixture.spec.workspace,
            &fixture.spec.log_dir
        ),
        "non-dumpable-ok"
    );
    assert_eq!(
        std::fs::metadata("/proc/self/status")
            .expect("stat /proc/self/status after sandbox run")
            .uid(),
        0,
        "host process must remain non-dumpable after native sandbox execution"
    );
    println!("ROB_NON_DUMPABLE_PROBE_OK");
}

// ============================================================================
// WP-1.7 / WP-2.1 Bubblewrap suite
// ============================================================================

#[tokio::test]
async fn runs_command_captures_output_and_records_invocation() {
    check_runs_command_captures_output_and_records_invocation(
        SandboxPreference::Bwrap,
        "runs_command_captures_output_and_records_invocation",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn recorded_environment_matches_python_for_canonical_workdirs() {
    check_recorded_environment_matches_python_for_canonical_workdirs(
        SandboxPreference::Bwrap,
        "recorded_environment_matches_python_for_canonical_workdirs",
    )
    .await;
}

#[tokio::test]
async fn source_is_read_only_and_output_and_cargo_home_are_writable() {
    check_source_is_read_only_and_output_and_cargo_home_are_writable(
        SandboxPreference::Bwrap,
        "source_is_read_only_and_output_and_cargo_home_are_writable",
    )
    .await;
}

#[tokio::test]
async fn scratch_source_mount_discards_writes_without_touching_host() {
    check_scratch_source_mount_discards_writes_without_touching_host(
        SandboxPreference::Bwrap,
        "scratch_source_mount_discards_writes_without_touching_host",
    )
    .await;
}

#[tokio::test]
async fn host_environment_and_home_are_hidden() {
    check_host_environment_and_home_are_hidden(
        SandboxPreference::Bwrap,
        "host_environment_and_home_are_hidden",
    )
    .await;
}

#[tokio::test]
async fn offline_network_cannot_reach_host_loopback() {
    check_offline_network_cannot_reach_host_loopback(
        SandboxPreference::Bwrap,
        "offline_network_cannot_reach_host_loopback",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn offline_cannot_connect_to_unix_socket_in_source() {
    check_offline_cannot_connect_to_unix_socket_in_source(
        SandboxPreference::Bwrap,
        "offline_cannot_connect_to_unix_socket_in_source",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn offline_cannot_send_datagrams_to_host_unix_socket() {
    check_offline_cannot_send_datagrams_to_host_unix_socket(
        SandboxPreference::Bwrap,
        "offline_cannot_send_datagrams_to_host_unix_socket",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn offline_cannot_use_host_fifos_in_source() {
    check_offline_cannot_use_host_fifos_in_source(
        SandboxPreference::Bwrap,
        "offline_cannot_use_host_fifos_in_source",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn only_stdio_descriptors_reach_the_workload() {
    check_only_stdio_descriptors_reach_the_workload(
        SandboxPreference::Bwrap,
        "only_stdio_descriptors_reach_the_workload",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn fixed_peer_socket_pairs_work_and_unix_sockets_are_denied() {
    check_fixed_peer_socket_pairs_work_and_unix_sockets_are_denied(
        SandboxPreference::Bwrap,
        "fixed_peer_socket_pairs_work_and_unix_sockets_are_denied",
    )
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn nested_user_namespaces_and_capabilities_are_unavailable() {
    check_nested_user_namespaces_and_capabilities_are_unavailable(
        SandboxPreference::Bwrap,
        "nested_user_namespaces_and_capabilities_are_unavailable",
    )
    .await;
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn host_keyrings_are_unreachable() {
    check_host_keyrings_are_unreachable(SandboxPreference::Bwrap, "host_keyrings_are_unreachable")
        .await;
}

#[tokio::test]
async fn cargo_toolchain_runs_inside_the_sandbox() {
    check_cargo_toolchain_runs_inside_the_sandbox(
        SandboxPreference::Bwrap,
        "cargo_toolchain_runs_inside_the_sandbox",
    )
    .await;
}

#[tokio::test]
async fn allowlisted_network_is_mediated_by_the_proxy() {
    check_allowlisted_network_is_mediated_by_the_proxy(
        SandboxPreference::Bwrap,
        "allowlisted_network_is_mediated_by_the_proxy",
    )
    .await;
}

#[tokio::test]
async fn networked_missing_program_is_an_ordinary_exit_127() {
    check_networked_missing_program_is_an_ordinary_exit_127(
        SandboxPreference::Bwrap,
        "networked_missing_program_is_an_ordinary_exit_127",
    )
    .await;
}

#[tokio::test]
async fn cargo_metadata_reaches_crates_io_through_the_proxy() {
    check_cargo_metadata_reaches_crates_io_through_the_proxy(
        SandboxPreference::Bwrap,
        "cargo_metadata_reaches_crates_io_through_the_proxy",
    )
    .await;
}

#[tokio::test]
async fn timeout_terminates_the_command() {
    check_timeout_terminates_the_command(
        SandboxPreference::Bwrap,
        "timeout_terminates_the_command",
    )
    .await;
}

#[tokio::test]
async fn invalid_network_policy_is_rejected_before_launch() {
    check_invalid_network_policy_is_rejected_before_launch(
        SandboxPreference::Bwrap,
        "invalid_network_policy_is_rejected_before_launch",
    )
    .await;
}

#[tokio::test]
async fn command_exit_42_is_not_setup_failure_and_stdin_is_eof() {
    check_command_exit_42_is_not_setup_failure_and_stdin_is_eof(
        SandboxPreference::Bwrap,
        "command_exit_42_is_not_setup_failure_and_stdin_is_eof",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn real_bwrap_setup_failure_is_diagnostic_and_recorded() {
    check_real_setup_failure_is_diagnostic_and_recorded(
        SandboxPreference::Bwrap,
        "real_bwrap_setup_failure_is_diagnostic_and_recorded",
    )
    .await;
}

#[tokio::test]
async fn missing_requested_program_is_command_exit_127() {
    check_missing_requested_program_is_command_exit_127(
        SandboxPreference::Bwrap,
        "missing_requested_program_is_command_exit_127",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn command_cannot_forge_status_through_pid_one_stdin() {
    check_command_cannot_forge_status_through_pid_one_stdin(
        SandboxPreference::Bwrap,
        "command_cannot_forge_status_through_pid_one_stdin",
    )
    .await;
}

#[tokio::test]
async fn rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded() {
    check_rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded(
        SandboxPreference::Bwrap,
        "rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded",
    )
    .await;
}

#[tokio::test]
async fn cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf() {
    check_cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf(
        SandboxPreference::Bwrap,
        "cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf",
    )
    .await;
}

async fn check_rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded(
    pref: SandboxPreference,
    test: &str,
) {
    // Below-minimum limits must fail validation rather than being silently overridden.
    for invalid in [
        ResourceLimits {
            memory_max_bytes: Some(1024),
            ..ResourceLimits::default()
        },
        ResourceLimits {
            pids_max: Some(2),
            ..ResourceLimits::default()
        },
        ResourceLimits {
            cpu_quota_percent: Some(0),
            ..ResourceLimits::default()
        },
        ResourceLimits {
            max_open_files: Some(8),
            ..ResourceLimits::default()
        },
        ResourceLimits {
            max_file_size_bytes: Some(1024),
            ..ResourceLimits::default()
        },
    ] {
        assert!(
            establish_sandbox_with_limits(pref, invalid).await.is_err(),
            "expected invalid ResourceLimits {invalid:?} to fail closed"
        );
    }

    // Use 256 MiB (< 4 GiB), pids_max = 16, and max_file_size_bytes = 2 MiB to
    // verify exact 1:1 RLIMIT_AS, per-userns RLIMIT_NPROC fork-bomb containment,
    // and RLIMIT_FSIZE log/file-size enforcement.
    let limits = ResourceLimits {
        memory_max_bytes: Some(256 * 1024 * 1024),
        pids_max: Some(16),
        cpu_quota_percent: Some(200),
        max_open_files: Some(128),
        max_file_size_bytes: Some(2 * 1024 * 1024),
    };
    let sandbox = match establish_sandbox_with_limits(pref, limits).await {
        Ok(sb) => sb,
        Err(error) => {
            skip_for(
                pref,
                test,
                &format!("{error}; attempts: {:?}", error.attempts),
            );
            return;
        }
    };
    assert_eq!(sandbox.mode().as_str(), expected_mode_str(pref));
    let rl_status = sandbox
        .resource_limits_status()
        .expect("resource_limits_status");
    assert!(matches!(
        rl_status.mode,
        ResourceLimitsMode::CgroupV2 | ResourceLimitsMode::RlimitFallback
    ));

    let mut fixture = Fixture::new("").await;
    let script = r#"
import errno, os, resource, signal, time

core_cur, core_max = resource.getrlimit(resource.RLIMIT_CORE)
nofile_cur, nofile_max = resource.getrlimit(resource.RLIMIT_NOFILE)
cpu_cur, _ = resource.getrlimit(resource.RLIMIT_CPU)
as_cur, as_max = resource.getrlimit(resource.RLIMIT_AS)
nproc_cur, nproc_max = resource.getrlimit(resource.RLIMIT_NPROC)
fsize_cur, fsize_max = resource.getrlimit(resource.RLIMIT_FSIZE)

assert core_cur == 0 and core_max == 0, f"core={core_cur},{core_max}"
assert nofile_cur <= 128 and nofile_max <= 128, f"nofile={nofile_cur},{nofile_max}"
assert 0 < cpu_cur <= 30, f"cpu={cpu_cur}"
assert as_cur <= 268435456 and as_max <= 268435456, f"as={as_cur},{as_max}"
assert nproc_cur <= 16 and nproc_max <= 16, f"nproc={nproc_cur},{nproc_max}"
assert fsize_cur <= 2097152 and fsize_max <= 2097152, f"fsize={fsize_cur},{fsize_max}"

# Writing 3 MiB (> 2 MiB RLIMIT_FSIZE) must fail with EFBIG.
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
hit_efbig = False
with open("/tmp/oversized.dat", "wb") as fh:
    chunk = b"a" * (512 * 1024)
    try:
        for _ in range(6):
            fh.write(chunk)
            fh.flush()
    except OSError as exc:
        hit_efbig = (exc.errno == errno.EFBIG)
assert hit_efbig, "expected EFBIG when exceeding RLIMIT_FSIZE"

# Cgroup namespace hides host cgroup hierarchy inside the sandbox.
cg_text = open("/proc/self/cgroup").read().strip()
assert cg_text == "0::/", f"unexpected /proc/self/cgroup: {cg_text}"

# Allocating 320 MiB (> 256 MiB RLIMIT_AS) must fail with MemoryError.
try:
    _ = bytearray(320 * 1024 * 1024)
    raise AssertionError("320 MiB allocation unexpectedly succeeded")
except MemoryError:
    pass

# Fork loop must be stopped at <= 16 processes by pids.max / per-userns RLIMIT_NPROC.
pids = []
hit_cap = False
try:
    for _ in range(32):
        pid = os.fork()
        if pid == 0:
            time.sleep(0.25)
            os._exit(0)
        pids.append(pid)
except BlockingIOError:
    hit_cap = True
finally:
    for pid in pids:
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass

assert hit_cap and 0 < len(pids) <= 16, f"hit_cap={hit_cap}, spawned={len(pids)}"
print("rlimits-ok")
"#;
    let Some(stdout) = run_python(pref, sandbox.as_ref(), &mut fixture, test, script).await else {
        return;
    };
    assert_eq!(stdout, "rlimits-ok");

    // Verify `expand` records `sandbox_mode` and `options["resource_limits"]`
    // in `AnalysisMetadata`, and exercises sandboxed `pkg-config` when present.
    let proj = fixture.dir.path().join("cmake_proj");
    std::fs::create_dir_all(proj.join("pkgconfig")).unwrap();
    std::fs::write(
        proj.join("pkgconfig/mockfoo.pc"),
        "Name: mockfoo\nDescription: mock\nVersion: 1.4.2\nLibs: -lmockfoo\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("CMakeLists.txt"),
        "project(sandbox_meta VERSION 1.0.0 C)\nfind_package(PkgConfig REQUIRED)\npkg_check_modules(MOCKFOO REQUIRED mockfoo>=1.0)\n",
    )
    .unwrap();
    let fetched = fetch_path(&proj).await.unwrap();
    let exp_store = Store::open(&fixture.dir.path().join("meta.db"))
        .await
        .unwrap();
    let mut exp_cfg = ExpandConfig::new(
        exp_store.clone(),
        Cache::new(fixture.dir.path().join("cache")),
    );
    exp_cfg.sandbox = Some(std::sync::Arc::from(sandbox));
    let report = expand(&fetched, exp_cfg).await.unwrap();
    assert!(report.is_complete());
    assert_eq!(
        report.analysis.metadata.sandbox_mode,
        expected_mode_str(pref)
    );
    let recorded_rl = &report.analysis.metadata.options["resource_limits"];
    assert_eq!(recorded_rl["mode"], rl_status.mode.as_str());
    assert_eq!(recorded_rl["cgroup_degraded"], rl_status.cgroup_degraded);
}

async fn check_cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf(
    pref: SandboxPreference,
    test: &str,
) {
    // Give `Bwrap` and `Native` distinct limit values so concurrent runs in the
    // same test binary identify their own transient `robigus-run-*` leaf even
    // when only a subset of `{memory, pids, cpu}` is delegated (for example,
    // standard Ubuntu `systemd` user sessions delegate `memory` and `pids`,
    // without `cpu`).
    let (mem_bytes, pids_cap) = match pref {
        SandboxPreference::Native => (68 * 1024 * 1024, 19),
        SandboxPreference::Bwrap | SandboxPreference::Auto => (66 * 1024 * 1024, 17),
    };
    let limits = ResourceLimits {
        memory_max_bytes: Some(mem_bytes),
        pids_max: Some(pids_cap),
        cpu_quota_percent: Some(150),
        max_open_files: Some(128),
        ..ResourceLimits::default()
    };
    let sandbox = match establish_sandbox_with_limits(pref, limits).await {
        Ok(sb) => sb,
        Err(error) => {
            skip_for(
                pref,
                test,
                &format!("{error}; attempts: {:?}", error.attempts),
            );
            return;
        }
    };
    let rl_status = sandbox
        .resource_limits_status()
        .expect("resource_limits_status");
    if rl_status.mode != ResourceLimitsMode::CgroupV2 {
        assert!(
            std::env::var_os("ROB_REQUIRE_CGROUP_V2").as_deref() != Some(std::ffi::OsStr::new("1")),
            "{test}: ROB_REQUIRE_CGROUP_V2=1 set, but cgroup v2 was degraded: {}",
            rl_status.detail
        );
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}: cgroup v2 not delegated ({})",
            rl_status.detail
        );
        return;
    }
    assert!(!rl_status.cgroup_degraded);
    let has_mem = rl_status
        .detail
        .split(&[':', ','][..])
        .any(|s| s.trim() == "memory");
    let has_pids = rl_status
        .detail
        .split(&[':', ','][..])
        .any(|s| s.trim() == "pids");
    let has_cpu = rl_status
        .detail
        .split(&[':', ','][..])
        .any(|s| s.trim() == "cpu");
    assert!(
        has_mem || has_pids || has_cpu,
        "expected at least one delegated controller in detail: {}",
        rl_status.detail
    );

    if !Path::new("/usr/bin/python3").is_file() {
        skip_for(pref, test, "/usr/bin/python3 is required");
        return;
    }

    // Resolve the delegated parent cgroup directory on `/sys/fs/cgroup`.
    let self_cg = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
    let rel = self_cg
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .expect("0:: entry in /proc/self/cgroup")
        .trim();
    let raw_cg_dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    let parent_cg_dir =
        if raw_cg_dir.file_name().and_then(|n| n.to_str()) == Some("robigus-supervisor") {
            raw_cg_dir.parent().unwrap().to_path_buf()
        } else {
            raw_cg_dir
        };

    let mut fixture = Fixture::new("").await;
    fixture.spec.program = PathBuf::from("/usr/bin/python3");
    fixture.spec.args = vec![
        "-I".into(),
        "-S".into(),
        "-c".into(),
        r#"
import os, time
pid = os.fork()
if pid == 0:
    time.sleep(0.35)
    os._exit(0)
time.sleep(0.35)
os.waitpid(pid, 0)
print("cgroup-ok")
"#
        .into(),
    ];

    let expected_mem = mem_bytes.to_string();
    let expected_pids = pids_cap.to_string();
    let matches_our_leaf = {
        let expected_mem = expected_mem.clone();
        let expected_pids = expected_pids.clone();
        move |p: &Path| -> Option<(String, String, String)> {
            let mem = std::fs::read_to_string(p.join("memory.max")).unwrap_or_default();
            let pids = std::fs::read_to_string(p.join("pids.max")).unwrap_or_default();
            let cpu = std::fs::read_to_string(p.join("cpu.max")).unwrap_or_default();
            if has_mem && mem.trim() != expected_mem {
                return None;
            }
            if has_pids && pids.trim() != expected_pids {
                return None;
            }
            if has_cpu && cpu.trim() != "150000 100000" {
                return None;
            }
            Some((mem, pids, cpu))
        }
    };

    let run_prefix = format!("robigus-run-{}-", std::process::id());
    let parent_for_observer = parent_cg_dir.clone();
    let prefix_for_observer = run_prefix.clone();
    let matcher_for_observer = matches_our_leaf.clone();
    let observer = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut observed_multi_pid = false;
        let mut observed_limits = None;
        while Instant::now() < deadline {
            if let Ok(entries) = std::fs::read_dir(&parent_for_observer) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name.to_string_lossy().starts_with(&prefix_for_observer) {
                        let p = entry.path();
                        let Some(vals) = matcher_for_observer(&p) else {
                            continue;
                        };
                        let procs =
                            std::fs::read_to_string(p.join("cgroup.procs")).unwrap_or_default();
                        let pid_count = procs.lines().filter(|l| !l.trim().is_empty()).count();
                        observed_limits = Some(vals);
                        // Pre-fork enrollment means supervisor + sandbox init +
                        // python parent + python child (>= 3 PIDs) all reside in
                        // `robigus-run-*`, never just the outer supervisor!
                        if pid_count >= 3 {
                            observed_multi_pid = true;
                            return (observed_limits, observed_multi_pid);
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        (observed_limits, observed_multi_pid)
    });

    let output = sandbox
        .run(&fixture.spec)
        .await
        .expect("run cgroup v2 workload");
    assert_success(&output);
    let (observed_limits, observed_multi_pid) = observer.await.expect("observer task");
    let (mem, pids, cpu) = observed_limits.expect("robigus-run-* leaf must be observable on host");
    if has_mem {
        assert_eq!(mem.trim(), expected_mem);
    }
    if has_pids {
        assert_eq!(pids.trim(), expected_pids);
    }
    if has_cpu {
        assert_eq!(cpu.trim(), "150000 100000");
    }
    assert!(
        observed_multi_pid,
        "expected workload descendants (>= 3 PIDs), not just outer supervisor, in cgroup.procs"
    );

    // This invocation's leaf directory must be removed once `sandbox.run()` returns.
    let lingering: Vec<_> = std::fs::read_dir(&parent_cg_dir)
        .expect("read parent cgroup")
        .flatten()
        .filter(|e| {
            e.file_name().to_string_lossy().starts_with(&run_prefix)
                && matches_our_leaf(&e.path()).is_some()
        })
        .collect();
    assert!(
        lingering.is_empty(),
        "expected transient cgroup leaf cleanup, found: {lingering:?}"
    );

    // Both backends bound `/tmp` tmpfs via `size=scratch_tmpfs_bytes()` (and
    // `memory.max` when `memory` is delegated), so writing 76 MiB of
    // incompressible data into `/tmp` must fail rather than consuming host
    // RAM or swap.
    let mut mem_fixture = Fixture::new("").await;
    mem_fixture.spec.program = PathBuf::from("/usr/bin/python3");
    mem_fixture.spec.args = vec![
        "-I".into(),
        "-S".into(),
        "-c".into(),
        r#"
import os
chunk = os.urandom(1024 * 1024)
with open("/tmp/exceed.bin", "wb") as fh:
    for _ in range(76):
        fh.write(chunk)
"#
        .into(),
    ];
    let mem_out = sandbox
        .run(&mem_fixture.spec)
        .await
        .expect("run tmpfs/cgroup over-allocation check");
    assert_ne!(
        mem_out.status,
        ProcessStatus::Exited(0),
        "76 MiB tmpfs write inside {mem_bytes}-byte sandbox unexpectedly succeeded"
    );
}

// ============================================================================
// WP-3.5 Native Landlock + seccomp + namespaces + resource-limits suite
// ============================================================================

mod native {
    use super::*;

    #[tokio::test]
    async fn runs_command_captures_output_and_records_invocation() {
        check_runs_command_captures_output_and_records_invocation(
            SandboxPreference::Native,
            "native::runs_command_captures_output_and_records_invocation",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recorded_environment_matches_python_for_canonical_workdirs() {
        check_recorded_environment_matches_python_for_canonical_workdirs(
            SandboxPreference::Native,
            "native::recorded_environment_matches_python_for_canonical_workdirs",
        )
        .await;
    }

    #[tokio::test]
    async fn source_is_read_only_and_output_and_cargo_home_are_writable() {
        check_source_is_read_only_and_output_and_cargo_home_are_writable(
            SandboxPreference::Native,
            "native::source_is_read_only_and_output_and_cargo_home_are_writable",
        )
        .await;
    }

    #[tokio::test]
    async fn scratch_source_mount_discards_writes_without_touching_host() {
        check_scratch_source_mount_discards_writes_without_touching_host(
            SandboxPreference::Native,
            "native::scratch_source_mount_discards_writes_without_touching_host",
        )
        .await;
    }

    #[tokio::test]
    async fn host_environment_and_home_are_hidden() {
        check_host_environment_and_home_are_hidden(
            SandboxPreference::Native,
            "native::host_environment_and_home_are_hidden",
        )
        .await;
    }

    #[tokio::test]
    async fn offline_network_cannot_reach_host_loopback() {
        check_offline_network_cannot_reach_host_loopback(
            SandboxPreference::Native,
            "native::offline_network_cannot_reach_host_loopback",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_cannot_connect_to_unix_socket_in_source() {
        check_offline_cannot_connect_to_unix_socket_in_source(
            SandboxPreference::Native,
            "native::offline_cannot_connect_to_unix_socket_in_source",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_cannot_send_datagrams_to_host_unix_socket() {
        check_offline_cannot_send_datagrams_to_host_unix_socket(
            SandboxPreference::Native,
            "native::offline_cannot_send_datagrams_to_host_unix_socket",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_cannot_use_host_fifos_in_source() {
        check_offline_cannot_use_host_fifos_in_source(
            SandboxPreference::Native,
            "native::offline_cannot_use_host_fifos_in_source",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_stdio_descriptors_reach_the_workload() {
        check_only_stdio_descriptors_reach_the_workload(
            SandboxPreference::Native,
            "native::only_stdio_descriptors_reach_the_workload",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fixed_peer_socket_pairs_work_and_unix_sockets_are_denied() {
        check_fixed_peer_socket_pairs_work_and_unix_sockets_are_denied(
            SandboxPreference::Native,
            "native::fixed_peer_socket_pairs_work_and_unix_sockets_are_denied",
        )
        .await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn nested_user_namespaces_and_capabilities_are_unavailable() {
        check_nested_user_namespaces_and_capabilities_are_unavailable(
            SandboxPreference::Native,
            "native::nested_user_namespaces_and_capabilities_are_unavailable",
        )
        .await;
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn host_keyrings_are_unreachable() {
        check_host_keyrings_are_unreachable(
            SandboxPreference::Native,
            "native::host_keyrings_are_unreachable",
        )
        .await;
    }

    #[tokio::test]
    async fn cargo_toolchain_runs_inside_the_sandbox() {
        check_cargo_toolchain_runs_inside_the_sandbox(
            SandboxPreference::Native,
            "native::cargo_toolchain_runs_inside_the_sandbox",
        )
        .await;
    }

    #[tokio::test]
    async fn allowlisted_network_is_mediated_by_the_proxy() {
        check_allowlisted_network_is_mediated_by_the_proxy(
            SandboxPreference::Native,
            "native::allowlisted_network_is_mediated_by_the_proxy",
        )
        .await;
    }

    #[tokio::test]
    async fn networked_missing_program_is_an_ordinary_exit_127() {
        check_networked_missing_program_is_an_ordinary_exit_127(
            SandboxPreference::Native,
            "native::networked_missing_program_is_an_ordinary_exit_127",
        )
        .await;
    }

    #[tokio::test]
    async fn cargo_metadata_reaches_crates_io_through_the_proxy() {
        check_cargo_metadata_reaches_crates_io_through_the_proxy(
            SandboxPreference::Native,
            "native::cargo_metadata_reaches_crates_io_through_the_proxy",
        )
        .await;
    }

    #[tokio::test]
    async fn timeout_terminates_the_command() {
        check_timeout_terminates_the_command(
            SandboxPreference::Native,
            "native::timeout_terminates_the_command",
        )
        .await;
    }

    #[tokio::test]
    async fn invalid_network_policy_is_rejected_before_launch() {
        check_invalid_network_policy_is_rejected_before_launch(
            SandboxPreference::Native,
            "native::invalid_network_policy_is_rejected_before_launch",
        )
        .await;
    }

    #[tokio::test]
    async fn command_exit_42_is_not_setup_failure_and_stdin_is_eof() {
        check_command_exit_42_is_not_setup_failure_and_stdin_is_eof(
            SandboxPreference::Native,
            "native::command_exit_42_is_not_setup_failure_and_stdin_is_eof",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_native_setup_failure_is_diagnostic_and_recorded() {
        check_real_setup_failure_is_diagnostic_and_recorded(
            SandboxPreference::Native,
            "native::real_native_setup_failure_is_diagnostic_and_recorded",
        )
        .await;
    }

    #[tokio::test]
    async fn missing_requested_program_is_command_exit_127() {
        check_missing_requested_program_is_command_exit_127(
            SandboxPreference::Native,
            "native::missing_requested_program_is_command_exit_127",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_cannot_forge_status_through_pid_one_stdin() {
        check_command_cannot_forge_status_through_pid_one_stdin(
            SandboxPreference::Native,
            "native::command_cannot_forge_status_through_pid_one_stdin",
        )
        .await;
    }

    #[tokio::test]
    async fn rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded() {
        check_rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded(
            SandboxPreference::Native,
            "native::rlimits_and_metadata_resource_limits_posture_are_enforced_and_recorded",
        )
        .await;
    }

    #[tokio::test]
    async fn cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf() {
        check_cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf(
            SandboxPreference::Native,
            "native::cgroup_v2_delegation_enforces_limits_and_cleans_up_leaf",
        )
        .await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cgroup_v2_delegation_concurrent_establish_with_userns_race() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::process::Stdio;

        let test = "native::cgroup_v2_delegation_concurrent_establish_with_userns_race";

        if std::env::var_os("ROB_CGROUP_RACE_CHILD").as_deref() == Some(std::ffi::OsStr::new("1")) {
            // Wait until the parent test has enrolled our PID into the fresh
            // delegated `robigus-race-scope-*` cgroup (where `subtree_control`
            // is initially empty).
            let mut gate = [0u8; 1];
            let _ = std::io::stdin().read(&mut gate);

            // Spawn two transient user-namespace children inside `race_scope`
            // that call `unshare(CLONE_NEWUSER)` and hold `race_scope/cgroup.procs`
            // non-empty for ~40ms — reproducing the exact `probe_bwrap` /
            // `probe_native` startup race that previously caused `EBUSY` on
            // `cgroup.subtree_control`.
            let mut helpers = Vec::new();
            for _ in 0..2 {
                let mut child = std::process::Command::new("/usr/bin/python3")
                    .args([
                        "-I",
                        "-S",
                        "-c",
                        "import ctypes, sys, time; ctypes.CDLL(None).unshare(0x10000000); sys.stdout.write('READY\\n'); sys.stdout.flush(); time.sleep(0.04)",
                    ])
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("spawn userns race helper");
                let stdout = child.stdout.take().expect("helper stdout");
                let mut line = String::new();
                BufReader::new(stdout)
                    .read_line(&mut line)
                    .expect("read helper ready");
                assert_eq!(line.trim(), "READY");
                helpers.push(child);
            }

            let has_bwrap = Path::new("/usr/bin/bwrap").is_file();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(6));
            let mut tasks = Vec::new();
            for idx in 0..6usize {
                let b = std::sync::Arc::clone(&barrier);
                let pref = match idx % 3 {
                    0 => SandboxPreference::Native,
                    1 if has_bwrap => SandboxPreference::Bwrap,
                    _ => SandboxPreference::Auto,
                };
                tasks.push(tokio::spawn(async move {
                    b.wait().await;
                    let sb = establish_sandbox_with_limits(pref, ResourceLimits::default())
                        .await
                        .expect("concurrent establish in delegated cgroup");
                    let st = sb.resource_limits_status().expect("resource_limits_status");
                    assert_eq!(
                        st.mode,
                        ResourceLimitsMode::CgroupV2,
                        "concurrent task {idx} ({pref:?}) unexpectedly degraded: {}",
                        st.detail
                    );
                    assert!(!st.cgroup_degraded);
                }));
            }
            for task in tasks {
                task.await.expect("concurrent establish task panicked");
            }
            for mut helper in helpers {
                let _ = helper.wait();
            }
            println!("ROB_CGROUP_RACE_CHILD_OK");
            return;
        }

        let sandbox = match establish_sandbox_with_limits(
            SandboxPreference::Native,
            ResourceLimits::default(),
        )
        .await
        {
            Ok(sb) => sb,
            Err(error) => {
                skip_for(
                    SandboxPreference::Native,
                    test,
                    &format!("{error}; attempts: {:?}", error.attempts),
                );
                return;
            }
        };
        let rl_status = sandbox
            .resource_limits_status()
            .expect("resource_limits_status");
        if rl_status.mode != ResourceLimitsMode::CgroupV2 {
            assert!(
                std::env::var_os("ROB_REQUIRE_CGROUP_V2").as_deref()
                    != Some(std::ffi::OsStr::new("1")),
                "{test}: ROB_REQUIRE_CGROUP_V2=1 set, but cgroup v2 was degraded: {}",
                rl_status.detail
            );
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED {test}: cgroup v2 not delegated ({})",
                rl_status.detail
            );
            return;
        }
        if !Path::new("/usr/bin/python3").is_file() {
            skip_for(
                SandboxPreference::Native,
                test,
                "/usr/bin/python3 is required",
            );
            return;
        }

        let self_cg = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
        let rel = self_cg
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("0:: entry in /proc/self/cgroup")
            .trim();
        let raw_cg_dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        let parent_cg_dir =
            if raw_cg_dir.file_name().and_then(|n| n.to_str()) == Some("robigus-supervisor") {
                raw_cg_dir.parent().unwrap().to_path_buf()
            } else {
                raw_cg_dir
            };

        let race_scope = parent_cg_dir.join(format!("robigus-race-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir(race_scope.join("robigus-supervisor"));
        let _ = std::fs::remove_dir(&race_scope);
        std::fs::create_dir(&race_scope).expect("create fresh delegated sub-cgroup");

        let current_exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(current_exe)
            .args([
                "--exact",
                "native::cgroup_v2_delegation_concurrent_establish_with_userns_race",
                "--nocapture",
            ])
            .env("ROB_CGROUP_RACE_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cgroup race child");

        std::fs::write(race_scope.join("cgroup.procs"), format!("{}\n", child.id()))
            .expect("enroll race child into fresh sub-cgroup");

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"G");
        }
        let output = child.wait_with_output().expect("wait cgroup race child");
        let _ = std::fs::remove_dir(race_scope.join("robigus-supervisor"));
        let _ = std::fs::remove_dir(&race_scope);

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("ROB_CGROUP_RACE_CHILD_OK"),
            "cgroup v2 concurrent establish race failed ({:?}):\nstdout: {stdout}\nstderr: {stderr}",
            output.status
        );
    }

    #[tokio::test]
    async fn scratch_source_mount_supports_writes_exceeding_16_mib() {
        let test = "native::scratch_source_mount_supports_writes_exceeding_16_mib";
        let Some(sandbox) = acquire_backend(SandboxPreference::Native, test).await else {
            return;
        };
        let mut fixture = Fixture::new("").await;
        fixture.spec.source_mount = SourceMount::Scratch;
        // Write 24 MiB inside `/source` (> the old 16 MiB `stage` cap) and
        // verify it succeeds while leaving the host source tree untouched.
        let script = r#"
with open("/source/generated-24mib.bin", "wb") as fh:
    chunk = b"x" * (1024 * 1024)
    for _ in range(24):
        fh.write(chunk)
import os
assert os.path.getsize("/source/generated-24mib.bin") == 24 * 1024 * 1024
print("scratch-24mib-ok")
"#;
        let Some(stdout) = run_python(
            SandboxPreference::Native,
            sandbox.as_ref(),
            &mut fixture,
            test,
            script,
        )
        .await
        else {
            return;
        };
        assert_eq!(stdout, "scratch-24mib-ok");
        assert!(
            !fixture.spec.source.join("generated-24mib.bin").exists(),
            "scratch write leaked into host source directory"
        );
    }

    #[tokio::test]
    async fn landlock_enforces_filesystem_boundaries_and_auto_falls_back() {
        let test = "native::landlock_enforces_filesystem_boundaries_and_auto_falls_back";
        let Some(sandbox) = acquire_backend(SandboxPreference::Native, test).await else {
            return;
        };

        // Both `/` and `/dev` are mounted as writable `tmpfs` (not `MS_RDONLY`),
        // so opening new files there fails specifically with `EACCES` (from the
        // `HardRequirement` Landlock ruleset) rather than `EROFS`.
        let mut fixture = Fixture::new("").await;
        let script = r#"
import errno, os

for path in ("/robigus-landlock-root", "/dev/robigus-landlock-dev"):
    try:
        os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        raise AssertionError(f"unexpectedly created {path}")
    except OSError as exc:
        assert exc.errno == errno.EACCES, f"{path}: expected EACCES, got {exc.errno} ({exc})"

with open("/dev/null", "wb") as fh:
    fh.write(b"ok")

for writable in ("/tmp/ok", "/output/ok", "/cargo/ok", "/home/sandbox/ok"):
    with open(writable, "wb") as fh:
        fh.write(b"ok")

# `/proc` has `non_exec_ro_access` (no `AccessFs::Execute`), so attempting to
# `execv` a readable `/proc` entry fails with `EACCES`.
pid = os.fork()
if pid == 0:
    try:
        os.execv("/proc/self/cmdline", ["/proc/self/cmdline"])
        os._exit(91)
    except OSError as exc:
        os._exit(0 if exc.errno == errno.EACCES else 92)
_, st = os.waitpid(pid, 0)
assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"proc exec check status={st}"

print("landlock-enforced")
"#;
        let Some(stdout) = run_python(
            SandboxPreference::Native,
            sandbox.as_ref(),
            &mut fixture,
            test,
            script,
        )
        .await
        else {
            return;
        };
        assert_eq!(stdout, "landlock-enforced");

        // Whenever `Native` can be established, `SandboxPreference::Auto` MUST
        // succeed (selecting `Bwrap` if usable, else falling back to `Native`).
        let auto_sb = establish_sandbox(SandboxPreference::Auto)
            .await
            .expect("Auto must succeed when Native is available");
        if establish_sandbox(SandboxPreference::Bwrap).await.is_ok() {
            assert_eq!(auto_sb.mode(), SandboxMode::Bwrap);
        } else {
            assert_eq!(auto_sb.mode(), SandboxMode::Native);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn non_dumpable_host_process_establishes_and_runs_without_dumpable_window() {
        let test = "native::non_dumpable_host_process_establishes_and_runs_without_dumpable_window";
        if acquire_backend(SandboxPreference::Native, test)
            .await
            .is_none()
        {
            return;
        }

        let current_exe = std::env::current_exe().expect("current test binary");
        let output = std::process::Command::new(current_exe)
            .args([
                "--ignored",
                "--exact",
                "non_dumpable_host_probe",
                "--nocapture",
            ])
            .env("ROB_NON_DUMPABLE_CHILD", "1")
            .env("ROBIGUS_REGISTRY_CORP_TOKEN", "canary-non-dumpable-secret")
            .output()
            .expect("run non-dumpable host probe");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("ROB_NON_DUMPABLE_PROBE_OK"),
            "non-dumpable probe failed ({:?}):\nstdout: {stdout}\nstderr: {stderr}",
            output.status
        );
    }

    #[tokio::test]
    async fn concurrent_establish_and_subprocess_sigchld_do_not_abort_supervisor() {
        let test = "native::concurrent_establish_and_subprocess_sigchld_do_not_abort_supervisor";
        if acquire_backend(SandboxPreference::Native, test)
            .await
            .is_none()
        {
            return;
        }

        // Install `assert_cmd`'s `wait-timeout` `SIGCHLD` self-pipe handler in
        // this process, then race concurrent `establish_sandbox(Native)` probes
        // against timed child exits so an un-reset `SIGCHLD` handler or unsafe
        // post-fork `fork()` would immediately `SIGABRT`.
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(tokio::spawn(async {
                let sb = establish_sandbox(SandboxPreference::Native)
                    .await
                    .expect("concurrent native sandbox establish must not abort");
                assert_eq!(sb.mode(), SandboxMode::Native);
            }));
            handles.push(tokio::task::spawn_blocking(|| {
                assert_cmd::Command::new("/usr/bin/true")
                    .timeout(Duration::from_secs(5))
                    .assert()
                    .success();
            }));
        }
        for handle in handles {
            handle.await.expect("concurrent task panicked");
        }
    }
}
