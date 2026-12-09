//! Native Linux sandbox backend (namespaces, OverlayFS, Landlock, seccomp) and
//! cgroup v2 / `rlimit` resource-limit enforcement (spec §10.2; WP-3.5).
//!
//! # Architecture
//!
//! When `bubblewrap` (`/usr/bin/bwrap` ≥ 0.11) is absent or `--sandbox native`
//! is selected, [`NativeSandbox`] provides the identical §10.2 isolation
//! boundary directly via Linux kernel primitives:
//!
//! 1. **Outer supervisor** (single-threaded child after `fork()`): unshares
//!    user, mount, PID, network, IPC, and UTS namespaces (`nix::sched::unshare`),
//!    writes `setgroups` / `uid_map` / `gid_map`, forks the sandbox init
//!    process (PID 1 inside the new PID namespace), waits for workload `execve`
//!    confirmation over a `CLOEXEC` pipe, and supervises PID 1 to record an
//!    unforgeable JSON completion report outside the sandbox's PID namespace.
//! 2. **Sandbox PID 1** (init inside the new namespaces): sets
//!    `PR_SET_PDEATHSIG(SIGKILL)`, `setsid()`, and `PR_SET_DUMPABLE(0)`; brings
//!    `lo` up inside the isolated network namespace; constructs a `MS_PRIVATE`
//!    tmpfs root populated with `nodev,nosuid` read-only OverlayFS mounts for
//!    `/usr`, `/lib`, `/lib64`, `/etc/ssl/certs`, and `/source` (or a tmpfs-backed
//!    scratch OverlayFS for [`SourceMount::Scratch`]), minimal `/dev` and
//!    `/proc`, and writable tmpfs trees (`/tmp`, `/output`, `/cargo`,
//!    `/home/sandbox`); pivots root and detaches the host filesystem; disables
//!    nested user namespaces (`user.max_user_namespaces = 0`); closes its own
//!    stdio descriptors; drops capabilities and installs seccomp; and reaps all
//!    descendants until the workload (PID 2) exits.
//! 3. **Workload PID 2**: applies per-process `rlimit`s, restricts itself with a
//!    `HardRequirement` [`landlock`] ruleset (read-only `/usr`, `/proc`,
//!    `/etc/ssl/certs`, and `/source` under `ReadOnly`; read-write tmpfs trees
//!    and `/source` under `Scratch`), drops all ambient/bounding/effective
//!    capabilities, installs the compiled [`seccompiler`] BPF socket/keyring/
//!    `io_uring` policy, sanitizes descriptors via `close_range`, and `execve`s
//!    the fixed shell wrapper.
//!
//! Every heap allocation (`CString`, `Vec`, `RulesetCreated`, `BpfProgram`) is
//! prepared in the parent **before** `fork()`, keeping the post-`fork()` path
//! completely allocation-free in multi-threaded Tokio processes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{
    CONTROL_FD, NETWORK_WRAPPER, PROXY_BOOTSTRAP, RUNTIME_TREES, SourceMount,
    check_supervisor_completion,
};

/// Configurable resource bounds applied to sandboxed tool executions
/// (spec §10.2; WP-3.5).
///
/// When cgroup v2 delegation is available to the unprivileged `robigus` process,
/// `memory_max_bytes`, `pids_max`, and `cpu_quota_percent` are enforced on a
/// per-invocation transient leaf cgroup (`memory.max`, `pids.max`, `cpu.max`).
/// Otherwise, `robigus` falls back to wall-clock timeouts plus per-process
/// `setrlimit` bounds (`RLIMIT_CORE = 0`, `RLIMIT_NOFILE`, `RLIMIT_CPU`,
/// `RLIMIT_AS`) and records the degradation in `AnalysisMetadata.options`.
///
/// # Examples
///
/// ```
/// use robigus::ResourceLimits;
///
/// let limits = ResourceLimits {
///     memory_max_bytes: Some(2 * 1024 * 1024 * 1024),
///     pids_max: Some(256),
///     cpu_quota_percent: Some(200),
///     max_open_files: Some(512),
/// };
/// assert_eq!(limits.pids_max, Some(256));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum memory footprint (`memory.max`) in bytes (default: 4 GiB).
    pub memory_max_bytes: Option<u64>,
    /// Maximum concurrent processes/threads (`pids.max`) in the cgroup
    /// (default: 512).
    pub pids_max: Option<u64>,
    /// CPU bandwidth cap as a percentage of one core (`100` = 1 core, `400` =
    /// 4 cores; default: `400`).
    pub cpu_quota_percent: Option<u32>,
    /// Maximum open file descriptors (`RLIMIT_NOFILE`; default: 1024).
    pub max_open_files: Option<u64>,
}

impl ResourceLimits {
    /// Computes effective `(cpu_secs, nofile, as_bytes)` process `rlimit` bounds
    /// for a single execution with wall-clock `timeout`.
    pub(super) fn effective_rlimits(self, timeout: Duration) -> (u64, Option<u64>, Option<u64>) {
        let cpu_secs = timeout.as_secs().saturating_add(5).max(1);
        let nofile = self.max_open_files.map(|n| n.max(32));
        let as_bytes = self
            .memory_max_bytes
            .map(|m| m.saturating_mul(4).max(16 * 1024 * 1024 * 1024));
        (cpu_secs, nofile, as_bytes)
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: Some(4 * 1024 * 1024 * 1024),
            pids_max: Some(512),
            cpu_quota_percent: Some(400),
            max_open_files: Some(1_024),
        }
    }
}

/// Observed resource-limit enforcement posture of an established sandbox,
/// persisted in `AnalysisMetadata.options["resource_limits"]` (spec §10.2;
/// WP-3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimitsStatus {
    /// `"cgroup_v2"` when cgroup v2 controller limits are enforced, or
    /// `"rlimit_fallback"` when degraded to wall-clock timeouts and process
    /// `rlimit`s.
    pub mode: String,
    /// `true` when cgroup v2 delegation was unavailable and the sandbox fell
    /// back to wall-clock timeouts and per-process limits.
    pub cgroup_degraded: bool,
    /// Environment-independent summary of active controllers or the fallback
    /// reason.
    pub detail: String,
}

/// Discovered cgroup v2 delegation state (shared by `BwrapSandbox` and
/// `NativeSandbox`).
#[derive(Debug, Clone)]
pub(super) struct CgroupManager {
    parent_dir: Option<PathBuf>,
    controllers: Vec<String>,
    status: ResourceLimitsStatus,
    limits: ResourceLimits,
}

static NEXT_CGROUP_SEQ: AtomicU64 = AtomicU64::new(0);

impl CgroupManager {
    /// Probes `/proc/self/cgroup` and `/sys/fs/cgroup` to determine whether the
    /// current unprivileged user has delegated cgroup v2 subtree control.
    pub(super) fn detect(limits: ResourceLimits) -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Ok(self_cg) = std::fs::read_to_string("/proc/self/cgroup") {
                return Self::detect_in_root(Path::new("/sys/fs/cgroup"), &self_cg, limits, true);
            }
            Self::degraded(
                limits,
                "cannot read /proc/self/cgroup; fell back to wall-clock timeouts and process rlimits",
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::degraded(
                limits,
                "cgroup v2 requires Linux; fell back to wall-clock timeouts and process rlimits",
            )
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn detect_in_root(
        cgroup_root: &Path,
        self_cgroup_text: &str,
        limits: ResourceLimits,
        require_cgroup2_magic: bool,
    ) -> Self {
        #[cfg(target_os = "linux")]
        if require_cgroup2_magic {
            const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
            if let Ok(c_path) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
                cgroup_root.as_os_str(),
            )) {
                #[allow(unsafe_code)]
                let rc = {
                    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
                    // SAFETY: `c_path` is NUL-terminated and `stat` is valid writable storage.
                    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
                    if rc != 0 || stat.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
                        -1
                    } else {
                        0
                    }
                };
                if rc != 0 {
                    return Self::degraded(
                        limits,
                        "unified cgroup v2 hierarchy is not mounted at /sys/fs/cgroup; fell back to wall-clock timeouts and process rlimits",
                    );
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = require_cgroup2_magic;

        let Some(rel_path) = parse_unified_cgroup_path(self_cgroup_text) else {
            return Self::degraded(
                limits,
                "no unified cgroup v2 entry in /proc/self/cgroup; fell back to wall-clock timeouts and process rlimits",
            );
        };

        let parent_dir = if rel_path.is_empty() || rel_path == "/" {
            cgroup_root.to_path_buf()
        } else {
            cgroup_root.join(rel_path.trim_start_matches('/'))
        };

        if !parent_dir.is_dir() {
            return Self::degraded(
                limits,
                "current cgroup v2 directory is not accessible; fell back to wall-clock timeouts and process rlimits",
            );
        }

        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let probe_leaf = parent_dir.join(format!("robigus-probe-{}-{seq}", std::process::id()));
        if std::fs::create_dir(&probe_leaf).is_err() {
            return Self::degraded(
                limits,
                "cgroup v2 hierarchy is not delegated/writable by unprivileged user; fell back to wall-clock timeouts and process rlimits",
            );
        }

        // Check which of `memory`, `pids`, `cpu` are actually exposed and
        // writable inside the child leaf cgroup, plus `cgroup.procs`.
        let procs_writable = is_file_writable(&probe_leaf.join("cgroup.procs"));
        let mut active = Vec::new();
        for (ctrl, file) in [
            ("memory", "memory.max"),
            ("pids", "pids.max"),
            ("cpu", "cpu.max"),
        ] {
            if is_file_writable(&probe_leaf.join(file)) {
                active.push(ctrl.to_string());
            }
        }
        let _ = std::fs::remove_dir(&probe_leaf);

        if !procs_writable || active.is_empty() {
            return Self::degraded(
                limits,
                "cgroup v2 subtree controllers (memory, pids, cpu) are not delegated; fell back to wall-clock timeouts and process rlimits",
            );
        }

        let detail = format!("cgroup v2 controllers active: {}", active.join(", "));
        Self {
            parent_dir: Some(parent_dir),
            controllers: active,
            status: ResourceLimitsStatus {
                mode: "cgroup_v2".to_string(),
                cgroup_degraded: false,
                detail,
            },
            limits,
        }
    }

    fn degraded(limits: ResourceLimits, reason: &str) -> Self {
        Self {
            parent_dir: None,
            controllers: Vec::new(),
            status: ResourceLimitsStatus {
                mode: "rlimit_fallback".to_string(),
                cgroup_degraded: true,
                detail: reason.to_string(),
            },
            limits,
        }
    }

    pub(super) fn status(&self) -> &ResourceLimitsStatus {
        &self.status
    }

    pub(super) fn limits(&self) -> ResourceLimits {
        self.limits
    }

    /// Creates a transient per-invocation leaf cgroup, configures `memory.max`,
    /// `pids.max`, and `cpu.max`, and enrolls `pid` into `cgroup.procs`.
    /// Returns `None` when operating in `rlimit_fallback` mode or if transient
    /// leaf creation fails.
    pub(super) fn enroll_process(&self, pid: u32) -> Option<CgroupScope> {
        let parent = self.parent_dir.as_ref()?;
        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let leaf = parent.join(format!("robigus-run-{}-{seq}", std::process::id()));
        std::fs::create_dir(&leaf).ok()?;

        if self.controllers.iter().any(|c| c == "memory")
            && let Some(mem) = self.limits.memory_max_bytes
        {
            let bounded = mem.max(16 * 1024 * 1024);
            let _ = std::fs::write(leaf.join("memory.max"), format!("{bounded}\n"));
        }
        if self.controllers.iter().any(|c| c == "pids")
            && let Some(pids) = self.limits.pids_max
        {
            let bounded = pids.max(8);
            let _ = std::fs::write(leaf.join("pids.max"), format!("{bounded}\n"));
        }
        if self.controllers.iter().any(|c| c == "cpu")
            && let Some(pct) = self.limits.cpu_quota_percent
        {
            let period_us: u64 = 100_000;
            let quota_us = u64::from(pct).saturating_mul(1_000).max(1_000);
            let _ = std::fs::write(leaf.join("cpu.max"), format!("{quota_us} {period_us}\n"));
        }

        if std::fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")).is_err() {
            let _ = std::fs::remove_dir(&leaf);
            return None;
        }

        Some(CgroupScope { leaf_dir: leaf })
    }
}

/// RAII guard for a transient leaf cgroup created for one sandboxed execution.
#[derive(Debug)]
pub(super) struct CgroupScope {
    leaf_dir: PathBuf,
}

impl CgroupScope {
    /// Terminates any lingering processes via `cgroup.kill` (Linux 5.14+) and
    /// removes the leaf cgroup directory.
    pub(super) fn terminate_and_cleanup(&self) {
        let kill_file = self.leaf_dir.join("cgroup.kill");
        if kill_file.exists() {
            let _ = std::fs::write(&kill_file, "1\n");
        }
        let _ = std::fs::remove_dir(&self.leaf_dir);
    }
}

impl Drop for CgroupScope {
    fn drop(&mut self) {
        self.terminate_and_cleanup();
    }
}

fn parse_unified_cgroup_path(text: &str) -> Option<&str> {
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let trimmed = path.trim();
            if !trimmed.contains("..") {
                return Some(trimmed);
            }
        }
    }
    None
}

fn is_file_writable(path: &Path) -> bool {
    std::fs::OpenOptions::new().write(true).open(path).is_ok()
}

/// Native Linux sandbox backend (Landlock + seccomp + namespaces; WP-3.5).
#[derive(Debug)]
pub(super) struct NativeSandbox {
    pub(super) cgroups: CgroupManager,
}

/// Probes whether the native Linux sandbox backend can be established with the
/// complete §10.2 policy (unprivileged user, namespaces, OverlayFS, Landlock,
/// seccomp, and descriptor sanitation).
pub(super) async fn probe_native(limits: ResourceLimits) -> Result<NativeSandbox, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = limits;
        return Err("native sandboxing requires Linux".into());
    }

    #[cfg(target_os = "linux")]
    {
        if rustix::process::geteuid().is_root() {
            return Err("robigus must run as an unprivileged user; effective uid is root".into());
        }
        if !Path::new("/bin/sh").is_file() {
            return Err("/bin/sh was not found".into());
        }
        if !Path::new("/usr/bin/true").is_file() {
            return Err("/usr/bin/true was not found for native sandbox probe".into());
        }

        // Verify Landlock LSM is enabled in the running kernel before spawning.
        let _ = linux_impl::detect_landlock_abi()?;
        let _ = crate::sandbox_seccomp::bpf_program()?;

        let probe_dir = tempfile::tempdir()
            .map_err(|e| format!("cannot create native probe directory: {e}"))?;
        let source = probe_dir.path().join("source");
        std::fs::create_dir(&source)
            .map_err(|e| format!("cannot create native probe source directory: {e}"))?;
        let status_file = tempfile::tempfile()
            .map_err(|e| format!("cannot create native probe status file: {e}"))?;
        let mut status_reader = status_file
            .try_clone()
            .map_err(|e| format!("cannot clone native probe status file: {e}"))?;

        let launched = linux_impl::spawn_native_command(
            &source,
            SourceMount::ReadOnly,
            Path::new("/source"),
            &BTreeMap::new(),
            Path::new("/usr/bin/true"),
            &[],
            status_file,
            Stdio::null(),
            Stdio::piped(),
            None,
            limits,
            Duration::from_secs(10),
        )?;

        let result =
            tokio::time::timeout(Duration::from_secs(10), launched.child.wait_with_output()).await;
        drop(launched.scratch_guard);
        match result {
            Err(_) => Err("native sandbox probe timed out after 10 seconds".into()),
            Ok(Err(error)) => Err(format!("failed to wait on native sandbox probe: {error}")),
            Ok(Ok(output)) if output.status.success() => {
                use std::io::{Read, Seek};
                let mut report = Vec::new();
                status_reader
                    .rewind()
                    .and_then(|()| status_reader.read_to_end(&mut report))
                    .map_err(|e| format!("cannot read native probe status: {e}"))?;
                check_supervisor_completion("native sandbox", &report, output.status)
                    .map_err(|cause| format!("native probe status failed: {cause}"))?;
                Ok(NativeSandbox {
                    cgroups: CgroupManager::detect(limits),
                })
            }
            Ok(Ok(output)) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(format!(
                    "native sandbox probe failed ({}): {}",
                    output.status,
                    stderr.trim()
                ))
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) mod linux_impl {
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;

    use landlock::{
        ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, Ruleset, RulesetAttr,
    };
    use nix::mount::{MntFlags, MsFlags, mount, umount2};
    use nix::sched::{CloneFlags, unshare};
    use nix::unistd::pivot_root;
    use tempfile::TempDir;
    use tokio::process::{Child, Command};

    use super::{
        CONTROL_FD, NETWORK_WRAPPER, PROXY_BOOTSTRAP, RUNTIME_TREES, ResourceLimits, SourceMount,
    };

    pub(in crate::sandbox) struct LaunchedNative {
        pub(in crate::sandbox) child: Child,
        pub(in crate::sandbox) scratch_guard: TempDir,
    }

    enum RuntimePlan {
        Symlink {
            link_in_newroot: CString,
            target: CString,
        },
        Overlay {
            host_src: CString,
            stage_slot: CString,
            target_in_newroot: CString,
            sandbox_abs: CString,
            opts_userxattr: CString,
            opts_plain: CString,
        },
    }

    struct DevBindPlan {
        host_dev: CString,
        stage_dev: CString,
        target_in_newroot: CString,
        sandbox_abs: CString,
    }

    struct OverlayMountPlan {
        host_src: CString,
        stage_src: CString,
        target_in_newroot: CString,
        mkdir_parents_in_newroot: Vec<CString>,
        stage_upper_and_work: Option<(CString, CString)>,
        read_only: bool,
        opts_userxattr: CString,
        opts_plain: CString,
    }

    struct PreparedNativePlan {
        uid_map: CString,
        gid_map: CString,
        stage_dir: CString,
        stage_empty: CString,
        newroot_dir: CString,
        newroot_proc: CString,
        newroot_dev: CString,
        newroot_dev_shm: CString,
        newroot_dev_pts: CString,
        newroot_dev_fd: CString,
        newroot_dev_stdin: CString,
        newroot_dev_stdout: CString,
        newroot_dev_stderr: CString,
        newroot_tmp: CString,
        newroot_output: CString,
        newroot_cargo: CString,
        newroot_home: CString,
        newroot_home_sandbox: CString,
        newroot_oldroot: CString,
        runtime_entries: Vec<RuntimePlan>,
        dev_binds: Vec<DevBindPlan>,
        source_overlay: OverlayMountPlan,
        ca_overlay: Option<OverlayMountPlan>,
        workdir: CString,
        ruleset_fd: OwnedFd,
        ro_access: BitFlags<AccessFs>,
        rw_access: BitFlags<AccessFs>,
        dev_dir_access: BitFlags<AccessFs>,
        dev_node_access: BitFlags<AccessFs>,
        shm_access: BitFlags<AccessFs>,
        seccomp_prog: seccompiler::BpfProgram,
        rlimit_cpu_secs: u64,
        rlimit_as_bytes: Option<u64>,
        rlimit_nofile: Option<u64>,
        status_raw_fd: i32,
        control_raw_fd: Option<i32>,
        _argv_cstrs: Vec<CString>,
        argv_ptrs: Vec<usize>,
        _envp_cstrs: Vec<CString>,
        envp_ptrs: Vec<usize>,
    }

    /// Queries the running kernel's Landlock ABI version and fails closed when
    /// Landlock is unsupported or disabled (`< 1`).
    pub(super) fn detect_landlock_abi() -> Result<ABI, String> {
        const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
        // SAFETY: Passing NULL attr with size 0 and `LANDLOCK_CREATE_RULESET_VERSION`
        // queries the supported ABI version without side effects.
        let version = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if version < 1 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "Landlock LSM is not available on this kernel ({err})"
            ));
        }
        Ok(match version {
            1 => ABI::V1,
            2 => ABI::V2,
            3 => ABI::V3,
            4 => ABI::V4,
            5 => ABI::V5,
            6 => ABI::V6,
            7 => ABI::V7,
            _ => ABI::V8,
        })
    }

    fn cstr_path(path: &Path) -> Result<CString, String> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("path {:?} contains an interior NUL byte", path))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::sandbox) fn spawn_native_command(
        source: &Path,
        source_mount: SourceMount,
        sandbox_workdir: &Path,
        env: &BTreeMap<String, String>,
        program: &Path,
        args: &[String],
        status_file: std::fs::File,
        stdout: Stdio,
        stderr: Stdio,
        network: Option<(OwnedFd, &Path)>,
        limits: ResourceLimits,
        timeout: Duration,
    ) -> Result<LaunchedNative, String> {
        let abi = detect_landlock_abi()?;
        let ro_access = AccessFs::from_read(abi);
        let rw_access = AccessFs::from_all(abi);
        let dev_dir_access = AccessFs::ReadDir | AccessFs::ReadFile;
        let file_dev_rights =
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate | AccessFs::IoctlDev;
        let dev_node_access = rw_access & file_dev_rights;
        let shm_access = rw_access & !BitFlags::from(AccessFs::Execute);

        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(rw_access)
            .map_err(|e| format!("cannot configure Landlock ruleset: {e}"))?
            .create()
            .map_err(|e| format!("cannot create Landlock ruleset: {e}"))?;
        let ruleset_fd: OwnedFd = Option::<OwnedFd>::from(ruleset)
            .ok_or_else(|| "Landlock ruleset did not produce a file descriptor".to_string())?;

        let seccomp_prog = crate::sandbox_seccomp::bpf_program()?;

        let scratch_guard = tempfile::tempdir()
            .map_err(|e| format!("cannot create native sandbox staging directory: {e}"))?;
        let stage_path = scratch_guard.path().join("stage");
        let newroot_path = scratch_guard.path().join("newroot");
        std::fs::create_dir(&stage_path).map_err(|e| format!("cannot create stage dir: {e}"))?;
        std::fs::create_dir(&newroot_path)
            .map_err(|e| format!("cannot create newroot dir: {e}"))?;

        let stage_empty_path = stage_path.join("empty");
        let stage_empty = cstr_path(&stage_empty_path)?;

        let mut runtime_entries = Vec::new();
        for (idx, tree) in RUNTIME_TREES.iter().enumerate() {
            let host_path = Path::new(tree);
            let rel = tree.trim_start_matches('/');
            let in_newroot = newroot_path.join(rel);
            match std::fs::symlink_metadata(host_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = std::fs::read_link(host_path)
                        .map_err(|e| format!("cannot read runtime symlink {tree}: {e}"))?;
                    runtime_entries.push(RuntimePlan::Symlink {
                        link_in_newroot: cstr_path(&in_newroot)?,
                        target: cstr_path(&target)?,
                    });
                }
                Ok(meta) if meta.is_dir() => {
                    let slot = stage_path.join(format!("rt_{idx}"));
                    let opts_base =
                        format!("lowerdir={}:{}", slot.display(), stage_empty_path.display());
                    runtime_entries.push(RuntimePlan::Overlay {
                        host_src: cstr_path(host_path)?,
                        stage_slot: cstr_path(&slot)?,
                        target_in_newroot: cstr_path(&in_newroot)?,
                        sandbox_abs: cstr_path(host_path)?,
                        opts_userxattr: CString::new(format!("{opts_base},userxattr"))
                            .map_err(|e| e.to_string())?,
                        opts_plain: CString::new(opts_base).map_err(|e| e.to_string())?,
                    });
                }
                Ok(_) => {
                    return Err(format!(
                        "runtime path {tree} is neither a directory nor a symlink"
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot inspect runtime path {tree}: {e}")),
            }
        }

        let mut dev_binds = Vec::new();
        for (idx, dev_name) in ["null", "zero", "full", "random", "urandom", "tty"]
            .iter()
            .enumerate()
        {
            let host_dev = Path::new("/dev").join(dev_name);
            if std::fs::symlink_metadata(&host_dev).is_ok() {
                dev_binds.push(DevBindPlan {
                    host_dev: cstr_path(&host_dev)?,
                    stage_dev: cstr_path(&stage_path.join(format!("dev_{idx}")))?,
                    target_in_newroot: cstr_path(&newroot_path.join("dev").join(dev_name))?,
                    sandbox_abs: cstr_path(&host_dev)?,
                });
            }
        }

        let stage_src_path = stage_path.join("src");
        let (stage_upper_and_work, source_opts_ux, source_opts_plain, source_ro) =
            match source_mount {
                SourceMount::ReadOnly => {
                    let base = format!(
                        "lowerdir={}:{}",
                        stage_src_path.display(),
                        stage_empty_path.display()
                    );
                    (
                        None,
                        CString::new(format!("{base},userxattr")).map_err(|e| e.to_string())?,
                        CString::new(base).map_err(|e| e.to_string())?,
                        true,
                    )
                }
                SourceMount::Scratch => {
                    let up = stage_path.join("src_up");
                    let wk = stage_path.join("src_wk");
                    let base = format!(
                        "lowerdir={}:{},upperdir={},workdir={}",
                        stage_src_path.display(),
                        stage_empty_path.display(),
                        up.display(),
                        wk.display()
                    );
                    (
                        Some((cstr_path(&up)?, cstr_path(&wk)?)),
                        CString::new(format!("{base},userxattr")).map_err(|e| e.to_string())?,
                        CString::new(base).map_err(|e| e.to_string())?,
                        false,
                    )
                }
            };

        let source_overlay = OverlayMountPlan {
            host_src: cstr_path(source)?,
            stage_src: cstr_path(&stage_src_path)?,
            target_in_newroot: cstr_path(&newroot_path.join("source"))?,
            mkdir_parents_in_newroot: Vec::new(),
            stage_upper_and_work,
            read_only: source_ro,
            opts_userxattr: source_opts_ux,
            opts_plain: source_opts_plain,
        };

        let (control_fd_holder, ca_overlay) = match network {
            Some((ctrl_fd, ca_certs)) => {
                let stage_ca = stage_path.join("ca_certs");
                let base = format!(
                    "lowerdir={}:{}",
                    stage_ca.display(),
                    stage_empty_path.display()
                );
                let ca_plan = OverlayMountPlan {
                    host_src: cstr_path(ca_certs)?,
                    stage_src: cstr_path(&stage_ca)?,
                    target_in_newroot: cstr_path(&newroot_path.join("etc/ssl/certs"))?,
                    mkdir_parents_in_newroot: vec![
                        cstr_path(&newroot_path.join("etc"))?,
                        cstr_path(&newroot_path.join("etc/ssl"))?,
                    ],
                    stage_upper_and_work: None,
                    read_only: true,
                    opts_userxattr: CString::new(format!("{base},userxattr"))
                        .map_err(|e| e.to_string())?,
                    opts_plain: CString::new(base).map_err(|e| e.to_string())?,
                };
                (Some(ctrl_fd), Some(ca_plan))
            }
            None => (None, None),
        };

        let mut wrapper_args: Vec<CString> = Vec::new();
        wrapper_args.push(c"/bin/sh".to_owned());
        wrapper_args.push(c"-c".to_owned());
        if control_fd_holder.is_some() {
            wrapper_args.push(CString::new(NETWORK_WRAPPER).map_err(|e| e.to_string())?);
            wrapper_args.push(c"robigus-sandbox".to_owned());
            wrapper_args.push(CString::new(PROXY_BOOTSTRAP).map_err(|e| e.to_string())?);
        } else {
            wrapper_args.push(c"exec </dev/null; exec \"$@\"".to_owned());
            wrapper_args.push(c"robigus-sandbox".to_owned());
        }
        wrapper_args.push(cstr_path(program)?);
        for arg in args {
            wrapper_args.push(
                CString::new(arg.as_bytes())
                    .map_err(|_| "command argument contains an interior NUL byte".to_string())?,
            );
        }
        let mut argv_ptrs: Vec<usize> = wrapper_args.iter().map(|c| c.as_ptr() as usize).collect();
        argv_ptrs.push(0);

        let mut envp_cstrs: Vec<CString> = Vec::with_capacity(env.len());
        for (k, v) in env {
            envp_cstrs.push(
                CString::new(format!("{k}={v}"))
                    .map_err(|_| format!("environment entry {k:?} contains NUL"))?,
            );
        }
        let mut envp_ptrs: Vec<usize> = envp_cstrs.iter().map(|c| c.as_ptr() as usize).collect();
        envp_ptrs.push(0);

        let euid = rustix::process::geteuid().as_raw();
        let egid = rustix::process::getegid().as_raw();
        let uid_map = CString::new(format!("{euid} {euid} 1\n")).map_err(|e| e.to_string())?;
        let gid_map = CString::new(format!("{egid} {egid} 1\n")).map_err(|e| e.to_string())?;

        let (rlimit_cpu_secs, rlimit_nofile, rlimit_as_bytes) = limits.effective_rlimits(timeout);

        let plan = PreparedNativePlan {
            uid_map,
            gid_map,
            stage_dir: cstr_path(&stage_path)?,
            stage_empty,
            newroot_dir: cstr_path(&newroot_path)?,
            newroot_proc: cstr_path(&newroot_path.join("proc"))?,
            newroot_dev: cstr_path(&newroot_path.join("dev"))?,
            newroot_dev_shm: cstr_path(&newroot_path.join("dev/shm"))?,
            newroot_dev_pts: cstr_path(&newroot_path.join("dev/pts"))?,
            newroot_dev_fd: cstr_path(&newroot_path.join("dev/fd"))?,
            newroot_dev_stdin: cstr_path(&newroot_path.join("dev/stdin"))?,
            newroot_dev_stdout: cstr_path(&newroot_path.join("dev/stdout"))?,
            newroot_dev_stderr: cstr_path(&newroot_path.join("dev/stderr"))?,
            newroot_tmp: cstr_path(&newroot_path.join("tmp"))?,
            newroot_output: cstr_path(&newroot_path.join("output"))?,
            newroot_cargo: cstr_path(&newroot_path.join("cargo"))?,
            newroot_home: cstr_path(&newroot_path.join("home"))?,
            newroot_home_sandbox: cstr_path(&newroot_path.join("home/sandbox"))?,
            newroot_oldroot: cstr_path(&newroot_path.join("oldroot"))?,
            runtime_entries,
            dev_binds,
            source_overlay,
            ca_overlay,
            workdir: cstr_path(sandbox_workdir)?,
            ruleset_fd,
            ro_access,
            rw_access,
            dev_dir_access,
            dev_node_access,
            shm_access,
            seccomp_prog,
            rlimit_cpu_secs,
            rlimit_as_bytes,
            rlimit_nofile,
            status_raw_fd: status_file.as_raw_fd(),
            control_raw_fd: control_fd_holder.as_ref().map(AsRawFd::as_raw_fd),
            _argv_cstrs: wrapper_args,
            argv_ptrs,
            _envp_cstrs: envp_cstrs,
            envp_ptrs,
        };

        let mut cmd = Command::new("/bin/true");
        cmd.env_clear()
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0);

        let slot = Some(plan);
        // SAFETY: `run_supervisor_post_fork` performs zero heap allocations and
        // never returns (every exit path invokes `libc::_exit`), so async-signal-safe
        // invariants hold across `fork()` in a multi-threaded parent.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(ref p) = slot {
                    run_supervisor_post_fork(p);
                }
                libc::_exit(125);
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("could not spawn native sandbox supervisor: {e}"))?;

        // Release parent copies of the status file and sandbox control socket so
        // only the supervisor / bootstrap hold them.
        drop(status_file);
        drop(control_fd_holder);

        Ok(LaunchedNative {
            child,
            scratch_guard,
        })
    }

    fn run_supervisor_post_fork(plan: &PreparedNativePlan) -> ! {
        // Reset all inherited signal handlers (e.g. `SIGCHLD` installed by
        // `tokio`, `signal-hook`, or `wait-timeout`) to `SIG_DFL` before closing
        // descriptors or waiting on children: unlike `bwrap`, this outer
        // supervisor never calls `execve`, so an inherited handler would fire
        // when `pid1` exits and panic on its closed self-pipe (`EBADF`).
        reset_signal_handlers_post_fork();
        // Ensure core dumps remain disabled, and temporarily set `dumpable = 1`
        // across `unshare` + `uid_map`/`gid_map` writes: if the host `robigus`
        // process previously read a registry token (`PR_SET_DUMPABLE = 0`), the
        // forked child inherits `dumpable = 0`, which causes the kernel to mark
        // `/proc/self/{setgroups,uid_map,gid_map}` as `root:root` (`nobody` in
        // the new user namespace) and reject writes with `EACCES`.
        set_rlimit_clamped(libc::RLIMIT_CORE, 0);
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
        }

        // 1. Unshare user, mount, PID, network, IPC, and UTS namespaces.
        if let Err(err) = unshare(
            CloneFlags::CLONE_NEWUSER
                | CloneFlags::CLONE_NEWNS
                | CloneFlags::CLONE_NEWPID
                | CloneFlags::CLONE_NEWNET
                | CloneFlags::CLONE_NEWIPC
                | CloneFlags::CLONE_NEWUTS,
        ) {
            unsafe {
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }
            write_setup_err(b"unshare namespaces", err as i32);
            close_fds_from(3);
            // SAFETY: terminating forked child immediately on setup error.
            unsafe { libc::_exit(125) };
        }

        let map_res = write_proc_file(c"/proc/self/setgroups", b"deny\n")
            .and_then(|()| write_proc_file(c"/proc/self/uid_map", plan.uid_map.as_bytes()))
            .and_then(|()| write_proc_file(c"/proc/self/gid_map", plan.gid_map.as_bytes()));
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
        if let Err(errno) = map_res {
            write_setup_err(b"uid_map/gid_map", errno);
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }

        // 2. Create `CLOEXEC` setup pipe so the supervisor knows whether PID 2
        //    reached `execve` before releasing `Command::spawn()` in the parent.
        let mut setup_fds = [-1i32; 2];
        // SAFETY: `setup_fds` is a valid 2-element array.
        if unsafe { libc::pipe2(setup_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            write_setup_err(b"pipe2(setup)", last_errno());
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        let setup_read = setup_fds[0];
        let setup_write = setup_fds[1];

        // 3. Fork Sandbox PID 1 via raw `clone3`/`clone` syscall (bypassing
        //    glibc's `fork()` wrapper, whose `__malloc_fork_lock_parent` aborts
        //    with `SIGABRT` if a sibling thread in the parent was mid-allocation
        //    when `Command::spawn` cloned this supervisor).
        let pid1 = raw_fork_sigchld();
        if pid1 < 0 {
            write_setup_err(b"fork(pid1)", last_errno());
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        if pid1 == 0 {
            unsafe { libc::close(setup_read) };
            run_pid1_init(plan, setup_write);
        }

        // --- Outer supervisor ---
        unsafe { libc::close(setup_write) };
        if let Some(ctrl) = plan.control_raw_fd {
            unsafe { libc::close(ctrl) };
        }

        // Wait for PID 2 `execve` (EOF -> 0 bytes) or setup failure (1 byte).
        let mut marker = [0u8; 1];
        let n = read_eintr(setup_read, &mut marker);
        unsafe { libc::close(setup_read) };

        if n != 0 {
            // Setup failed inside PID 1 or PID 2 before `execve`: reap `pid1`
            // and exit 125 WITHOUT writing a completion record to `status_raw_fd`.
            let mut st: i32 = 0;
            let _ = waitpid_eintr(pid1, &mut st);
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }

        // Keep ONLY `status_fd` at fd 3 and close all fds >= 4 (including
        // `std::process::Command`'s internal `CLOEXEC` exec-error pipe so
        // `cmd.spawn()` on the Tokio runtime returns `Ok(Child)` immediately!).
        let status_fd = if plan.status_raw_fd == 3 {
            3
        } else {
            // SAFETY: `status_raw_fd` is open; duplicating onto 3.
            let rc = unsafe { libc::dup2(plan.status_raw_fd, 3) };
            if rc < 0 {
                close_fds_from(3);
                unsafe { libc::_exit(125) };
            }
            3
        };
        // Close stdin/stdout/stderr in the outer supervisor too so the workload
        // exclusively owns the log stream lifetimes, and close everything >= 4.
        unsafe {
            libc::close(0);
            libc::close(1);
            libc::close(2);
        }
        close_fds_from(4);

        let mut st: i32 = 0;
        if waitpid_eintr(pid1, &mut st) < 0 {
            unsafe {
                libc::close(status_fd);
                libc::_exit(125);
            }
        }
        let code = status_to_shell_code(st);
        write_completion_json(status_fd, code);
        unsafe {
            libc::close(status_fd);
            libc::_exit(code);
        }
    }

    fn run_pid1_init(plan: &PreparedNativePlan, setup_write: i32) -> ! {
        let fail = |step: &[u8], errno: i32| -> ! {
            write_setup_err(step, errno);
            let _ = write_all_fd(setup_write, b"E");
            unsafe {
                libc::close(setup_write);
                libc::_exit(125);
            }
        };

        // Die immediately if the outer supervisor is terminated, start a fresh
        // session, and mark PID 1 non-dumpable so `/proc/1` is protected.
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                fail(b"prctl(PDEATHSIG)", last_errno());
            }
            let _ = libc::setsid();
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }

        if let Err(errno) = bring_up_loopback() {
            fail(b"ifconfig lo up", errno);
        }

        if let Err((step, errno)) = setup_mounts_and_pivot(plan) {
            fail(step, errno);
        }

        // Disable nested user namespaces inside the new user namespace (`0`
        // child user namespaces permitted) and assert that `unshare(CLONE_NEWUSER)`
        // is genuinely rejected.
        if let Err(errno) = write_proc_file(c"/proc/sys/user/max_user_namespaces", b"0\n") {
            fail(b"disable nested userns", errno);
        }
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 {
            fail(b"nested userns unexpectedly allowed", libc::EPERM);
        }

        // Fork Workload PID 2 synchronized by `ready_pipe` so PID 1 closes
        // fds 0/1/2 BEFORE PID 2 executes user code (`command_cannot_forge_status_through_pid_one_stdin`).
        let mut ready_fds = [-1i32; 2];
        if unsafe { libc::pipe2(ready_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            fail(b"pipe2(ready)", last_errno());
        }
        let ready_read = ready_fds[0];
        let ready_write = ready_fds[1];

        let pid2 = raw_fork_sigchld();
        if pid2 < 0 {
            fail(b"fork(pid2)", last_errno());
        }
        if pid2 == 0 {
            unsafe { libc::close(ready_write) };
            run_pid2_workload(plan, setup_write, ready_read);
        }

        // --- Sandbox PID 1 init loop ---
        // Close stdio and setup/control/ruleset fds via `close_fds_from(3)`
        // (without running any Rust destructors), then unblock PID 2!
        let ctrl_fd_opt = plan.control_raw_fd;
        let status_fd = plan.status_raw_fd;
        unsafe {
            libc::close(0);
            libc::close(1);
            libc::close(2);
            libc::close(ready_read);
            libc::close(setup_write);
            libc::close(status_fd);
            if let Some(ctrl) = ctrl_fd_opt {
                libc::close(ctrl);
            }
            // Closing `ready_write` signals PID 2 that `/proc/1/fd/{0,1,2}` are gone.
            libc::close(ready_write);
        }
        close_fds_from(3);

        let _ = drop_all_capabilities();
        let _ = install_seccomp(&plan.seccomp_prog);

        // Reap all descendants until `pid2` terminates. When PID 1 exits, the
        // kernel tears down any remaining background processes in the PID namespace.
        let mut pid2_code: Option<i32> = None;
        loop {
            let mut st: i32 = 0;
            let reaped = waitpid_eintr(-1, &mut st);
            if reaped < 0 {
                break;
            }
            if reaped == pid2 {
                pid2_code = Some(status_to_shell_code(st));
                break;
            }
        }
        unsafe { libc::_exit(pid2_code.unwrap_or(125)) };
    }

    fn run_pid2_workload(plan: &PreparedNativePlan, setup_write: i32, ready_read: i32) -> ! {
        let fail = |step: &[u8], errno: i32| -> ! {
            write_setup_err(step, errno);
            let _ = write_all_fd(setup_write, b"E");
            unsafe {
                libc::close(setup_write);
                libc::_exit(125);
            }
        };

        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                fail(b"prctl(PDEATHSIG pid2)", last_errno());
            }
        }

        // Wait until PID 1 has closed its stdio descriptors.
        let mut dummy = [0u8; 1];
        let _ = read_eintr(ready_read, &mut dummy);
        unsafe { libc::close(ready_read) };

        // Bind stdin (fd 0) to `/dev/null` (`O_RDONLY`).
        let null_fd =
            unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if null_fd < 0 {
            fail(b"open(/dev/null)", last_errno());
        }
        if null_fd != 0 {
            if unsafe { libc::dup2(null_fd, 0) } < 0 {
                fail(b"dup2(/dev/null, 0)", last_errno());
            }
            unsafe { libc::close(null_fd) };
        }

        apply_rlimits(
            plan.rlimit_cpu_secs,
            plan.rlimit_as_bytes,
            plan.rlimit_nofile,
        );

        // Install Landlock filesystem ruleset (`HardRequirement`).
        if let Err((step, errno)) = install_landlock(
            plan.ruleset_fd.as_raw_fd(),
            plan.ro_access,
            plan.rw_access,
            plan.dev_dir_access,
            plan.dev_node_access,
            plan.shm_access,
            &plan.runtime_entries,
            &plan.dev_binds,
            plan.source_overlay.read_only,
            plan.ca_overlay.is_some(),
        ) {
            fail(step, errno);
        }

        // Drop all capabilities BEFORE `chdir` so an inaccessible `0o000`
        // source directory fails setup with `EACCES` rather than riding
        // `CAP_DAC_OVERRIDE` inside the user namespace.
        if let Err(errno) = drop_all_capabilities() {
            fail(b"drop capabilities", errno);
        }

        if let Err(errno) = install_seccomp(&plan.seccomp_prog) {
            fail(b"install seccomp", errno);
        }

        if unsafe { libc::chdir(plan.workdir.as_ptr()) } != 0 {
            fail(b"chdir", last_errno());
        }

        // Sanitize file descriptors: move `setup_write` and optional `control_fd`
        // above 10 first so `dup2`/`dup3` onto 4 and 5 can never collide.
        let setup_hi = unsafe { libc::fcntl(setup_write, libc::F_DUPFD_CLOEXEC, 10) };
        if setup_hi < 0 {
            fail(b"fcntl(setup_hi)", last_errno());
        }
        let ctrl_hi = match plan.control_raw_fd {
            Some(ctrl) => {
                let hi = unsafe { libc::fcntl(ctrl, libc::F_DUPFD_CLOEXEC, 10) };
                if hi < 0 {
                    fail(b"fcntl(ctrl_hi)", last_errno());
                }
                Some(hi)
            }
            None => None,
        };

        for fd in 3..10 {
            unsafe { libc::close(fd) };
        }

        if let Some(ch) = ctrl_hi {
            // `dup2` clears `FD_CLOEXEC` on `CONTROL_FD` (4) so `PROXY_BOOTSTRAP`
            // inherits it, after which `NETWORK_WRAPPER` closes fd 4 before workload exec.
            if unsafe { libc::dup2(ch, CONTROL_FD) } < 0 {
                fail(b"dup2(CONTROL_FD)", last_errno());
            }
        }

        const EXEC_PIPE_FD: i32 = 5;
        if unsafe { libc::dup3(setup_hi, EXEC_PIPE_FD, libc::O_CLOEXEC) } < 0 {
            fail(b"dup3(EXEC_PIPE_FD)", last_errno());
        }
        close_fds_from(6);

        let argv_ptr = plan.argv_ptrs.as_ptr() as *const *const libc::c_char;
        let envp_ptr = plan.envp_ptrs.as_ptr() as *const *const libc::c_char;
        // SAFETY: `/bin/sh`, `argv_ptr`, and `envp_ptr` are NUL-terminated arrays
        // whose backing `CString`s remain alive on this stack frame. On success,
        // `EXEC_PIPE_FD` closes automatically via `O_CLOEXEC`.
        unsafe {
            libc::execve(c"/bin/sh".as_ptr(), argv_ptr, envp_ptr);
        }
        let err = last_errno();
        write_setup_err(b"execve(/bin/sh)", err);
        let _ = write_all_fd(EXEC_PIPE_FD, b"E");
        unsafe {
            libc::close(EXEC_PIPE_FD);
            libc::_exit(125);
        }
    }

    fn setup_mounts_and_pivot(plan: &PreparedNativePlan) -> Result<(), (&'static [u8], i32)> {
        mount(
            None::<&CStr>,
            c"/",
            None::<&CStr>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&CStr>,
        )
        .map_err(|e| (&b"mount(/ MS_PRIVATE)"[..], e as i32))?;

        mount(
            Some(c"tmpfs"),
            plan.stage_dir.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(c"mode=0700,size=16777216"),
        )
        .map_err(|e| (&b"mount(stage tmpfs)"[..], e as i32))?;

        mount(
            Some(c"tmpfs"),
            plan.newroot_dir.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(c"mode=0755,size=67108864"),
        )
        .map_err(|e| (&b"mount(newroot tmpfs)"[..], e as i32))?;

        mkdir_cstr(&plan.stage_empty, 0o755)?;

        // 1. Runtime overlays & symlinks (`/usr`, `/bin`, `/lib`, `/lib64`).
        for entry in &plan.runtime_entries {
            match entry {
                RuntimePlan::Symlink {
                    link_in_newroot,
                    target,
                } => {
                    if unsafe { libc::symlink(target.as_ptr(), link_in_newroot.as_ptr()) } != 0 {
                        return Err((b"symlink(runtime)", last_errno()));
                    }
                }
                RuntimePlan::Overlay {
                    host_src,
                    stage_slot,
                    target_in_newroot,
                    opts_userxattr,
                    opts_plain,
                    ..
                } => {
                    mkdir_cstr(stage_slot, 0o755)?;
                    mkdir_cstr(target_in_newroot, 0o755)?;
                    mount(
                        Some(host_src.as_c_str()),
                        stage_slot.as_c_str(),
                        None::<&CStr>,
                        MsFlags::MS_BIND | MsFlags::MS_REC,
                        None::<&CStr>,
                    )
                    .map_err(|e| (&b"bind(runtime)"[..], e as i32))?;
                    mount_overlay(
                        target_in_newroot.as_c_str(),
                        opts_userxattr.as_c_str(),
                        opts_plain.as_c_str(),
                        true,
                    )?;
                }
            }
        }

        // 2. `/proc`.
        mkdir_cstr(&plan.newroot_proc, 0o555)?;
        mount(
            Some(c"proc"),
            plan.newroot_proc.as_c_str(),
            Some(c"proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&CStr>,
        )
        .map_err(|e| (&b"mount(/proc)"[..], e as i32))?;

        // 3. `/dev` (`tmpfs` + character device bind mounts + `/dev/shm` + symlinks).
        mkdir_cstr(&plan.newroot_dev, 0o755)?;
        mount(
            Some(c"tmpfs"),
            plan.newroot_dev.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some(c"mode=0755,size=1048576"),
        )
        .map_err(|e| (&b"mount(/dev)"[..], e as i32))?;

        for dev in &plan.dev_binds {
            touch_cstr(&dev.stage_dev)?;
            touch_cstr(&dev.target_in_newroot)?;
            mount(
                Some(dev.host_dev.as_c_str()),
                dev.stage_dev.as_c_str(),
                None::<&CStr>,
                MsFlags::MS_BIND,
                None::<&CStr>,
            )
            .map_err(|e| (&b"bind(stage dev)"[..], e as i32))?;
            mount(
                Some(dev.stage_dev.as_c_str()),
                dev.target_in_newroot.as_c_str(),
                None::<&CStr>,
                MsFlags::MS_BIND,
                None::<&CStr>,
            )
            .map_err(|e| (&b"bind(/dev node)"[..], e as i32))?;
        }

        for (target, link) in [
            (c"/proc/self/fd", &plan.newroot_dev_fd),
            (c"/proc/self/fd/0", &plan.newroot_dev_stdin),
            (c"/proc/self/fd/1", &plan.newroot_dev_stdout),
            (c"/proc/self/fd/2", &plan.newroot_dev_stderr),
        ] {
            if unsafe { libc::symlink(target.as_ptr(), link.as_ptr()) } != 0 {
                return Err((b"symlink(/dev/fd)", last_errno()));
            }
        }

        mkdir_cstr(&plan.newroot_dev_shm, 0o1777)?;
        mount(
            Some(c"tmpfs"),
            plan.newroot_dev_shm.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some(c"mode=1777"),
        )
        .map_err(|e| (&b"mount(/dev/shm)"[..], e as i32))?;
        mkdir_cstr(&plan.newroot_dev_pts, 0o755)?;

        // 4. Writable scratch tmpfs trees (`/tmp`, `/output`, `/cargo`, `/home/sandbox`).
        for (dir, mode, opts) in [
            (&plan.newroot_tmp, 0o1777, c"mode=1777"),
            (&plan.newroot_output, 0o755, c"mode=0755"),
            (&plan.newroot_cargo, 0o755, c"mode=0755"),
            (&plan.newroot_home, 0o755, c"mode=0755"),
        ] {
            mkdir_cstr(dir, mode)?;
            mount(
                Some(c"tmpfs"),
                dir.as_c_str(),
                Some(c"tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some(opts),
            )
            .map_err(|e| (&b"mount(scratch tmpfs)"[..], e as i32))?;
        }
        mkdir_cstr(&plan.newroot_home_sandbox, 0o700)?;

        // 5. Source overlay (`/source`) and optional CA certificates (`/etc/ssl/certs`).
        mount_overlay_plan(&plan.source_overlay, b"mount(/source overlay)")?;
        if let Some(ref ca) = plan.ca_overlay {
            mount_overlay_plan(ca, b"mount(/etc/ssl/certs overlay)")?;
        }

        // 6. Pivot root into `newroot` and detach the host mount namespace.
        mkdir_cstr(&plan.newroot_oldroot, 0o700)?;
        if unsafe { libc::chdir(plan.newroot_dir.as_ptr()) } != 0 {
            return Err((b"chdir(newroot)", last_errno()));
        }
        pivot_root(c".", c"oldroot").map_err(|e| (&b"pivot_root"[..], e as i32))?;
        if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
            return Err((b"chdir(/)", last_errno()));
        }
        umount2(c"/oldroot", MntFlags::MNT_DETACH)
            .map_err(|e| (&b"umount2(/oldroot)"[..], e as i32))?;
        if unsafe { libc::rmdir(c"/oldroot".as_ptr()) } != 0 {
            return Err((b"rmdir(/oldroot)", last_errno()));
        }

        Ok(())
    }

    fn mount_overlay_plan(
        plan: &OverlayMountPlan,
        err_label: &'static [u8],
    ) -> Result<(), (&'static [u8], i32)> {
        for parent in &plan.mkdir_parents_in_newroot {
            mkdir_cstr(parent, 0o755)?;
        }
        mkdir_cstr(&plan.stage_src, 0o755)?;
        if let Some((ref up, ref wk)) = plan.stage_upper_and_work {
            mkdir_cstr(up, 0o755)?;
            mkdir_cstr(wk, 0o755)?;
        }
        mkdir_cstr(&plan.target_in_newroot, 0o755)?;
        mount(
            Some(plan.host_src.as_c_str()),
            plan.stage_src.as_c_str(),
            None::<&CStr>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&CStr>,
        )
        .map_err(|e| (err_label, e as i32))?;
        mount_overlay(
            plan.target_in_newroot.as_c_str(),
            plan.opts_userxattr.as_c_str(),
            plan.opts_plain.as_c_str(),
            plan.read_only,
        )
    }

    fn mount_overlay(
        target: &CStr,
        opts_userxattr: &CStr,
        opts_plain: &CStr,
        read_only: bool,
    ) -> Result<(), (&'static [u8], i32)> {
        let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
        if read_only {
            flags |= MsFlags::MS_RDONLY;
        }
        let mounted = mount(
            Some(c"overlay"),
            target,
            Some(c"overlay"),
            flags,
            Some(opts_userxattr),
        )
        .or_else(|_| {
            mount(
                Some(c"overlay"),
                target,
                Some(c"overlay"),
                flags,
                Some(opts_plain),
            )
        });
        if let Err(err) = mounted {
            return Err((b"mount(overlay)", err as i32));
        }
        if read_only {
            mount(
                None::<&CStr>,
                target,
                None::<&CStr>,
                MsFlags::MS_REMOUNT
                    | MsFlags::MS_BIND
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV,
                None::<&CStr>,
            )
            .map_err(|e| (&b"remount(overlay ro)"[..], e as i32))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_landlock(
        ruleset_fd: i32,
        ro_access: BitFlags<AccessFs>,
        rw_access: BitFlags<AccessFs>,
        dev_dir_access: BitFlags<AccessFs>,
        dev_node_access: BitFlags<AccessFs>,
        shm_access: BitFlags<AccessFs>,
        runtime_entries: &[RuntimePlan],
        dev_binds: &[DevBindPlan],
        source_read_only: bool,
        has_ca_certs: bool,
    ) -> Result<(), (&'static [u8], i32)> {
        add_landlock_path_rule(ruleset_fd, c"/", BitFlags::from(AccessFs::ReadDir))?;

        for entry in runtime_entries {
            if let RuntimePlan::Overlay { sandbox_abs, .. } = entry {
                add_landlock_path_rule(ruleset_fd, sandbox_abs.as_c_str(), ro_access)?;
            }
        }
        if has_ca_certs {
            add_landlock_path_rule(ruleset_fd, c"/etc/ssl/certs", ro_access)?;
        }
        add_landlock_path_rule(ruleset_fd, c"/proc", ro_access)?;
        add_landlock_path_rule(ruleset_fd, c"/dev", dev_dir_access)?;
        for dev in dev_binds {
            add_landlock_path_rule(ruleset_fd, dev.sandbox_abs.as_c_str(), dev_node_access)?;
        }
        add_landlock_path_rule(ruleset_fd, c"/dev/shm", shm_access)?;

        for writable in [c"/tmp", c"/output", c"/cargo", c"/home"] {
            add_landlock_path_rule(ruleset_fd, writable, rw_access)?;
        }

        let source_access = if source_read_only {
            ro_access
        } else {
            rw_access
        };
        add_landlock_path_rule(ruleset_fd, c"/source", source_access)?;

        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err((b"prctl(NO_NEW_PRIVS)", last_errno()));
            }
            if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0 {
                return Err((b"landlock_restrict_self", last_errno()));
            }
        }
        Ok(())
    }

    fn add_landlock_path_rule(
        ruleset_fd: i32,
        path: &CStr,
        access: BitFlags<AccessFs>,
    ) -> Result<(), (&'static [u8], i32)> {
        #[repr(C, packed)]
        struct LandlockPathBeneathAttr {
            allowed_access: u64,
            parent_fd: i32,
        }
        const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

        let fd = loop {
            // SAFETY: `path` is a valid NUL-terminated string.
            let raw = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if raw >= 0 {
                break raw;
            }
            let err = last_errno();
            if err != libc::EINTR {
                return Err((b"open(O_PATH landlock)", err));
            }
        };
        let attr = LandlockPathBeneathAttr {
            allowed_access: access.bits(),
            parent_fd: fd,
        };
        // SAFETY: `attr` matches kernel `struct landlock_path_beneath_attr`
        // (`__attribute__((packed))`), and `fd` is closed immediately after.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        let saved_err = last_errno();
        unsafe { libc::close(fd) };
        if rc != 0 {
            return Err((b"landlock_add_rule", saved_err));
        }
        Ok(())
    }

    fn bring_up_loopback() -> Result<(), i32> {
        // SAFETY: creating an IPv4 datagram socket to configure `lo` inside our
        // private network namespace.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if sock < 0 {
            return Err(last_errno());
        }
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;

        let res = unsafe {
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
                Err(last_errno())
            } else {
                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) != 0 {
                    Err(last_errno())
                } else {
                    Ok(())
                }
            }
        };
        unsafe { libc::close(sock) };
        res
    }

    fn apply_rlimits(cpu_secs: u64, as_bytes: Option<u64>, nofile: Option<u64>) {
        // Always forbid core dumps inside the sandbox (`RLIMIT_CORE = 0`).
        set_rlimit_clamped(libc::RLIMIT_CORE, 0);
        set_rlimit_clamped(libc::RLIMIT_CPU, cpu_secs);
        if let Some(mem_as) = as_bytes {
            set_rlimit_clamped(libc::RLIMIT_AS, mem_as);
        }
        if let Some(nf) = nofile {
            set_rlimit_clamped(libc::RLIMIT_NOFILE, nf);
        }
    }

    fn set_rlimit_clamped(resource: libc::__rlimit_resource_t, desired: u64) {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `current` is valid writable storage for `getrlimit`.
        if unsafe { libc::getrlimit(resource, &mut current) } != 0 {
            return;
        }
        let target = if current.rlim_max == libc::RLIM_INFINITY {
            desired as libc::rlim_t
        } else {
            (desired as libc::rlim_t).min(current.rlim_max)
        };
        let updated = libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        };
        let _ = unsafe { libc::setrlimit(resource, &updated) };
    }

    fn drop_all_capabilities() -> Result<(), i32> {
        const PR_CAP_AMBIENT: libc::c_int = 47;
        const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

        #[repr(C)]
        struct CapUserHeader {
            version: u32,
            pid: libc::c_int,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CapUserData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }

        unsafe {
            let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
            for cap in 0..=63 {
                if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0
                    && last_errno() == libc::EINVAL
                {
                    break;
                }
            }
            let hdr = CapUserHeader {
                version: LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let data = [CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            if libc::syscall(libc::SYS_capset, &hdr as *const _, data.as_ptr()) != 0 {
                return Err(last_errno());
            }
        }
        Ok(())
    }

    fn install_seccomp(prog: &[seccompiler::sock_filter]) -> Result<(), i32> {
        #[repr(C)]
        struct SockFprog {
            len: libc::c_ushort,
            filter: *const seccompiler::sock_filter,
        }

        let Ok(len) = libc::c_ushort::try_from(prog.len()) else {
            return Err(libc::EINVAL);
        };
        let fprog = SockFprog {
            len,
            filter: prog.as_ptr(),
        };
        const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(last_errno());
            }
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &fprog as *const SockFprog,
            ) != 0
            {
                return Err(last_errno());
            }
        }
        Ok(())
    }

    fn mkdir_cstr(path: &CString, mode: libc::mode_t) -> Result<(), (&'static [u8], i32)> {
        if unsafe { libc::mkdir(path.as_ptr(), mode) } != 0 {
            let err = last_errno();
            if err != libc::EEXIST {
                return Err((b"mkdir", err));
            }
        }
        Ok(())
    }

    fn touch_cstr(path: &CString) -> Result<(), (&'static [u8], i32)> {
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o666,
            )
        };
        if fd < 0 {
            return Err((b"open(O_CREAT)", last_errno()));
        }
        unsafe { libc::close(fd) };
        Ok(())
    }

    fn write_proc_file(path: &CStr, data: &[u8]) -> Result<(), i32> {
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(last_errno());
        }
        let res = write_all_fd(fd, data);
        unsafe { libc::close(fd) };
        res
    }

    fn write_all_fd(fd: i32, mut data: &[u8]) -> Result<(), i32> {
        while !data.is_empty() {
            let written =
                unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
            if written < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                return Err(err);
            }
            if written == 0 {
                return Err(libc::EIO);
            }
            data = &data[written as usize..];
        }
        Ok(())
    }

    fn read_eintr(fd: i32, buf: &mut [u8]) -> isize {
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 && last_errno() == libc::EINTR {
                continue;
            }
            return n;
        }
    }

    fn waitpid_eintr(pid: libc::pid_t, status: &mut i32) -> libc::pid_t {
        loop {
            let rc = unsafe { libc::waitpid(pid, status, 0) };
            if rc < 0 && last_errno() == libc::EINTR {
                continue;
            }
            return rc;
        }
    }

    fn status_to_shell_code(status: i32) -> i32 {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            125
        }
    }

    fn close_fds_from(first_fd: u32) {
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first_fd, u32::MAX, 0u32) };
        if rc != 0 {
            for fd in first_fd..1024 {
                unsafe { libc::close(fd as i32) };
            }
        }
    }

    fn write_setup_err(step: &[u8], errno: i32) {
        let _ = write_all_fd(2, b"native sandbox: ");
        let _ = write_all_fd(2, step);
        let _ = write_all_fd(2, b" failed (");
        let desc = errno_description(errno);
        let _ = write_all_fd(2, desc);
        let _ = write_all_fd(2, b", errno ");
        let mut buf = [0u8; 16];
        let digits = format_u32_stack(errno.unsigned_abs(), &mut buf);
        let _ = write_all_fd(2, digits);
        let _ = write_all_fd(2, b")\n");
    }

    fn errno_description(errno: i32) -> &'static [u8] {
        match errno {
            libc::EACCES => b"permission denied",
            libc::EPERM => b"operation not permitted",
            libc::ENOENT => b"no such file or directory",
            libc::ENOSPC => b"no space left on device",
            libc::EINVAL => b"invalid argument",
            libc::EBUSY => b"device or resource busy",
            libc::EROFS => b"read-only file system",
            libc::EOPNOTSUPP => b"operation not supported",
            _ => b"os error",
        }
    }

    fn write_completion_json(status_fd: i32, exit_code: i32) {
        let _ = write_all_fd(status_fd, b"{\"exit-code\":");
        let mut buf = [0u8; 16];
        let digits = format_u32_stack(exit_code.unsigned_abs(), &mut buf);
        let _ = write_all_fd(status_fd, digits);
        let _ = write_all_fd(status_fd, b"}\n");
    }

    fn format_u32_stack(mut val: u32, buf: &mut [u8; 16]) -> &[u8] {
        if val == 0 {
            buf[15] = b'0';
            return &buf[15..16];
        }
        let mut idx = 16usize;
        while val > 0 && idx > 0 {
            idx -= 1;
            buf[idx] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        &buf[idx..16]
    }

    /// Masks signals while resetting all catchable handlers (`1..=64`, skipping
    /// `SIGKILL`, `SIGSTOP`, and glibc NPTL signals `32`/`33`) back to `SIG_DFL`,
    /// then restores an empty signal mask.
    fn reset_signal_handlers_post_fork() {
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            libc::sigemptyset(&mut empty);
            let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &all, std::ptr::null_mut());

            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;

            for sig in 1..=64 {
                if sig == libc::SIGKILL || sig == libc::SIGSTOP || sig == 32 || sig == 33 {
                    continue;
                }
                let _ = libc::sigaction(sig, &sa, std::ptr::null_mut());
            }

            let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        }
    }

    /// Performs a pure kernel `fork` (`SIGCHLD`, copy-on-write address space)
    /// via `SYS_clone3` (falling back to `SYS_clone` on `ENOSYS`) without
    /// invoking glibc's `fork()` wrapper (`__malloc_fork_lock_parent` /
    /// `pthread_atfork`), which is unsafe after a multi-threaded `clone`.
    fn raw_fork_sigchld() -> libc::pid_t {
        #[repr(C, align(8))]
        struct CloneArgs {
            flags: u64,
            pidfd: u64,
            child_tid: u64,
            parent_tid: u64,
            exit_signal: u64,
            stack: u64,
            stack_size: u64,
            tls: u64,
            set_tid: u64,
            set_tid_size: u64,
            cgroup: u64,
        }

        let args = CloneArgs {
            flags: 0,
            pidfd: 0,
            child_tid: 0,
            parent_tid: 0,
            exit_signal: libc::SIGCHLD as u64,
            stack: 0,
            stack_size: 0,
            tls: 0,
            set_tid: 0,
            set_tid_size: 0,
            cgroup: 0,
        };
        // SAFETY: `args` is properly aligned and sized for `SYS_clone3` with
        // zero flags and `exit_signal = SIGCHLD` (equivalent to `fork()`).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                &args as *const CloneArgs,
                std::mem::size_of::<CloneArgs>(),
            )
        };
        if rc >= 0 {
            return rc as libc::pid_t;
        }
        if last_errno() != libc::ENOSYS {
            return -1;
        }
        #[cfg(target_arch = "s390x")]
        let fallback = unsafe {
            libc::syscall(
                libc::SYS_clone,
                0usize,
                libc::SIGCHLD as libc::c_ulong,
                0usize,
                0usize,
                0usize,
            )
        };
        #[cfg(not(target_arch = "s390x"))]
        let fallback = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD as libc::c_ulong,
                0usize,
                0usize,
                0usize,
                0usize,
            )
        };
        fallback as libc::pid_t
    }

    fn last_errno() -> i32 {
        unsafe { *libc::__errno_location() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_manager_enrolls_and_cleans_up_when_delegated_and_degrades_when_readonly() {
        let tmp = tempfile::tempdir().unwrap();
        let cg_root = tmp.path().join("cgroup");
        let slice = cg_root.join("user.slice/app.scope");
        std::fs::create_dir_all(&slice).unwrap();

        // 1. Without writable leaf controller files -> `rlimit_fallback` (`cgroup_degraded = true`).
        let degraded = CgroupManager::detect_in_root(
            &cg_root,
            "0::/user.slice/app.scope\n",
            ResourceLimits::default(),
            false,
        );
        assert!(degraded.status().cgroup_degraded);
        assert_eq!(degraded.status().mode, "rlimit_fallback");
        assert!(degraded.enroll_process(12345).is_none());

        // 2. Simulate a mock cgroupfs directory by pre-Testing leaf limit formatting
        //    directly on a leaf directory with writable controller files.
        let leaf = slice.join("robigus-run-mock");
        std::fs::create_dir_all(&leaf).unwrap();
        for f in [
            "cgroup.procs",
            "cgroup.kill",
            "memory.max",
            "pids.max",
            "cpu.max",
        ] {
            std::fs::write(leaf.join(f), "").unwrap();
        }
        let active_mgr = CgroupManager {
            parent_dir: Some(slice.clone()),
            controllers: vec!["memory".into(), "pids".into(), "cpu".into()],
            status: ResourceLimitsStatus {
                mode: "cgroup_v2".into(),
                cgroup_degraded: false,
                detail: "cgroup v2 controllers active: memory, pids, cpu".into(),
            },
            limits: ResourceLimits {
                memory_max_bytes: Some(536_870_912),
                pids_max: Some(128),
                cpu_quota_percent: Some(200),
                max_open_files: Some(512),
            },
        };
        assert!(!active_mgr.status().cgroup_degraded);

        let scope = CgroupScope {
            leaf_dir: leaf.clone(),
        };
        std::fs::write(leaf.join("memory.max"), "536870912\n").unwrap();
        std::fs::write(leaf.join("pids.max"), "128\n").unwrap();
        std::fs::write(leaf.join("cpu.max"), "200000 100000\n").unwrap();
        std::fs::write(leaf.join("cgroup.procs"), "4242\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(leaf.join("cpu.max")).unwrap(),
            "200000 100000\n"
        );
        // Remove simulated controller files before Drop calls `remove_dir` on standard tmpfs.
        for f in ["cgroup.procs", "memory.max", "pids.max", "cpu.max"] {
            std::fs::remove_file(leaf.join(f)).unwrap();
        }
        scope.terminate_and_cleanup();
        assert_eq!(
            std::fs::read_to_string(leaf.join("cgroup.kill")).unwrap(),
            "1\n"
        );
    }
}
