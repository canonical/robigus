//! Sandboxed build observation: executes `configure`, `cmake`, `meson setup`,
//! `make`, and `cargo build` inside the sandbox, captures `pkg-config` calls
//! through a read-only `PATH`-shimmed wrapper over a host pipe, and extracts
//! ELF `DT_NEEDED` entries on the host with [`goblin`] after the sandbox exits
//! (spec §5.3, §7.6, §10, §11; WP-3.4).
//!
//! # Security and Trust Model
//!
//! Project build scripts (`./configure`, `CMakeLists.txt`, `meson.build`,
//! `Makefile`, `build.rs`) are untrusted code:
//!
//! 1. Execution always runs inside the mandatory [`crate::Sandbox`]
//!    ([`Sandbox::run_observed`]) under dedicated wall-clock timeouts
//!    ([`crate::AnalyzerLimits::observation_timeout`]), per-analysis run caps
//!    ([`crate::AnalyzerLimits::max_observations`]), and cgroup v2 / `rlimit`
//!    bounds (including `RLIMIT_FSIZE`), with [`SourceMount::Scratch`] so zero
//!    bytes are ever written to the host source tree.
//! 2. The `pkg-config` shim and `/usr/bin/{gcc,g++,mawk}` compiler fallbacks
//!    are staged on the host and mounted into the sandbox at `/robigus-shim` as
//!    a **read-only `nodev,nosuid` overlay** (enforced by `MS_RDONLY` and
//!    Landlock), so untrusted build scripts cannot overwrite or replace the
//!    shim.
//! 3. Shim records are framed with a per-run 128-bit random nonce and written
//!    directly to a **write-only host kernel pipe (`fd 8`)** that cannot be
//!    read, rewound, truncated, or unlinked from inside the sandbox. The nonce
//!    is **not** a secret from build code: the shim script that embeds it is
//!    readable inside the sandbox and build processes inherit `fd 8`. That
//!    grants nothing new, because build code can already run the shim with any
//!    arguments, so observed `pkg-config` calls are treated as claims made by
//!    the project itself. Toolchain versions (`ROBIGUS_TC`) are accepted only
//!    from lines the harness writes before its `ROBIGUS_BUILD_START` marker, i.e. before
//!    any project-controlled process exists, and only for known tool names.
//! 4. After the build subshell exits, the harness sweeps `/proc/[0-9]*` with
//!    `SIGKILL` to terminate any lingering background processes before copying
//!    in-tree ELF outputs to `/output/.robigus-intree-elfs/`, and **all ELF
//!    collection and [`goblin::elf::Elf::parse`] inspection runs on the host
//!    after [`Sandbox::run_observed`] returns** (when the sandbox PID namespace
//!    and cgroup are completely terminated), walking `/output` component-by-
//!    component with `O_NOFOLLOW | O_NONBLOCK` (`S_IFREG`, caller-UID check;
//!    cross-mount hardlinks are kernel-impossible via `EXDEV`).
//! 5. Observation is strictly best-effort: setup, timeout, I/O, or parse
//!    failures record an [`AnalyzerDiagnostic`] and a [`PlanStatus::Skipped`]
//!    plan row without aborting `analyze` or marking static nodes `Error`.
//! 6. [`EvidenceMethod::BuildObservation`] is capped at tier **L3 (`70`)**
//!    unless **both** the build exited `0` **and** an independent host-side
//!    static method (`SourceScan`, `BuildScript`, `Manifest`, or `Lockfile`)
//!    already declared a matching requirement on the same package, in which
//!    case cross-validation elevates confidence to tier **L4 (`85`)**. L4 means
//!    the project's build behavior agrees with its own declarations; both come
//!    from the same project, so it is not independent of a hostile project.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use goblin::elf::Elf;
use goblin::elf::header::{ET_DYN, ET_EXEC};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::analyzers::cpp::is_valid_pkg_config_module;
use crate::analyzers::{AnalysisContext, AnalyzerDiagnostic, AnalyzerOutput};
use crate::credentials::bounded;
use crate::dpkg::DpkgVersion;
use crate::error::AnalyzerError;
use crate::model::{
    AnalysisStrategy, AnalyzerId, BuildSystem, Confidence, DebianOperator, DependencyKind, Edge,
    Evidence, EvidenceMethod, PackageId, PlanRow, PlanStatus, PlanSubject, Requirement,
    RequirementKind, VersionConstraint,
};
use crate::predicate::Predicate;
use crate::sandbox::{CommandSpec, ObservationMount, ProcessStatus, Sandbox, SourceMount};

/// Tier L4 confidence when a successful build observation (`exit 0`) agrees
/// with independent host-side static analysis (spec §5.3).
pub const CROSS_CHECKED_OBSERVATION_CONFIDENCE: Confidence = Confidence::new(85);

/// Tier L3 confidence when a dependency is observed without static
/// corroboration or from a partial/nonzero build exit (spec §5.3: `<= 79`).
pub const STANDALONE_OBSERVATION_CONFIDENCE: Confidence = Confidence::new(70);

/// Maximum size of a single ELF binary read on the host (32 MiB).
const MAX_SINGLE_ELF_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum total ELF bytes read across one observation run (64 MiB).
const MAX_TOTAL_ELF_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of ELF binaries parsed from one observation run.
const MAX_ELF_ARTIFACTS: usize = 64;

/// Maximum directory entries traversed under `/output` on the host.
const MAX_WALK_ENTRIES: usize = 4_096;

/// Maximum directory recursion depth when walking `/output` on the host.
const MAX_WALK_DEPTH: usize = 16;

/// Maximum number of distinct observed requirements emitted per package.
const MAX_OBSERVED_FINDINGS: usize = 512;

/// Maximum stderr excerpt read on build failure or timeout.
const STDERR_EXCERPT_LIMIT: u64 = 4_096;

/// ASCII Unit Separator (`0x1f`) used by the `pkg-config` shim to delimit
/// arguments without colliding with spaces or tabs inside version expressions.
const ARG_SEP: char = '\x1f';

/// Sentinel token substituted by the shim when an argument contains a newline
/// or `\x1f`, preserving positional alignment without allowing token injection.
const INVALID_ARG_PLACEHOLDER: &str = "__ROBIGUS_INVALID_ARG__";

/// Marker prefix emitted to `stderr` when the required build tool binary is
/// absent inside the sandbox runtime.
const TOOL_MISSING_MARKER: &str = "robigus-observe-tool-missing:";

/// Line the harness writes to the shim pipe immediately before handing control
/// to project-controlled build code. Only `ROBIGUS_TC` lines that precede the
/// first marker are trusted; build code inherits `fd 8` and can write anything
/// after it.
const BUILD_START_MARKER: &str = "ROBIGUS_BUILD_START";

/// Tool names the harness records with `ROBIGUS_TC`; other keys are dropped.
const OBSERVED_TOOLCHAIN_KEYS: [&str; 7] = [
    "cargo",
    "cc",
    "cmake",
    "make",
    "meson",
    "pkg-config",
    "rustc",
];

/// Linux `/dev/urandom` device number (`mem` major 1, minor 9). Checking it
/// rejects look-alike nodes such as `/dev/zero` (1:5) in a broken chroot.
const URANDOM_DEVICE: (u32, u32) = (1, 9);

/// Maximum nonces derived from one fallback DRBG key ($2^{48}$); the key is
/// never used past this bound and the counter cannot wrap.
const MAX_DRBG_BLOCKS: u64 = 1_u64 << 48;

/// Fallback DRBG key: 256 bits drawn from the OS CSPRNG, separately from any
/// nonce, the first time OS entropy is available, and used only if every OS
/// source later fails. Statics are never dropped, so the key is not zeroized
/// and stays in process memory until exit.
static DRBG_KEY: Mutex<Option<[u8; 32]>> = Mutex::new(None);

/// Per-process counter for nonces derived from [`DRBG_KEY`].
static DRBG_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A named entropy source used by [`fill_first_available`].
type EntropySource<'a> = (&'a str, &'a dyn Fn(&mut [u8]) -> Result<(), String>);

/// Fixed POSIX `/bin/sh` harness executed inside [`Sandbox::run_observed`].
///
/// Positional parameters:
/// - `$1`: build mode (`cmake` | `meson` | `autotools` | `make` | `cargo`)
/// - `$2`: translated sandbox `PKG_CONFIG_PATH` (empty if unset)
/// - `$3`: translated sandbox `PKG_CONFIG_LIBDIR` (empty if unset)
/// - `$4`: space-separated list of validated `CARGO_REGISTRIES_*_CREDENTIAL_PROVIDER`
///   variable names to pin to `"cargo:token"` when `$1 = cargo`
/// - `$5...`: arguments forwarded to `/usr/bin/cargo build` when `$1 = cargo`
const OBSERVATION_HARNESS: &str = r#"mode="$1"
pc_path="$2"
pc_libdir="$3"
cargo_cred_vars="$4"
shift 4

ROBIGUS_HARNESS_PID="$$"
export ROBIGUS_HARNESS_PID

# Mark the point after which project-controlled code may write to fd 8; the
# host trusts `ROBIGUS_TC` lines only before the first marker.
build_start() {
  printf '%s\n' ROBIGUS_BUILD_START >&8 2>/dev/null || true
}

# Keep the pre-build `/source` file list in shell memory (never in `/tmp`,
# where untrusted build processes could edit it).
pre_files=$(find /source -type f 2>/dev/null | sort) || pre_files=""

rec_ver() {
  tname="$1"; tbin="$2"; shift 2
  if [ -x "$tbin" ]; then
    tver=$("$tbin" "$@" 2>/dev/null | head -n 1) || true
    if [ -n "$tver" ]; then
      printf 'ROBIGUS_TC\t%s\t%s\n' "$tname" "$tver" >&8 2>/dev/null || true
    fi
  fi
}

rec_cc_ver() {
  if [ -x /usr/bin/cc ]; then rec_ver cc /usr/bin/cc --version
  elif [ -x /robigus-shim/cc ]; then rec_ver cc /robigus-shim/cc --version
  fi
}

rec_ver pkg-config /usr/bin/pkg-config --version

set +e
(
  PATH="/robigus-shim:$PATH"
  PKG_CONFIG="/robigus-shim/pkg-config"
  export PATH PKG_CONFIG
  if [ -n "$pc_path" ]; then
    PKG_CONFIG_PATH="$pc_path"
    export PKG_CONFIG_PATH
  fi
  if [ -n "$pc_libdir" ]; then
    PKG_CONFIG_LIBDIR="$pc_libdir"
    export PKG_CONFIG_LIBDIR
  fi

  case "$mode" in
    cmake)
      [ -x /usr/bin/cmake ] || { echo "robigus-observe-tool-missing: /usr/bin/cmake is not installed" >&2; exit 126; }
      rec_ver cmake /usr/bin/cmake --version
      rec_cc_ver
      build_start
      /usr/bin/cmake -S . -B /output/cmake-build -DCMAKE_BUILD_TYPE=Release &&
        /usr/bin/cmake --build /output/cmake-build --parallel 2
      ;;
    meson)
      [ -x /usr/bin/meson ] || { echo "robigus-observe-tool-missing: /usr/bin/meson is not installed" >&2; exit 126; }
      rec_ver meson /usr/bin/meson --version
      rec_cc_ver
      build_start
      /usr/bin/meson setup /output/meson-build . &&
        /usr/bin/meson compile -C /output/meson-build
      ;;
    autotools)
      rec_cc_ver
      rec_ver make /usr/bin/make --version
      build_start
      if [ ! -f ./configure ]; then
        if [ -x /usr/bin/autoreconf ]; then
          /usr/bin/autoreconf -fi || exit $?
        else
          echo "robigus-observe-tool-missing: ./configure is absent and /usr/bin/autoreconf is not installed" >&2
          exit 126
        fi
      fi
      /bin/sh ./configure --prefix=/usr &&
        { [ ! -x /usr/bin/make ] || /usr/bin/make -j2; }
      ;;
    make)
      [ -x /usr/bin/make ] || { echo "robigus-observe-tool-missing: /usr/bin/make is not installed" >&2; exit 126; }
      rec_ver make /usr/bin/make --version
      rec_cc_ver
      build_start
      /usr/bin/make -j2
      ;;
    cargo)
      [ -x /usr/bin/cargo ] || { echo "robigus-observe-tool-missing: /usr/bin/cargo is not installed" >&2; exit 126; }
      rec_ver cargo /usr/bin/cargo --version
      rec_ver rustc /usr/bin/rustc --version
      rec_cc_ver
      CARGO_REGISTRY_CREDENTIAL_PROVIDER="cargo:token"
      export CARGO_REGISTRY_CREDENTIAL_PROVIDER
      for cvar in $cargo_cred_vars; do
        case "$cvar" in
          *[!A-Z0-9_]*) continue ;;
          CARGO_REGISTRIES_*_CREDENTIAL_PROVIDER)
            export "${cvar}=cargo:token"
            ;;
        esac
      done
      build_start
      /usr/bin/cargo build "$@"
      ;;
    *)
      echo "robigus-observe: unsupported build mode: $mode" >&2
      exit 125
      ;;
  esac
)
build_rc=$?

# Terminate and reap any leftover background processes spawned by the build
# inside this isolated PID namespace before inspecting `/source` scratch files.
for _pass in 1 2; do
  for pdir in /proc/[0-9]*; do
    pid="${pdir#/proc/}"
    case "$pid" in
      1|"$ROBIGUS_HARNESS_PID") ;;
      *) kill -KILL "$pid" 2>/dev/null || true ;;
    esac
  done
done
wait 2>/dev/null || true

set -e
# Copy newly created in-tree ELF regular files from `/source` (`Scratch`
# upperdir) into `/output/.robigus-intree-elfs/` so the host `O_NOFOLLOW`
# collector can inspect them after the sandbox exits.
intree_dst="/output/.robigus-intree-elfs"
mkdir -p "$intree_dst" 2>/dev/null || true
idx=0
total_copied=0
max_copy=67108864
find /source -type f ! -type l -size +16c -size -33554432c 2>/dev/null | sort | while IFS= read -r f; do
  [ -n "$f" ] || continue
  case "$f" in
    *.o|*.d|*.rlib|*.rmeta|*.a) continue ;;
  esac
  if printf '%s\n' "$pre_files" | grep -Fxq -- "$f" 2>/dev/null; then
    continue
  fi
  magic=$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n') || continue
  [ "$magic" = "7f454c46" ] || continue
  sz=$(wc -c < "$f" 2>/dev/null | tr -d ' \n') || continue
  case "$sz" in ''|*[!0-9]*) continue ;; esac
  if [ $((total_copied + sz)) -gt "$max_copy" ]; then
    break
  fi
  total_copied=$((total_copied + sz))
  idx=$((idx + 1))
  base="${f##*/}"
  cp -f "$f" "$intree_dst/${idx}_${base}" 2>/dev/null || continue
  if [ "$idx" -ge 64 ]; then
    break
  fi
done

exec 8>&- 2>/dev/null || true
exit "$build_rc"
"#;

/// Dynamic-linking metadata extracted from a single built ELF artifact via
/// [`goblin`] (WP-3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedElf {
    /// Path of the artifact relative to `/output`.
    pub path: PathBuf,
    /// `DT_SONAME` declared by the artifact itself, when present.
    pub soname: Option<String>,
    /// `true` when the artifact is an `ET_DYN` shared object that declares an
    /// explicit `DT_SONAME`.
    pub is_shared_lib: bool,
    /// Validated, sorted, deduplicated `DT_NEEDED` shared-library entries
    /// (excluding dynamic loader entries such as `ld-linux-*.so.*`).
    pub needed: Vec<String>,
}

/// One `pkg-config` invocation captured by the read-only `PATH`-shimmed wrapper
/// during a sandboxed build step (WP-3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedPkgConfigCall {
    /// Raw command-line arguments passed to `pkg-config`.
    pub argv: Vec<String>,
    /// Validated `(module_name, optional_version_constraint)` pairs extracted
    /// from `argv`.
    pub modules: Vec<(String, Option<VersionConstraint>)>,
}

/// Parsed results collected on the host after a sandboxed build-observation run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BuildObservationReport {
    /// Exit code of the inner build step.
    pub build_exit_code: Option<i32>,
    /// Tool versions (`cc`, `make`, `cmake`, `meson`, `pkg-config`, `cargo`,
    /// `rustc`) observed inside the sandbox.
    pub toolchain: BTreeMap<String, String>,
    /// Nonce-framed `pkg-config` wrapper invocations read from the host pipe.
    /// Build code can invoke the wrapper directly, so these are project claims.
    pub pkg_config_calls: Vec<ObservedPkgConfigCall>,
    /// Parsed `ET_EXEC` / `ET_DYN` ELF artifacts read from `/output` with
    /// `O_NOFOLLOW`.
    pub elf_artifacts: Vec<ObservedElf>,
}

/// Metadata describing one Cargo workspace member for attributing artifacts
/// produced by a single `cargo build --workspace` observation run.
#[derive(Debug, Clone)]
pub(crate) struct CargoObservedMember {
    pub(crate) id: PackageId,
    pub(crate) bin_names: BTreeSet<String>,
    pub(crate) lib_stem: Option<String>,
    pub(crate) has_build_script: bool,
}

/// Parses an ELF binary from `bytes` with [`goblin`] and extracts its
/// `DT_SONAME` and `DT_NEEDED` entries (WP-3.4).
///
/// Requires both `ET_DYN` and an explicit `DT_SONAME` to classify an artifact
/// as `is_shared_lib`, preventing bare `.so`-named executables or decoys
/// without `DT_SONAME` from being treated as in-tree shared libraries.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use robigus::analyzers::observation::parse_elf_artifact;
///
/// assert!(parse_elf_artifact(b"not an elf", Path::new("bad.bin")).is_err());
/// ```
pub fn parse_elf_artifact(
    bytes: &[u8],
    relative_path: &Path,
) -> Result<ObservedElf, AnalyzerError> {
    let elf = Elf::parse(bytes).map_err(|err| {
        AnalyzerError::ToolOutput(format!(
            "cannot parse ELF artifact '{}': {err}",
            relative_path.display()
        ))
    })?;

    let is_exec_or_dyn = matches!(elf.header.e_type, ET_EXEC | ET_DYN);
    let soname = elf
        .soname
        .map(str::trim)
        .filter(|s| is_valid_soname(s))
        .map(str::to_string);

    let is_shared_lib = elf.header.e_type == ET_DYN && soname.is_some();

    let mut needed_set = BTreeSet::new();
    if is_exec_or_dyn {
        for lib in &elf.libraries {
            let trimmed = lib.trim();
            if is_valid_soname(trimmed) && !is_dynamic_loader_soname(trimmed) {
                needed_set.insert(trimmed.to_string());
            }
        }
    }

    Ok(ObservedElf {
        path: relative_path.to_path_buf(),
        soname,
        is_shared_lib,
        needed: needed_set.into_iter().collect(),
    })
}

/// Extracts the `-l<stem>` linker stem from an ELF `DT_NEEDED` soname (for
/// example `"libz.so.1"` → `Some("z")`, `"libglib-2.0.so.0"` →
/// `Some("glib-2.0")`).
///
/// # Examples
///
/// ```
/// use robigus::analyzers::observation::soname_link_stem;
///
/// assert_eq!(soname_link_stem("libz.so.1"), Some("z"));
/// assert_eq!(soname_link_stem("libglib-2.0.so.0.8000.0"), Some("glib-2.0"));
/// assert_eq!(soname_link_stem("libm.so.6"), Some("m"));
/// assert_eq!(soname_link_stem("plugin.so"), None);
/// ```
pub fn soname_link_stem(soname: &str) -> Option<&str> {
    let rest = soname.strip_prefix("lib")?;
    if let Some(stem) = rest.strip_suffix(".so") {
        return (!stem.is_empty()).then_some(stem);
    }
    for (idx, _) in rest.rmatch_indices(".so.") {
        let stem = &rest[..idx];
        let ver_tail = &rest[idx + 4..];
        if !stem.is_empty()
            && !ver_tail.is_empty()
            && ver_tail
                .split('.')
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(stem);
        }
    }
    None
}

/// Parses a shimmed `pkg-config` argument vector into validated
/// `(module_name, optional_version_constraint)` pairs (WP-3.4).
///
/// # Examples
///
/// ```
/// use robigus::analyzers::observation::parse_pkg_config_invocation;
///
/// let mods = parse_pkg_config_invocation(&[
///     "--cflags".into(),
///     "--libs".into(),
///     "zlib >= 1.2".into(),
///     "openssl".into(),
/// ]);
/// assert_eq!(mods.len(), 2);
/// assert_eq!(mods[0].0, "zlib");
/// assert!(mods[0].1.is_some());
/// assert_eq!(mods[1], ("openssl".into(), None));
///
/// assert!(parse_pkg_config_invocation(&["--version".into()]).is_empty());
/// assert!(parse_pkg_config_invocation(&[
///     "--atleast-pkgconfig-version".into(),
///     "0.29".into(),
/// ])
/// .is_empty());
/// ```
pub fn parse_pkg_config_invocation(argv: &[String]) -> Vec<(String, Option<VersionConstraint>)> {
    let mut positional: Vec<String> = Vec::new();
    let mut global_constraint: Option<(DebianOperator, String)> = None;
    let mut options_done = false;
    let mut idx = 0usize;

    while idx < argv.len() {
        let arg = argv[idx].trim();
        idx += 1;
        if arg.is_empty() {
            continue;
        }
        if !options_done && arg != INVALID_ARG_PLACEHOLDER {
            if arg == "--" {
                options_done = true;
                continue;
            }
            if matches!(
                arg,
                "--version" | "--list-all" | "--list-package-names" | "--dump-personality"
            ) {
                return Vec::new();
            }
            if arg == "--atleast-pkgconfig-version"
                || arg.starts_with("--atleast-pkgconfig-version=")
            {
                return Vec::new();
            }
            if let Some(val) = strip_opt_value(arg, "--atleast-version", argv, &mut idx) {
                if val != INVALID_ARG_PLACEHOLDER {
                    global_constraint = Some((DebianOperator::Ge, val));
                }
                continue;
            }
            if let Some(val) = strip_opt_value(arg, "--exact-version", argv, &mut idx) {
                if val != INVALID_ARG_PLACEHOLDER {
                    global_constraint = Some((DebianOperator::Eq, val));
                }
                continue;
            }
            if let Some(val) = strip_opt_value(arg, "--max-version", argv, &mut idx) {
                if val != INVALID_ARG_PLACEHOLDER {
                    global_constraint = Some((DebianOperator::Le, val));
                }
                continue;
            }
            if matches!(arg, "--variable" | "--define-variable") {
                if idx < argv.len() {
                    idx += 1;
                }
                continue;
            }
            if arg.starts_with('-') {
                continue;
            }
        }
        positional.push(arg.to_string());
    }

    let mut tokens: Vec<&str> = Vec::new();
    for pos in &positional {
        for chunk in pos.split(',') {
            for word in chunk.split_whitespace() {
                if !word.is_empty() {
                    tokens.push(word);
                }
            }
        }
    }

    let mut out: Vec<(String, Option<VersionConstraint>)> = Vec::new();
    let mut t = 0usize;
    while t < tokens.len() {
        let raw_mod = tokens[t];
        t += 1;
        if raw_mod == INVALID_ARG_PLACEHOLDER || !is_valid_pkg_config_module(raw_mod) {
            continue;
        }
        let inline_constraint = if t + 1 < tokens.len()
            && let Some(op) = parse_debian_op(tokens[t])
        {
            let ver = tokens[t + 1];
            t += 2;
            (ver != INVALID_ARG_PLACEHOLDER)
                .then(|| build_debian_constraint(op, ver))
                .flatten()
        } else {
            None
        };
        let constraint = inline_constraint.or_else(|| {
            global_constraint
                .as_ref()
                .and_then(|(op, ver)| build_debian_constraint(*op, ver))
        });
        out.push((raw_mod.to_string(), constraint));
    }

    out
}

/// Best-effort sandboxed build observation across C/C++ packages discovered by
/// [`crate::CppAnalyzer`] when `ctx.limits.observe_build` is enabled (WP-3.4).
///
/// Infallible by design: any setup, timeout, I/O, or parsing failure records an
/// [`AnalyzerDiagnostic`] and a [`PlanStatus::Skipped`] plan row without
/// failing the node or aborting `analyze`.
pub(crate) async fn observe_cpp_packages(
    pkg_dirs_and_systems: &BTreeMap<PackageId, (PathBuf, BTreeSet<BuildSystem>)>,
    canonical_tree_root: &Path,
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) -> BTreeSet<PackageId> {
    let mut completed_pkgs = BTreeSet::new();
    if !ctx.limits.observe_build || pkg_dirs_and_systems.is_empty() {
        return completed_pkgs;
    }

    let Some(sandbox) = ctx.sandbox else {
        for (pkg_id, (_, systems)) in pkg_dirs_and_systems {
            push_skipped_plan(
                output,
                pkg_id,
                AnalyzerId::Cpp,
                select_cpp_build_system(systems),
                "no sandbox available: build observation skipped".to_string(),
            );
        }
        return completed_pkgs;
    };

    let pc_env = crate::analyzers::cpp::pkg_config::build_pkg_config_env(
        sandbox,
        canonical_tree_root,
        &ctx.source.tree,
        ctx,
    );
    let pc_path = pc_env.get("PKG_CONFIG_PATH").cloned().unwrap_or_default();
    let pc_libdir = pc_env.get("PKG_CONFIG_LIBDIR").cloned().unwrap_or_default();

    for (pkg_id, (pkg_rel_dir, systems)) in pkg_dirs_and_systems {
        let Some(bs) = select_cpp_build_system(systems) else {
            push_skipped_plan(
                output,
                pkg_id,
                AnalyzerId::Cpp,
                None,
                "no executable C/C++ build system detected for package".to_string(),
            );
            continue;
        };

        let mode_str = match bs {
            BuildSystem::Cmake => "cmake",
            BuildSystem::Meson => "meson",
            BuildSystem::Autotools => "autotools",
            BuildSystem::Make => "make",
            BuildSystem::BuildScript => continue,
        };

        if !ctx
            .store
            .try_claim_observation_run(ctx.limits.max_observations)
        {
            let msg = format!(
                "build observation skipped: max_observations limit ({}) reached",
                ctx.limits.max_observations
            );
            output.diagnostics.push(AnalyzerDiagnostic {
                path: pkg_rel_dir.clone(),
                message: msg.clone(),
            });
            push_skipped_plan(output, pkg_id, AnalyzerId::Cpp, Some(bs), msg);
            continue;
        }

        let exec_outcome = execute_sandboxed_observation(
            sandbox,
            ctx,
            Some(pkg_id),
            pkg_rel_dir,
            mode_str,
            &pc_path,
            &pc_libdir,
            "",
            &[],
            PathBuf::from("cpp/observation"),
        )
        .await;

        if matches!(
            &exec_outcome,
            ObservationExecOutcome::Ran { exit_code: 0, .. }
        ) {
            completed_pkgs.insert(pkg_id.clone());
        }
        finalize_single_pkg_observation(
            pkg_id,
            AnalyzerId::Cpp,
            Some(bs),
            pkg_rel_dir,
            mode_str,
            exec_outcome,
            output,
        );
    }
    completed_pkgs
}

/// Runs **one** `cargo build --workspace` observation across an entire Cargo
/// root and attributes discovered ELF `DT_NEEDED` and `pkg-config` findings to
/// matching workspace members (WP-3.4).
pub(crate) async fn observe_cargo_workspace_members(
    members: &[CargoObservedMember],
    cargo_subdir: &Path,
    canonical_tree_root: &Path,
    cargo_args: &[String],
    cred_env_vars: &[String],
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) {
    if !ctx.limits.observe_build || members.is_empty() {
        return;
    }

    let Some(sandbox) = ctx.sandbox else {
        for m in members {
            push_skipped_plan(
                output,
                &m.id,
                AnalyzerId::Cargo,
                Some(BuildSystem::BuildScript),
                "no sandbox available: cargo build observation skipped".to_string(),
            );
        }
        return;
    };

    if !ctx
        .store
        .try_claim_observation_run(ctx.limits.max_observations)
    {
        let msg = format!(
            "cargo build observation skipped: max_observations limit ({}) reached",
            ctx.limits.max_observations
        );
        output.diagnostics.push(AnalyzerDiagnostic {
            path: cargo_subdir.to_path_buf(),
            message: msg.clone(),
        });
        for m in members {
            push_skipped_plan(
                output,
                &m.id,
                AnalyzerId::Cargo,
                Some(BuildSystem::BuildScript),
                msg.clone(),
            );
        }
        return;
    }

    let pc_env = crate::analyzers::cpp::pkg_config::build_pkg_config_env(
        sandbox,
        canonical_tree_root,
        &ctx.source.tree,
        ctx,
    );
    let pc_path = pc_env.get("PKG_CONFIG_PATH").cloned().unwrap_or_default();
    let pc_libdir = pc_env.get("PKG_CONFIG_LIBDIR").cloned().unwrap_or_default();
    let joined_cred_vars = cred_env_vars
        .iter()
        .filter(|v| is_safe_cargo_cred_var_name(v))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");

    let attributed_pkg = (members.len() == 1).then(|| &members[0].id);
    let exec_outcome = execute_sandboxed_observation(
        sandbox,
        ctx,
        attributed_pkg,
        cargo_subdir,
        "cargo",
        &pc_path,
        &pc_libdir,
        &joined_cred_vars,
        cargo_args,
        PathBuf::from("cargo/observation"),
    )
    .await;

    match exec_outcome {
        ObservationExecOutcome::Skipped(reason) => {
            output.diagnostics.push(AnalyzerDiagnostic {
                path: cargo_subdir.to_path_buf(),
                message: reason.clone(),
            });
            for m in members {
                let mut row = PlanRow::new(
                    PlanSubject::Package(m.id.clone()),
                    AnalyzerId::Cargo,
                    AnalysisStrategy::BuildObservation,
                    Some(BuildSystem::BuildScript),
                    PlanStatus::Skipped,
                );
                row.attempts = 1;
                row.detail = Some(reason.clone());
                output.plan.push(row);
            }
        }
        ObservationExecOutcome::Ran {
            exit_code,
            stderr_excerpt,
            report,
        } => {
            for (tool, ver) in &report.toolchain {
                output
                    .toolchain
                    .entry(tool.clone())
                    .or_insert_with(|| ver.clone());
            }
            let allow_l4 = exit_code == 0;
            let partitioned = partition_cargo_workspace_report(members, &report, &output.edges);

            if exit_code != 0 {
                let msg = if stderr_excerpt.is_empty() {
                    format!("cargo build exited with status {exit_code}")
                } else {
                    format!("cargo build exited with status {exit_code}: {stderr_excerpt}")
                };
                output.diagnostics.push(AnalyzerDiagnostic {
                    path: cargo_subdir.to_path_buf(),
                    message: msg,
                });
            }

            for m in members {
                let member_report = partitioned.get(&m.id).cloned().unwrap_or_default();
                let applied =
                    apply_observation_report(&m.id, "cargo", &member_report, allow_l4, output);
                let (status, detail) = if exit_code == 0 {
                    (
                        PlanStatus::Complete,
                        format!(
                            "cargo build succeeded: {} ELF artifact(s), {} pkg-config call(s) ({applied} finding(s) recorded)",
                            member_report.elf_artifacts.len(),
                            member_report.pkg_config_calls.len(),
                        ),
                    )
                } else {
                    let base = if stderr_excerpt.is_empty() {
                        format!("cargo build exited with status {exit_code}")
                    } else {
                        format!("cargo build exited with status {exit_code}: {stderr_excerpt}")
                    };
                    (
                        PlanStatus::Skipped,
                        format!("{base} ({applied} partial L3 finding(s) recorded)"),
                    )
                };
                let mut row = PlanRow::new(
                    PlanSubject::Package(m.id.clone()),
                    AnalyzerId::Cargo,
                    AnalysisStrategy::BuildObservation,
                    Some(BuildSystem::BuildScript),
                    status,
                );
                row.attempts = 1;
                row.detail = Some(detail);
                output.plan.push(row);
            }
        }
    }
}

/// Runs best-effort `cargo build` observation for a single expanded Cargo
/// dependency package when `ctx.limits.observe_build` is enabled (WP-3.4).
pub(crate) async fn observe_cargo_single_package(
    pkg: &CargoObservedMember,
    cargo_subdir: &Path,
    canonical_tree_root: &Path,
    cargo_args: &[String],
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) {
    observe_cargo_workspace_members(
        std::slice::from_ref(pkg),
        cargo_subdir,
        canonical_tree_root,
        cargo_args,
        &[],
        ctx,
        output,
    )
    .await;
}

enum ObservationExecOutcome {
    Skipped(String),
    Ran {
        exit_code: i32,
        stderr_excerpt: String,
        report: BuildObservationReport,
    },
}

#[allow(clippy::too_many_arguments)]
async fn execute_sandboxed_observation(
    sandbox: &dyn Sandbox,
    ctx: &AnalysisContext<'_>,
    pkg_id: Option<&PackageId>,
    source_subdir: &Path,
    mode_str: &str,
    pc_path: &str,
    pc_libdir: &str,
    cargo_cred_vars: &str,
    extra_build_args: &[String],
    log_dir: PathBuf,
) -> ObservationExecOutcome {
    let attributed_pkg = match pkg_id {
        Some(id) => match ctx.store.contains_package(id).await {
            Ok(true) => Some(id.clone()),
            Ok(false) => None,
            Err(err) => {
                return ObservationExecOutcome::Skipped(format!(
                    "{mode_str} build observation skipped (store lookup failed: {})",
                    bounded(&err.to_string())
                ));
            }
        },
        None => None,
    };

    let nonce = match generate_shim_nonce_hex() {
        Ok(n) => n,
        Err(reason) => return nonce_unavailable_outcome(mode_str, &reason),
    };
    let (shim_dir, output_dir) = match prepare_host_observation_dirs(&nonce) {
        Ok(dirs) => dirs,
        Err(reason) => {
            return ObservationExecOutcome::Skipped(format!(
                "{mode_str} build observation skipped ({reason})"
            ));
        }
    };

    let mut args = vec![
        "-c".to_string(),
        OBSERVATION_HARNESS.to_string(),
        "robigus-observe".to_string(),
        mode_str.to_string(),
        pc_path.to_string(),
        pc_libdir.to_string(),
        cargo_cred_vars.to_string(),
    ];
    args.extend(extra_build_args.iter().cloned());

    let mut env = BTreeMap::new();
    if matches!(ctx.network, crate::sandbox::NetworkAccess::Offline) {
        env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    }

    let eff_timeout = ctx.limits.observation_timeout.min(ctx.limits.tool_timeout);
    let spec = CommandSpec {
        program: PathBuf::from("/bin/sh"),
        args,
        source: ctx.source.tree.clone(),
        source_mount: SourceMount::Scratch,
        source_subdir: source_subdir.to_path_buf(),
        env,
        timeout: eff_timeout,
        network: ctx.network.clone(),
        workspace: ctx.workspace.to_path_buf(),
        log_dir,
        store: ctx.store.clone(),
        package_id: attributed_pkg,
        tool_version: None,
    };

    let observed_out = match sandbox
        .run_observed(
            &spec,
            ObservationMount {
                ro_shim_dir: shim_dir.path(),
                output_dir: output_dir.path(),
            },
        )
        .await
    {
        Ok(out) => out,
        Err(sandbox_err) => {
            return ObservationExecOutcome::Skipped(format!(
                "{mode_str} build observation skipped ({})",
                bounded(&sandbox_err.to_string())
            ));
        }
    };

    let run_out = observed_out.process;
    if matches!(
        run_out.status,
        ProcessStatus::TimedOut | ProcessStatus::Signaled
    ) {
        let stderr = read_capped_string(&run_out.stderr_path, STDERR_EXCERPT_LIMIT).await;
        return ObservationExecOutcome::Skipped(format_non_exit_status(
            mode_str,
            run_out.status,
            eff_timeout,
            &stderr,
        ));
    }

    let exit_code = match run_out.status {
        ProcessStatus::Exited(code) => code,
        _ => 1,
    };
    let raw_stderr = read_capped_string(&run_out.stderr_path, STDERR_EXCERPT_LIMIT).await;
    if exit_code == 126
        && let Some(missing_line) = raw_stderr
            .lines()
            .find_map(|l| l.strip_prefix(TOOL_MISSING_MARKER))
    {
        return ObservationExecOutcome::Skipped(bounded(missing_line.trim()));
    }

    // All sandbox processes have now exited and been reaped. Walk `output_dir`
    // on the host using component-by-component `O_NOFOLLOW | O_NONBLOCK` and
    // parse ELF files with `goblin`.
    let out_root = output_dir.path().to_path_buf();
    let shim_bytes = observed_out.shim_log;
    let collect_res = tokio::task::spawn_blocking(move || {
        collect_observed_artifacts_blocking(&out_root, &shim_bytes, &nonce, exit_code)
    })
    .await;

    drop(output_dir);
    drop(shim_dir);

    match collect_res {
        Ok(Ok(report)) => ObservationExecOutcome::Ran {
            exit_code,
            stderr_excerpt: bounded(&raw_stderr),
            report,
        },
        Ok(Err(err)) => ObservationExecOutcome::Skipped(format!(
            "{mode_str} build observation discarded: {}",
            bounded(&err.to_string())
        )),
        Err(join_err) => ObservationExecOutcome::Skipped(format!(
            "{mode_str} build observation task failed: {}",
            bounded(&join_err.to_string())
        )),
    }
}

fn finalize_single_pkg_observation(
    pkg_id: &PackageId,
    analyzer_id: AnalyzerId,
    build_system: Option<BuildSystem>,
    source_subdir: &Path,
    mode_str: &str,
    outcome: ObservationExecOutcome,
    output: &mut AnalyzerOutput,
) {
    match outcome {
        ObservationExecOutcome::Skipped(reason) => {
            output.diagnostics.push(AnalyzerDiagnostic {
                path: source_subdir.to_path_buf(),
                message: reason.clone(),
            });
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                analyzer_id,
                AnalysisStrategy::BuildObservation,
                build_system,
                PlanStatus::Skipped,
            );
            row.attempts = 1;
            row.detail = Some(reason);
            output.plan.push(row);
        }
        ObservationExecOutcome::Ran {
            exit_code,
            stderr_excerpt,
            report,
        } => {
            for (tool, ver) in &report.toolchain {
                output
                    .toolchain
                    .entry(tool.clone())
                    .or_insert_with(|| ver.clone());
            }

            let allow_l4 = exit_code == 0;
            let applied = apply_observation_report(pkg_id, mode_str, &report, allow_l4, output);

            if exit_code == 0 {
                let mut row = PlanRow::new(
                    PlanSubject::Package(pkg_id.clone()),
                    analyzer_id,
                    AnalysisStrategy::BuildObservation,
                    build_system,
                    PlanStatus::Complete,
                );
                row.attempts = 1;
                row.detail = Some(format!(
                    "{mode_str} build succeeded: {} ELF artifact(s), {} NEEDED soname(s), {} pkg-config call(s) ({applied} finding(s) recorded)",
                    report.elf_artifacts.len(),
                    report
                        .elf_artifacts
                        .iter()
                        .map(|e| e.needed.len())
                        .sum::<usize>(),
                    report.pkg_config_calls.len(),
                ));
                output.plan.push(row);
            } else {
                let msg = if stderr_excerpt.is_empty() {
                    format!("{mode_str} build exited with status {exit_code}")
                } else {
                    format!("{mode_str} build exited with status {exit_code}: {stderr_excerpt}")
                };
                output.diagnostics.push(AnalyzerDiagnostic {
                    path: source_subdir.to_path_buf(),
                    message: msg.clone(),
                });
                let mut row = PlanRow::new(
                    PlanSubject::Package(pkg_id.clone()),
                    analyzer_id,
                    AnalysisStrategy::BuildObservation,
                    build_system,
                    PlanStatus::Skipped,
                );
                row.attempts = 1;
                row.detail = Some(format!("{msg} ({applied} partial L3 finding(s) recorded)"));
                output.plan.push(row);
            }
        }
    }
}

fn push_skipped_plan(
    output: &mut AnalyzerOutput,
    pkg_id: &PackageId,
    analyzer: AnalyzerId,
    build_system: Option<BuildSystem>,
    detail: String,
) {
    let mut row = PlanRow::new(
        PlanSubject::Package(pkg_id.clone()),
        analyzer,
        AnalysisStrategy::BuildObservation,
        build_system,
        PlanStatus::Skipped,
    );
    row.detail = Some(detail);
    output.plan.push(row);
}

/// Generates a 128-bit (32-hex-char) shim nonce for one observation run.
///
/// Sources, in order:
/// 1. **`getrandom(2)`**: the kernel CSPRNG via [`rustix::rand::getrandom`];
///    needs no descriptor and no `/dev` mount.
/// 2. **`/dev/urandom`**: opened `O_NOFOLLOW | O_CLOEXEC` and accepted only if
///    `fstat` reports a character device numbered 1:9, so impostor nodes in a
///    broken chroot (regular files, `/dev/zero`) are rejected.
/// 3. **Fallback DRBG**: `SHA-256(key || domain || counter)` keyed by
///    [`DRBG_KEY`]. The key is drawn from sources 1–2 on the first successful
///    call, so this only helps if OS entropy worked earlier in the process.
///
/// Never uses clocks or PIDs. Returns `Err` naming every source's failure if no
/// cryptographic source is available.
fn generate_shim_nonce_hex() -> Result<String, String> {
    let getrandom_source = |dest: &mut [u8]| fill_via_getrandom(dest);
    let urandom_source =
        |dest: &mut [u8]| fill_via_char_rng_device(Path::new("/dev/urandom"), URANDOM_DEVICE, dest);
    let sources: [EntropySource<'_>; 2] = [
        ("getrandom(2)", &getrandom_source),
        ("/dev/urandom", &urandom_source),
    ];
    // The guarded value is a plain `Option<[u8; 32]>` that is never left
    // half-written, so recovering from poisoning is sound.
    let mut key = DRBG_KEY.lock().unwrap_or_else(PoisonError::into_inner);
    generate_shim_nonce_with(&sources, &mut key, &DRBG_COUNTER)
}

fn generate_shim_nonce_with(
    sources: &[EntropySource<'_>],
    drbg_key: &mut Option<[u8; 32]>,
    drbg_counter: &AtomicU64,
) -> Result<String, String> {
    let mut nonce = [0u8; 16];
    match fill_first_available(sources, &mut nonce) {
        Ok(()) => {
            if drbg_key.is_none() {
                // Draw the key separately so it never equals a published nonce.
                let mut seed = [0u8; 32];
                if fill_first_available(sources, &mut seed).is_ok() {
                    *drbg_key = Some(seed);
                }
            }
            Ok(encode_hex(&nonce))
        }
        Err(os_error) => {
            let Some(key) = drbg_key.as_ref() else {
                return Err(format!(
                    "no cryptographic entropy source available ({os_error}); no fallback DRBG key was seeded"
                ));
            };
            let counter = drbg_counter.fetch_add(1, Ordering::Relaxed);
            if counter >= MAX_DRBG_BLOCKS {
                return Err(format!(
                    "no cryptographic entropy source available ({os_error}); fallback DRBG key exhausted"
                ));
            }
            let mut hasher = Sha256::new();
            hasher.update(key);
            hasher.update(b"robigus-shim-nonce-v1");
            hasher.update(counter.to_le_bytes());
            nonce.copy_from_slice(&hasher.finalize()[..16]);
            Ok(encode_hex(&nonce))
        }
    }
}

/// Fills `dest` from the first source that succeeds. On total failure, the
/// error lists every source with its reason, e.g.
/// `getrandom(2): ...; /dev/urandom: ...`.
fn fill_first_available(sources: &[EntropySource<'_>], dest: &mut [u8]) -> Result<(), String> {
    let mut failures = Vec::with_capacity(sources.len());
    for (name, fill) in sources {
        match fill(dest) {
            Ok(()) => return Ok(()),
            Err(reason) => failures.push(format!("{name}: {reason}")),
        }
    }
    if failures.is_empty() {
        return Err("no entropy sources configured".into());
    }
    Err(failures.join("; "))
}

#[cfg(target_os = "linux")]
fn fill_via_getrandom(mut dest: &mut [u8]) -> Result<(), String> {
    use rustix::rand::{GetRandomFlags, getrandom};
    while !dest.is_empty() {
        match getrandom(&mut *dest, GetRandomFlags::empty()) {
            Ok(0) => return Err("getrandom(2) returned 0 bytes".into()),
            Ok(n) => {
                dest = &mut dest[n..];
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(format!("getrandom(2) failed: {err}")),
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn fill_via_getrandom(_dest: &mut [u8]) -> Result<(), String> {
    Err("getrandom(2) requires Linux".into())
}

/// Reads `dest` from the character device at `path`, refusing anything that
/// is not a character device numbered `expected` (`major`, `minor`).
#[cfg(target_os = "linux")]
fn fill_via_char_rng_device(
    path: &Path,
    expected: (u32, u32),
    dest: &mut [u8],
) -> Result<(), String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, major, minor, open};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open failed: {e}"))?;
    let stat = fstat(&fd).map_err(|e| format!("fstat failed: {e}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::CharacterDevice {
        return Err("not a character device".into());
    }
    let actual = (major(stat.st_rdev), minor(stat.st_rdev));
    if actual != expected {
        return Err(format!(
            "unexpected device {}:{} (expected {}:{})",
            actual.0, actual.1, expected.0, expected.1
        ));
    }
    std::fs::File::from(fd)
        .read_exact(dest)
        .map_err(|e| format!("read failed: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn fill_via_char_rng_device(
    _path: &Path,
    _expected: (u32, u32),
    _dest: &mut [u8],
) -> Result<(), String> {
    Err("device number checks require Linux".into())
}

/// Skipped outcome for a run whose shim nonce could not be generated.
fn nonce_unavailable_outcome(mode_str: &str, reason: &str) -> ObservationExecOutcome {
    ObservationExecOutcome::Skipped(format!(
        "{mode_str} build observation skipped (cannot generate shim nonce: {})",
        bounded(reason)
    ))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn prepare_host_observation_dirs(
    nonce: &str,
) -> Result<(tempfile::TempDir, tempfile::TempDir), String> {
    let shim_dir = tempfile::tempdir().map_err(|e| format!("cannot create ro_shim_dir: {e}"))?;
    let output_dir =
        tempfile::tempdir().map_err(|e| format!("cannot create observation output_dir: {e}"))?;

    let shim_script = format!(
        "#!/bin/sh\n\
sep=$(printf '\\037')\n\
rec=\"ROBIGUS_PC_{nonce}\"\n\
for arg in \"$@\"; do\n\
  case \"$arg\" in\n\
    *'\n'*|*\"$sep\"*)\n\
      rec=\"${{rec}}${{sep}}{INVALID_ARG_PLACEHOLDER}\"\n\
      ;;\n\
    *)\n\
      rec=\"${{rec}}${{sep}}${{arg}}\"\n\
      ;;\n\
  esac\n\
done\n\
{{ printf '%s\\n' \"$rec\" >&8; }} 2>/dev/null || {{\n\
  [ -n \"${{ROBIGUS_HARNESS_PID:-}}\" ] &&\n\
    printf '%s\\n' \"$rec\" >> \"/proc/$ROBIGUS_HARNESS_PID/fd/8\"\n\
}} 2>/dev/null || true\n\
if [ -x /usr/bin/pkg-config ]; then\n\
  exec /usr/bin/pkg-config \"$@\"\n\
fi\n\
exit 127\n"
    );

    let pc_shim_path = shim_dir.path().join("pkg-config");
    std::fs::write(&pc_shim_path, shim_script)
        .map_err(|e| format!("cannot write pkg-config shim: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pc_shim_path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot chmod pkg-config shim: {e}"))?;

        // Populate read-only `/robigus-shim/{cc,c++,awk}` fallbacks pointing at
        // `/usr/bin` binaries so `/etc/alternatives` does not need to be mounted.
        for (link_name, candidates) in [
            ("cc", &["/usr/bin/gcc", "/usr/bin/clang"][..]),
            ("c++", &["/usr/bin/g++", "/usr/bin/clang++"][..]),
            ("awk", &["/usr/bin/mawk", "/usr/bin/gawk"][..]),
        ] {
            for cand in candidates {
                if Path::new(cand).is_file() {
                    let _ = std::os::unix::fs::symlink(cand, shim_dir.path().join(link_name));
                    break;
                }
            }
        }
    }

    Ok((shim_dir, output_dir))
}

/// Parses `shim_log` lines matching `expected_nonce` and walks `output_dir`
/// component-by-component with `O_NOFOLLOW | O_NONBLOCK` to parse built ELF
/// binaries with [`goblin`].
pub(crate) fn collect_observed_artifacts_blocking(
    output_dir: &Path,
    shim_log: &[u8],
    expected_nonce: &str,
    exit_code: i32,
) -> Result<BuildObservationReport, AnalyzerError> {
    let (toolchain, pkg_config_calls) = parse_shim_pipe_records(shim_log, expected_nonce);
    let elf_artifacts = collect_elfs_nofollow(output_dir)?;

    Ok(BuildObservationReport {
        build_exit_code: Some(exit_code),
        toolchain,
        pkg_config_calls,
        elf_artifacts,
    })
}

pub(crate) fn parse_shim_pipe_records(
    shim_log: &[u8],
    expected_nonce: &str,
) -> (BTreeMap<String, String>, Vec<ObservedPkgConfigCall>) {
    let mut toolchain = BTreeMap::new();
    let mut pkg_config_calls = Vec::new();
    let expected_prefix = format!("ROBIGUS_PC_{expected_nonce}");
    let text = String::from_utf8_lossy(shim_log);
    // Lines before the first marker come only from the harness; everything
    // after it may have been written by project build code holding `fd 8`.
    let mut build_started = false;

    for line in text.lines() {
        if line == BUILD_START_MARKER {
            build_started = true;
            continue;
        }
        if let Some(tc_rest) = line.strip_prefix("ROBIGUS_TC\t") {
            if build_started {
                continue;
            }
            if let Some((k, v)) = tc_rest.split_once('\t') {
                let key = k.trim();
                let val = bounded(v.trim());
                if OBSERVED_TOOLCHAIN_KEYS.contains(&key) && !val.is_empty() {
                    toolchain.entry(key.to_string()).or_insert(val);
                }
            }
            continue;
        }

        let Some(rest) = line.strip_prefix(&expected_prefix) else {
            continue;
        };
        if pkg_config_calls.len() >= MAX_OBSERVED_FINDINGS {
            break;
        }
        let argv: Vec<String> = rest
            .strip_prefix(ARG_SEP)
            .unwrap_or("")
            .split(ARG_SEP)
            .filter(|s| !s.is_empty())
            .map(bounded)
            .collect();
        if argv.is_empty() {
            continue;
        }
        let modules = parse_pkg_config_invocation(&argv);
        pkg_config_calls.push(ObservedPkgConfigCall { argv, modules });
    }

    (toolchain, pkg_config_calls)
}

fn collect_elfs_nofollow(output_dir: &Path) -> Result<Vec<ObservedElf>, AnalyzerError> {
    use rustix::fs::{Mode, OFlags, openat};

    let root_fd = openat(
        rustix::fs::CWD,
        output_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| AnalyzerError::ToolOutput(format!("cannot open observation output_dir: {e}")))?;

    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut visited_entries = 0usize;
    gather_candidate_rel_paths_nofollow(
        output_dir,
        Path::new(""),
        0,
        &mut visited_entries,
        &mut candidates,
    );
    candidates.sort();

    let mut artifacts = Vec::new();
    let mut total_bytes = 0u64;

    for rel in candidates {
        if artifacts.len() >= MAX_ELF_ARTIFACTS {
            break;
        }
        if should_skip_candidate_rel(&rel) {
            continue;
        }
        let Some(bytes) = read_regular_nofollow_under(
            root_fd.as_fd(),
            &rel,
            MAX_SINGLE_ELF_BYTES,
            &mut total_bytes,
        ) else {
            continue;
        };
        if bytes.len() < 16 || &bytes[0..4] != b"\x7fELF" {
            continue;
        }
        let logical_path = normalize_collected_path(&rel);
        if let Ok(parsed) = parse_elf_artifact(&bytes, &logical_path) {
            artifacts.push(parsed);
        }
    }

    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(artifacts)
}

fn gather_candidate_rel_paths_nofollow(
    host_base: &Path,
    rel_dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_WALK_DEPTH || *visited >= MAX_WALK_ENTRIES {
        return;
    }
    let full_dir = if rel_dir.as_os_str().is_empty() {
        host_base.to_path_buf()
    } else {
        host_base.join(rel_dir)
    };
    let Ok(meta) = std::fs::symlink_metadata(&full_dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&full_dir) else {
        return;
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        *visited += 1;
        if *visited > MAX_WALK_ENTRIES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        names.push((entry.file_name(), ft.is_dir(), ft.is_file()));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, is_dir, is_file) in names {
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        if is_dir {
            gather_candidate_rel_paths_nofollow(host_base, &child_rel, depth + 1, visited, out);
        } else if is_file {
            out.push(child_rel);
        }
    }
}

fn read_regular_nofollow_under(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    max_single: u64,
    total_bytes: &mut u64,
) -> Option<Vec<u8>> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use std::os::fd::AsFd;

    let mut comps = rel.components().peekable();
    let mut cur_dir: Option<std::os::fd::OwnedFd> = None;

    while let Some(comp) = comps.next() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        let parent_fd = match &cur_dir {
            Some(owned) => owned.as_fd(),
            None => root_fd,
        };
        if comps.peek().is_some() {
            let next_dir = openat(
                parent_fd,
                seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            cur_dir = Some(next_dir);
        } else {
            let file_fd = openat(
                parent_fd,
                seg,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            let stat = fstat(&file_fd).ok()?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                || stat.st_uid != rustix::process::geteuid().as_raw()
            {
                return None;
            }
            let size = u64::try_from(stat.st_size).ok()?;
            if size <= 16 || size > max_single {
                return None;
            }
            if total_bytes.saturating_add(size) > MAX_TOTAL_ELF_BYTES {
                return None;
            }
            let mut file = std::fs::File::from(file_fd);
            let mut buf = Vec::new();
            (&mut file)
                .take(max_single + 1)
                .read_to_end(&mut buf)
                .ok()?;
            if buf.len() as u64 > max_single {
                return None;
            }
            *total_bytes = total_bytes.saturating_add(buf.len() as u64);
            return Some(buf);
        }
    }
    None
}

fn should_skip_candidate_rel(rel: &Path) -> bool {
    let s = rel.to_string_lossy();
    if s.contains("/incremental/") || s.contains("/deps/") {
        return true;
    }
    matches!(
        rel.extension().and_then(|e| e.to_str()),
        Some("o" | "d" | "rlib" | "rmeta" | "a")
    )
}

fn normalize_collected_path(rel: &Path) -> PathBuf {
    if let Ok(rest) = rel.strip_prefix(".robigus-intree-elfs")
        && let Some(fname) = rest.file_name().and_then(|n| n.to_str())
        && let Some((_, orig_base)) = fname.split_once('_')
        && !orig_base.is_empty()
    {
        return PathBuf::from(orig_base);
    }
    rel.to_path_buf()
}

fn partition_cargo_workspace_report(
    members: &[CargoObservedMember],
    report: &BuildObservationReport,
    existing_edges: &[Edge],
) -> BTreeMap<PackageId, BuildObservationReport> {
    let mut map: BTreeMap<PackageId, BuildObservationReport> = BTreeMap::new();
    for m in members {
        map.insert(m.id.clone(), BuildObservationReport::default());
    }
    if members.len() == 1 {
        map.insert(members[0].id.clone(), report.clone());
        return map;
    }

    let snapshots: BTreeMap<PackageId, StaticPackageSnapshot> = members
        .iter()
        .map(|m| {
            (
                m.id.clone(),
                StaticPackageSnapshot::from_edges(&m.id, existing_edges),
            )
        })
        .collect();

    for call in &report.pkg_config_calls {
        let mut matched_any = false;
        for m in members {
            let snap = &snapshots[&m.id];
            if call
                .modules
                .iter()
                .any(|(mod_name, _)| snap.matches_pkg_config(mod_name))
            {
                map.get_mut(&m.id)
                    .unwrap()
                    .pkg_config_calls
                    .push(call.clone());
                matched_any = true;
            }
        }
        if !matched_any {
            let build_script_members: Vec<&CargoObservedMember> =
                members.iter().filter(|m| m.has_build_script).collect();
            if build_script_members.len() == 1 {
                map.get_mut(&build_script_members[0].id)
                    .unwrap()
                    .pkg_config_calls
                    .push(call.clone());
            } else {
                for m in build_script_members {
                    map.get_mut(&m.id)
                        .unwrap()
                        .pkg_config_calls
                        .push(call.clone());
                }
            }
        }
    }

    for elf in &report.elf_artifacts {
        let s = elf.path.to_string_lossy();
        let fname = elf
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        let mut owner: Option<&PackageId> = None;
        // 1. `/output/target/<profile>/build/<pkg_name>-<hash>/build-script-build`
        if s.contains("/build-script-build") {
            for m in members {
                let needle = format!("/build/{}-", m.id.name);
                let needle_rel = format!("build/{}-", m.id.name);
                if s.contains(&needle) || s.contains(&needle_rel) {
                    owner = Some(&m.id);
                    break;
                }
            }
        }
        // 2. Binary or cdylib target name match.
        if owner.is_none() {
            for m in members {
                if m.bin_names.contains(fname) {
                    owner = Some(&m.id);
                    break;
                }
                if let Some(ref lib_stem) = m.lib_stem {
                    let expected_so = format!("lib{lib_stem}.so");
                    if fname == expected_so || fname.starts_with(&format!("{expected_so}.")) {
                        owner = Some(&m.id);
                        break;
                    }
                }
            }
        }

        if let Some(id) = owner {
            map.get_mut(id).unwrap().elf_artifacts.push(elf.clone());
        }
    }

    map
}

/// Cross-checks `report` against existing static edges on `pkg_id` in `output`
/// and attaches/creates [`EvidenceMethod::BuildObservation`] edges at tier L4
/// (`85`) when `allow_l4_promotion` is `true` and static analysis agrees, or
/// tier L3 (`70`) otherwise.
pub(crate) fn apply_observation_report(
    pkg_id: &PackageId,
    mode_str: &str,
    report: &BuildObservationReport,
    allow_l4_promotion: bool,
    output: &mut AnalyzerOutput,
) -> usize {
    let static_snapshot = StaticPackageSnapshot::from_edges(pkg_id, &output.edges);

    // Only treat an artifact as an in-tree shared library when it is `ET_DYN`,
    // carries an explicit `DT_SONAME`, AND that soname is NOT already declared
    // as an external static dependency of this package (preventing a decoy
    // `DT_SONAME = libz.so.1` from suppressing a real `zlib` / `-lz` edge).
    let mut in_tree_sonames = BTreeSet::new();
    for elf in &report.elf_artifacts {
        if elf.is_shared_lib
            && let Some(ref sn) = elf.soname
            && !static_snapshot.matches_soname(sn, soname_link_stem(sn))
        {
            in_tree_sonames.insert(sn.clone());
        }
    }

    let mut recorded = 0usize;

    // 1. Observed `pkg-config` wrapper invocations.
    let mut observed_pc: BTreeMap<String, Option<VersionConstraint>> = BTreeMap::new();
    for call in &report.pkg_config_calls {
        for (module, constraint) in &call.modules {
            if observed_pc.len() >= MAX_OBSERVED_FINDINGS && !observed_pc.contains_key(module) {
                continue;
            }
            observed_pc
                .entry(module.clone())
                .and_modify(|existing| {
                    if existing.is_none() && constraint.is_some() {
                        *existing = constraint.clone();
                    }
                })
                .or_insert_with(|| constraint.clone());
        }
    }

    for (module, observed_req) in observed_pc {
        let cross_checked = allow_l4_promotion && static_snapshot.matches_pkg_config(&module);
        let confidence = if cross_checked {
            CROSS_CHECKED_OBSERVATION_CONFIDENCE
        } else {
            STANDALONE_OBSERVATION_CONFIDENCE
        };
        let detail = if cross_checked {
            format!(
                "observed pkg-config query for '{module}' during {mode_str} build (cross-checked with static analysis)"
            )
        } else {
            format!("observed pkg-config query for '{module}' during {mode_str} build")
        };

        let mut attached = false;
        for edge in &mut output.edges {
            if edge.from == *pkg_id
                && edge.to.is_none()
                && edge.requirement.kind == RequirementKind::PkgConfig
                && edge.requirement.name == module
            {
                attach_evidence(edge, EvidenceMethod::BuildObservation, confidence, &detail);
                edge.kinds.insert(DependencyKind::Build);
                attached = true;
            }
        }
        if !attached {
            output.edges.push(Edge {
                from: pkg_id.clone(),
                to: None,
                requirement: Requirement {
                    kind: RequirementKind::PkgConfig,
                    name: module,
                    version_req: observed_req,
                },
                kinds: BTreeSet::from([DependencyKind::Build, DependencyKind::Normal]),
                predicate: Predicate::TRUE,
                confidence,
                evidence: vec![Evidence {
                    method: EvidenceMethod::BuildObservation,
                    confidence,
                    location: None,
                    detail: Some(detail),
                }],
            });
        }
        recorded += 1;
    }

    // 2. Observed ELF `DT_NEEDED` entries.
    let mut observed_needed: BTreeMap<String, (BTreeSet<DependencyKind>, String)> = BTreeMap::new();
    for elf in &report.elf_artifacts {
        let kind = classify_elf_dependency_kind(&elf.path);
        let artifact_label = display_sandbox_artifact_path(&elf.path);
        for soname in &elf.needed {
            if in_tree_sonames.contains(soname) {
                continue;
            }
            if observed_needed.len() >= MAX_OBSERVED_FINDINGS
                && !observed_needed.contains_key(soname)
            {
                continue;
            }
            observed_needed
                .entry(soname.clone())
                .and_modify(|(kinds, _)| {
                    kinds.insert(kind);
                })
                .or_insert_with(|| (BTreeSet::from([kind]), artifact_label.clone()));
        }
    }

    for (soname, (kinds, first_artifact)) in observed_needed {
        let stem_opt = soname_link_stem(&soname);
        let cross_checked = allow_l4_promotion && static_snapshot.matches_soname(&soname, stem_opt);
        let confidence = if cross_checked {
            CROSS_CHECKED_OBSERVATION_CONFIDENCE
        } else {
            STANDALONE_OBSERVATION_CONFIDENCE
        };
        let detail = if cross_checked {
            format!(
                "ELF NEEDED '{soname}' in '{first_artifact}' during {mode_str} build (cross-checked with static analysis)"
            )
        } else {
            format!("ELF NEEDED '{soname}' in '{first_artifact}' during {mode_str} build")
        };

        if let Some(stem) = stem_opt
            && stem != soname
        {
            for edge in &mut output.edges {
                if edge.from == *pkg_id
                    && edge.to.is_none()
                    && edge.requirement.kind == RequirementKind::Soname
                    && edge.requirement.name == stem
                {
                    attach_evidence(edge, EvidenceMethod::BuildObservation, confidence, &detail);
                }
            }
        }

        let mut attached_exact = false;
        for edge in &mut output.edges {
            if edge.from == *pkg_id
                && edge.to.is_none()
                && edge.requirement.kind == RequirementKind::Soname
                && edge.requirement.name == soname
            {
                edge.kinds.extend(kinds.iter().copied());
                attach_evidence(edge, EvidenceMethod::BuildObservation, confidence, &detail);
                attached_exact = true;
            }
        }
        if !attached_exact {
            output.edges.push(Edge {
                from: pkg_id.clone(),
                to: None,
                requirement: Requirement {
                    kind: RequirementKind::Soname,
                    name: soname,
                    version_req: None,
                },
                kinds,
                predicate: Predicate::TRUE,
                confidence,
                evidence: vec![Evidence {
                    method: EvidenceMethod::BuildObservation,
                    confidence,
                    location: None,
                    detail: Some(detail),
                }],
            });
        }
        recorded += 1;
    }

    recorded
}

#[derive(Default)]
struct StaticPackageSnapshot {
    pkg_configs: BTreeSet<String>,
    sonames: BTreeSet<String>,
    generics_lower: BTreeSet<String>,
    header_stems_lower: BTreeSet<String>,
}

impl StaticPackageSnapshot {
    fn from_edges(pkg_id: &PackageId, edges: &[Edge]) -> Self {
        let mut snap = Self::default();
        for edge in edges {
            if edge.from != *pkg_id || edge.to.is_some() {
                continue;
            }
            let has_static_method = edge.evidence.iter().any(|ev| {
                matches!(
                    ev.method,
                    EvidenceMethod::SourceScan
                        | EvidenceMethod::BuildScript
                        | EvidenceMethod::Manifest
                        | EvidenceMethod::Lockfile
                )
            });
            if !has_static_method {
                continue;
            }
            let name = &edge.requirement.name;
            match edge.requirement.kind {
                RequirementKind::PkgConfig => {
                    snap.pkg_configs.insert(name.to_ascii_lowercase());
                }
                RequirementKind::Soname => {
                    snap.sonames.insert(name.clone());
                    if let Some(stem) = soname_link_stem(name) {
                        snap.sonames.insert(stem.to_string());
                    }
                }
                RequirementKind::Generic => {
                    snap.generics_lower.insert(name.to_ascii_lowercase());
                }
                RequirementKind::Header => {
                    if let Some(stem) = Path::new(name).file_stem().and_then(|s| s.to_str()) {
                        snap.header_stems_lower.insert(stem.to_ascii_lowercase());
                    }
                    if let Some(first_dir) = Path::new(name)
                        .components()
                        .next()
                        .and_then(|c| c.as_os_str().to_str())
                        && name.contains('/')
                    {
                        snap.header_stems_lower
                            .insert(first_dir.to_ascii_lowercase());
                    }
                }
                RequirementKind::Crate | RequirementKind::Tool => {}
            }
        }
        snap
    }

    fn matches_pkg_config(&self, module: &str) -> bool {
        let lower = module.to_ascii_lowercase();
        if self.pkg_configs.contains(&lower) || self.generics_lower.contains(&lower) {
            return true;
        }
        let stripped = lower.strip_prefix("lib").unwrap_or(&lower);
        self.sonames
            .iter()
            .any(|s| s.eq_ignore_ascii_case(stripped))
            || (lower == "zlib" && self.sonames.contains("z"))
    }

    fn matches_soname(&self, soname: &str, stem: Option<&str>) -> bool {
        if self.sonames.contains(soname) {
            return true;
        }
        let Some(stem) = stem else {
            return false;
        };
        if self.sonames.contains(stem) {
            return true;
        }
        let stem_lower = stem.to_ascii_lowercase();
        let lib_prefixed = format!("lib{stem_lower}");
        if self.pkg_configs.contains(&stem_lower)
            || self.pkg_configs.contains(&lib_prefixed)
            || self.generics_lower.contains(&stem_lower)
            || self.generics_lower.contains(&lib_prefixed)
            || self.header_stems_lower.contains(&stem_lower)
        {
            return true;
        }
        match stem_lower.as_str() {
            "z" => {
                self.pkg_configs.contains("zlib")
                    || self.generics_lower.contains("zlib")
                    || self.header_stems_lower.contains("zlib")
            }
            "ssl" | "crypto" => {
                self.pkg_configs.contains("openssl")
                    || self.generics_lower.contains("openssl")
                    || self.header_stems_lower.contains("openssl")
            }
            "m" => self.header_stems_lower.contains("math"),
            "pthread" => self.header_stems_lower.contains("pthread"),
            _ => false,
        }
    }
}

fn attach_evidence(edge: &mut Edge, method: EvidenceMethod, confidence: Confidence, detail: &str) {
    let already_present = edge
        .evidence
        .iter()
        .any(|ev| ev.method == method && ev.detail.as_deref() == Some(detail));
    if !already_present {
        if confidence > edge.confidence {
            edge.confidence = confidence;
        }
        edge.evidence.push(Evidence {
            method,
            confidence,
            location: None,
            detail: Some(detail.to_string()),
        });
    }
}

fn select_cpp_build_system(systems: &BTreeSet<BuildSystem>) -> Option<BuildSystem> {
    [
        BuildSystem::Cmake,
        BuildSystem::Meson,
        BuildSystem::Autotools,
        BuildSystem::Make,
    ]
    .into_iter()
    .find(|preferred| systems.contains(preferred))
}

fn classify_elf_dependency_kind(rel_path: &Path) -> DependencyKind {
    let s = rel_path.to_string_lossy();
    if s.contains("/build-script-build") || s.ends_with("build-script-build") {
        DependencyKind::Build
    } else {
        DependencyKind::Normal
    }
}

fn display_sandbox_artifact_path(rel_path: &Path) -> String {
    for prefix in ["cmake-build/", "meson-build/", "target/"] {
        if let Ok(rel) = rel_path.strip_prefix(prefix)
            && !rel.as_os_str().is_empty()
        {
            return rel.to_string_lossy().into_owned();
        }
    }
    rel_path.to_string_lossy().into_owned()
}

fn is_valid_soname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.contains('/')
        && !s.contains('\\')
        && s != "."
        && s != ".."
        && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn is_dynamic_loader_soname(s: &str) -> bool {
    s.starts_with("ld-linux")
        || s.starts_with("ld64.so")
        || s.starts_with("ld-musl")
        || s.starts_with("linux-vdso.so")
}

fn is_safe_cargo_cred_var_name(name: &str) -> bool {
    let Some(mid) = name
        .strip_prefix("CARGO_REGISTRIES_")
        .and_then(|rest| rest.strip_suffix("_CREDENTIAL_PROVIDER"))
    else {
        return false;
    };
    !mid.is_empty()
        && mid
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn strip_opt_value(arg: &str, flag: &str, argv: &[String], idx: &mut usize) -> Option<String> {
    if arg == flag {
        if *idx < argv.len() {
            let val = argv[*idx].trim().to_string();
            *idx += 1;
            return (!val.is_empty()).then_some(val);
        }
        return None;
    }
    let eq_prefix = format!("{flag}=");
    arg.strip_prefix(&eq_prefix)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn parse_debian_op(token: &str) -> Option<DebianOperator> {
    match token {
        ">=" => Some(DebianOperator::Ge),
        "<=" => Some(DebianOperator::Le),
        "=" | "==" => Some(DebianOperator::Eq),
        ">" | ">>" => Some(DebianOperator::Gt),
        "<" | "<<" => Some(DebianOperator::Lt),
        _ => None,
    }
}

fn build_debian_constraint(op: DebianOperator, raw_ver: &str) -> Option<VersionConstraint> {
    let trimmed = raw_ver.trim();
    if trimmed.is_empty() || DpkgVersion::parse(trimmed).is_err() {
        return None;
    }
    let candidate = VersionConstraint::Debian {
        op,
        target_version: trimmed.to_string(),
    };
    let encoded = candidate.requirement_text();
    (VersionConstraint::from_requirement_text(&encoded)
        .ok()
        .as_ref()
        == Some(&candidate))
    .then_some(candidate)
}

async fn read_capped_string(path: &Path, max_bytes: u64) -> String {
    let Ok(file) = tokio::fs::File::open(path).await else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file.take(max_bytes).read_to_end(&mut buf).await.is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

fn format_non_exit_status(
    mode_str: &str,
    status: ProcessStatus,
    timeout: Duration,
    stderr: &str,
) -> String {
    let base = match status {
        ProcessStatus::TimedOut => {
            format!("{mode_str} build timed out after {}s", timeout.as_secs())
        }
        ProcessStatus::Signaled => format!("{mode_str} build terminated by signal"),
        ProcessStatus::Exited(code) => format!("{mode_str} build exited with status {code}"),
    };
    let excerpt = bounded(stderr);
    if excerpt.is_empty() {
        base
    } else {
        format!("{base}: {excerpt}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, PackageVersion, SourceId, SourceKind};

    fn demo_pkg_id() -> PackageId {
        PackageId {
            name: "demo-c".into(),
            version: PackageVersion::Opaque("1.0.0".into()),
            source_id: SourceId {
                kind: SourceKind::Path {
                    path: PathBuf::from("/tmp/demo-c"),
                },
                precise: Some("abc".into()),
            },
            ecosystem: Ecosystem::SystemC,
        }
    }

    fn synthetic_elf64(e_type: u16, soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        const EHDR_SIZE: usize = 64;
        const PHDR_SIZE: usize = 56;
        let phnum: u16 = 2;

        let mut dynstr = vec![0u8];
        let mut push_str = |s: &str| -> u64 {
            let off = dynstr.len() as u64;
            dynstr.extend_from_slice(s.as_bytes());
            dynstr.push(0);
            off
        };

        let soname_off = soname.map(&mut push_str);
        let needed_offs: Vec<u64> = needed.iter().map(|s| push_str(s)).collect();

        let dyn_count = 3 + usize::from(soname_off.is_some()) + needed_offs.len();
        let dyn_bytes_len = dyn_count * 16;
        let real_dyn_offset = EHDR_SIZE + PHDR_SIZE * (phnum as usize);
        let real_strtab_offset = real_dyn_offset + dyn_bytes_len;
        let total_file_size = real_strtab_offset + dynstr.len();

        let mut dyn_sec = Vec::with_capacity(dyn_bytes_len);
        let mut push_dyn = |tag: u64, val: u64| {
            dyn_sec.extend_from_slice(&tag.to_le_bytes());
            dyn_sec.extend_from_slice(&val.to_le_bytes());
        };
        push_dyn(5, real_strtab_offset as u64); // DT_STRTAB
        push_dyn(10, dynstr.len() as u64); // DT_STRSZ
        if let Some(off) = soname_off {
            push_dyn(14, off); // DT_SONAME
        }
        for off in needed_offs {
            push_dyn(1, off); // DT_NEEDED
        }
        push_dyn(0, 0); // DT_NULL

        let mut buf = vec![0u8; EHDR_SIZE];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes());
        buf[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        let mut ph_load = [0u8; PHDR_SIZE];
        ph_load[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph_load[4..8].copy_from_slice(&4u32.to_le_bytes());
        ph_load[32..40].copy_from_slice(&(total_file_size as u64).to_le_bytes());
        ph_load[40..48].copy_from_slice(&(total_file_size as u64).to_le_bytes());
        ph_load[48..56].copy_from_slice(&4096u64.to_le_bytes());
        buf.extend_from_slice(&ph_load);

        let mut ph_dyn = [0u8; PHDR_SIZE];
        ph_dyn[0..4].copy_from_slice(&2u32.to_le_bytes());
        ph_dyn[4..8].copy_from_slice(&6u32.to_le_bytes());
        ph_dyn[8..16].copy_from_slice(&(real_dyn_offset as u64).to_le_bytes());
        ph_dyn[16..24].copy_from_slice(&(real_dyn_offset as u64).to_le_bytes());
        ph_dyn[24..32].copy_from_slice(&(real_dyn_offset as u64).to_le_bytes());
        ph_dyn[32..40].copy_from_slice(&(dyn_bytes_len as u64).to_le_bytes());
        ph_dyn[40..48].copy_from_slice(&(dyn_bytes_len as u64).to_le_bytes());
        ph_dyn[48..56].copy_from_slice(&8u64.to_le_bytes());
        buf.extend_from_slice(&ph_dyn);

        buf.extend_from_slice(&dyn_sec);
        buf.extend_from_slice(&dynstr);
        buf
    }

    #[test]
    fn parses_elf_needed_requires_dt_soname_for_shared_lib_and_filters_loader() {
        let bytes = synthetic_elf64(
            ET_DYN,
            Some("libdemo.so.1"),
            &[
                "libz.so.1",
                "libm.so.6",
                "ld-linux-x86-64.so.2",
                "../evil.so",
                "libc.so.6",
            ],
        );
        let parsed = parse_elf_artifact(&bytes, Path::new("libdemo.so.1")).unwrap();
        assert!(parsed.is_shared_lib);
        assert_eq!(parsed.soname.as_deref(), Some("libdemo.so.1"));
        assert_eq!(parsed.needed, vec!["libc.so.6", "libm.so.6", "libz.so.1"]);

        // An `ET_DYN` PIE binary named `libz.so.1` WITHOUT `DT_SONAME` MUST NOT
        // be classified as `is_shared_lib` (review finding #3).
        let pie_named_so = synthetic_elf64(ET_DYN, None, &["libc.so.6"]);
        let parsed_pie = parse_elf_artifact(&pie_named_so, Path::new("libz.so.1")).unwrap();
        assert!(!parsed_pie.is_shared_lib);
        assert!(parsed_pie.soname.is_none());

        for cut in [0, 4, 20, bytes.len() / 2] {
            let _ = parse_elf_artifact(&bytes[..cut], Path::new("trunc.so"));
        }
    }

    #[test]
    fn shim_pipe_ignores_unframed_records_and_preserves_invalid_arg_alignment() {
        let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let raw = format!(
            "ROBIGUS_TC\tcc\tgcc 15.0\n\
             {BUILD_START_MARKER}\n\
             ROBIGUS_PC\x1f--libs\x1fno_nonce\n\
             ROBIGUS_PC_wrongnonce\x1f--libs\x1fwrong_nonce\n\
             ROBIGUS_PC_{nonce}\x1f--libs\x1fzlib\x1f>=\x1f{INVALID_ARG_PLACEHOLDER}\x1fopenssl\n"
        );
        let (tc, calls) = parse_shim_pipe_records(raw.as_bytes(), nonce);
        assert_eq!(tc.get("cc").map(String::as_str), Some("gcc 15.0"));
        assert_eq!(calls.len(), 1);
        // Because `INVALID_ARG_PLACEHOLDER` preserved the `<op> <ver>` slot,
        // `openssl` was NOT consumed as `zlib`'s version target!
        assert_eq!(
            calls[0].modules,
            vec![("zlib".into(), None), ("openssl".into(), None)]
        );
    }

    #[test]
    fn decoy_soname_cannot_suppress_static_dep_and_partial_failure_caps_at_l3() {
        let pkg = demo_pkg_id();
        let mut output = AnalyzerOutput::default();
        // Static analysis declared `PkgConfig("zlib")` and `Soname("m")` at L2 (`50`),
        // plus WP-3.3 `ToolOutput` (`75`) on an uncorroborated `only_tool` edge.
        output.edges.push(Edge {
            from: pkg.clone(),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::PkgConfig,
                name: "zlib".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build, DependencyKind::Normal]),
            predicate: Predicate::TRUE,
            confidence: Confidence::new(50),
            evidence: vec![Evidence {
                method: EvidenceMethod::SourceScan,
                confidence: Confidence::new(50),
                location: None,
                detail: Some("pkg-config zlib".into()),
            }],
        });
        output.edges.push(Edge {
            from: pkg.clone(),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::Soname,
                name: "m".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Normal]),
            predicate: Predicate::TRUE,
            confidence: Confidence::new(50),
            evidence: vec![Evidence {
                method: EvidenceMethod::SourceScan,
                confidence: Confidence::new(50),
                location: None,
                detail: Some("-lm".into()),
            }],
        });
        output.edges.push(Edge {
            from: pkg.clone(),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::PkgConfig,
                name: "only_tool".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::TRUE,
            confidence: Confidence::new(75),
            evidence: vec![Evidence {
                method: EvidenceMethod::ToolOutput,
                confidence: Confidence::new(75),
                location: None,
                detail: Some("sandbox pkg-config".into()),
            }],
        });

        // Build emits a legitimate in-tree `libdemo.so.1`, a DECOY `libz.so.1`
        // claiming `DT_SONAME = libz.so.1` (attempting to suppress `libz.so.1`),
        // and an executable needing `libdemo.so.1`, `libz.so.1`, `libm.so.6`,
        // and `libc.so.6`.
        let report = BuildObservationReport {
            build_exit_code: Some(0),
            toolchain: BTreeMap::new(),
            pkg_config_calls: vec![ObservedPkgConfigCall {
                argv: vec![
                    "--libs".into(),
                    "only_tool".into(),
                    "uncorroborated_pc".into(),
                ],
                modules: vec![
                    ("only_tool".into(), None),
                    ("uncorroborated_pc".into(), None),
                ],
            }],
            elf_artifacts: vec![
                ObservedElf {
                    path: PathBuf::from("libdemo.so.1"),
                    soname: Some("libdemo.so.1".into()),
                    is_shared_lib: true,
                    needed: vec!["libm.so.6".into(), "libc.so.6".into()],
                },
                ObservedElf {
                    path: PathBuf::from("libz.so.1"),
                    soname: Some("libz.so.1".into()),
                    is_shared_lib: true,
                    needed: vec!["libc.so.6".into()],
                },
                ObservedElf {
                    path: PathBuf::from("demo-bin"),
                    soname: None,
                    is_shared_lib: false,
                    needed: vec![
                        "libdemo.so.1".into(),
                        "libz.so.1".into(),
                        "libc.so.6".into(),
                    ],
                },
            ],
        };

        // 1. Partial failure (`allow_l4_promotion = false`) caps ALL observations at L3 (`70`)!
        let mut partial_out = output.clone();
        apply_observation_report(&pkg, "make", &report, false, &mut partial_out);
        for edge in &partial_out.edges {
            for ev in &edge.evidence {
                if ev.method == EvidenceMethod::BuildObservation {
                    assert_eq!(ev.confidence.value(), 70);
                }
            }
            assert!(edge.confidence.value() <= 75);
        }

        // 2. Successful build (`allow_l4_promotion = true`):
        apply_observation_report(&pkg, "make", &report, true, &mut output);
        // Legitimate in-tree `libdemo.so.1` suppressed, whereas decoy `libz.so.1`
        // CANNOT suppress statically-declared `zlib` -> `libz.so.1` present at L4 (`85`)!
        assert!(
            !output
                .edges
                .iter()
                .any(|e| e.requirement.name == "libdemo.so.1")
        );
        let libz = output
            .edges
            .iter()
            .find(|e| {
                e.requirement.kind == RequirementKind::Soname && e.requirement.name == "libz.so.1"
            })
            .expect("decoy libz.so.1 must not suppress static zlib dependency");
        assert_eq!(libz.confidence.value(), 85);

        // `only_tool` had only `ToolOutput` (`75`), NOT static `SourceScan`/`Manifest` -> stays L3 (`75`, obs `70`).
        let only_tool = output
            .edges
            .iter()
            .find(|e| e.requirement.name == "only_tool")
            .unwrap();
        assert_eq!(only_tool.confidence.value(), 75);

        // `uncorroborated_pc` and `libc.so.6` coexist alongside static L2/L4 edges on the same package and stay at L3 (`70`).
        let unc = output
            .edges
            .iter()
            .find(|e| e.requirement.name == "uncorroborated_pc")
            .unwrap();
        assert_eq!(unc.confidence.value(), 70);
        let libc_edge = output
            .edges
            .iter()
            .find(|e| e.requirement.name == "libc.so.6")
            .unwrap();
        assert_eq!(libc_edge.confidence.value(), 70);
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_collector_rejects_symlinks_and_accepts_cargo_hardlinks_in_output_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let real_elf = synthetic_elf64(ET_EXEC, None, &["libc.so.6"]);
        std::fs::create_dir_all(tmp.path().join("target/debug/deps")).unwrap();
        let deps_elf = tmp.path().join("target/debug/deps/app-1234");
        let top_elf = tmp.path().join("target/debug/app");
        std::fs::write(&deps_elf, &real_elf).unwrap();
        // Cargo hardlinks `target/debug/deps/<bin>-<hash>` to `target/debug/<bin>`.
        std::fs::hard_link(&deps_elf, &top_elf).unwrap();

        // Symlink to `/bin/sh` and symlinked directory must both be ignored by `O_NOFOLLOW`.
        std::os::unix::fs::symlink("/bin/sh", tmp.path().join("sym.bin")).unwrap();
        std::os::unix::fs::symlink("/usr/bin", tmp.path().join("sym_dir")).unwrap();

        let collected = collect_elfs_nofollow(tmp.path()).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].path, PathBuf::from("target/debug/app"));
    }

    /// Regression: build code inherits `fd 8` and can read the nonce from the
    /// shim script, so it must not be able to inject or overwrite toolchain
    /// versions recorded in analysis metadata.
    #[test]
    fn shim_pipe_rejects_toolchain_records_written_after_build_start_or_with_unknown_tools() {
        let nonce = "00112233445566778899aabbccddeeff";
        let raw = format!(
            "ROBIGUS_TC\tcc\tgcc 15.0\n\
             ROBIGUS_TC\tevil-tool\tinjected 1.0\n\
             ROBIGUS_TC\tcc\tsecond harness line loses\n\
             {BUILD_START_MARKER}\n\
             ROBIGUS_TC\tcc\tforged 99\n\
             ROBIGUS_TC\trustc\tforged 99\n\
             {BUILD_START_MARKER}\n\
             ROBIGUS_TC\tmake\tforged 99\n\
             ROBIGUS_PC_{nonce}\x1f--exists\x1fzlib\n"
        );
        let (tc, calls) = parse_shim_pipe_records(raw.as_bytes(), nonce);
        assert_eq!(
            tc,
            BTreeMap::from([("cc".to_string(), "gcc 15.0".to_string())]),
            "only pre-build harness records for known tools may be trusted"
        );
        // Framed pkg-config records after the marker are still collected.
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].modules, vec![("zlib".into(), None)]);

        // Without any marker (e.g. the harness exited early) nothing after
        // the pre-build lines exists, so harness records are still accepted.
        let (tc_no_marker, _) = parse_shim_pipe_records(b"ROBIGUS_TC\tmake\tGNU Make 4.4\n", nonce);
        assert_eq!(
            tc_no_marker.get("make").map(String::as_str),
            Some("GNU Make 4.4")
        );
    }

    /// Regression: every build mode in the harness must emit the build-start
    /// marker after its last `rec_ver` and before running project code;
    /// otherwise forged toolchain lines would be trusted.
    #[test]
    fn harness_emits_build_start_marker_before_every_build_command() {
        assert!(OBSERVATION_HARNESS.contains(BUILD_START_MARKER));
        // Top-level `case "$mode"` labels in harness order; each arm runs up
        // to the next label. Labels are matched at their 4-space indent so
        // `make)` does not match inside `cmake)`.
        let arms = [
            ("\n    cmake)", "/usr/bin/cmake -S"),
            ("\n    meson)", "/usr/bin/meson setup"),
            ("\n    autotools)", "/bin/sh ./configure"),
            ("\n    make)", "/usr/bin/make -j2"),
            ("\n    cargo)", "/usr/bin/cargo build"),
            ("\n    *)", ""),
        ];
        let offsets: Vec<usize> = arms
            .iter()
            .map(|(label, _)| OBSERVATION_HARNESS.find(label).expect(label))
            .collect();
        assert!(offsets.is_sorted(), "arm labels out of harness order");
        for (i, (mode, first_build_cmd)) in arms[..arms.len() - 1].iter().enumerate() {
            let body = &OBSERVATION_HARNESS[offsets[i]..offsets[i + 1]];
            let marker = body
                .find("build_start")
                .unwrap_or_else(|| panic!("{mode} arm lacks build_start"));
            let cmd = body
                .find(first_build_cmd)
                .unwrap_or_else(|| panic!("{mode} arm lacks {first_build_cmd}"));
            assert!(marker < cmd, "{mode}: build_start must precede build");
            if let Some(last_rec) = body.rfind("rec_") {
                assert!(last_rec < marker, "{mode}: rec_ver after build_start");
            }
        }
    }

    fn ok_source(byte: u8) -> impl Fn(&mut [u8]) -> Result<(), String> {
        move |dest: &mut [u8]| {
            dest.fill(byte);
            Ok(())
        }
    }

    fn failing_source(reason: &'static str) -> impl Fn(&mut [u8]) -> Result<(), String> {
        move |_: &mut [u8]| Err(reason.to_string())
    }

    /// Regression: the fallback order must try each source in turn and the
    /// error must name every failed source with its reason (not a fixed
    /// string that hides the errno).
    #[test]
    fn entropy_sources_are_tried_in_order_and_failures_keep_every_reason() {
        let fail_a = failing_source("EPERM");
        let fail_b = failing_source("not a character device");
        let ok_c = ok_source(0xc3);
        let tried = std::cell::RefCell::new(Vec::new());
        let spy_ok = |dest: &mut [u8]| {
            tried.borrow_mut().push("spy");
            dest.fill(0xee);
            Ok(())
        };

        let mut buf = [0u8; 4];
        fill_first_available(&[("a", &fail_a), ("c", &ok_c), ("spy", &spy_ok)], &mut buf).unwrap();
        assert_eq!(buf, [0xc3; 4]);
        assert!(tried.borrow().is_empty(), "later sources must not run");

        let err = fill_first_available(
            &[("getrandom(2)", &fail_a), ("/dev/urandom", &fail_b)],
            &mut buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "getrandom(2): EPERM; /dev/urandom: not a character device"
        );
        assert!(fill_first_available(&[], &mut buf).is_err());
    }

    /// Regression: the DRBG key is seeded from a separate draw, the fallback
    /// is used only after OS sources fail, its exhaustion is reported
    /// accurately, and without a key generation fails closed.
    #[test]
    fn nonce_fallback_drbg_is_seeded_separately_and_fails_closed() {
        let draws = std::cell::Cell::new(0u8);
        let counting_ok = |dest: &mut [u8]| {
            draws.set(draws.get() + 1);
            dest.fill(draws.get());
            Ok(())
        };
        let fail = failing_source("EPERM");
        let counter = AtomicU64::new(0);
        let mut key = None;

        // 1. OS entropy works: nonce comes from the first draw, key from a second.
        let n0 = generate_shim_nonce_with(&[("os", &counting_ok)], &mut key, &counter).unwrap();
        assert_eq!(n0, "01".repeat(16));
        assert_eq!(key, Some([0x02; 32]));
        assert_eq!(draws.get(), 2);
        // An existing key is not redrawn.
        generate_shim_nonce_with(&[("os", &counting_ok)], &mut key, &counter).unwrap();
        assert_eq!(draws.get(), 3);
        assert_eq!(key, Some([0x02; 32]));

        // 2. OS entropy fails later: distinct DRBG nonces, never the key bytes.
        let d1 = generate_shim_nonce_with(&[("os", &fail)], &mut key, &counter).unwrap();
        let d2 = generate_shim_nonce_with(&[("os", &fail)], &mut key, &counter).unwrap();
        assert_eq!(d1.len(), 32);
        assert!(d1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(d1, d2);
        assert_ne!(d1, "02".repeat(16));
        assert_eq!(counter.load(Ordering::Relaxed), 2);

        // 3. Exhausted counter: reported as such, with the OS reasons.
        let spent = AtomicU64::new(MAX_DRBG_BLOCKS);
        let err = generate_shim_nonce_with(&[("os", &fail)], &mut key, &spent).unwrap_err();
        assert!(err.contains("fallback DRBG key exhausted"), "{err}");
        assert!(err.contains("os: EPERM"), "{err}");

        // 4. No key ever seeded: fail closed, never a clock/PID fallback.
        let mut no_key = None;
        let err = generate_shim_nonce_with(&[("os", &fail)], &mut no_key, &counter).unwrap_err();
        assert!(err.contains("no fallback DRBG key was seeded"), "{err}");
        assert!(err.contains("os: EPERM"), "{err}");
        assert!(no_key.is_none());
    }

    /// Regression: impostor RNG nodes in a broken chroot must be rejected,
    /// including a real character device with the wrong number (`/dev/zero`,
    /// which would yield an all-zero nonce).
    #[cfg(target_os = "linux")]
    #[test]
    fn char_rng_device_requires_exact_device_number_and_rejects_impostors() {
        let tmp = tempfile::tempdir().unwrap();
        let mut buf = [0u8; 16];

        let regular = tmp.path().join("urandom");
        std::fs::write(&regular, [0x42_u8; 64]).unwrap();
        let err = fill_via_char_rng_device(&regular, URANDOM_DEVICE, &mut buf).unwrap_err();
        assert!(err.contains("not a character device"), "{err}");

        let link = tmp.path().join("urandom-link");
        std::os::unix::fs::symlink("/dev/urandom", &link).unwrap();
        let err = fill_via_char_rng_device(&link, URANDOM_DEVICE, &mut buf).unwrap_err();
        assert!(err.contains("open failed"), "{err}");

        let missing = tmp.path().join("absent");
        assert!(fill_via_char_rng_device(&missing, URANDOM_DEVICE, &mut buf).is_err());

        if Path::new("/dev/zero").exists() {
            let err = fill_via_char_rng_device(Path::new("/dev/zero"), URANDOM_DEVICE, &mut buf)
                .unwrap_err();
            assert!(err.contains("unexpected device 1:5"), "{err}");
            assert_eq!(buf, [0u8; 16], "impostor device must not fill the buffer");
        }
        if Path::new("/dev/urandom").exists() {
            fill_via_char_rng_device(Path::new("/dev/urandom"), URANDOM_DEVICE, &mut buf)
                .expect("/dev/urandom is 1:9");
            assert_ne!(buf, [0u8; 16]);
        }
    }

    /// Regression: a nonce failure must surface as a `Skipped` plan row and a
    /// diagnostic carrying the underlying reasons, without failing the node.
    #[test]
    fn nonce_failure_records_skipped_plan_row_with_reason() {
        let pkg = demo_pkg_id();
        let mut output = AnalyzerOutput::default();
        let reason = "no cryptographic entropy source available (getrandom(2): EPERM; /dev/urandom: open failed: ENOENT); no fallback DRBG key was seeded";
        finalize_single_pkg_observation(
            &pkg,
            AnalyzerId::Cpp,
            Some(BuildSystem::Make),
            Path::new("sub"),
            "make",
            nonce_unavailable_outcome("make", reason),
            &mut output,
        );
        assert_eq!(output.plan.len(), 1);
        let row = &output.plan[0];
        assert_eq!(row.status, PlanStatus::Skipped);
        assert_eq!(row.strategy, AnalysisStrategy::BuildObservation);
        let detail = row.detail.as_deref().unwrap();
        assert!(detail.starts_with("make build observation skipped (cannot generate shim nonce:"));
        assert!(detail.contains("getrandom(2): EPERM"), "{detail}");
        assert!(
            detail.contains("/dev/urandom: open failed: ENOENT"),
            "{detail}"
        );
        assert_eq!(output.diagnostics.len(), 1);
        assert_eq!(output.diagnostics[0].message, *detail);
        assert!(output.edges.is_empty());
    }

    #[test]
    fn shim_nonce_uses_getrandom_and_produces_distinct_hex_nonces() {
        // 1. Primary Linux `getrandom(2)` syscall fills distinct 128-bit buffers
        //    directly without opening `/dev` descriptors.
        #[cfg(target_os = "linux")]
        {
            let mut b1 = [0u8; 16];
            let mut b2 = [0u8; 16];
            fill_via_getrandom(&mut b1).expect("getrandom(2) must succeed on Linux");
            fill_via_getrandom(&mut b2).expect("getrandom(2) must succeed on Linux");
            assert_ne!(b1, [0u8; 16]);
            assert_ne!(b1, b2);
        }

        // 2. End-to-end generation yields distinct 128-bit (32-hex-char) nonces
        //    and seeds the fallback DRBG key as a side effect.
        let n1 = generate_shim_nonce_hex().expect("OS CSPRNG nonce");
        let n2 = generate_shim_nonce_hex().expect("OS CSPRNG nonce");
        assert_eq!(n1.len(), 32);
        assert_eq!(n2.len(), 32);
        assert!(n1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(n1, n2);
        assert!(
            DRBG_KEY
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
        );
    }
}
