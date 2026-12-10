//! Sandboxed build observation: executes `configure`, `cmake`, `meson setup`,
//! `make`, and `cargo build` inside the sandbox, captures `pkg-config` calls
//! through a `PATH`-shimmed wrapper, and extracts ELF `DT_NEEDED` entries with
//! [`goblin`] (spec §5.3, §7.6, §10, §11; WP-3.4).
//!
//! # Security and Trust Model
//!
//! Project build scripts (`./configure`, `CMakeLists.txt`, `meson.build`,
//! `Makefile`, `build.rs`) are untrusted code:
//!
//! 1. Execution always runs inside the mandatory [`crate::Sandbox`] under wall-clock
//!    timeouts and cgroup v2 / `rlimit` bounds, with [`SourceMount::Scratch`] so
//!    zero bytes are ever written to the host source tree and zero writable host
//!    directories are mounted into the sandbox.
//! 2. The outer observation harness duplicates its standard output onto a
//!    private descriptor (`fd 9`), closes `fd 9` in the child subshell before
//!    invoking the untrusted build tool (redirecting all build stdout/stderr to
//!    `stderr.log`), and after the build finishes streams a bounded in-memory
//!    `tar` bundle containing the `pkg-config` shim log and newly produced ELF
//!    binaries over `fd 9` (`stdout.log`).
//! 3. On the host, [`goblin::elf::Elf::parse`] inspects ELF bytes inside
//!    `tokio::task::spawn_blocking` under strict entry-count and byte-size caps
//!    without extracting files to disk.
//! 4. Because untrusted build code controls its own runtime invocations,
//!    [`EvidenceMethod::BuildObservation`] is capped at tier **L3 (`70`)**
//!    unless an independent host-side static method (`SourceScan`,
//!    `BuildScript`, or `Manifest`) already declared a matching requirement on
//!    the same package, in which case cross-validation elevates confidence to
//!    tier **L4 (`85`)** (spec §5.3).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use goblin::elf::Elf;
use goblin::elf::header::{ET_DYN, ET_EXEC};
use serde::Serialize;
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
use crate::sandbox::{CommandSpec, ProcessStatus, Sandbox, SourceMount};

/// Tier L4 confidence when build observation agrees with static analysis
/// (spec §5.3: two independent methods agree).
pub const CROSS_CHECKED_OBSERVATION_CONFIDENCE: Confidence = Confidence::new(85);

/// Tier L3 confidence when a dependency is observed only during a build step
/// without static corroboration (spec §5.3: `<= 79`).
pub const STANDALONE_OBSERVATION_CONFIDENCE: Confidence = Confidence::new(70);

/// Maximum size of a single ELF binary read from the observation bundle (32 MiB).
const MAX_SINGLE_ELF_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum number of ELF binaries parsed from one build observation bundle.
const MAX_ELF_ARTIFACTS: usize = 64;

/// Maximum number of tar entries inspected in one observation bundle.
const MAX_TAR_ENTRIES: usize = 256;

/// Maximum size of text metadata files (`pkg-config.log`, `toolchain.tsv`,
/// `elf_manifest.tsv`) inside an observation bundle (1 MiB).
const MAX_META_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum number of distinct observed requirements emitted per package.
const MAX_OBSERVED_FINDINGS: usize = 512;

/// Maximum stderr excerpt read on build failure or timeout.
const STDERR_EXCERPT_LIMIT: u64 = 4_096;

/// ASCII Unit Separator (`0x1f`) used by the `pkg-config` shim to delimit
/// arguments without colliding with spaces or tabs inside version expressions.
const ARG_SEP: char = '\x1f';

/// Fixed POSIX `/bin/sh` harness executed inside the sandbox (`SourceMount::Scratch`).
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

obs="/tmp/.robigus-obs-$$"
mkdir -p "$obs/bin" "$obs/bundle/logs" "$obs/bundle/elf" || exit 125

cat > "$obs/bin/pkg-config" <<ROBIGUS_SHIM_EOF
#!/bin/sh
sep=\$(printf '\037')
rec="ROBIGUS_PC"
for arg in "\$@"; do
  case "\$arg" in
    *'
'*|*"\$sep"*) ;;
    *) rec="\${rec}\${sep}\${arg}" ;;
  esac
done
printf '%s\n' "\$rec" >> "$obs/bundle/logs/pkg-config.log" 2>/dev/null || true
if [ -x /usr/bin/pkg-config ]; then
  exec /usr/bin/pkg-config "\$@"
fi
exit 127
ROBIGUS_SHIM_EOF
chmod 0755 "$obs/bin/pkg-config" || exit 125

# On Debian/Ubuntu, `/usr/bin/{cc,c++,awk}` symlink through `/etc/alternatives`
# (which is intentionally unmounted inside the sandbox); populate `$obs/bin`
# fallbacks pointing directly at the `/usr/bin` implementations.
if [ ! -x /usr/bin/cc ]; then
  if [ -x /usr/bin/gcc ]; then ln -s /usr/bin/gcc "$obs/bin/cc";
  elif [ -x /usr/bin/clang ]; then ln -s /usr/bin/clang "$obs/bin/cc"; fi
fi
if [ ! -x /usr/bin/c++ ]; then
  if [ -x /usr/bin/g++ ]; then ln -s /usr/bin/g++ "$obs/bin/c++";
  elif [ -x /usr/bin/clang++ ]; then ln -s /usr/bin/clang++ "$obs/bin/c++"; fi
fi
if [ ! -x /usr/bin/awk ]; then
  if [ -x /usr/bin/mawk ]; then ln -s /usr/bin/mawk "$obs/bin/awk";
  elif [ -x /usr/bin/gawk ]; then ln -s /usr/bin/gawk "$obs/bin/awk"; fi
fi

: > "$obs/bundle/logs/pkg-config.log"
: > "$obs/bundle/logs/toolchain.tsv"
: > "$obs/bundle/logs/elf_manifest.tsv"

find /source -type f 2>/dev/null | sort > "$obs/pre_files.txt" || : > "$obs/pre_files.txt"

rec_ver() {
  tname="$1"; tbin="$2"; shift 2
  if [ -x "$tbin" ]; then
    tver=$("$tbin" "$@" 2>/dev/null | head -n 1) || true
    if [ -n "$tver" ]; then
      printf '%s\t%s\n' "$tname" "$tver" >> "$obs/bundle/logs/toolchain.tsv"
    fi
  fi
}

rec_cc_ver() {
  if [ -x /usr/bin/cc ]; then rec_ver cc /usr/bin/cc --version
  elif [ -x "$obs/bin/cc" ]; then rec_ver cc "$obs/bin/cc" --version
  fi
}

rec_ver pkg-config /usr/bin/pkg-config --version

exec 9>&1
set +e
(
  exec 9>&-
  PATH="$obs/bin:$PATH"
  PKG_CONFIG="$obs/bin/pkg-config"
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
      [ -x /usr/bin/cmake ] || { echo "robigus-observe: /usr/bin/cmake is not installed"; exit 126; }
      rec_ver cmake /usr/bin/cmake --version
      rec_cc_ver
      /usr/bin/cmake -S . -B /output/cmake-build -DCMAKE_BUILD_TYPE=Release &&
        /usr/bin/cmake --build /output/cmake-build --parallel 2
      ;;
    meson)
      [ -x /usr/bin/meson ] || { echo "robigus-observe: /usr/bin/meson is not installed"; exit 126; }
      rec_ver meson /usr/bin/meson --version
      rec_cc_ver
      /usr/bin/meson setup /output/meson-build . &&
        /usr/bin/meson compile -C /output/meson-build
      ;;
    autotools)
      rec_cc_ver
      rec_ver make /usr/bin/make --version
      if [ ! -f ./configure ]; then
        if [ -x /usr/bin/autoreconf ]; then
          /usr/bin/autoreconf -fi || exit $?
        else
          echo "robigus-observe: ./configure is absent and /usr/bin/autoreconf is not installed"
          exit 126
        fi
      fi
      /bin/sh ./configure --prefix=/usr &&
        { [ ! -x /usr/bin/make ] || /usr/bin/make -j2; }
      ;;
    make)
      [ -x /usr/bin/make ] || { echo "robigus-observe: /usr/bin/make is not installed"; exit 126; }
      rec_ver make /usr/bin/make --version
      rec_cc_ver
      /usr/bin/make -j2
      ;;
    cargo)
      [ -x /usr/bin/cargo ] || { echo "robigus-observe: /usr/bin/cargo is not installed"; exit 126; }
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
      /usr/bin/cargo build "$@"
      ;;
    *)
      echo "robigus-observe: unsupported build mode: $mode"
      exit 125
      ;;
  esac
) >&2
build_rc=$?
set -e

printf '%s\n' "$build_rc" > "$obs/bundle/logs/exit_code.txt"

idx=0
total_bytes=0
max_total=67108864
find /output /source -type f ! -type l -size +16c -size -33554432c 2>/dev/null | sort > "$obs/cand_files.txt" || : > "$obs/cand_files.txt"

while IFS= read -r f; do
  [ -n "$f" ] || continue
  case "$f" in
    *'	'*|*'
'*)
      continue
      ;;
    /source/*)
      if grep -Fxq "$f" "$obs/pre_files.txt" 2>/dev/null; then
        continue
      fi
      ;;
    /output/target/*/deps/*|/output/target/*/incremental/*|*.o|*.d|*.rlib|*.rmeta|*.a)
      continue
      ;;
  esac
  magic=$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n') || continue
  if [ "$magic" != "7f454c46" ]; then
    continue
  fi
  sz=$(wc -c < "$f" 2>/dev/null | tr -d ' \n') || continue
  case "$sz" in ''|*[!0-9]*) continue ;; esac
  if [ $((total_bytes + sz)) -gt "$max_total" ]; then
    break
  fi
  total_bytes=$((total_bytes + sz))
  idx=$((idx + 1))
  cp -f "$f" "$obs/bundle/elf/$idx.elf" 2>/dev/null || continue
  printf '%s\t%s\n' "$idx" "$f" >> "$obs/bundle/logs/elf_manifest.tsv"
  if [ "$idx" -ge 64 ]; then
    break
  fi
done < "$obs/cand_files.txt"

tar -cf - -C "$obs/bundle" logs elf >&9
exec 9>&-
exit "$build_rc"
"#;

/// Dynamic-linking metadata extracted from a single built ELF artifact via
/// [`goblin`] (WP-3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedElf {
    /// Path of the artifact inside the sandbox (`/output/...` or `/source/...`).
    pub path: PathBuf,
    /// `DT_SONAME` declared by the artifact itself, when present.
    pub soname: Option<String>,
    /// `true` when the artifact is an `ET_DYN` shared object carrying a
    /// `DT_SONAME` or a `.so` / `.so.*` filename.
    pub is_shared_lib: bool,
    /// Validated, sorted, deduplicated `DT_NEEDED` shared-library entries
    /// (excluding dynamic loader entries such as `ld-linux-*.so.*`).
    pub needed: Vec<String>,
}

/// One `pkg-config` invocation captured by the `PATH`-shimmed wrapper during a
/// sandboxed build step (WP-3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedPkgConfigCall {
    /// Raw command-line arguments passed to `pkg-config`.
    pub argv: Vec<String>,
    /// Validated `(module_name, optional_version_constraint)` pairs extracted
    /// from `argv`.
    pub modules: Vec<(String, Option<VersionConstraint>)>,
}

/// Parsed results collected from a single sandboxed build-observation run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BuildObservationReport {
    /// Exit code of the inner build step (`Some(126)` when the build tool is
    /// absent in the sandbox runtime).
    pub build_exit_code: Option<i32>,
    /// Tool versions (`cc`, `make`, `cmake`, `meson`, `pkg-config`, `cargo`,
    /// `rustc`) observed inside the sandbox.
    pub toolchain: BTreeMap<String, String>,
    /// Captured `pkg-config` wrapper invocations.
    pub pkg_config_calls: Vec<ObservedPkgConfigCall>,
    /// Parsed `ET_EXEC` / `ET_DYN` ELF artifacts produced during the build.
    pub elf_artifacts: Vec<ObservedElf>,
}

/// Parses an ELF binary from `bytes` with [`goblin`] and extracts its
/// `DT_SONAME` and `DT_NEEDED` entries (WP-3.4).
///
/// Relocatable object files (`ET_REL`, `.o`) succeed with an empty `needed`
/// list. Malformed or non-ELF inputs return [`AnalyzerError::ToolOutput`]
/// without panicking.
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

    let fname = relative_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let looks_like_so = fname.ends_with(".so") || fname.contains(".so.");
    let is_shared_lib = elf.header.e_type == ET_DYN && (soname.is_some() || looks_like_so);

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
    // Match `<stem>.so.<digits[.digits...]>`, using the rightmost `.so.` whose
    // suffix is purely numeric/dot version components.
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
/// Handles `--exists`, `--cflags*`, `--libs*`, `--modversion`,
/// `--atleast-version[=]`, `--exact-version[=]`, `--max-version[=]`, `--`
/// option terminators, comma-separated module lists, and inline operators such
/// as `"zlib >= 1.2.8"`. Meta-queries (`--version`,
/// `--atleast-pkgconfig-version`, `--list-all`, `--list-package-names`,
/// `--dump-personality`) return an empty list.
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
        if !options_done {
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
                global_constraint = Some((DebianOperator::Ge, val));
                continue;
            }
            if let Some(val) = strip_opt_value(arg, "--exact-version", argv, &mut idx) {
                global_constraint = Some((DebianOperator::Eq, val));
                continue;
            }
            if let Some(val) = strip_opt_value(arg, "--max-version", argv, &mut idx) {
                global_constraint = Some((DebianOperator::Le, val));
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

    // Tokenize positional arguments on commas and whitespace while preserving
    // `<module> <op> <ver>` triples.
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
        if !is_valid_pkg_config_module(raw_mod) {
            continue;
        }
        let inline_constraint = if t + 1 < tokens.len()
            && let Some(op) = parse_debian_op(tokens[t])
        {
            let ver = tokens[t + 1];
            t += 2;
            build_debian_constraint(op, ver)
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

/// Runs sandboxed build observation across C/C++ packages discovered by
/// [`crate::CppAnalyzer`] when `ctx.limits.observe_build` is enabled (WP-3.4).
pub(crate) async fn observe_cpp_packages(
    pkg_dirs_and_systems: &BTreeMap<PackageId, (PathBuf, BTreeSet<BuildSystem>)>,
    canonical_tree_root: &Path,
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) -> Result<(), AnalyzerError> {
    if !ctx.limits.observe_build || pkg_dirs_and_systems.is_empty() {
        return Ok(());
    }

    let Some(sandbox) = ctx.sandbox else {
        for (pkg_id, (_, systems)) in pkg_dirs_and_systems {
            let primary_bs = select_cpp_build_system(systems);
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                AnalyzerId::Cpp,
                AnalysisStrategy::BuildObservation,
                primary_bs,
                PlanStatus::Skipped,
            );
            row.detail = Some("no sandbox available: build observation skipped".to_string());
            output.plan.push(row);
        }
        return Ok(());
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
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                AnalyzerId::Cpp,
                AnalysisStrategy::BuildObservation,
                None,
                PlanStatus::Skipped,
            );
            row.detail = Some("no executable C/C++ build system detected for package".to_string());
            output.plan.push(row);
            continue;
        };

        let mode_str = match bs {
            BuildSystem::Cmake => "cmake",
            BuildSystem::Meson => "meson",
            BuildSystem::Autotools => "autotools",
            BuildSystem::Make => "make",
            BuildSystem::BuildScript => continue,
        };

        run_single_observation(
            sandbox,
            ctx,
            pkg_id,
            AnalyzerId::Cpp,
            Some(bs),
            pkg_rel_dir,
            mode_str,
            &pc_path,
            &pc_libdir,
            "",
            &[],
            PathBuf::from("cpp/observation"),
            output,
        )
        .await?;
    }

    Ok(())
}

/// Runs sandboxed `cargo build` observation for a Cargo workspace or package
/// when `ctx.limits.observe_build` is enabled (WP-3.4).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn observe_cargo_build(
    pkg_id: &PackageId,
    cargo_subdir: &Path,
    canonical_tree_root: &Path,
    cargo_args: &[String],
    cred_env_vars: &[String],
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) -> Result<(), AnalyzerError> {
    if !ctx.limits.observe_build {
        return Ok(());
    }

    let Some(sandbox) = ctx.sandbox else {
        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            AnalyzerId::Cargo,
            AnalysisStrategy::BuildObservation,
            Some(BuildSystem::BuildScript),
            PlanStatus::Skipped,
        );
        row.detail = Some("no sandbox available: cargo build observation skipped".to_string());
        output.plan.push(row);
        return Ok(());
    };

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

    run_single_observation(
        sandbox,
        ctx,
        pkg_id,
        AnalyzerId::Cargo,
        Some(BuildSystem::BuildScript),
        cargo_subdir,
        "cargo",
        &pc_path,
        &pc_libdir,
        &joined_cred_vars,
        cargo_args,
        PathBuf::from("cargo/observation"),
        output,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_single_observation(
    sandbox: &dyn Sandbox,
    ctx: &AnalysisContext<'_>,
    pkg_id: &PackageId,
    analyzer_id: AnalyzerId,
    build_system: Option<BuildSystem>,
    source_subdir: &Path,
    mode_str: &str,
    pc_path: &str,
    pc_libdir: &str,
    cargo_cred_vars: &str,
    extra_build_args: &[String],
    log_dir: PathBuf,
    output: &mut AnalyzerOutput,
) -> Result<(), AnalyzerError> {
    let attributed_pkg = match ctx.store.contains_package(pkg_id).await {
        Ok(true) => Some(pkg_id.clone()),
        Ok(false) => None,
        Err(error) => return Err(crate::sandbox::SandboxError::Store(error).into()),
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

    let spec = CommandSpec {
        program: PathBuf::from("/bin/sh"),
        args,
        source: ctx.source.tree.clone(),
        source_mount: SourceMount::Scratch,
        source_subdir: source_subdir.to_path_buf(),
        env,
        timeout: ctx.limits.tool_timeout,
        network: ctx.network.clone(),
        workspace: ctx.workspace.to_path_buf(),
        log_dir,
        store: ctx.store.clone(),
        package_id: attributed_pkg,
        tool_version: None,
    };

    let run_out = match sandbox.run(&spec).await {
        Ok(out) => out,
        Err(sandbox_err) => {
            let reason = format!(
                "{mode_str} build observation skipped ({})",
                bounded(&sandbox_err.to_string())
            );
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
            return Ok(());
        }
    };

    if matches!(
        run_out.status,
        ProcessStatus::TimedOut | ProcessStatus::Signaled
    ) {
        let stderr = read_capped_string(&run_out.stderr_path, STDERR_EXCERPT_LIMIT).await;
        let reason =
            format_non_exit_status(mode_str, run_out.status, ctx.limits.tool_timeout, &stderr);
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
        return Ok(());
    }

    let bundle_bytes =
        match read_capped_bytes(&run_out.stdout_path, ctx.limits.max_tool_output).await {
            Ok(bytes) => bytes,
            Err(reason) => {
                let msg = format!("{mode_str} build observation output discarded: {reason}");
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
                row.detail = Some(msg);
                output.plan.push(row);
                return Ok(());
            }
        };

    let report = tokio::task::spawn_blocking(move || unpack_observation_bundle(&bundle_bytes))
        .await
        .map_err(|err| AnalyzerError::Task(err.to_string()))??;

    for (tool, ver) in &report.toolchain {
        output
            .toolchain
            .entry(tool.clone())
            .or_insert_with(|| ver.clone());
    }

    let exit_code = match run_out.status {
        ProcessStatus::Exited(code) => code,
        _ => report.build_exit_code.unwrap_or(1),
    };

    // Exit 126 indicates the required build tool (`/usr/bin/cmake`,
    // `/usr/bin/meson`, `/usr/bin/make`, etc.) is absent in the sandbox.
    if exit_code == 126 && report.elf_artifacts.is_empty() && report.pkg_config_calls.is_empty() {
        let stderr = read_capped_string(&run_out.stderr_path, STDERR_EXCERPT_LIMIT).await;
        let detail = if stderr.is_empty() {
            format!("{mode_str} build tool is not installed in the sandbox runtime")
        } else {
            bounded(&stderr)
        };
        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            analyzer_id,
            AnalysisStrategy::BuildObservation,
            build_system,
            PlanStatus::Skipped,
        );
        row.attempts = 1;
        row.detail = Some(detail);
        output.plan.push(row);
        return Ok(());
    }

    let applied = apply_observation_report(pkg_id, mode_str, &report, output);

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
        let stderr = read_capped_string(&run_out.stderr_path, STDERR_EXCERPT_LIMIT).await;
        let excerpt = bounded(&stderr);
        let msg = if excerpt.is_empty() {
            format!("{mode_str} build exited with status {exit_code}")
        } else {
            format!("{mode_str} build exited with status {exit_code}: {excerpt}")
        };
        output.diagnostics.push(AnalyzerDiagnostic {
            path: source_subdir.to_path_buf(),
            message: msg.clone(),
        });
        let status = if applied > 0 {
            PlanStatus::Complete
        } else {
            PlanStatus::Skipped
        };
        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            analyzer_id,
            AnalysisStrategy::BuildObservation,
            build_system,
            status,
        );
        row.attempts = 1;
        row.detail = Some(format!(
            "{msg} ({applied} partial observation finding(s) recorded)"
        ));
        output.plan.push(row);
    }

    Ok(())
}

/// Unpacks an in-memory `tar` archive streamed from [`OBSERVATION_HARNESS`] and
/// parses every collected ELF binary with [`goblin`].
pub(crate) fn unpack_observation_bundle(
    tar_bytes: &[u8],
) -> Result<BuildObservationReport, AnalyzerError> {
    if tar_bytes.is_empty() {
        return Ok(BuildObservationReport::default());
    }

    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive.entries().map_err(|err| {
        AnalyzerError::ToolOutput(format!("invalid build observation tar stream: {err}"))
    })?;

    let mut exit_code: Option<i32> = None;
    let mut toolchain = BTreeMap::new();
    let mut pkg_config_calls = Vec::new();
    let mut manifest_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut raw_elf_blobs: Vec<(String, Vec<u8>)> = Vec::new();

    for (entry_idx, entry_res) in entries.enumerate() {
        if entry_idx >= MAX_TAR_ENTRIES {
            break;
        }
        let entry = entry_res.map_err(|err| {
            AnalyzerError::ToolOutput(format!("corrupt build observation tar entry: {err}"))
        })?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let path = entry
            .path()
            .map_err(|err| AnalyzerError::ToolOutput(format!("invalid tar entry path: {err}")))?
            .into_owned();
        let path_str = path.to_string_lossy().into_owned();

        if path_str == "logs/exit_code.txt" {
            let text = read_entry_string(entry, 256)?;
            exit_code = text.trim().parse::<i32>().ok();
        } else if path_str == "logs/toolchain.tsv" {
            let text = read_entry_string(entry, MAX_META_FILE_BYTES)?;
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('\t') {
                    let key = k.trim();
                    let val = bounded(v.trim());
                    if !key.is_empty() && !val.is_empty() {
                        toolchain.insert(key.to_string(), val);
                    }
                }
            }
        } else if path_str == "logs/pkg-config.log" {
            let text = read_entry_string(entry, MAX_META_FILE_BYTES)?;
            for line in text.lines() {
                let Some(rest) = line.strip_prefix("ROBIGUS_PC") else {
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
        } else if path_str == "logs/elf_manifest.tsv" {
            let text = read_entry_string(entry, MAX_META_FILE_BYTES)?;
            for line in text.lines() {
                if let Some((idx_str, real_path)) = line.split_once('\t') {
                    let key = idx_str.trim().to_string();
                    let p = real_path.trim();
                    if !key.is_empty() && !p.is_empty() && !p.chars().any(char::is_control) {
                        manifest_paths.insert(key, PathBuf::from(p));
                    }
                }
            }
        } else if let Some(stem) = path_str
            .strip_prefix("elf/")
            .and_then(|s| s.strip_suffix(".elf"))
        {
            if raw_elf_blobs.len() >= MAX_ELF_ARTIFACTS {
                continue;
            }
            let stem_key = stem.to_string();
            if let Ok(bytes) = read_entry_bytes(entry, MAX_SINGLE_ELF_BYTES) {
                raw_elf_blobs.push((stem_key, bytes));
            }
        }
    }

    let mut elf_artifacts = Vec::new();
    for (idx_key, bytes) in raw_elf_blobs {
        let artifact_path = manifest_paths
            .get(&idx_key)
            .cloned()
            .unwrap_or_else(|| PathBuf::from(format!("elf/{idx_key}.elf")));
        if let Ok(parsed) = parse_elf_artifact(&bytes, &artifact_path) {
            elf_artifacts.push(parsed);
        }
    }
    elf_artifacts.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(BuildObservationReport {
        build_exit_code: exit_code,
        toolchain,
        pkg_config_calls,
        elf_artifacts,
    })
}

/// Cross-checks `report` against existing static edges on `pkg_id` in `output`
/// and attaches/creates [`EvidenceMethod::BuildObservation`] edges at tier L4
/// (`85`) when corroborated by static analysis or tier L3 (`70`) otherwise.
pub(crate) fn apply_observation_report(
    pkg_id: &PackageId,
    mode_str: &str,
    report: &BuildObservationReport,
    output: &mut AnalyzerOutput,
) -> usize {
    // Snapshot static requirements already discovered BEFORE build observation
    // so runtime observations cannot cross-check against themselves.
    let static_snapshot = StaticPackageSnapshot::from_edges(pkg_id, &output.edges);

    // Collect sonames and filenames of shared libraries built IN-TREE during
    // this build so an executable linking its own sibling `libfoo.so.1` does
    // not report `libfoo.so.1` as an external system dependency.
    let mut in_tree_sonames = BTreeSet::new();
    for elf in &report.elf_artifacts {
        if elf.is_shared_lib {
            if let Some(ref sn) = elf.soname {
                in_tree_sonames.insert(sn.clone());
            }
            if let Some(fname) = elf.path.file_name().and_then(|n| n.to_str()) {
                in_tree_sonames.insert(fname.to_string());
            }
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
        let cross_checked = static_snapshot.matches_pkg_config(&module);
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
    // Group `(soname -> (dep_kinds, first_artifact_display))`.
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
        let cross_checked = static_snapshot.matches_soname(&soname, stem_opt);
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

        // Also elevate any matching static stem `Soname` edge (e.g. `-lm` when
        // `libm.so.6` was observed) so the static edge reflects L4 corroboration.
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
        // Standard library-to-pkg-config/header aliases in Debian/Ubuntu.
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

fn classify_elf_dependency_kind(sandbox_path: &Path) -> DependencyKind {
    let s = sandbox_path.to_string_lossy();
    if s.contains("/build-script-build") {
        DependencyKind::Build
    } else {
        DependencyKind::Normal
    }
}

fn display_sandbox_artifact_path(sandbox_path: &Path) -> String {
    for prefix in [
        "/output/cmake-build/",
        "/output/meson-build/",
        "/output/target/",
        "/output/",
        "/source/",
    ] {
        if let Ok(rel) = sandbox_path.strip_prefix(prefix)
            && !rel.as_os_str().is_empty()
        {
            return rel.to_string_lossy().into_owned();
        }
    }
    sandbox_path.to_string_lossy().into_owned()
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

fn read_entry_bytes<R: Read>(entry: R, max_bytes: u64) -> Result<Vec<u8>, AnalyzerError> {
    let mut buf = Vec::new();
    entry
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|err| AnalyzerError::ToolOutput(format!("cannot read tar entry: {err}")))?;
    if buf.len() as u64 > max_bytes {
        return Err(AnalyzerError::ToolOutput(format!(
            "tar entry exceeded {max_bytes}-byte cap"
        )));
    }
    Ok(buf)
}

fn read_entry_string<R: Read>(entry: R, max_bytes: u64) -> Result<String, AnalyzerError> {
    let bytes = read_entry_bytes(entry, max_bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

async fn read_capped_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("output exceeded {max_bytes}-byte limit"));
    }
    Ok(buf)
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

    /// Synthesizes a minimal valid 64-bit little-endian ELF `ET_DYN` shared
    /// object carrying a `.dynstr` string table and `PT_DYNAMIC` segment with
    /// optional `DT_SONAME` and `DT_NEEDED` entries.
    fn synthetic_elf64_dyn(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        const EHDR_SIZE: usize = 64;
        const PHDR_SIZE: usize = 56;
        const PHNUM: usize = 1;
        const DYN_OFFSET: usize = EHDR_SIZE + PHDR_SIZE * PHNUM;

        let mut dynstr = vec![0u8];
        let mut push_str = |s: &str| -> u64 {
            let off = dynstr.len() as u64;
            dynstr.extend_from_slice(s.as_bytes());
            dynstr.push(0);
            off
        };

        let soname_off = soname.map(&mut push_str);
        let needed_offs: Vec<u64> = needed.iter().map(|s| push_str(s)).collect();

        // Dynamic entries: DT_STRTAB (5), DT_STRSZ (10), [DT_SONAME (14)],
        // [DT_NEEDED (1)...], DT_NULL (0).
        let dyn_count = 3 + usize::from(soname_off.is_some()) + needed_offs.len();
        let dyn_bytes_len = dyn_count * 16;
        let strtab_offset = DYN_OFFSET + dyn_bytes_len;

        let mut dyn_sec = Vec::with_capacity(dyn_bytes_len);
        let mut push_dyn = |tag: u64, val: u64| {
            dyn_sec.extend_from_slice(&tag.to_le_bytes());
            dyn_sec.extend_from_slice(&val.to_le_bytes());
        };
        push_dyn(5, strtab_offset as u64); // DT_STRTAB (vaddr == file offset in identity PT_LOAD/PT_DYNAMIC)
        push_dyn(10, dynstr.len() as u64); // DT_STRSZ
        if let Some(off) = soname_off {
            push_dyn(14, off); // DT_SONAME
        }
        for off in needed_offs {
            push_dyn(1, off); // DT_NEEDED
        }
        push_dyn(0, 0); // DT_NULL

        // Add a PT_LOAD covering the whole file + PT_DYNAMIC so goblin resolves vaddr -> offset!
        let phnum: u16 = 2;
        let real_dyn_offset = EHDR_SIZE + PHDR_SIZE * (phnum as usize);
        let real_strtab_offset = real_dyn_offset + dyn_bytes_len;
        // Patch DT_STRTAB vaddr to `real_strtab_offset`:
        dyn_sec[8..16].copy_from_slice(&(real_strtab_offset as u64).to_le_bytes());
        let total_file_size = real_strtab_offset + dynstr.len();

        let mut buf = vec![0u8; EHDR_SIZE];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&phnum.to_le_bytes()); // e_phnum

        // Phdr 0: PT_LOAD (1), PF_R (4), offset 0, vaddr 0, filesz/memsz = total_file_size
        let mut ph_load = [0u8; PHDR_SIZE];
        ph_load[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph_load[4..8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        ph_load[32..40].copy_from_slice(&(total_file_size as u64).to_le_bytes());
        ph_load[40..48].copy_from_slice(&(total_file_size as u64).to_le_bytes());
        ph_load[48..56].copy_from_slice(&4096u64.to_le_bytes());
        buf.extend_from_slice(&ph_load);

        // Phdr 1: PT_DYNAMIC (2), PF_R | PF_W (6), offset = real_dyn_offset
        let mut ph_dyn = [0u8; PHDR_SIZE];
        ph_dyn[0..4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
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
    fn parses_elf_needed_and_filters_loader_and_invalid_entries() {
        let bytes = synthetic_elf64_dyn(
            Some("libdemo.so.1"),
            &[
                "libz.so.1",
                "libm.so.6",
                "ld-linux-x86-64.so.2",
                "../evil.so",
                "libc.so.6",
            ],
        );
        let parsed = parse_elf_artifact(&bytes, Path::new("/output/libdemo.so.1")).unwrap();
        assert!(parsed.is_shared_lib);
        assert_eq!(parsed.soname.as_deref(), Some("libdemo.so.1"));
        assert_eq!(parsed.needed, vec!["libc.so.6", "libm.so.6", "libz.so.1"]);

        // Truncated/corrupt inputs return Err without panicking.
        for cut in [0, 4, 20, bytes.len() / 2] {
            let _ = parse_elf_artifact(&bytes[..cut], Path::new("trunc.so"));
        }
    }

    #[test]
    fn pkg_config_invocation_parser_covers_flags_versions_and_meta_queries() {
        assert!(parse_pkg_config_invocation(&["--version".into()]).is_empty());
        assert!(
            parse_pkg_config_invocation(&[
                "--atleast-pkgconfig-version=0.29".into(),
                "zlib".into()
            ])
            .is_empty()
        );

        let exact = parse_pkg_config_invocation(&[
            "--exact-version".into(),
            "1.3.1".into(),
            "--".into(),
            "zlib".into(),
            "bad.pc".into(),
        ]);
        assert_eq!(
            exact,
            vec![(
                "zlib".into(),
                Some(VersionConstraint::Debian {
                    op: DebianOperator::Eq,
                    target_version: "1.3.1".into(),
                })
            )]
        );

        let inline = parse_pkg_config_invocation(&[
            "--cflags".into(),
            "--libs".into(),
            "glib-2.0 >= 2.56, gio-2.0".into(),
        ]);
        assert_eq!(
            inline,
            vec![
                (
                    "glib-2.0".into(),
                    Some(VersionConstraint::Debian {
                        op: DebianOperator::Ge,
                        target_version: "2.56".into(),
                    })
                ),
                ("gio-2.0".into(), None),
            ]
        );
    }

    #[test]
    fn cross_checked_observations_reach_l4_uncorroborated_stay_at_l3_and_intree_soname_filtered() {
        let pkg = demo_pkg_id();
        let mut output = AnalyzerOutput::default();
        // Static analysis found `-lm` (`Soname("m")`) and `PkgConfig("zlib")` at L2 (`50`).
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
                detail: Some("-lm in Makefile".into()),
            }],
        });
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
                detail: Some("pkg-config zlib in Makefile".into()),
            }],
        });

        let report = BuildObservationReport {
            build_exit_code: Some(0),
            toolchain: BTreeMap::new(),
            pkg_config_calls: vec![ObservedPkgConfigCall {
                argv: vec!["--libs".into(), "zlib".into(), "liblz4".into()],
                modules: vec![("zlib".into(), None), ("liblz4".into(), None)],
            }],
            elf_artifacts: vec![
                ObservedElf {
                    path: PathBuf::from("/source/libdemo.so.1"),
                    soname: Some("libdemo.so.1".into()),
                    is_shared_lib: true,
                    needed: vec!["libm.so.6".into(), "libc.so.6".into()],
                },
                ObservedElf {
                    path: PathBuf::from("/source/demo-bin"),
                    soname: None,
                    is_shared_lib: false,
                    needed: vec!["libdemo.so.1".into(), "libc.so.6".into()],
                },
            ],
        };

        let count = apply_observation_report(&pkg, "make", &report, &mut output);
        assert_eq!(count, 4); // zlib, liblz4, libm.so.6, libc.so.6 (`libdemo.so.1` filtered!)

        // In-tree `libdemo.so.1` MUST NOT appear as an external requirement.
        assert!(
            !output
                .edges
                .iter()
                .any(|e| e.requirement.name == "libdemo.so.1")
        );

        // `zlib` (cross-checked with static `PkgConfig("zlib")`) -> L4 (`85`).
        let zlib = output
            .edges
            .iter()
            .find(|e| {
                e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "zlib"
            })
            .unwrap();
        assert_eq!(zlib.confidence.value(), 85);

        // `liblz4` (only observed at build time) -> L3 (`70`).
        let lz4 = output
            .edges
            .iter()
            .find(|e| {
                e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "liblz4"
            })
            .unwrap();
        assert_eq!(lz4.confidence.value(), 70);

        // `libm.so.6` (cross-checked with static `-lm`) -> L4 (`85`), AND static `m` upgraded to L4 (`85`).
        let libm = output
            .edges
            .iter()
            .find(|e| {
                e.requirement.kind == RequirementKind::Soname && e.requirement.name == "libm.so.6"
            })
            .unwrap();
        assert_eq!(libm.confidence.value(), 85);
        let stem_m = output
            .edges
            .iter()
            .find(|e| e.requirement.kind == RequirementKind::Soname && e.requirement.name == "m")
            .unwrap();
        assert_eq!(stem_m.confidence.value(), 85);

        // `libc.so.6` (not statically declared) -> L3 (`70`).
        let libc_edge = output
            .edges
            .iter()
            .find(|e| {
                e.requirement.kind == RequirementKind::Soname && e.requirement.name == "libc.so.6"
            })
            .unwrap();
        assert_eq!(libc_edge.confidence.value(), 70);
    }
}
