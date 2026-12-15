# robigus Test Fixtures & Snapshot Guide

This directory contains integration tests, canonical project fixtures (`fixtures/`), and `insta` snapshots (`snapshots/`) for `robigus` and `tsp-analyzer` (spec §16; WP-2.4, WP-3.1, WP-3.4, WP-3.7).

## Fixture Catalog (`tests/fixtures/`)

| Fixture | Purpose |
|---|---|
| `feature_gated/` | Cargo 1.60+ feature expressions (`dep:itoa`, weak `serde?/std`, strong `serde/derive`, implicit optional feature `ryu`, transitive `default -> std` forwarding) and `print --why` provenance. |
| `target_cfg/` | Target-specific dependencies across `cfg(unix)`, compound `cfg(all(target_os = "linux", any(target_arch = ...)))`, `cfg(not(...))`, and named target triple `[target.x86_64-unknown-linux-gnu.build-dependencies]`. |
| `build_script_cc/` | `package.links = "z"` and static `build.rs` scanning for `cc::Build`, `pkg_config::probe_library`, `pkg_config::Config::probe`, and `cargo::rustc-link-lib`, plus comment-stripping verification. |
| `workspace_members/` | Cargo `[workspace]` with `[workspace.package]` version inheritance, `[workspace.dependencies]` inheritance (including `default-features` overrides), `exclude` creating a separate root (`tools/standalone`), and an unrooted non-member crate (`examples_ignored/demo`). |
| `git_upstream/` & `git_dep/` | Multi-crate upstream repository (`git_upstream`, materialized into an isolated deterministic local git repo by `common::materialize_git_upstream_repo`) and pinned consumer (`git_dep` + `Cargo.lock`), verifying commit-pinned `gix` checkout, subdirectory package discovery (`crates/git_helper`), cross-validated L4 evidence, and `build.rs` scanning. |
| `path_dep/` | In-tree `path = "subcrate"` normal and build dependencies with omitted vs. explicit SemVer constraints. |
| `path_escape/` | Negative containment fixture (`path = "../../outside_crate"` and `build = "../../outside_build.rs"`), tested against materialized outside canary targets to verify lexical containment rejection, `PlanStatus::Failed`, `AnalysisStatus::Error`, and CLI exit code `5`. |
| `vendored_crate/` | `.cargo/config.toml` source replacement + `[patch.crates-io]` referencing `vendor/mini_sys` alongside unreferenced `vendor/unused_extra` (never rooted or expanded). |
| `mixed_c/` | Polyglot Rust + CMake/C project (`Cargo.toml`, `build.rs` with `cc` + `cmake`, `native/CMakeLists.txt` with `enable_testing()` and `find_package(ZLIB)`, `native/shim.c` with `#include <zlib.h>`). |
| `cpp_cmake/` | Standalone CMake C project covering `project(... VERSION ...)`, `find_package`, `pkg_check_modules`, `target_link_libraries` (with internal `add_library` filtering), and `#include <...>` header scanning. |
| `cpp_meson/` | Standalone Meson C project covering `project(..., version: ...)`, `dependency()`, `cc.find_library(..., has_headers: ...)`, `find_program()`, and `#include <...>`. |
| `cpp_autotools/` | Standalone Autotools C project covering `AC_INIT`, `PKG_CHECK_MODULES`, `AC_CHECK_LIB`, `AC_CHECK_HEADERS`, and `#include <...>`. |
| `cpp_make/` | Standalone Make C project covering `-l` link flags, `pkg-config` invocations, `#include <...>`, and a fixture `pkgconfig/zlib.pc` file for sandboxed `PKG_CONFIG_PATH` resolution. |
| `cpp_observe_lib/` | Autotools + Make C shared-library/executable project (`libobs_calc.so.1` + `obs_runner`) for sandboxed `--observe-build` (`DT_NEEDED`, `DT_SONAME` in-tree suppression, and `pkg-config` wrapper shimming). |
| `validation_divergence/` | Cargo cross-validation fixture (`.cargo/config.toml` `paths` override + `[target.'cfg(target_has_atomic = "64")'.dependencies]`) exercising both `cargo metadata` vs. `toml_edit` and `cargo metadata --filter-platform` vs. unfiltered `Evaluator` disagreement detection (WP-3.7). |

## Specification Consistency (`tests/spec_consistency.rs`)

`robigus/AGENTS.md` §12 takes precedence over `plans/phase_2_plan.md`, so an omission when condensing the plan into the spec silently changes binding behaviour. `spec_consistency.rs` reads the spec, the Phase 2 plan, `rapt/AGENTS.md`, and the licence files and fails when a decision recorded in the WP-4.0 review is dropped or contradicted, a `§` cross-reference in the spec has no matching heading, the recorded decisions are not numbered 1–N consecutively, or `GPL-3.0-only` reappears. When you change one of these decisions on purpose, update the spec, the plan, and the matching assertion together.

## Redaction Rules (`tests/common/mod.rs`)

All snapshots MUST be deterministic across local workstations and CI runners:

- **Absolute paths & `file://` URLs → `<TMP>`:** pass every fixture/temp directory to `common::redact_json` or `common::redact_text` (both canonicalized and raw forms, longest-first; ephemeral workspace `log_path` prefixes are also normalized).
- **Loopback ephemeral ports → `<PORT>`:** `127.0.0.1:<port>`, `[::1]:<port>`, and `localhost:<port>` in proxy env vars, `argv`, and mock URLs are normalized to `<host>:<PORT>`.
- **Tool & crate versions → `<VER>`:** `robigus_version`, `tool_version`, all `toolchain` map values (`cargo`, `rustc`, `pkg-config`, `cc`, ...), and `tsp-analyzer <semver>` strings are replaced with `<VER>`. (`tests/cargo_analyzer.rs` retains `<CARGO_VER>` / `<RUSTC_VER>` for its three WP-2.2 unit-level analyzer snapshots.)
- **Timestamps & durations → `<TIME>` / `0`:** `created_at`, `updated_at`, `started_at`, and inline RFC 3339 timestamps (both `Z` and numeric `±HH:MM` offsets) are replaced with `<TIME>`, and `duration_ms` is normalized to `0`.
- **Git & filesystem fixture isolation:** tests copy fixtures into temporary directories with `0644` permissions (`copy_dir_normalized`, which panics on symlinks/FIFOs) and `.gitattributes` pins LF line endings. Tests invoking `git` MUST clear inherited environment variables (`env_clear()`), set `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `-c core.hooksPath=/dev/null`, `-c core.fileMode=false`, `-c i18n.commitEncoding=UTF-8`, `init --template= --object-format=sha1`, `commit --no-verify`, and pin `GIT_AUTHOR_*` / `GIT_COMMITTER_*` dates so host git configs and hooks never execute or alter fixture commits.

## Running and Updating Snapshots

```bash
# Verify all snapshots match committed `.snap` files:
cargo test --locked -p robigus --test fixtures_snapshots --test cargo_analyzer

# Regenerate snapshots after an intentional model or analyzer change:
INSTA_UPDATE=always cargo test -p robigus --test fixtures_snapshots
```

## Snapshot Review Checklist

`common::assert_snapshot_invariants` enforces items 1, 2, 5, and 6 automatically on every fixture JSON snapshot; reviewers MUST still verify **every** item below before accepting or merging any `.snap` creation or diff:

1. **No leaked environment state:** grep the `.snap` diff for `/home/`, `/Users/`, `/workspaces/`, `/tmp/`, `/var/`, unredacted `127.0.0.1:<digits>` / `[::1]:<digits>` / `localhost:<digits>` ports, PIDs, real RFC 3339 dates, or unredacted `cargo 1.` / `rustc 1.` strings. Every path must be `<TMP>` (or workspace-relative), every loopback port `<PORT>`, every version `<VER>`, and every timestamp `<TIME>`.
2. **No leaked credentials:** verify no registry tokens, `Authorization` headers, or URL `user:password@` userinfo appear anywhere in `metadata`, `edges`, `plans`, or `invocations`.
3. **Deterministic ordering:** confirm `nodes`, `roots`, `edges`, `evidence`, `targets`, `plans`, and `diagnostics` are canonically sorted — re-running the test twice must produce zero diff.
4. **Canonical predicates:** check that every `predicate` string is canonicalized (sorted operands, no `true && x` or duplicate literals, `cfg(...)` atoms preserved verbatim per spec §4.1).
5. **Evidence & confidence tier caps (spec §5.3):**
   - `LlmSubAgent` never exceeds L3 (`<= 79`) and is never L0 (`< 20`).
   - `Documentation` stays in L1 (`20..=39`).
   - `BuildScript` / `SourceScan` (including header scans) stay in L2 (`40..=59`).
   - Unverified single-source `Manifest` / `ToolOutput` / `BuildObservation` stay in L3 (`60..=79`).
   - Tier L4 (`80..=100`) edges always have at least two distinct `method`s in `evidence` (cross-validation), and `edge.confidence == max(evidence.confidence)`.
6. **Status & plan invariants (spec §5.1, §11.3):**
   - No plan row remains in `Running` after expansion finishes.
   - Positive fixtures end with every node in `Complete` and zero `Pending` or `Failed` plan rows.
   - Negative fixtures (such as `path_escape`) record `PlanStatus::Failed` with a non-empty `error` cause on the offending node and leave no `Complete` node pointing to a non-`Complete` dependency.
7. **Unreferenced vendor exclusion (spec §7.3):** in `vendored_crate`, confirm `unused-extra` never appears in `nodes`, `roots`, or `edges`.
