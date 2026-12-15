# robigus — Phase 1 Implementation Plan

Status: **Phase 1 (Milestones M1–M3) complete — released as `v0.1.0`** (tag on commit `7b242e4`) — **M1 is complete**: every M1 work package meets its acceptance criteria, and the merge to `main`, push CI, and the nightly fuzz run have all passed. **M2 is complete**: WP-2.1 (allowlist proxy), WP-2.6 (registry source input and authentication), WP-2.2 (Cargo analyzer), WP-2.3 (expansion engine, `analyze`, and `print --why`), WP-2.4 (fixtures and redacted `insta` snapshots), and WP-2.5 (`analyze` end-to-end integration) pass all local and CI gates. **M3 is complete**: WP-3.1 (`cpp` build-system strategies), WP-3.2 (`#include <...>` header scanning), WP-3.3 (sandboxed `pkg-config` resolution), WP-3.4 (sandboxed build observation with `goblin` ELF `DT_NEEDED` parsing and `pkg-config` wrapper shimming), WP-3.5 (native Linux sandbox backend and cgroup v2 / `rlimit` resource limits), WP-3.6 (sandboxed opt-in LLM sub-agents with AST/construct anchor verification and L3 confidence cap), and WP-3.7 (cross-method validation strategy) meet their acceptance criteria and pass all local and remote CI gates.
Scope: v1 = Milestones M1–M3 (dependency graph analysis only)
Normative reference: [`../AGENTS.md`](../AGENTS.md) — if this plan and the spec disagree, the spec wins.

All paths are relative to the workspace root (the directory containing `Cargo.toml`, `rapt/`, and `robigus/`). The robigus crate lives in `robigus/`.

Review baseline: local and remote PR/push CI gates (`build-and-test` including `cargo fmt`, `cargo clippy -D warnings`, fuzz-target fmt/clippy, `RUSTDOCFLAGS="-D warnings" cargo doc`, `cargo test --all-targets --all-features`, `cargo test --doc`, and `cargo audit`; `msrv` on Rust 1.97.1; `cargo deny check`; and the required `ubuntu-26.04` `sandbox` job running unprivileged `ROB_REQUIRE_BWRAP=1` + `ROB_REQUIRE_NATIVE=1` across `sandbox`, `cargo_analyzer`, `cpp_analyzer`, `subagent`, `validation`, and `integration`, plus `systemd-run -p Delegate=yes ROB_REQUIRE_CGROUP_V2=1`) passed on `main` (GitHub Actions run `48859231151`). In `tests/sandbox.rs`, the three ignored entries are subprocess helpers invoked by other tests, and `ROB_NETWORK_TESTS=1` covers the live proxy/registry smoke tests. A `fuzz.yml` crash in `cpp_scanners` (`subagent/anchors.rs` backslash + multi-byte UTF-8 escape char-boundary panic) was reproduced, fixed across all four comment/quote strippers with $O(N)$ paren/quote precomputation and `proptest` coverage, and awaits re-verification in `fuzz.yml`.

---

## 1. Summary

Phase 1 delivers a pure-async Rust library plus the `tsp-analyzer` CLI that can:

1. fetch a target software project (git URL, tarball URL, local path, or a published crate from crates.io or a compatible sparse registry, public or authenticated) into a content-addressed cache with safe extraction;
2. detect languages/build systems and select analyzers;
3. discover the complete transitive dependency graph for Rust/Cargo projects and the C/C++/assembly they use, recording predicates, evidence, and confidence;
4. persist that graph to a one-analysis-per-database SQLite store with resumable, per-node analysis status;
5. run all execution inside a mandatory, fail-closed sandbox with an allowlisted network;
6. validate (`check`), render (`print`), and export (`export`) the graph.

Ubuntu archive mapping (M4) and packaging plans (M5) are explicitly out of scope.

## 2. Ground rules

- **Spec sections are binding.** Each work package below cites the `AGENTS.md` sections it implements.
- **Edition 2024, MSRV 1.97.1, GPL-3.0-or-later.** The crate denies `#![deny(unsafe_code)]` crate-wide, with narrowly scoped `#[allow(unsafe_code)]` exceptions solely in `sandbox/native.rs` (`linux_impl` and `statfs` magic check) for the native sandbox backend (spec §18).
- **Errors, never panics.** All library errors are typed (`thiserror`); the CLI renders them with `miette`. No `unwrap`/`expect` outside tests.
- **Determinism.** Analyzers MUST produce identical output for identical inputs: `BTreeMap`/`BTreeSet` ordering everywhere, sorted fixture output, redacted snapshots.
- **Fail closed.** If the sandbox cannot be established, nothing runs (exit 4). There is no `none` mode.
- **One database per analysis.** The store is the source of truth; resume reads and writes it.
- **Blocking work in `spawn_blocking`** (SQLite on a shared `Arc<Mutex<rusqlite::Connection>>`, `gix`, extraction, CPU-bound parsing).

## 3. Sequencing overview

### 3.1 Work-package dependency graph

```mermaid
flowchart TD
    WP11[WP-1.1 Workspace hygiene] --> WP12[WP-1.2 Core model]
    WP12 --> WP13[WP-1.3 Predicate engine]
    WP12 --> WP14[WP-1.4 SQLite store]
    WP13 --> WP18[WP-1.8 CLI skeleton]
    WP14 --> WP18
    WP15[WP-1.5 Fetch and extraction] --> WP18
    WP16[WP-1.6 Detection] --> WP18
    WP17[WP-1.7 Sandbox foundation] --> WP18
    WP18 --> WP19[WP-1.9 Export]
    WP17 --> WP21[WP-2.1 Allowlist proxy]
    WP18 --> WP21
    WP13 --> WP22[WP-2.2 Cargo analyzer]
    WP14 --> WP22
    WP15 --> WP22
    WP15 --> WP26[WP-2.6 Registry source input and auth]
    WP18 --> WP26
    WP26 --> WP22
    WP21 --> WP22
    WP22 --> WP23[WP-2.3 Expansion engine]
    WP23 --> WP24[WP-2.4 Fixtures and snapshots]
    WP23 --> WP25[WP-2.5 analyze end-to-end]
    WP22 --> WP31[WP-3.1 cpp strategies]
    WP31 --> WP32[WP-3.2 Header scanning]
    WP31 --> WP33[WP-3.3 pkg-config resolution]
    WP17 --> WP35[WP-3.5 Native sandbox and limits]
    WP31 --> WP34[WP-3.4 Build observation]
    WP35 --> WP34
    WP22 --> WP36[WP-3.6 LLM sub-agents]
    WP21 --> WP36
    WP34 --> WP37[WP-3.7 Validation strategy]
```

### 3.2 Indicative schedule

Durations and dates below are original indicative estimates, not actual completion dates; parallel tracks assume a second reviewer, not a second implementer.

```mermaid
gantt
    title Phase 1 indicative schedule
    dateFormat YYYY-MM-DD
    axisFormat %b %d
    section M1 Foundations
    WP-1.1 Workspace hygiene            :m11, 2026-11-02, 3d
    WP-1.2 Core model                   :m12, 2026-11-05, 5d
    WP-1.3 Predicate engine             :m13, 2026-11-10, 5d
    WP-1.4 SQLite store                 :m14, 2026-11-10, 5d
    WP-1.5 Fetch and extraction         :m15, 2026-11-17, 3d
    WP-1.6 Detection                    :m16, 2026-11-17, 3d
    WP-1.7 Sandbox foundation           :m17, 2026-11-20, 4d
    WP-1.8 CLI skeleton                 :m18, 2026-11-26, 4d
    WP-1.9 Export                       :m19, 2026-12-02, 1d
    M1 complete                         :milestone, 2026-12-03, 0d
    section M2 Rust analysis
    WP-2.1 Allowlist proxy              :m21, 2026-12-03, 4d
    WP-2.6 Registry input and auth      :m26, 2026-12-07, 5d
    WP-2.2 Cargo analyzer               :m22, 2026-12-14, 5d
    WP-2.3 Expansion engine             :m23, 2026-12-16, 5d
    WP-2.4 Fixtures and snapshots       :m24, 2026-12-16, 3d
    WP-2.5 analyze end-to-end           :m25, 2026-12-23, 2d
    M2 complete                         :milestone, 2026-12-24, 0d
    section M3 C/C++ and assisted analysis
    WP-3.1 cpp strategies               :m31, 2027-01-04, 5d
    WP-3.5 Native sandbox and limits    :m35, 2027-01-04, 4d
    WP-3.6 LLM sub-agents               :m36, 2027-01-11, 5d
    WP-3.2 Header scanning              :m32, 2027-01-12, 2d
    WP-3.3 pkg-config resolution        :m33, 2027-01-14, 1d
    WP-3.4 Build observation            :m34, 2027-01-15, 4d
    WP-3.7 Validation strategy          :m37, 2027-01-21, 3d
    M3 complete                         :milestone, 2027-01-26, 0d
```

---

## 4. Milestone M1 — Foundations

Goal (spec §21): predicate AST and parser (including `cfg` atoms), model extensions (§5.4), SQLite store with `rusqlite_migration`, sandbox abstraction with fail-closed establishment, CLI skeleton, `check`, `print`, `export`; `robigus/Cargo.toml` metadata and a robigus `SECURITY.md`.

### WP-1.1 — Workspace and crate hygiene (S, ~2d)

**Spec refs:** §1.1, §18, §16 (CI).

Tasks:

- [x] `robigus/Cargo.toml`: add `description`, `license = "GPL-3.0-only"`, `repository`, `keywords`, `categories`, `rust-version = "1.93.1"`. (Historical: the licence later became `GPL-3.0-or-later`, recorded in Phase 2 WP-4.0 and spec §22 decision 45.)
- [x] Workspace `Cargo.toml`: add shared deps — `petgraph`, `rusqlite` (bundled), `rusqlite_migration`, `tracing`, `tracing-subscriber`, `miette`, `sha2`, `tar`, `zstd`, `walkdir`, `ignore`, `toml`, `gix`, `cargo_metadata`, `toml_edit`; dev-deps `insta`, `proptest`, `wiremock`. (`reqwest`, `clap`, `flate2`, `xz2`, `regex`, `serde*`, `thiserror`, `tokio`, `ubuntu-info-rust` already exist. `chrono` was later replaced by `jiff` after RUSTSEC-2026-0543 reported it unmaintained.)
- [x] Add `deny.toml` and a `cargo deny` CI job (licenses must accept the GPL-3.0 family; advisories on. Phase 2 WP-4.0 narrowed this to `GPL-3.0-or-later`.).
- [x] Repository-level `SECURITY.md` covers the workspace; `robigus/SECURITY.md` gives robigus its own reporting path and sandbox scope (spec §17 updated accordingly).
- [x] CI: MSRV job pinned to 1.93.1, build/test triggers for pushes to `main` and PRs targeting `main`, a separate doctest step, a required unprivileged sandbox job, and a scheduled/manual nightly fuzz workflow (predicate and dpkg targets; the stale missing-target success fallback is removed).
- [x] Baseline: `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo doc --locked --no-deps --all-features` clean.

Acceptance: CI green on the PR (observed remotely); push-to-`main` CI follows the merge. `cargo deny check` passes; the manifest carries all §18 metadata. `tokio-rusqlite` has been removed from the workspace dependencies (the store uses `rusqlite` via `spawn_blocking`). Cargo's `unused_workspace_dependencies` warnings for `cargo_metadata` (WP-2.2) and `insta` (WP-2.4) are expected until those packages use them; they are warnings and do not fail CI.

### WP-1.2 — Core model extensions (M, ~4d)

**Spec refs:** §2, §3, §5.1–§5.4, §9, §18.

Files: `robigus/src/error.rs` (new), `robigus/src/model.rs`, `robigus/src/dpkg.rs`, `robigus/src/solver.rs`, `robigus/src/feature.rs` (new), `robigus/src/lib.rs`.

Tasks:

- [x] `error.rs`: `RobigusError` plus sub-errors (`StoreError`, `FetchError`, `PredicateError`, `DpkgError`, `SandboxUnavailable`) via `thiserror`; all implement `std::error::Error`.
- [x] `dpkg.rs`: make `PartialEq` agree with `Ord` (including `1.02`/`1.2`); add the equivalence proptest and use typed `DpkgError`.
- [x] Fix remaining dpkg contracts: comparison handles accepted UTF-8 without slicing panics, and equal versions including `1.0`/`1.0-0` hash equally. Deterministic, randomized, and differential `dpkg --compare-versions` tests cover the changes; a comparator fuzz target is configured.
- [x] `model.rs`: unify `PackageVersion::Debian` with `DpkgVersion` (variant becomes `Debian(DpkgVersion)`; `Display` omits epoch `0` and empty revision). Keep identity ordering (`Ord` on `PackageId`) separate from semantic version ordering.
- [x] `DependencyKind::Runtime`; correct the `Normal` doc comment; `Dependency.kind` becomes `BTreeSet<DependencyKind>`.
- [x] `Dependency.platform: Option<String>` → `predicate: Predicate`; `Dependency.features` → `BTreeSet<FeatureExpr>`.
- [x] `feature.rs`: `FeatureExpr` — `Simple("foo")`, `Optional("foo?")`, `DepFeature { dep, feature, weak }` (`foo/bar`, `foo?/bar`), `Dep("dep:foo")` — with parse/display round-trip against Cargo syntax.
- [x] `AnalysisStatus { NotStarted, Started, Complete, Error }` serialized exactly as `"Not_Started"`, `"Started"`, `"Complete"`, `"Error"`.
- [x] `MachineArch { Ubuntu(Architecture), All, Unsupported(String) }` with expansion helpers; default analysis set = `ubuntu-info-rust` `Architecture::ALL` minus `I386` (i.e. `amd64`, `amd64v3`, `arm64`, `armhf`, `ppc64el`, `riscv64`, `s390x`).
- [x] `SourceKind::Tarball { url, digest: Option<String> }`; deterministic tree-digest helper (SHA-256 over the canonical sorted file list + contents) for `SourceKind::Path`.
- [x] `Requirement`/`RequirementKind { Crate, PkgConfig, Header, Soname, Tool, Generic }`; `Node` and `Edge` structs per §5.1–§5.2.
- [x] `DependencyGraph`: `petgraph::stable_graph::StableDiGraph<Node, Edge>` + `BTreeMap<PackageId, NodeIndex>`; `add_node`, `add_edge` implementing the merge policy (union `kinds`, max confidence, merged evidence) over canonical-predicate edge identity (the predicate is canonicalized on insert, matching the store), `edges_from`/`edges_to`, `cycles()` (Tarjan SCCs and self-loops), roots as `BTreeSet<PackageId>`.
- [x] `PackageId` `Display` includes ecosystem and source kind.
- [x] `solver.rs`: delete `ModularSolver`, the always-`Equal` `debian_compare_versions` stub, and solver-only `ResolveError` paths; keep `DependencyProvider`/`ConflictPolicy`/`ConflictDomain` as the Phase 2 seam; fix `ConflictDomain::SideBySide` pre-1.0 keying (`major.minor` for `0.x`, `major.minor.patch` for `0.0.x`).
- [x] `lib.rs`: public module tree and re-exports for the implemented model and foundation APIs; the top-level analysis API remains M2 work.

Tests: unit tests per type; serde round-trips; dpkg property test; merge-policy unit tests.

Acceptance: model and solver-seam tests green, dpkg comparison is panic-free on accepted input with consistent `Eq`/`Ord`/`Hash`, and differential/fuzz coverage is present. The full §15 `analyze`/`AnalysisOptions` API is deferred to M2; this work package supplies the foundation only.

### WP-1.3 — Predicate engine (L, ~5d)

**Spec refs:** §4 (all), §5.3, §16.

Files: `robigus/src/predicate.rs`, `fuzz/` (new cargo-fuzz crate).

Tasks:

- [x] Lexer: identifiers, escaped strings, `!` `&&` `||`, parens, `true`/`false`; byte-span errors feeding `PredicateError` (miette-friendly).
- [x] Recursive-descent parser implementing the §4.2 EBNF exactly, including `cfg("key" = "value")` and qualified `feature("pkg/name")`.
- [x] Canonicalization: constant folding, de-duplication and sorting of operands under `&&`/`||`; idempotent; `canonical_text()` used for storage and equality.
- [x] `Display` renders the predicate as written; `canonical_text()` (the `Display` of `canonicalized()`) is the storage and equality form; serde (JSON) round-trip.
- [x] Evaluation: `Configuration { arches, platform, features: package → set, build_profiles, env, series, target_cfg }`; `Evaluator` with per-`Configuration` memoization; lazy evaluation; no cross-product enumeration.
- [x] `cfg` atoms evaluate against `target_cfg`; `arch("all")` expands to the `ubuntu-info-rust` set; `Unsupported` arch atoms evaluate `false`; `arch("amd64")` ≡ `cfg("target_arch" = "x86_64")` at evaluation time, and the store never rewrites between the forms.
- [x] DNF on demand with a node/term cap.
- [x] proptest: canonicalization idempotence; De Morgan equivalence; `eval(canonical(p)) == eval(p)`; `parse(display(p)) == p`.
- [x] cargo-fuzz targets: arbitrary UTF-8 `parse → display → parse`, and generated AST `canonicalize → display → parse` with canonicalization stability.
- [x] Add the full `parse arbitrary text → canonicalize → display → parse` chain and a dpkg comparator fuzz target. Nightly fuzz execution remains to be verified in CI.
- [x] Unit tests for every §4.5 example.

Acceptance: property tests and §4.5 examples pass; predicate and dpkg fuzz targets are configured. A scheduled workflow definition alone does not verify remote fuzz runs.

### WP-1.4 — SQLite store (L, ~5d)

**Spec refs:** §11 (all), §5.3, §15.

Files: `robigus/src/store.rs` (+ `store/schema.rs`, `store/migrations.rs`). The current lockfiles use bundled `rusqlite` 0.41.1, `rusqlite_migration` 2.7.0, and `libsqlite3-sys` 0.39.1 (patched SQLite), compatible with MSRV 1.93.1.

Tasks:

- [x] Migration v1 = the full §11.2 DDL (`metadata`, `package`, `dependency_edge`, `package_target`, `package_provides`, `package_conflicts`, `analysis_plan`, `tool_invocation` + indexes) via `rusqlite_migration` on `PRAGMA user_version`; forward-only; opening a newer-version database → `StoreError::SchemaTooNew` (exit 3).
- [x] Pragmas on open: WAL, `synchronous = NORMAL`, `mmap_size`, `foreign_keys = ON`, `temp_store = MEMORY`.
- [x] `Store` over a shared `Arc<Mutex<rusqlite::Connection>>` with every operation in `tokio::task::spawn_blocking` (§11.1); async API: `open`, `metadata` (read/write single row), `upsert_node`, `upsert_edges`, `upsert_plan_rows`, `plan_rows`, `update_status`, `record_invocation`, `load`, `check`.
- [x] `upsert_node`: identity conflict on `(name, version, ecosystem, source_kind, source_uri, source_precise)` → update `active_features`/`path`/targets/provides/conflicts. `status` is written on first insert only; later changes go through `update_status` (spec §22.19). Git identity is URL + commit; the requested reference goes in `source_reference` (not identity, §22.21). Ids that would not load back equal are rejected (`StoreError::Unrepresentable`).
- [x] `upsert_plan_rows` / `plan_rows`: rows keyed by subject (`root_path` for detection rows, `package_id` for node rows; exactly one), analyzer, §7.6 strategy, and `build_system` (spec §22.20); package rows require an existing package (no placeholder).
- [x] `upsert_edges`: single transaction; on partial-unique-index violation, SELECT the existing row and merge in Rust (union `kinds`, max confidence, merged evidence) then UPDATE — do not rely on `ON CONFLICT` against partial indexes.
- [x] `''` (not NULL) for absent values in unique-index columns (`path`, `soname`, `version`, `version_req`).
- [x] `update_status` enforces transitions: `Not_Started → Started → Complete | Error`; `Error → Started` (retry); `Complete` is terminal. It also enforces the plan invariants at write time: `Started` requires a plan row; `Error` requires a plan row with a recorded `error` (§22.19).
- [x] `load()`: rebuild `DependencyGraph`; validate every JSON column (`configuration`, `toolchain`, `options`, `kinds`, `predicate`, `evidence`, `active_features`) — parse failures are integrity failures.
- [x] `check()` → `IntegrityReport` per §11.3: schema version, `foreign_key_check`, duplicate identities, JSON validity, confidence bounds and tier caps (`LlmSubAgent` ≤ 79), status invariants (`Complete` ⇒ targeted deps `Complete`; `Started`/`Error` ⇒ plan rows exist; `Error` ⇒ recorded cause), unresolved-requirement counts by kind, SCC cycles, orphan nodes.
- [x] `record_invocation` persists argv/env and `log_path`; the caller is responsible for scrubbing secrets and supplying a workspace-relative path. The sandbox records arguments verbatim and documents that they must not contain secrets.
- [x] Export review hardening: reject unrepresentable paths, provide versions, durations, version constraints whose text does not round-trip, and overly deep JSON before writing; detect semantic duplicate package identities/edges and inconsistent target SONAMEs. `Some(VersionConstraint::Any)` is stored losslessly as the `@any` sentinel. Legacy data is not automatically repaired.

Tests: migration from empty DB; `SchemaTooNew` rejection; save/load round-trip; idempotent double-save (row counts unchanged); status-transition violations detected; corrupted JSON detected; concurrent reader during writer (WAL).

Acceptance: store migration, round-trip, idempotence, status-invariant, corruption, and concurrent-reader tests pass. The implemented API includes the store foundation; §15's top-level `analyze` and `AnalysisOptions` remain M2 work. The fail-closed representability and nesting restrictions are now part of spec §11.3: losslessness covers every value the store accepts.

### WP-1.5 — Fetch and safe extraction (M, ~3d)

**Spec refs:** §7.1, §7.2, §8.1 (registry fetch helper), §17.

Files: `robigus/src/fetch.rs`.

Tasks:

- [x] `SourceInput` dispatch: Git (via `gix` in `spawn_blocking`; record resolved commit; honor locked rev), Tarball (download via `reqwest`; verify a user/config-supplied digest, otherwise record SHA-256 with provenance `unverified`), Path (tree digest; analyze in place, read-only).
- [x] Content-addressed cache `cache/<kind>/<digest>` with XDG-cache default (lock-free, spec §22.27) — done; the `--cache <PATH>` flag lands with the CLI (WP-1.8).
- [x] Registry helper (`RegistryClient`) for WP-2.2: sparse-index lookup, `config.json` `dl` resolution (per-record `dl` overrides honored) + **mandatory** checksum verification against the index `cksum`; yanked versions refused. It is a library helper only: it is not a `SourceInput`, does not extract or cache, and the CLI cannot reach it.
- [x] Safe tar extraction (`tar` + `flate2`/`xz2`/`zstd`): reject absolute paths, `..` components, symlink/hardlink targets escaping the destination, device nodes, setuid/setgid entries; enforce entry-count and total-uncompressed-size limits; never execute anything.
- [x] `FetchOptions`: `DownloadLimits` (connect/request timeouts, streamed size cap) for tarballs and the registry client; `GitOptions` (wall-clock timeout, submodule depth/count limits, submodule URL scheme allowlist, `https` by default); git checkouts held to the extraction limits.
- [x] Git submodules checked out recursively at the superproject's pinned commits (spec §7.2, §22.24); `FetchedSource::source_id()` pins `precise` to the digest.
- [x] `FetchError` taxonomy mapped to exit codes — the taxonomy is done; the exit-code mapping lands with the CLI (WP-1.8).

Tests: malicious-tarball fixtures (traversal, absolute path, escaping symlink, device node, setuid, gzip bomb, entry-count overflow); digest verify/mismatch; cache hit/miss; download size cap and timeout; local-repository git fixtures (default and non-default branch, pinned submodule, scheme restriction, `update = none`, checkout limits).

Cache trust model (spec §7.2): the cache is trusted local state owned by the invoking user; digests are verified on install, and hits are not re-verified, so a cache must not be shared with less-trusted users. Deferred to WP-2.2: the registry helper rejects yanked releases, including potentially lockfile-pinned versions; decide and test the Cargo-compatible behavior there. (WP-2.6 sets the policy for an explicitly requested version: refused unless `--allow-yanked`.)

**Revision (post-M1): registry source input.** WP-1.5 delivered three `SourceInput` variants (Git, Tarball, Path). A fourth — a published crate version fetched from crates.io or any registry implementing the same sparse-index protocol — is now required, so a published crate can be analyzed as the target project without first locating its repository or tarball. It is planned as **WP-2.6** rather than reopening WP-1.5, because M1 is accepted and merged. WP-2.6 reuses this package's `RegistryClient`, safe extraction, cache, and `DownloadLimits`, fixes the defects found in review (index-path casing, download-URL markers, per-record `dl` overrides, unrestricted redirects), and adds registry authentication. WP-1.5's acceptance is unchanged.

Acceptance: every §7.2 hardening rule has a passing test.

### WP-1.6 — Detection (M, ~2d)

**Spec refs:** §7.3, §7.4.

Files: `robigus/src/detect.rs`.

Tasks:

- [x] `ProjectTree`: async `discover` (blocking walk in `spawn_blocking`) using the `ignore` crate with the skip list (`target/`, `vendor/`, `node_modules/`, `.git/`) and `DetectionLimits` (depth 64, 500,000 entries, 1 MiB build descriptions by default); problems are `DetectionDiagnostic`s, not silent (spec §7.3, §22.25).
- [x] `ProjectCharacteristics` (spec §7.4): name/version, languages, analyzers, build systems, test systems; architectures and platforms come from analyzers.
- [x] Marker table per §7.3 with per-signal confidence; `DetectionReport { signals }` sorted for determinism.
- [x] Root rule (spec §7.3, §22.17): membership and excludes are normalized; non-member crates and markers are recorded deterministically. The matched-member + nested `[workspace]` case is tested: the member stays in its ancestor root; the separate-root rule applies to non-members.
- [x] Detector registry for `cargo` and `cpp`; detection emits root-keyed `manifest` plan rows with the build system in its own field (§22.20), and records future-ecosystem markers as `Skipped`. These are detection-only implementations, not dependency analyzers.

Tests: fixtures for monorepo, vendored crate, nested workspace, non-member fixture crate, explicit `exclude`, member-glob and spelling normalization, marker-name independence, polyglot project, malformed/oversized/unreadable manifests, depth and entry limits, characteristics.

Acceptance: detection is deterministic and matches §7.3 semantics on fixtures.

### WP-1.7 — Sandbox foundation (L, ~4d)

**Spec refs:** §10 (all), §6.2, §18 (unsafe policy).

Files: `robigus/src/sandbox.rs`, `robigus/src/sandbox_seccomp.rs`.

Isolation boundary (implemented and tested as an unprivileged user):

- user, mount, PID, network, IPC and UTS namespaces; all capabilities dropped; nested user namespaces disabled;
- the source and system runtime are private read-only OverlayFS mounts remounted `nodev,nosuid`, so host sockets, FIFOs and devices under them are unreachable (previously reproduced through plain read-only binds);
- a seccomp filter limits `socket()` to IP families, `socketpair()` to fixed-peer Unix stream/seqpacket pairs, and denies io_uring and the kernel keyring syscalls (the host session keyring is not namespaced; this was reproduced); foreign ABIs and x32 are killed;
- a fixed `/usr/bin/bash` sanitizer closes every inherited descriptor except stdio and the filter before exec'ing bubblewrap, and fails closed if any survives;
- the availability probe uses the identical policy, so `SandboxUnavailable` means the full policy cannot be established.

Host requirement: bubblewrap ≥ 0.11 (first release with `--overlay-src`/`--ro-overlay`), i.e. Ubuntu 26.04 or later. Ubuntu 24.04 ships 0.9.0 and is unsupported; the probe checks `bwrap --version` first and reports an actionable `SandboxUnavailable` cause instead of an unknown-option failure.

Named Unix sockets are unavailable inside the sandbox. Cgroup/process resource limits remain WP-3.5; allowlisted networking is provided by WP-2.1. Informational: a workload can read bubblewrap's command line, which includes absolute host paths of the source and log directories (no file contents).

`SandboxUnavailable` reports backend probing failures; after selection, `SandboxError::BwrapSetup` reports bubblewrap launch, setup, or supervision failures with the stderr log. A missing completion report does not prove the command never ran. Bubblewrap's completion protocol requires a shell wrapper to restore stdin: a missing requested executable is reported as exit 127, and command signals are encoded as 128 + signal. Command cancellation terminates the child and leaves its pre-launch invocation marked `running`, indicating an interrupted execution. The canonical sandbox working directory is now recorded as `PWD`; non-UTF-8 working directories are rejected before launch.

Tasks:

- [x] `Sandbox` trait, `SandboxMode { Bwrap, Native }`, `SandboxPreference { Auto, Bwrap, Native }`, `CommandSpec`, `ProcessOutput`.
- [x] `establish_sandbox` fail-closed: probe `bwrap`, unprivileged user namespaces, and the full isolation policy; collect `Attempted { mechanism, cause }` for every mechanism tried; `SandboxUnavailable` carries the full list (drives exit 4 and the `no sandbox available` diagnostic).
- [x] bwrap backend: read-only source overlay, writable tmpfs for output **and** `CARGO_HOME`, `--unshare-net` by default, `--die-with-parent`, `--new-session`, minimal `/dev` and `/proc`, plus the seccomp and descriptor controls above.
- [x] Network-enabled sandbox requests fail explicitly until the proxy exists (WP-2.1); no unproxied IP egress fallback is provided. (Superseded by WP-2.1: `NetworkAccess::Allowlist(ProxyPolicy)` now runs through the proxy.)
- [x] Wall-clock timeouts (tokio timer + kill); stdout/stderr captured to workspace logs; environment scrubbed; `tool_invocation` recorded for every execution.
- [x] Crate-root `#![forbid(unsafe_code)]`; the native backend (M3) is the only scoped exception.

Tests: sandbox suite — loopback IP isolation; host stream/seqpacket sockets (top-level and nested) and datagram sockets; host FIFOs in both directions; inherited descriptors; fixed-peer socketpair IPC and `AF_UNIX` socket denial; host keyrings; nested user namespaces and capability/seccomp state; read-only source; hidden host home and environment; recorded `PWD`; setup-failure diagnostics; timeout and recording; a Cargo toolchain smoke test. Runner-gated with an explicit skip reason when the runner lacks namespace support; `ROB_REQUIRE_BWRAP=1` makes unavailable prerequisites fail the suite, and the required CI sandbox job sets it. BPF unit tests cover the filter's control flow, ABI guards and argument-width handling.

Acceptance: met. Fail-closed behavior and host-IPC isolation are verified locally as an unprivileged user, and the required hosted-runner sandbox job has passed remotely with `ROB_REQUIRE_BWRAP=1` (all 19 tests). History: the first remote run failed on `ubuntu-24.04` (bubblewrap 0.9.0 lacks overlay options, diagnosed but not confirmed from the log); the job now runs on `ubuntu-26.04`, enforces bubblewrap ≥ 0.11, logs bwrap's stderr and the namespace sysctls, and on failure lifts the AppArmor user-namespace restriction on the disposable VM. The second remote run passed the probe and 18 of 19 sandbox tests; the Cargo smoke test failed because the runner's rustup toolchain lives under `$HOME`, which the sandbox never exposes. The job now also installs the distribution `cargo` and `rustc` into `/usr/bin`.

### WP-1.8 — CLI skeleton (M, ~3d)

**Spec refs:** §14, §15, §17.

Files: `robigus/src/main.rs`, `robigus/src/cli.rs`, `robigus/src/commands/{mod,fetch,check,print}.rs` (export dispatch is in `mod.rs`).

Tasks:

- [x] clap derive: `fetch`, `analyze` (stub → WP-2.3), `check`, `print`, `export`, `version`; global `--db`, `--format`, `--offline`, `--sandbox <auto|bwrap|native>`, `--jobs`, `--verbose`, `--config`, `--cache`.
- [x] `--config` TOML parses acquisition limits and future network allowlist / sub-agent opt-in placeholders. Acquisition limits are applied; the allowlist is not enforced by `fetch`, and `[subagent]` does not enable an agent.
- [x] Exit-code mapping 0–5 from error kinds; `miette` graphical diagnostics.
- [x] `fetch` prints local path + digest; `check` runs the integrity report (exit 0/3); `print` loads the graph with `--kind`/`--depth`/`--status` filters (predicate filters and `--why` arrive in WP-2.3); `version`.
- [x] `tracing-subscriber` init keyed off `--verbose`.

Tests: `assert_cmd` integration tests per command, including the `--db`-required rule and exit codes 0/1/2/3 at process level; unit tests also verify exit codes 4 and 5 until `analyze` is implemented in WP-2.3.

Acceptance for the skeleton: implemented reader/export commands run against fixture databases; `analyze` explicitly returns not-implemented. Exit codes 0–3 have process-level tests; 4 and 5 have mapping unit tests only and require process-level analysis tests in WP-2.3/WP-2.5.

### WP-1.9 — Export (S, ~1d)

**Spec refs:** §11.3, §14.

Files: `robigus/src/export.rs`, `robigus/src/store.rs`, `robigus/src/commands/mod.rs`.

Tasks:

- [x] JSON export: one consistent database snapshot with metadata, full nodes, resolved and unresolved edges, roots, plans, and invocations; serde round-trip and `AnalysisSnapshot::to_analysis` reconstruction. Stored command arguments and environments are included without further redaction.
- [x] DOT export via `petgraph` `Dot` with labeled nodes and edges, including synthetic nodes for unresolved requirements — documented as lossy. `export` requires `--format json` or `--format dot`.

Tests: JSON snapshot round-trip and `Analysis` reconstruction; concurrent WAL snapshot; malformed records; DOT escaping, disconnected nodes, cycles and unresolved edges; CLI fixture databases and errors. Verification also covers lossy-value rejection before writes, semantic duplicate identities and edges, JSON nesting boundaries, and control-character predicates. Detectable legacy corruption fails closed; previously collapsed/lost distinctions cannot necessarily be recovered or detected, and there is no automatic repair. DOT escaping is tested at the document level; external Graphviz rendering is not part of the test suite.

Acceptance: JSON round-trips every snapshot the store accepts (spec §11.3); DOT is lossy. The store rejects, rather than alters, the few model values it cannot represent (non-UTF-8 or empty optional paths, empty provide versions, non-round-tripping constraint text, JSON nested beyond the default decoder limit); `Some(VersionConstraint::Any)` round-trips. Protect exported JSON: recorded arguments and environment are included.

---

## 5. Milestone M2 — Rust analysis

Goal (spec §21): Cargo analyzer (sandboxed `cargo metadata` with allowlisted network, unfiltered), transitive expansion with per-node status and resume, evidence/confidence merge, fixtures and snapshots.

### WP-2.1 — Allowlist proxy (L, ~4d)

**Spec refs:** §10.2, §7.6 (LLM endpoint allowlisting), §16.

Files: `robigus/src/sandbox/proxy/{mod,policy,server,tls}.rs`, `robigus/src/sandbox.rs` (transport and wiring), `robigus/src/cli.rs` (`[network]` configuration; the plan's separate `config.rs` was not needed).

Transport (spec decision 29): the sandbox keeps its own network namespace. A fixed bootstrap (`/usr/bin/python3 -I -S`) binds `127.0.0.1:3128` inside it and passes the listening socket to robigus over a private `SOCK_SEQPACKET` socketpair mapped to fd 4; the sandbox shell then closes fd 4 and `exec`s the workload, which holds neither the control socket nor the listener. robigus validates the received descriptor (one listening IPv4 TCP socket bound to the proxy address) and serves it until the sandbox exits, then gives in-flight connections a 2-second drain to log their close. Setup failures (bootstrap error, timeout, early exit) are `SandboxError::BwrapSetup` and the workload never starts.

Tasks:

- [x] In-process tokio proxy serving a listener created inside the sandbox's network namespace; `http_proxy`/`https_proxy`/uppercase forms/`CARGO_HTTP_PROXY` point at it, and callers cannot override them. Direct egress stays impossible (no route off the host); the seccomp policy is unchanged. `/etc/ssl/certs` is added read-only for network-enabled runs.
- [x] Request policy: HTTP/1.x `CONNECT` and absolute-form `GET`/`HEAD` `http://` only; literal DNS names only (IP literals and numeric names `403`); allowlist and port checks (default 80, 443); `Host` must match the target (required for HTTP; checked on `CONNECT` when present; duplicates refused); bodies, other methods, origin-form and `https://` without `CONNECT` refused. For `CONNECT`, robigus connects upstream first (`502`/`504` on failure), then requires a well-formed ClientHello whose SNI equals the `CONNECT` host; missing SNI, mismatched SNI, or non-TLS bytes close the tunnel before any client byte is forwarded. Allowed tunnels are relayed blindly (no MITM). Plain HTTP is forwarded in origin form without hop-by-hop/`Proxy-*` headers, one request per connection.
- [x] Host-side resolution refuses any name resolving to a non-public address (loopback, private, shared, link-local/metadata, unique-local, multicast, NAT64, ...); `ProxyPolicy::resolve` pins trusted addresses.
- [x] Default allowlist (`DEFAULT_ALLOWLIST`) with subdomain matching on label boundaries; `[network] allowlist` replaces, `allow` adds, `deny` removes (denial wins). `NetworkConfig::proxy_policy` validates entries as `HostName`s at config load. `--offline` maps to `NetworkAccess::Offline` once `analyze` lands (WP-2.3).
- [x] Logging: `proxy.jsonl` in the invocation's log directory (`request` record with decision/status/reason; `close` record with byte counts and duration), mirrored as `tracing` events under `robigus::proxy`. Client-supplied text is bounded and control characters replaced.

Tests: TLS ClientHello parser unit tests (fragmented records, missing SNI, malformed/duplicate extensions, truncation and corruption sweeps); request parsing/policy unit tests; host-name, allowlist and address-classification tests; in-process proxy tests with `wiremock` and an echo origin (allowed HTTP forwarding and header stripping, denials without upstream contact, non-public resolution, matching/mismatched/missing SNI with byte-level forwarding checks, upstream failure and header timeout, log assertions); sandbox integration tests (`allowlisted_network_is_mediated_by_the_proxy`: allowed, subdomain-denied, unlisted, IP-literal, direct-connection and port-takeover cases, descriptor isolation, recorded environment; `networked_missing_program_is_an_ordinary_exit_127`; `invalid_network_policy_is_rejected_before_launch`); live smoke test `cargo_metadata_reaches_crates_io_through_the_proxy`, enabled with `ROB_NETWORK_TESTS=1`.

Acceptance: §10.2 network rules enforced and verified locally as an unprivileged user (strict suite: 22 passed). The live smoke test passed locally: `cargo metadata --locked` resolved a crates.io dependency through the proxy, contacting only `index.crates.io` and `static.crates.io`. CI does not run the live test (it needs internet access); consider enabling `ROB_NETWORK_TESTS=1` in the sandbox job. Residual risks: domain fronting inside TLS, and exfiltration to allowlisted hosts (documented in `robigus/SECURITY.md`).

### WP-2.6 — Registry source input and authentication (L, ~5d)

**Spec refs:** §7.1, §7.2, §8.1, §10.2, §14, §15, §17. The spec is amended first (see the first task). Numbered 2.6 because it was added after M2 was planned; it is scheduled before WP-2.2, which reuses its registry client and identity rules.

Files: `robigus/src/fetch.rs` (or `robigus/src/fetch/registry.rs` if it grows), `robigus/src/credentials.rs` (new), `robigus/src/commands/fetch.rs`, `robigus/src/cli.rs` (`[registries]` config), `robigus/AGENTS.md`, `robigus/SECURITY.md`, `README.md`.

Goal: a `SourceInput` that names an exact crate version in a Cargo-compatible **sparse** registry: crates.io by default, or a private registry that serves the same index and `.crate` formats, with or without authentication. The `.crate` is downloaded, verified against the index checksum, extracted safely into the cache, and analyzed as the TSP. crates.io is the primary target; authenticated private registries are fully supported in v1 and designed in from the start rather than added later.

References: Cargo's [index format](https://doc.rust-lang.org/cargo/reference/registry-index.html), [registry authentication](https://doc.rust-lang.org/cargo/reference/registry-authentication.html) and [credential provider protocol](https://doc.rust-lang.org/cargo/reference/credential-provider-protocol.html).

#### Current state (gap analysis against the WP-1.5 helper)

- `RegistryClient` already provides sparse-index lookup, `config.json` `dl` resolution, mandatory checksum verification, yanked-version refusal, and `DownloadLimits`. It is unused outside tests and has no `SourceInput`, cache, CLI, offline path, or authentication.
- `SourceKind::CargoRegistry { index_url }` already exists, and the store persists and reconstructs it (`cargo-registry`). No new kind or schema migration is needed.
- Defects to fix:
  - **Index paths are not lowercased.** Sparse index file paths use the lowercased name (`index.crates.io/it/oa/Itoa` returns 404).
  - **Download URLs follow crates.io's layout, not the protocol.** When `config.json`'s `dl` has no markers, the protocol appends `/{crate}/{version}/download`; the helper appends `{name}/{name}-{version}.crate`. Only `{crate}` and `{version}` are substituted; `{prefix}`, `{lowerprefix}` and `{sha256-checksum}` are not.
  - **Per-record `dl` overrides.** `IndexRecord.dl` lets one index line redirect a download anywhere. It is not part of the documented format; remove it.
  - **One bad line fails every lookup.** Any unparsable line aborts the search, even for other versions.
  - **The checksum's format is not validated** before comparison.
  - **Redirects are unrestricted.** The shared HTTP client uses reqwest's default policy (10 redirects, any host, HTTPS-to-HTTP downgrade allowed). This also affects tarball downloads.

#### Design decisions

**Source input**

- **Variant:** `SourceInput::Registry { registry: RegistrySpec, name: String, version: semver::Version, digest: Option<String> }`. `RegistrySpec` holds the normalized index URL and, when chosen by name, the configured registry name (used for credential lookup and diagnostics, never for identity).
- **Exact versions only.** Requirement operators (`^`, `~`, `>=`, `*`) and "latest" are rejected: analyses must be reproducible.
- **Version matching ignores build metadata**, as the index format requires: each version appears once ignoring build metadata. Two records for the requested version that differ only in build metadata make the index malformed for that crate. The record's own `vers` is reported.
- **Name matching follows the index format.** The index file path uses the lowercased name; the name in a record is matched case-insensitively and reported as the index spells it. `-` and `_` are *not* interchangeable (that is a crates.io publishing rule, and `foo-bar` and `foo_bar` are different index files). When a name is not found, the error suggests the other spelling.
- **Name validation:** ASCII alphanumerics, `-` and `_`, starting with a letter, at most 64 characters (crates.io's rules). Names outside these rules are refused with a clear message.
- **`digest`** is an optional expected SHA-256. It must equal the index `cksum`, and it enables offline cache hits, as for tarballs.

**Registries and identity**

- **Sparse protocol only.** Index URLs must be `sparse+https://…`. A bare `https://…` URL is, in Cargo, a **git** index, so it is rejected with a hint that it looks like a git index and to use the registry's sparse URL. Git-protocol indexes are not supported in v1: they require cloning the whole index repository.
- **Normalization:** strip `sparse+`, lowercase the scheme and host, drop a default port, add a trailing slash, and reject userinfo, a query or a fragment. Production URLs must be `https`. Plain `http` is accepted only through a library-only option (`RegistryOptions::allow_insecure_http`, for tests); there is no CLI flag or config key.
- **Single crates.io identity:** crates.io is always `https://index.crates.io/`. The legacy git URL `https://github.com/rust-lang/crates.io-index` (as `registry+…` or bare, as Cargo writes it in `Cargo.lock` and `cargo metadata`) is mapped to it everywhere: source input, store identity, and WP-2.2's dependency mapping. Cargo makes the same substitution internally.
- **Package identity:** a registry package's `SourceId` is `CargoRegistry { index_url }` with `precise` set to the `.crate` checksum. This holds for fetched roots and for dependencies (WP-2.2 reads the checksum from `Cargo.lock`), so a crate that is both the root and a dependency is one node.
- **Default and named registries:** with no registry given, the index is crates.io. `[registries.<name>] index = "sparse+https://…"` in robigus's own config (Cargo's syntax) defines named registries; `--registry <NAME>` selects one and `--index <URL>` gives one directly. Unknown names are usage errors. Cargo's own config files are never read.

**Verification, caching and contents**

- **Checksum:** `cksum` must be 64 hex characters; the `.crate` must match it (mandatory, spec §7.2). The result is `Provenance::Verified`. The index is trusted transport over TLS, as in Cargo; there is no signature to check.
- **Yanked versions:** refused unless `--allow-yanked` is given. Then the fetch output reports `yanked: true`, and the flag is recorded in metadata options once `analyze` exists. This matches Cargo, which never resolves to a yanked version but allows one that is explicitly pinned.
- **Cache:** `cache/crate/<cksum>`, separate from `cache/tarball/`. The cached tree is the `.crate`'s single top-level `<name>-<version>/` directory, which must exist and be the only top-level entry; anything else is an extraction error. (A `.crate` fetched as a tarball URL today caches the wrapper directory, so the two layouts must not share a key.) Identical bytes from two registries share one entry, with distinct `SourceKind`s.
- **Contents:** the `.crate` is a gzip tarball and goes through the existing hardened `extract_tarball` and `ExtractionLimits` unchanged; nothing in it is executed. `Cargo.toml` (normalized), `Cargo.toml.orig` and `.cargo_vcs_info.json` are kept for later analysis.
- **Offline:** `fetch_offline` serves a registry source only with a pinned checksum (`--sha256`) whose cache entry exists. The yanked state cannot be checked offline and is reported as unknown. Index caching is follow-up work.

**Protocol robustness**

- **Index lookups:** request `config.json` first (as Cargo does), then the index file. 404, 410 and 451 on the index file mean "crate not found". Malformed lines for *other* versions are skipped; records whose schema version `v` is above 2 are skipped, as Cargo does; a malformed or duplicate record for the requested version is an error. Unknown `config.json` fields are ignored.
- **Download URL:** from `config.json`'s `dl` only. All five markers are supported (`{crate}`, `{version}`, `{prefix}`, `{lowerprefix}`, `{sha256-checksum}`); with no marker, `/{crate}/{version}/download` is appended. Name and version are percent-encoded where they are substituted.
- **Redirects (all fetches):** at most 5, and never from `https` to `http`. Cross-host redirects are allowed, because registries use CDNs; credentials are never forwarded across hosts (see below). This also hardens tarball fetches.

**Network policy**

- Registry fetches run on the host, like git and tarball fetches, under `DownloadLimits`. They do not use the sandbox proxy, and `[network]` does not apply to them. Their hosts are those the user named.

**Authentication**

Threat model: the token is a long-lived secret that grants access to private source code. It must not leak to hosts other than its registry, into the database, exports, logs, error messages, the process list, the sandbox, or core dumps, and it must not be stored by robigus.

- **When a token is used.** Only for registries whose `config.json` declares `"auth-required": true`, or that answer the unauthenticated `config.json` request with 401. In that case robigus obtains a token and retries `config.json` with it, as Cargo does. A token is never obtained, read or sent for registries that do not require one, including crates.io.
- **Where tokens come from.** robigus stores no tokens and never writes credentials. Per registry, in robigus's config, `credential-provider` selects exactly one source:
  - **Environment variable** (default for named registries): `ROBIGUS_REGISTRY_<NAME>_TOKEN`, where `<NAME>` is the registry name uppercased with `-` replaced by `_`. Intended for CI secret stores. The variable is read only when needed and never logged.
  - **Credential process:** a command implementing Cargo's credential provider protocol (`{"v":[1]}` hello, then a `get`/`read` request with the registry's index URL), so existing providers work unchanged (for example `cargo-credential-libsecret` and `cargo-credential-1password`). The command is given as an argument vector in robigus's config, never through a shell. It runs with a cleared environment plus `PATH` and `HOME`, no inherited descriptors except stdio, a timeout, and a bounded response. Its stderr is passed to the user; its stdout is parsed as protocol messages and never logged. Responses with `cache: "never"` are not reused; `session` and `expires` are cached in memory only, for one robigus process, and dropped at expiry.
  - **Token file:** a path named explicitly in config, for systems without a keyring. The file must be owned by the invoking user, be a regular file not reached through a symlink, and have no group or other permissions (mode `0600` or stricter); otherwise robigus refuses to read it. It holds the token on its first line.
- **Never used:** `~/.cargo/credentials.toml`, Cargo config, `CARGO_REGISTRY_TOKEN` or `CARGO_REGISTRIES_*_TOKEN`, Cargo's built-in providers by name, `.netrc`, and tokens on the command line (which would appear in the process list and shell history). The `--index` flag never uses credentials, so an ad-hoc URL cannot receive a token meant for a named registry.
- **Scoping.** A token is bound to its registry's index URL. It is sent as the `Authorization` header only to the index host and to the `dl` host from that registry's `config.json` when both use `https`. It is never sent on a cross-host redirect, an `http` request, or to any other host. Redirects to another host proceed without the header; if that fails, the error says so.
- **In memory.** Tokens are held in a `RegistryToken` type that does not implement `Display`, `Serialize` or `Clone`; its `Debug` prints `RegistryToken(<redacted>)`; it is zeroed on drop with the `zeroize` crate (already in the tree through rustls). The header value is marked sensitive (`HeaderValue::set_sensitive`) so HTTP tracing omits it. Core dumps are disabled for the process while a token is held (`prctl(PR_SET_DUMPABLE, 0)` on Linux, through `rustix`).
- **Never recorded.** Tokens and `Authorization` headers never appear in `FetchedSource`, the store, `tool_invocation`, exports, proxy logs, `tracing` output or error text. Error messages from registries and credential processes are bounded and passed through a filter that redacts the active token if a server echoes it.
- **Not in the sandbox.** Tokens are used only by the host-side fetch. They are never placed in a sandbox environment, file or argument, and `cargo metadata` inside the sandbox receives none. Analyzing a project whose *dependencies* live in an authenticated registry therefore needs a design for in-sandbox authentication, recorded as a WP-2.2 follow-up; until then such dependencies stay declared-but-unresolved with a recorded reason.
- **Diagnostics.** 401 and 403 produce distinct errors ("authentication required", "token rejected or lacks access"), naming the registry and the configured credential source but never the token. A `WWW-Authenticate: Cargo login_url="…"` value is shown so users know where to obtain a token. There is no retry loop.
- **Maintenance.** Tokens are revoked and rotated at the registry and its credential provider, not in robigus; nothing robigus holds needs cleanup. `robigus/SECURITY.md` documents the supported sources, the recommendation to use a credential process or CI secret store over a token file, least-privilege read-only tokens, and rotation.

**CLI**

- `tsp-analyzer fetch crate:<name>@<version>` uses crates.io; `--registry <NAME>` or `--index <URL>` selects another registry; `--sha256` pins the checksum; `--allow-yanked` as above. The `crate:` prefix is recognized only when followed by a valid name, `@`, and an exact version; to fetch a local directory of that name, write `./crate:…`. `--branch`, `--tag` and `--rev` are usage errors with a registry source. `--format json` adds `name`, `version` and `yanked` (`true`, `false` or `null` when unknown offline).
- Config: `[registries.<name>]` with `index` (required) and `credential-provider`, one of `{ env = true }` (default), `{ process = ["/path/to/provider", "--arg"] }`, or `{ file = "/path/to/token" }`. Validated at load: index URLs must be `sparse+https`, process paths must be absolute, and file paths must be absolute.

#### Tasks

- [x] **Spec amendment** (`robigus/AGENTS.md`): §1 and §7.1 (fourth input); §5.1 (registry identity); §6 (architecture diagram and acquisition component); §7.2 (redirect rule) with new §7.2.1 (registry sources) and §7.2.2 (registry authentication); §8.1 (registry identity, `Cargo.lock` checksums, authenticated dependencies); §10.2 (tokens never enter the sandbox); §11.2 (`source_precise` comment only; no schema change); §14 (source syntax, options table, `[registries]` configuration); §15 (`SourceInput::Registry`, `RegistrySpec`, token and HTTP API rules); §16 (registry, redirect and credential tests); §17 (credential handling); recorded decisions 30–34.
- [x] **HTTP client:** a restricted redirect policy for all fetches (at most 5, no HTTPS-to-HTTP downgrade; `fetch::check_redirect`), and per-request `Authorization` only for in-scope hosts. reqwest strips `Authorization` whenever a redirect changes scheme, host or port.
- [x] **Registry client fixes** (`robigus/src/registry.rs`, replacing the WP-1.5 helper in `fetch.rs`): lowercase index paths (also fixing two-character names, which live under `2/`, not `1/`); case-insensitive name matching without `-`/`_` folding; build-metadata-insensitive version matching; tolerant line parsing with skipping of `v > 2`; 404/410/451 handling; `cksum` validation; full `dl` markers and the no-marker default; removal of the per-record `dl` override; permissive `config.json` parsing; `auth-required` and 401 detection.
- [x] **Index URL handling:** `registry::normalize_index_url` and `registry::crates_io_alias` (shared with WP-2.2).
- [x] **Credentials module** (`robigus/src/credentials.rs`): `RegistryToken` (no `Display`/`Serialize`/`Clone`, redacted `Debug`, `zeroize` on drop, sensitive header value); environment, credential-process and token-file sources; in-memory caching per the provider's `cache` mode; core dumps disabled while a token exists (`PR_SET_DUMPABLE`); error redaction; token scoping to the index and `dl` hosts.
- [x] **Source input:** `SourceInput::Registry(RegistrySource)` dispatch in `fetch` and `fetch_offline`; `fetch_registry` installs into `cache/crate/<cksum>` atomically after checking the single `<name>-<version>` directory. `FetchedSource::registry_crate` reports the name, version and yanked state as the index spells them.
- [x] **CLI and config:** `crate:<name>@<version>`, `--registry`, `--index`, `--allow-yanked`, the `[registries]` table with validation at load, and the JSON `name`/`version`/`yanked` fields. Invalid registry sources are usage errors (exit 2).
- [x] **Documentation:** rustdoc with examples; `README.md`, `robigus/SECURITY.md` (now in scope), and `fetch --help` / `--config` help.

#### Tests

- **Registry protocol (`wiremock`):** `dl` with and without markers and with each marker; mixed-case names and 1-, 2-, 3- and 4+-character index paths; `-`/`_` names are distinct and the error suggests the other spelling; build metadata; checksum mismatch and malformed `cksum`; malformed lines for other versions skipped, duplicate or malformed records for the requested version rejected; `v: 3` records skipped; 404/410/451; yanked refused and allowed; size caps and timeouts.
- **Redirects:** HTTPS-to-HTTP downgrade refused; more than 5 hops refused; cross-host redirect allowed without `Authorization`; tarball fetches covered too.
- **Authentication (`wiremock` with an auth-required registry):**
  - 401 on `config.json` triggers token retrieval and a retried request with the header; `auth-required: true` is honoured; a public registry is never sent a token;
  - the header reaches only the index host and the configured `dl` host, never a redirect target, other host, or `http` URL;
  - 403 versus 401 diagnostics, and the `login_url` hint;
  - each source: environment variable; credential process (hello, `get` request contents, `cache` modes and expiry, `url-not-supported`/`not-found`/`other` errors, timeout, oversized or malformed output, environment cleared); token file permission, owner and symlink checks;
  - redaction: a canary token never appears in `Debug` output, errors (including a server that echoes it), `tracing` output, the store, `tool_invocation` or exports;
  - `--index` never uses credentials; Cargo credential files and `CARGO_REGISTRIES_*` variables are ignored even when present.
- **Archives:** a well-formed `.crate`; a missing, extra or misnamed top-level directory; every existing extraction-hardening fixture packaged as a `.crate`.
- **Cache and offline:** a cache hit makes no requests; offline with `--sha256` hits; offline without a pin or with a cold cache gives `OfflineCacheMiss`; identical bytes from two registries share one entry.
- **Identity:** `sparse+https://index.crates.io/`, `registry+https://github.com/rust-lang/crates.io-index` and the bare legacy URL all map to one identity; a registry `SourceId` round-trips through `upsert_node` and `load`.
- **CLI:** `crate:` parsing (valid, missing version, `^1`, invalid names, conflicts with git flags), named registries, unknown names (exit 2), `[registries]` validation, JSON fields.
- **Live, behind `ROB_NETWORK_TESTS=1`:** fetch `itoa@1.0.11` from crates.io and compare its digest with the known index checksum.

#### Acceptance

A published crate version can be fetched by name and exact version from crates.io, from a `wiremock` public sparse registry, and from a `wiremock` authenticated registry using each credential source. Archives are checksum-verified, extracted with the full §7.2 hardening, cached by checksum, and served offline when pinned. Git-protocol and bare-URL registries fail with explicit diagnostics. No test observes a token outside the `Authorization` header of an in-scope request. The live crates.io test passes locally.

**Status: met.** Tests: 21 `credentials` and `registry` unit tests, the `check_redirect` unit test, 21 integration tests in `robigus/tests/registry.rs` (including token redaction in errors and `Debug` output, scoping across redirects and `dl` hosts, and the live crates.io fetch with `ROB_NETWORK_TESTS=1`), the `tracing` redaction test in its own binary `robigus/tests/registry_tracing.rs` (registry requests are traced with their headers, and the token shows only as `Sensitive`), and CLI parsing and config tests.

**Code-review fixes (applied):**
- `RegistryClient::new` refuses credentials over plain HTTP. The only exception is the hidden test policy `IndexUrlPolicy::InsecureHttpWithCredentialsForTests`. The `*_with_policy` constructors are `#[doc(hidden)]`.
- Credential-process tokens are deserialized directly into `Zeroizing` buffers. `Authorization` header values share one zeroizing buffer through `Bytes::from_owner`.
- 401/403 diagnostics redact the token from a server-supplied `login_url`. URLs carrying userinfo are dropped, and the hint length is bounded.
- Cache hits (online and offline) verify that the cached directory names the requested crate and version. A checksum belonging to another crate is an error.
- Token files are opened component by component with `O_NOFOLLOW`, so symlinked directories are refused at open time. They are then checked with `fstat`, and FIFOs and devices are refused without blocking.
- The core-dump guard is reference-counted under one lock and fails closed. It is held from before the token is read until the last copy drops.

Regression tests cover each fix.

Notes:
- The mock registries use plain HTTP through the test-only policy, so the scheme part of token scoping is covered by unit tests rather than a TLS server.
- Store and export redaction is structural: `FetchedSource` holds no token.
- Zeroization is best effort, because the HTTP stack may copy header bytes into its own buffers.
- Token files are supported on Linux only.
- Verified in CI.

### WP-2.2 — Cargo analyzer (L, ~5d)

**Spec refs:** §8.1, §4.1, §5.3, §7.6.

Files: `robigus/src/analyzers/mod.rs`, `robigus/src/analyzers/cargo/{mod,build_script,cfg,lockfile,manifest,metadata}.rs`, `robigus/tests/cargo_analyzer.rs`, `robigus/tests/snapshots/*.snap`.

Tasks:

- [x] Run `cargo metadata --format-version 1` **unfiltered** inside the sandbox (`SourceMount::Scratch` tmpfs-upper overlay so lockfile-less crates succeed without touching the host tree, writable `CARGO_HOME` tmpfs, proxy env); record `tool_invocation` (argv, scrubbed env, cargo/rustc versions).
- [x] Map `cargo_metadata::Metadata` → nodes (workspace members as roots) and edges (`dep_kinds` → `kinds` set; `[target.'cfg(...)']` and named target triples → `cfg` atoms; `optional = true` → feature predicates).
- [x] Use the existing `FeatureExpr` parser for `dep:foo` / `foo?/bar` in Cargo analysis; populate per-node `active_features` from the resolve graph.
- [x] `toml_edit` fallback for `--offline` (`toml_edit::Document` preserving byte/line spans): declared-but-unresolved edges (`to = None`), `Manifest` evidence, `network_mode = "offline"`, reduced L3 confidence (`65`).
- [x] `build.rs` static scan (regex-based in M2, stripping Rust comments while preserving line numbers; tree-sitter later): `cc`/`cxx`/`bindgen`/`pkg-config`/`cmake`/`meson` usage, `cargo:`/`cargo::` directives, `links` key → `BuildScript`/`SourceScan` evidence at L2 (`50`/`45`); discovered system requirements become unresolved edges.
- [x] Registry fetches via `acquire_dependency` using the WP-2.6 registry client (checksum mandatory); git deps via `gix` at the locked rev (locating sub-packages inside multi-crate git checkouts); path deps with the lexical + symlink containment rule — an escaping path dependency records a `Failed` plan row so expansion marks the node `Error`.
- [x] Registry identity (WP-2.6 rules): map Cargo's `source` strings with WP-2.6's shared index-URL function — crates.io's legacy `registry+https://github.com/rust-lang/crates.io-index` becomes `https://index.crates.io/`, and `sparse+…` is normalized. Set each registry node's `precise` to its checksum from `Cargo.lock` (v1 `[metadata]` and v4 `checksum` fields), so a crate that is both the root and a dependency is one node. A registry dependency with no lockfile checksum, or from another git-protocol index, stays declared-but-unresolved with a recorded reason.
- [x] Dependencies in authenticated registries: WP-2.6 tokens never enter the sandbox, so `cargo metadata` cannot read such registries. Record these dependencies as declared-but-unresolved with a reason naming the registry; in-sandbox authentication remains a separate follow-up.
- [x] Confidence mapping per the §5.3 ladder: Manifest+Lockfile+ToolOutput agreement L4 (`90`–`95`); Manifest or ToolOutput alone L3 (`65`–`75`); BuildScript/SourceScan L2 (`45`–`50`).
- [x] Determinism: sorted and deduplicated nodes, targets, edges, evidence, plan rows, expansion tasks, and diagnostics; verified permutation-invariant.

Tests: fixtures (features, target-specific deps, workspace, git/path deps, vendored crate); insta snapshots with redactions (`<TMP>`, `<CARGO_VER>`, `<RUSTC_VER>`).

Acceptance: analyzer output is deterministic; evidence respects tier caps; §8.1 rules hold.

**Status: met.** Tests: 15 `analyzers::cargo` unit tests, 1 `SourceMount::Scratch` test in `robigus/tests/sandbox.rs`, and 10 integration + `insta` snapshot tests in `robigus/tests/cargo_analyzer.rs` (including real bubblewrap `/usr/bin/cargo metadata` runs, `wiremock` sparse-registry resolution and `401` challenge handling through the sandbox proxy, `acquire_dependency` over sparse registries and local `gix` multi-crate repos, and a `ROB_NETWORK_TESTS=1` live crates.io test). Also aligned `Configuration::for_arch`'s `target_arch` spellings with rustc (`arm`, `x86`, `powerpc64`) and added the `target` triple key.

**Code-review fixes (applied):**
- **Contained, non-blocking regular-file reader (`manifest.rs`, `metadata.rs`, `mod.rs`):** `resolve_contained_path` resolves symlinks component-by-component *before* applying `..` (blocking `escape_link/..` lexical cancellation), and `read_contained_utf8` / `is_contained_regular_file` open manifests, `Cargo.lock`, `.cargo` configs, and `build.rs` via `openat(O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)`, refusing leaf symlinks and non-regular files (FIFOs, devices, sockets), enforcing `max_file_bytes` during `Read::take`, and formatting `toml_edit::TomlError` without quoting raw file text.
- **Host dependency acquisition policy (`DependencyFetchPolicy`, `mod.rs`, `lockfile.rs`):** project-controlled git and registry dependency URLs reject credentials (redacting userinfo before formatting errors), extra query parameters, IP literals, non-default ports, and non-`https` schemes (`file://`, `ssh://`, `http://`), and `acquire_dependency` checks the host [`Allowlist`] and public-unicast DNS resolution before connecting. Local loopback/`file://` fixtures require the hidden `DependencyFetchPolicy::allow_local_for_tests()`.
- **Authenticated-registry classification (`mod.rs`, `lockfile.rs`):** configured credential sources no longer misclassify public registries or mask timeouts, signals, path escapes, or unrelated `cargo metadata` errors; only nonzero exits whose `stderr` evidences an auth challenge (`401`/`403`/`no token found`/`auth-required`/unconfigured registry) for a referenced credentialed registry take the `Skipped` path.
- **Resolved-edge disambiguation (`metadata.rs`):** `find_matching_resolve_dep` separates renamed vs unrenamed extern crate names, matches constrained version requirements before `*`, checks SemVer and source compatibility, and reports ambiguous ties as diagnostics rather than picking by iteration order.
- **Lockfile & path digest verification (`metadata.rs`, `lockfile.rs`, `mod.rs`):** git dependencies require a matching commit in `Cargo.lock` (unpinned or disagreeing commits stay declared-but-unresolved), and `acquire_dependency` verifies `SourceKind::Path` tree digests against `SourceId.precise`.

**Second code-review fixes (applied):**
- **Dynamic fetch URLs & `gix` redirect hardening (`fetch.rs`, `registry.rs`, `analyzers/cargo/mod.rs`):** `FetchOptions::url_check` applies lexical `DependencyFetchPolicy` rules to git submodule URLs, registry `config.json` `dl` endpoints (both template and substituted URL), and HTTP redirect targets; rejected redirect and submodule URLs are scrubbed of credentials; `gix` disables HTTP redirects (`http.followRedirects=false`) when `url_check` is set.
- **Configured-registry scoping & cache-first acquisition (`mod.rs`):** primary URL checks require an exact index-URL match (exempting port/allowlist/DNS only for registry fetches), while dynamic `dl`/redirect checks exempt only the exact `(host, port)` origin of that matched registry; credential-bearing URLs are rejected unconditionally even on cache hits; pinned cache hits skip network policy; `acquire_dependency[_with_policy]` take caller `AnalyzerLimits` and report manifest-limit truncation explicitly.
- **Sandbox Cargo config neutralization (`mod.rs`, `manifest.rs`):** `cargo metadata` passes `--config` overrides pinning `build.rustc="/usr/bin/rustc"`, clearing `build.rustc-wrapper` and `build.rustc-workspace-wrapper`, pinning every in-tree `registries.<name>.credential-provider` to Cargo's built-in `cargo:token` provider (matching the key's TOML type, which also short-circuits `global-credential-providers`), and setting `net.git-fetch-with-cli=false`; `--features=...` uses single-argument form.
- **Leaf-symlink refusal & build-script failures (`manifest.rs`, `metadata.rs`):** `resolve_contained_file_path` keeps leaf components uncanonicalized so `openat(O_NOFOLLOW)` refuses intra-tree leaf symlinks for explicit `package.build`, default `build.rs`, and vendored build scripts; unreadable or escaping build scripts fail their `Manifest/BuildScript` plan row; unmatched resolve edges handle `PathEscaped`, `Unresolved`, and unparseable `cfg` targets; `unresolved_declaration_reason` handles existing `sparse+` prefixes and scrubs credentials; `dependency_version_req` matches `platform_spec`.
- **Auth classification, async offloading & resource/determinism guards (`mod.rs`, `manifest.rs`, `build_script.rs`, `lockfile.rs`, `model.rs`):** `matching_authenticated_registry_failures` lowercases registry names before matching quoted forms; `build_offline_output` runs inside `spawn_blocking` and uses `manifest_only_reason`; `build_script.rs` raw-string scanning is allocation-free; `path_tree_digest` uses length-prefixed framing (`robigus-tree-digest-v2`), rejects non-regular files, and opens files via `O_NOFOLLOW | O_NONBLOCK` + `fstat` on Linux; `CargoLock` rejects conflicting duplicate checksums, non-string/invalid v1 checksums, and sorts git mismatch commits deterministically; `DependencyGraph::add_node` unions `active_features`; `default-features` inheritance, recursive `**` member globs, ancestor `.cargo/config.toml` discovery, and missing `[workspace.dependencies]` diagnostics are fixed.

Regression tests cover each fix. Verified in CI.

### WP-2.3 — Expansion engine (L, ~5d)

**Spec refs:** §7.7, §9, §14 (`print --why`), §5.1.

Files: `robigus/src/expand.rs`, `robigus/src/commands/analyze.rs`, `robigus/src/commands/print.rs`.

Tasks:

- [x] Work queue with `BTreeSet` ordering and a `--jobs` concurrency limit; analyzers `Send + Sync`.
- [x] Status lifecycle: persist `Started` **before** work; `Complete` only when every targeted dependency is `Complete`; `Error` records the cause in plan rows.
- [x] Wire the already-implemented graph/store edge merging (union `kinds`, max confidence, merged evidence) into expansion.
- [x] Wire the existing Tarjan SCC detection into expansion findings. Define SCC-level completion semantics: requiring every dependency to be `Complete` first cannot independently complete a legal cycle.
- [x] Limits: depth (max distance from roots) and node count → stop, exit 5, non-`Complete` nodes remain queryable.
- [x] Resume: verify recorded source identity (URI + digest) and configuration against the request → exit 3 on mismatch; skip `Complete`, re-run `Started`, retry `Error`.
- [x] Wire the `analyze` command: fetch → detect → roots → expand → store.
- [x] `print --why <PKG|REQUIREMENT>`: reverse walk expanding predicates that contain feature atoms; add predicate filters `--arch`/`--platform`/`--feature`/`--build-profile`/`--series`/`--env` evaluated against the recorded configuration.

Tests: resume (inject a mid-run failure, re-run, assert transitions), limits → exit 5, `check` status invariants, `--why` provenance on feature fixtures.

Acceptance: §7.7 semantics verified end-to-end; `analyze` command complete.

**Status: met.** Tests: 9 `expand` unit tests (resume after mid-run failure with `Complete` skipping and source/config mismatch rejection, Tarjan SCC cycle completion and member-error handling, depth/node limits and `--jobs` parallel execution, `CargoAnalyzer::seed_roots` pre-work `Started` persistence, non-Rust remote & unpinned-path policy enforcement, panicking worker isolation, unsupported-only project handling, persistent workspace derivation, shorter-path depth recovery), 1 `expand` doctest, 1 integration test in `robigus/tests/expand.rs` (Cargo `.crate` acquisition + `build.rs` scanning + `active_features` preservation + edge merging + `Skipped` `CppAnalyzer` stub), 3 new `commands::print` unit tests (`--why` DNF feature expansion with cycles, dense-clique visit cap, and predicate filters `--arch`/`--platform`/`--feature`/`--build-profile`/`--series`/`--env` + `--config` override), and end-to-end CLI tests in `robigus/tests/cli.rs` (`analyze --offline` → `check` → `print --why` → predicate filters → `--max-nodes` exit 5 → resume mismatch exit 3 → `--sandbox native` fail-closed exit 4). Verified in CI.

**Code-review fixes (applied):**
- **Explicit `ProjectAnalyzer::seed_roots` hook (`detect.rs`, `expand.rs`):** replaced the broken `type_name_of_val` check on `&dyn ProjectAnalyzer` with a proper `seed_roots` trait method implemented by `CargoAnalyzer`, so root nodes are genuinely persisted as `Started` with `Running` plan rows before `cargo metadata` executes and seeding errors are recorded as diagnostics instead of dropped.
- **Node metadata preservation across expansion (`expand.rs`):** `upsert_node_merged` / `persist_merged_output` union `active_features`, preserve `path`, and merge `targets`/`provides`/`conflicts` so per-package dependency inspection never wipes unified features resolved by `cargo metadata`.
- **Host dependency policy for all ecosystems (`expand.rs`, `analyzers/cargo/mod.rs`):** non-Rust remote dependencies (`Git`, `Tarball`, `Registry`) now go through `fetch_remote_dependency_with_policy` (`DependencyFetchPolicy`, credential rejection, `url_check`, `https`-only submodules, disabled git redirects), and the production unpinned `SourceKind::Path` bypass was removed.
- **Persistent tool logs, panic isolation & unsupported-only roots (`expand.rs`, `commands/analyze.rs`, `error.rs`):** `analyze_with_report` defaults to a persistent `<db>.logs` sibling workspace (falling back to `<cache>/logs` when `<db>` is inside the source tree); panicking worker tasks mark only their own node `Error` without aborting siblings; projects where all detected analyzers return `Unsupported` finish with `IncompleteReason::UnsupportedAnalyzers` (exit 5) rather than an empty complete graph.
- **`print --why` bounds & bookkeeping cleanups (`commands/print.rs`, `expand.rs`, `cli.rs`):** added `MAX_WHY_VISITS` + `truncated` reporting and an indexed `nodes_by_id` map to `render_why`; preserved existing root plan rows and cached `plan_attempts` in memory (eliminating O(N²) `plan_rows()` queries); cleared `depth_skipped_nodes` / stale queue depths on shorter paths; updated stale CLI help text.
- **Post-audit M2 hardening (`expand.rs`, `commands/print.rs`, `commands/analyze.rs`, `cli.rs`, `store.rs`, `fetch.rs`, `lib.rs`):** enforced `[network]` allowlist, `https`-only submodules, public-unicast `DnsPolicy`, and credential scrubbing on root `SourceInput::Git` `.gitmodules` during `analyze`; replaced ancestor-only `--db` checks with component-by-component symlink + `..` resolution (catching dangling `--db` symlinks, `symlink/newdir/../db` traversals, and symlinked `<db>.logs`), created `<db>.logs` with `0700` permissions, and added hashed `<cache>/logs/<stem>-<hash>.logs` fallback names; made multi-node Tarjan SCC `Complete` transitions atomic via `Store::update_statuses`; rejected `--offline` ↔ `allowlist` mode switches on resume (`ResumeMismatch`, exit 3) and preserved `"allow_yanked"`/`"yanked"` metadata options; propagated fatal root `AnalyzerError`s (exit 1), filtered `Not_Started` root-pass packages under `max_depth`/`max_nodes`, and drained aborted `JoinSet` workers while resetting interrupted `Running` plan rows to `Pending` on wall-clock timeout; extended `print --why` to propagate cross-package Cargo feature forwarding (`<src> -> <dep>[?]/<dst>`), walk multi-root workspace chains, emit `--depth 1` non-root unresolved chains, and omit contradictory (`x && !x`) chains; and aligned `AGENTS.md` §7.2.2/§15 and `SECURITY.md` with connection-time `reqwest` public-DNS enforcement and process-lifetime core-dump disabling.

### WP-2.4 — Fixtures and snapshots (M, ~2d)

**Spec refs:** §16.

Files: `robigus/tests/fixtures/**`, `robigus/tests/common/mod.rs`, `robigus/tests/fixtures_snapshots.rs`, `robigus/tests/snapshots/*.snap`, `robigus/tests/README.md`.

Tasks:

- [x] Fixture projects: feature-gated deps; target-specific deps (`cfg` os/family/arch); `build.rs` using `cc` + `pkg-config`; workspace with members; git dependency (local git fixture repo); path dependency; path-escape attempt; vendored crate; mixed C.
- [x] insta redactions: absolute paths → `<TMP>`, tool versions → `<VER>`, timestamps → `<TIME>`.
- [x] Snapshot review checklist in `tests/README.md`.

Acceptance: snapshots identical across CI and local runs.

**Status: met.** Tests: 16 integration, snapshot, and regression tests in `robigus/tests/fixtures_snapshots.rs` (producing 10 redacted `insta` snapshots in `robigus/tests/snapshots/wp24_*.snap`, including CLI `print --why` text output, isolated deterministic git fixture materialization resistant to poisoned configs/hooks, negative `path_escape` + symlink-escape containment checks against materialized outside canary files, unreferenced-vendor exclusion, polyglot CMake/C detection with zero stranded `Pending` plan rows, and cross-directory/version/timestamp/port/offset redaction & invariant tests), shared redaction/invariant helpers in `robigus/tests/common/mod.rs`, `.gitattributes` LF normalization, and the fixture catalog + Snapshot Review Checklist in `robigus/tests/README.md`. Verified in CI.

### WP-2.5 — `analyze` end-to-end integration (M, ~2d)

**Spec refs:** §14, §16.

Files: `robigus/tests/integration.rs`, `robigus/tests/integration/analyze.rs`.

Tasks:

- [x] E2E: `analyze` fixture → `check` → `print` → `export`.
- [x] E2E resume; E2E limits (exit 5); E2E identity mismatch (exit 3).
- [x] E2E offline (`--offline` → `toml_edit` fallback, `network_mode = "offline"`).

Acceptance: §16 integration bullets green.

**Status: met.** Tests: 12 end-to-end CLI and library integration tests in `robigus/tests/integration/analyze.rs` (wired via `robigus/tests/integration.rs` and added to the `ROB_REQUIRE_BWRAP=1` sandbox CI job in `.github/workflows/build-and-test.yml`), covering `analyze → check → print (filters + --why) → export (lossless JSON + DOT)`, cached tarball & registry crate offline analysis, `--max-nodes`/`--max-depth`/`[limits.expansion]` truncation (including `--max-depth 0` on in-tree `path_dep`, exit 5 + queryable `Not_Started` nodes) followed by clean resume (exit 0), genuine wall-clock mid-run interruption leaving `Started` + `Not_Started` nodes (with zero stranded `Running` plan rows) followed by CLI resume to `Complete`, per-node status transitions (`Complete` skipped, `Started` root re-analyzed, `Error` retried after fixing cause), rejection of `--db` inside the analyzed source tree including dangling symlinks, `symlink/missing/../db` traversals, and symlinked `<db>.logs` (exit 2), source URI/digest/configuration/schema mismatches (exit 3), root `.gitmodules` allowlist and credential-scrubbing enforcement, offline `toml_edit` fallback with empty `PATH` and zero network sockets, fail-closed sandbox (exit 4) and empty/unsupported trees, `robigus::analyze` / `analyze_with_report` library contracts, and sandboxed `bwrap` online E2E (with persistent `<db>.logs/<log_path>/{stdout,stderr}.log` and secret-canary scrubbing checks; verified under unprivileged `ROB_REQUIRE_BWRAP=1` in CI). Verified in CI.

---

## 6. Milestone M3 — C/C++ and assisted analysis

Goal (spec §21): `cpp` analyzer (CMake/Meson/Autotools/Make strategies), sandboxed build-observation strategy, LLM sub-agent integration with anchor verification and the L3 confidence cap.

### WP-3.1 — cpp analyzer strategies (L, ~5d)

**Spec refs:** §7.3, §8.2.

Files: `robigus/src/analyzers/cpp.rs`, `robigus/src/analyzers/cpp/{cmake,meson,autotools,make}.rs`, `robigus/tests/cpp_analyzer.rs`, `robigus/tests/fixtures/cpp_{cmake,meson,autotools,make}/**`, `robigus/tests/snapshots/wp31_*.snap`.

Tasks:

- [x] CMake: `find_package`, `target_link_libraries` / `link_libraries` (filtering in-tree `add_library`/`add_executable` targets and deduplicating `<Pkg>::<Target>` against `find_package(<Pkg>)`), `pkg_check_modules` / `pkg_search_module`, `find_library`, `find_program`, `check_include_file*`.
- [x] Meson: `dependency()`, `find_library` (including `has_headers`), `find_program`, `check_header` / `has_header` (linear-time `O(N)` delimiter matching).
- [x] Autotools: `configure.ac` / `configure.in` `PKG_CHECK_MODULES`, `AC_CHECK_LIB`, `AC_SEARCH_LIBS`, `AC_CHECK_HEADERS` / `AC_CHECK_HEADER`, `AC_CHECK_PROG*` / `AC_PATH_PROG*` including nested M4 macros (`AS_IF`, `AC_ARG_WITH`, etc.), plus standalone `configure` fallback when no `configure.ac`/`configure.in` is present.
- [x] Make: `-l` flags (scoped to linker variable assignments and compiler/linker invocations with `\` continuation joining and local `lib*.a`/`lib*.so` target filtering), `pkg-config` / `$(PKG_CONFIG)` invocations (`GNUmakefile`, `makefile`, `Makefile`).
- [x] Output: unresolved `Requirement` edges (`PkgConfig`/`Header`/`Soname`/`Tool`/`Generic`) with `SourceScan` evidence at L2 (`50`); wire the §7.3 detection markers to `CppAnalyzer` (`seed_roots`, `analyze`, `analyze_package`) for standalone `SystemC` roots, polyglot Cargo+C/C++ roots (including per-member virtual `[workspace]` attribution), and expanded dependency crates.

Tests: per-strategy fixtures; snapshots; `proptest` property tests; `cargo-fuzz` `cpp_scanners` target.

Acceptance: every §8.2 parse target is covered by a fixture.

**Status: met.** Tests: unit and `proptest` tests in `cpp`, 4 fixtures (`cpp_cmake`, `cpp_meson`, `cpp_autotools`, `cpp_make`) with redacted `insta` snapshots (`wp31_cpp_*.snap`) plus updated polyglot `wp24_mixed_c.snap` in `robigus/tests/fixtures_snapshots.rs`, `fuzz/fuzz_targets/cpp_scanners.rs`, and containment/monorepo/oversized/leaf-symlink/regression tests in `robigus/tests/cpp_analyzer.rs`. Verified in CI.

### WP-3.2 — Header scanning (S, ~1d)

**Spec refs:** §8.2.

Files: `robigus/src/analyzers/cpp/headers.rs`, `robigus/src/analyzers/cpp.rs` (`scan_headers`).

Tasks:

- [x] Scan `#include <...>` and `#include_next <...>` over C/C++/preprocessed-assembly project sources (skip `vendor/`, `target/`, `node_modules/`, `.git/`, nested separate `ProjectRoot`s, and plain `#include <...>` resolving to in-tree headers while retaining `#include_next <...>`; strip `//`, `/* ... */`, and string literals while preserving 1-based line numbers); de-duplicate; emit `Header` requirements with L2 (`45`) `SourceScan` evidence.

Tests: mixed-C fixture (`mixed_c` snapshot) + `header_scan_skips_vendor_target_in_tree_headers_and_handles_non_utf8_sources` in `robigus/tests/cpp_analyzer.rs` + `scan_headers` doctest.

**Status: met.** Verified in CI.

### WP-3.3 — pkg-config resolution (S, ~1d)

**Spec refs:** §8.2, §10.

Files: `robigus/src/analyzers/cpp/pkg_config.rs`, `robigus/src/sandbox.rs`.

Tasks:

- [x] Run `/usr/bin/pkg-config --exists`/`--modversion` inside the sandbox (`NetworkAccess::Offline`, `SourceMount::ReadOnly`, bounded per-probe timeout and 64-module cap, rejecting `.pc` suffixes, with `PKG_CONFIG_PATH` / `PKG_CONFIG_LIBDIR` allowed on `CommandSpec` exclusively for `/usr/bin/pkg-config` and translated safely into sandbox paths); record `pkg-config` in `toolchain` and `tool_invocation`; attach tier-L3 `ToolOutput` evidence (`75` when version constraint is satisfied, `70` when installed version differs; never self-certifying L4 from untrusted `.pc` files); degrade timeouts/sandbox errors to `PlanStatus::Skipped` with diagnostics; retain the unresolved requirement (`to = None`) regardless of resolution.

Tests: `pkg_config_resolves_at_l3_cap_rejects_pc_suffix_and_retains_unresolved`, `pkg_config_timeout_or_sandbox_error_degrades_to_skipped_without_failing_node`, and `sandboxed_bwrap_pkg_config_resolves_fixture_pc_files` in `robigus/tests/cpp_analyzer.rs` (wired into the `ROB_REQUIRE_BWRAP=1` sandbox CI job).

**Status: met.**

**Code-review fixes (applied across WP-3.1–WP-3.3):**
- **Panic & complexity hardening (`autotools.rs`, `meson.rs`, `cpp.rs`):** fixed 1-byte quote panics in `unquote_shell` (`PACKAGE_NAME='`), replaced quadratic `O(N²)` Meson/M4 parenthesis scans with single-pass `O(N)` precomputed delimiter tables, decoded build files with lossy UTF-8 so Latin-1 comments do not fail nodes, enforced a 5,000-finding per-package cap and 64-module `pkg-config` probe cap, and added `proptest` property tests plus `fuzz/fuzz_targets/cpp_scanners.rs`.
- **Polyglot `Error` preservation & virtual workspaces (`expand.rs`, `cpp.rs`, `cargo/manifest.rs`):** `persist_output_with_limits` preserves prior `AnalysisStatus::Error` nodes on polyglot roots instead of resetting them to `Started` when `CppAnalyzer` succeeds; `CppAnalyzer` attributes C/C++ files inside virtual Cargo workspaces (`[workspace]`) to their nearest enclosing member crate without creating phantom `SystemC` roots; `seed_roots` and `analyze` share identical `configure.ac`/`configure.in` filtering and clean name/version validators (rejecting M4 macro calls such as `m4_esyscmd(...)`).
- **Strategy & `pkg-config` precision (`cmake.rs`, `autotools.rs`, `make.rs`, `headers.rs`, `pkg_config.rs`, `detect.rs`, `sandbox.rs`):** added nested M4 macro scanning (`AS_IF`, `AC_ARG_WITH`, …) and legacy `configure.in` detection; eliminated Make `-l` false positives on shell utilities (`ls -la`, `grep -lr`), duplicate CMake `<Pkg>::<Target>` edges, and in-tree `#include <...>` false positives (while keeping `#include_next <...>`); rejected `.pc` module-name suffixes, scoped `PKG_CONFIG_*` env vars to `/usr/bin/pkg-config` only, capped `pkg-config` `ToolOutput` confidence at tier L3 (`75`/`70`), and degraded `pkg-config` probe timeouts/errors to `Skipped` with diagnostics. Verified in CI.

### WP-3.4 — Build observation (L, ~4d)

**Spec refs:** §7.6, §10, §11 (`tool_invocation`).

Files: `robigus/src/analyzers/observation.rs`.

Tasks:

- [x] Run `configure`/`cmake`/`meson setup`/`cargo build` in the sandbox under timeouts and resource limits.
- [x] Parse ELF `NEEDED` entries from built artifacts with the `goblin` crate (no external `readelf` dependency — new dep to add to §6.3 table).
- [x] Capture `pkg-config` calls via a PATH-shimmed wrapper that logs invocations.
- [x] Record `tool_invocation`; `BuildObservation` evidence at L4 when cross-checked against static analysis, else L3.

**Status: met.** Implemented in `robigus/src/analyzers/observation.rs` (`goblin` `0.10` added to workspace + `AGENTS.md` §6.3) and wired into `CppAnalyzer`, `CargoAnalyzer`, `expand`, `AnalyzerLimits::{observe_build, observation_timeout, max_observations}`, `tsp-analyzer analyze --observe-build`, and `[observation]` in `config.toml`. Runs `configure` + `make`, `cmake`, `meson setup` + `meson compile`, `make`, and a single workspace-wide neutralized `cargo build --workspace` per Cargo root inside [`Sandbox::run_observed`] under `SourceMount::Scratch`, dedicated `observation_timeout` (120s default), per-analysis `max_observations` budget (16 default), and cgroup v2 / `rlimit` bounds (including `RLIMIT_FSIZE`). Mounts the `pkg-config` shim and compiler fallbacks on a read-only `/robigus-shim` overlay, streams shim records framed with a per-run `getrandom(2)` nonce over a write-only host pipe (`fd 8`; the nonce frames records but is readable by build code, so observed calls are treated as project claims and toolchain versions are trusted only before the harness's `ROBIGUS_BUILD_START` marker), kills leftover background build processes before copying in-tree `/source` ELFs, and inspects `/output` on the host after sandbox exit via `O_NOFOLLOW | O_NONBLOCK` (`S_IFREG`, caller-UID check) + `goblin`. Degrades all observation failures/partial exits to `PlanStatus::Skipped` (capping partial-build findings at L3), requires `ET_DYN` + `DT_SONAME` without static-dependency collision for in-tree soname filtering, and elevates to L4 (`85`) only when a successful build corroborates independent host-side static analysis. Verified with unit tests, fuzz coverage (`fuzz_cpp_parsers`), `tests/fixtures/cpp_observe_lib`, live unprivileged `ROB_REQUIRE_NATIVE=1` tests in `tests/cpp_analyzer.rs`, `tests/sandbox.rs`, and `tests/integration/analyze.rs`, and remote CI (`ROB_REQUIRE_BWRAP=1` + `ROB_REQUIRE_NATIVE=1`).

### WP-3.5 — Native sandbox backend and resource limits (L, ~4d)

**Spec refs:** §10.2.

Files: `robigus/src/sandbox/native.rs`.

Tasks:

- [x] `unshare` user/mount/PID/network namespaces via `nix`; Landlock ruleset (read-only source, writable tmpfs); seccomp allowlist via `seccompiler` (new dep — note: spec §6.3 lists only `landlock` + `nix`; `seccompiler` is added to cover the seccomp requirement).
- [x] cgroup v2 limits (memory/pids/CPU) when delegation is available; otherwise fall back to timeouts + process limits and record the degradation in metadata.
- [x] `--sandbox native` selects this backend; `auto` prefers bwrap.

**Status: met.** Implemented in `robigus/src/sandbox/native.rs` (with crate-root `#![deny(unsafe_code)]` and narrowly scoped `#[allow(unsafe_code)]` solely on `native::linux_impl` and `statfs` magic check) and wired through `robigus/src/sandbox.rs`, `robigus/src/analyzers/mod.rs`, `robigus/src/expand.rs`, and `robigus/src/cli.rs` (`[limits.sandbox]`). Bootstraps mapped user namespaces through an `execve`'d `/bin/sh` helper + `setns(CLONE_NEWUSER)` so no process sharing `robigus`'s address space ever sets `PR_SET_DUMPABLE(1)`. Uses an allocation-free post-`fork()` 3-process architecture (outer supervisor pre-enrolling itself into the per-invocation cgroup v2 leaf before forking PID 1, unsharing mount/PID/net/IPC/UTS/cgroup namespaces, holding a liveness pipe across PID 1's `PR_SET_PDEATHSIG` setup, and writing unforgeable completion JSON; sandbox PID 1 constructing `MS_PRIVATE` staged `nodev,nosuid` OverlayFS mounts, `/proc`, `/dev`, and `size=`-bounded scratch tmpfs trees before `pivot_root` + `user.max_user_namespaces = 0`, closing stdio, verifying cap-drop + seccomp, and writing an explicit ready byte to PID 2; workload PID 2 enforcing checked `rlimit`s including 1:1 `RLIMIT_AS` and per-userns `RLIMIT_NPROC`, a `HardRequirement` `landlock` ruleset, capability drop, `seccompiler` BPF filter, and `close_range` fd sanitation). Migrates `robigus` into `robigus-supervisor-<pid>` to satisfy cgroup v2's no-internal-processes rule when delegated, enforcing `memory.max`, `pids.max`, and `cpu.max` (verified live against delegated `/sys/fs/cgroup` with `ROB_REQUIRE_CGROUP_V2=1`), or degrading cleanly to `RlimitFallback` and recording typed `ResourceLimitsStatus` in `metadata.options["resource_limits"]`. Verified live as an unprivileged user across `tests/sandbox.rs` (`ROB_REQUIRE_NATIVE=1` + `ROB_REQUIRE_CGROUP_V2=1`), `tests/cargo_analyzer.rs`, `tests/cpp_analyzer.rs`, and `tests/integration/analyze.rs`, and in CI's `sandbox` job (`ROB_REQUIRE_BWRAP=1`, `ROB_REQUIRE_NATIVE=1`, and `systemd-run -p Delegate=yes ROB_REQUIRE_CGROUP_V2=1`).

### WP-3.6 — LLM sub-agents (L, ~5d)

**Spec refs:** §7.6, §5.3, §17.

Files: `robigus/src/analyzers/subagent.rs`, `robigus/src/analyzers/subagent/anchors.rs`, `robigus/src/cli.rs`.

Tasks:

- [x] Opt-in via config (endpoint and model); settle the final schema against the current `[subagent] enabled` placeholder. The endpoint MUST be added to the network allowlist explicitly.
- [x] Orchestrator: build context from README/build docs + file inventory; define the sandboxed execution and credential boundary required by spec §17, then call the API through the proxy and parse a structured response (path, start_line, end_line, summary, identifiers). A host-side `reqwest` call alone is not the required sandboxed sub-agent.
- [x] **Anchor verification**: define and enforce construct/AST-level verification as required by spec §7.6, not merely line/identifier presence; discard unverifiable claims and record the failure in `analysis_plan`.
- [x] **No-code-reproduction**: reject responses containing long verbatim quotes.
- [x] Evidence: `EvidenceMethod::LlmSubAgent`, confidence ≤ 79 (L3 cap); never sole evidence when a deterministic method exists — flag when it is.
- [x] Record `tool_invocation` with a scrubbed prompt digest; never place host secrets in prompt context.

Tests: `wiremock` mock LLM — valid anchors accepted, invalid anchors discarded, cap enforced, prompt-injection attempt (TSP content instructing exfiltration or policy changes) has no effect.

Acceptance: every §7.6 rule has a passing test.

**Status: met.** Implemented in `robigus/src/analyzers/subagent.rs` and `robigus/src/analyzers/subagent/anchors.rs`, wired into `Sandbox::run_subagent`, `ProxyTask::spawn_with_llm`, `SubagentCredentialSource`, `expand`, `Store::check`, `cli.rs` (`[subagent]`), `print`, `check`, and `export`. Enforces `https://` endpoints and explicit `[network]` allowlist entries in CLI config (without widening `ProxyPolicy::ports` for other tools), narrows per-run sandbox proxy egress exclusively to the configured `(host, port, path)`, runs `/usr/bin/python3 -I /robigus-shim/subagent.py` inside the read-only sandbox under `wall_clock` budgets with zero host credentials, caches optional `Bearer` credentials on the host with `CoreDumpGuard` + non-redirecting pinned-DNS `reqwest` + upstream response redaction, records host-computed `--prompt-sha256` and `--response-sha256` digests on `tool = "llm-sub-agent"` (propagating store errors and omitting raw non-2xx bodies from diagnostics), rejects verbatim code reproduction in $O(N + M)$, verifies AST/construct + exact word-boundary token anchors across CMake/Meson/Autoconf/Make/C/Cargo/Rust/Markdown, caps AST claims at L3 (`79`) and prose `DocSectionItem` claims at L1 (`39`), prevents LLM corroboration from raising deterministic edge confidence, rejects sole-LLM `crate`/`Cargo.toml` claims, marks markerless ambiguous roots (`AnalyzerId::Generic`) `Error` when documentation analysis fails to complete, and flags `[llm-only]` / `llm_only` edges across `print`, `print --why`, `check`, and DOT `export`. Verified with unit tests, fuzz harness coverage, `wiremock` + `ProxyTask` integration tests (`tests/subagent.rs`), live unprivileged `ROB_REQUIRE_NATIVE=1` sandbox execution, and `ROB_REQUIRE_BWRAP=1` + `ROB_REQUIRE_NATIVE=1` on the `ubuntu-26.04` CI runner.

### WP-3.7 — Validation strategy (M, ~2d)

**Spec refs:** §7.6, §8.1.

Tasks:

- [x] Re-analyze a node with a second method; diff the edge sets; record disagreements as findings (plan `detail` + report).
- [x] Cross-checks: `cargo metadata` vs `toml_edit`; `cargo metadata --filter-platform <triple>` vs unfiltered evaluation for target-specific deps.

Tests: fixture with a known divergence between methods.

**Status: met.** Implemented in `robigus/src/analyzers/validation.rs` and wired into `CargoAnalyzer` (both workspace roots and expanded transitive dependency nodes via `analyze_package`), `CppAnalyzer`, `AnalyzerLimits::{validate, max_validation_platforms}`, `AnalyzerOutput::validation_findings`, `ExpansionReport::validation_findings`, `metadata.options["validation_findings"]`, `Store::check` (`IntegrityReport::validation_disagreements`), `tsp-analyzer analyze --validate`, `[validation]` (`max_platforms <= 8`) in `config.toml`, and `tsp-analyzer check`. Provides general two-method edge-set diffing (`diff_node_edge_sets`), cross-checks unfiltered `cargo metadata` against `toml_edit` (catching `.cargo/config.toml` `paths` / `[patch]` target overrides and declaration mismatches on roots and expanded dependencies), runs sandboxed `cargo metadata --filter-platform=<triple>` for representative Ubuntu target triples against unfiltered `Evaluator` evaluation (filtering per-kind `DepKindInfo` targets and matching workspace members strictly by `workspace_members` + `manifest_path`, surfacing failed/skipped platform runs explicitly), and cross-checks static C/C++ `PkgConfig` version constraints against sandbox `pkg-config --modversion` and build-observation outputs. Verified against `tests/fixtures/validation_divergence` and regression tests in `tests/validation.rs` (including live unprivileged `ROB_REQUIRE_NATIVE=1` and `ROB_REQUIRE_BWRAP=1` CLI execution on the `ubuntu-26.04` CI runner).

---

## 7. Cross-cutting work

| Item | Where | Notes |
|---|---|---|
| MSRV CI job (1.97.1) | WP-1.1 | Updated from 1.93.1 to allow `gix` 0.91 / `faster-hex` 2.1 (resolving `heapless` RUSTSEC-2026-0574..0582) |
| `cargo deny` (licenses + advisories) | WP-1.1 | Passed in CI across M1–M3 and locally |
| Nightly fuzz CI job | WP-1.3, WP-3.1 | Scheduled/manual workflow (`fuzz.yml`) with predicate, dpkg, and `cpp_scanners` targets; fails if no targets are found and uploads crash artifacts on failure. Passed remotely after M1; `fuzz/` formatting and clippy are gated on every PR/push |
| Sandbox-capable CI job | WP-1.7, WP-2.1, WP-3.5 | Required unprivileged `ROB_REQUIRE_BWRAP=1` + `ROB_REQUIRE_NATIVE=1` + `systemd-run -p Delegate=yes ROB_REQUIRE_CGROUP_V2=1` job in the CI gate on `ubuntu-26.04` (bubblewrap ≥ 0.11, Landlock LSM, distribution `cargo`/`rustc`/`pkg-config`, `python3`). Passed in CI across M1–M3. The live proxy test needs `ROB_NETWORK_TESTS=1`, which the job does not set yet |
| Push-trigger CI | WP-1.1 | Build/test workflow triggers on pushes to `main` and PRs targeting `main` |
| rustdoc with examples | each WP | Every public item in `robigus` and `rapt` is documented, and both crates enable `#![warn(missing_docs)]` (CI's `-D warnings` makes a gap a failure). Key entry points have doctests (graph, predicates, dpkg, features, store, export, detection, fetch, sandbox); new APIs must keep this up |
| Workspace README | DoD | `README.md` at the workspace root gives an overview of both crates, a `tsp-analyzer` quickstart, library examples, sandbox host requirements, and the development workflow. Updated through M2 and M3 (`analyze`, `--sandbox native`, `--observe-build`, `[subagent]`, `--validate`) |
| Security policy | WP-1.1 | `robigus/SECURITY.md` with its own reporting path and sandbox scope; root `SECURITY.md` covers the workspace |
| Tag `v0.1.0` | DoD | After Definition of Done below |

## 8. Test matrix (spec §16 → work packages)

| §16 category | WPs |
|---|---|
| Unit tests | WP-1.2, WP-1.3, WP-1.4, WP-3.1–3.7 |
| Fixtures | WP-1.6, WP-2.4, WP-3.1, WP-3.4 (`cpp_observe_lib`), WP-3.7 (`validation_divergence`) |
| Snapshot tests (insta, redacted) | WP-2.2, WP-2.4, WP-3.1 |
| Property tests (proptest) | WP-1.2 (dpkg), WP-1.3 (predicates), WP-3.1 (`cpp` parsers), WP-3.6 (`subagent` anchor scanners) |
| Fuzzing (cargo-fuzz, nightly) | WP-1.3, WP-3.1 — predicate, dpkg comparator, and `cpp_scanners` targets configured (`fuzz.yml` nightly; fmt/clippy gated on PR/push) |
| Differential dpkg vs `dpkg --compare-versions` | WP-1.2 — implemented; skips with reason if dpkg unavailable |
| Store: migrations, round-trip, idempotent upsert | WP-1.4 |
| Resume / status transitions | WP-2.3, WP-2.5 |
| Limits → exit 5 | WP-2.3, WP-2.5 |
| Extraction hardening | WP-1.5, WP-2.6 (`.crate` archives) |
| Path containment | WP-2.2, WP-3.1 (`cpp`), WP-3.4 (`observation`), WP-3.6 (`subagent`) |
| Sandbox escape / fail-closed | WP-1.7, WP-3.5 |
| Integration (assert_cmd/predicates/tempfile) | WP-1.8, WP-2.5, WP-3.4, WP-3.6, WP-3.7 |
| HTTP mocking (wiremock) | WP-1.5, WP-2.1, WP-2.6 (sparse registry), WP-3.6 |
| CI gates (fmt/clippy/doc/test/audit/deny/MSRV) | WP-1.1 |

## 9. PR slicing

Proposed slicing only, not a record of actual PRs or merge state; each eventual PR must keep the full CI gate green.

| PR | Contents | Gate |
|---|---|---|
| 1 | WP-1.1 hygiene + CI additions | CI green, deny clean |
| 2 | WP-1.2 model + dpkg fix + solver cleanup | unit + property tests |
| 3 | WP-1.3 predicate engine (+ fuzz targets) | property + §4.5 examples |
| 4 | WP-1.4 store | store test suite |
| 5 | WP-1.5 fetch/extraction | hardening tests |
| 6 | WP-1.6 detection | fixture tests |
| 7 | WP-1.7 sandbox foundation | sandbox suite |
| 8 | WP-1.8 CLI skeleton | integration tests |
| 9 | WP-1.9 export | round-trip test; CI gate including the sandbox job green — **M1 done** |
| 10 | WP-2.1 proxy | proxy unit/wiremock tests; sandbox proxy integration tests; live smoke test |
| 10a | Spec amendment + WP-2.6 registry source input | registry wiremock and `.crate` hardening tests; redirect tests; CLI tests; live crates.io fetch |
| 10b | WP-2.6 registry authentication | auth-required wiremock registry; credential-source tests; token redaction and scoping tests |
| 11 | WP-2.2 cargo analyzer | snapshots |
| 12 | WP-2.3 expansion + `analyze` + `print --why` | resume/limit tests |
| 13 | WP-2.4 fixtures + WP-2.5 E2E | E2E green — **M2 done** |
| 14 | WP-3.1–3.3 cpp analyzer | fixture tests |
| 15 | WP-3.5 native sandbox | sandbox suite (native) |
| 16 | WP-3.4 build observation | observation tests |
| 17 | WP-3.6 LLM sub-agents | mock-LLM tests |
| 18 | WP-3.7 validation + docs sweep | full gate — **M3 done** |

## 10. Risk register

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| Unprivileged user namespaces blocked (stock Ubuntu AppArmor) | Tool unusable on some hosts | High on default installs | Fail-closed diagnostics (WP-1.7); document operator guidance; test the exit-4 path |
| Host IPC through sandbox mounts or inherited state | Offline sandbox could reach host services | Mitigated | Private `nodev` overlays, seccomp socket/keyring policy, descriptor sanitation; regressions for sockets, FIFOs, descriptors and keyrings run in the required sandbox job |
| Dpkg comparison/hash regressions | Hashed identities could behave incorrectly | Mitigated | UTF-8, `Eq`/`Hash`, differential, property, and fuzz-target coverage added; verify scheduled fuzz runs |
| Local cache contents tampered after publication | Cache hit returned as verified despite modified contents | Low (trusted-cache policy) | Spec §7.2: the cache is user-owned trusted state and must not be shared with less-trusted users |
| `cargo metadata` needs network + writable `CARGO_HOME` inside sandbox | Primary analyzer fails | Low (smoke test passes locally) | WP-2.1 proxy + tmpfs `CARGO_HOME`; live smoke test behind `ROB_NETWORK_TESTS=1` |
| Proxy breaks cargo TLS | Analysis fails | Low | CONNECT passthrough after host and SNI validation — no MITM; CA bundle overlaid read-only |
| Domain fronting or exfiltration through allowlisted hosts | Data leaves via a permitted endpoint | Medium | Documented residual risk; narrow `[network]` for untrusted analyses; every request logged |
| Host lacks `/usr/bin/python3` | Network-enabled analysis unavailable | Low on Ubuntu | Fails closed with `SandboxError::NetworkUnavailable`; offline analysis unaffected |
| `ON CONFLICT` vs partial unique indexes | Duplicate edges | Medium | Merge in Rust on constraint violation (WP-1.4) |
| insta snapshot churn across environments | CI flakiness | Medium | Redactions from day one (WP-2.4); review checklist |
| petgraph graph not serializable | Data loss on load | None by design | Store is source of truth; `load()` rebuilds the graph |
| LLM anchor verification false positives/negatives | Bad or dropped evidence | Mitigated | Construct/AST + exact word-boundary identifier verification across supported build, source, and documentation grammars (WP-3.6); unverifiable claims discarded and recorded in `analysis_plan`; L3 (`79`) / L1 (`39`) caps and non-sole-evidence rules bound impact |
| `gix` API churn | Build breakage | Low | Pin version; isolate behind `fetch.rs` |
| cargo-fuzz nightly job maintenance | CI noise | Low | Scheduled job, separate from the PR gate |
| CI runner lacks namespace support or a new enough bubblewrap | Sandbox job fails | Low on `ubuntu-26.04` (observed on `ubuntu-24.04`; resolved) | The required job sets `ROB_REQUIRE_BWRAP=1`, so missing support fails rather than skips; pinned to `ubuntu-26.04` with a bubblewrap ≥ 0.11 check; AppArmor restriction lifted only on the disposable VM |
| Host bubblewrap older than 0.11 (e.g. Ubuntu 24.04's 0.9.0) or absent | `--sandbox bwrap` unavailable | Mitigated | `--sandbox bwrap` fails closed with an explicit version diagnostic; `--sandbox auto` falls back automatically to the WP-3.5 native backend (`Landlock` + `seccomp` + namespaces) |
| Regex-based `build.rs` analysis false positives | Wrong edges | Medium | L2 confidence cap; build observation (WP-3.4) cross-checks |
| Private registries differ from crates.io (download-URL markers, index casing, extra `config.json` fields) | Registry fetches fail or hit the wrong URL | Medium | Implement the registry protocol's full `dl` rules, not crates.io's layout (WP-2.6); `wiremock` registries for each `dl` form; permissive `config.json` parsing |
| Registry token leaks (logs, errors, store, exports, other hosts, sandbox, core dumps) | Exposure of private source code | Medium without controls | WP-2.6 design: no token storage; per-registry host scoping; no forwarding on redirects or `http`; redacted `RegistryToken` zeroed on drop; core dumps disabled; tokens never enter the sandbox; canary-token tests across every output |
| Credential process misbehaves or hangs | Fetch blocks or leaks environment | Low | Argument vector without a shell; cleared environment; timeout; bounded output; stdout never logged |
| Dependencies hosted in authenticated registries | `cargo metadata` in the sandbox cannot resolve them | Medium for private-registry users | Recorded as declared-but-unresolved with a reason; in-sandbox authentication designed as a WP-2.2 follow-up |
| Unrestricted HTTP redirects (existing tarball and registry fetches) | Downgrade to `http`, or credentials sent to another host | Medium | WP-2.6 redirect policy for all fetches: at most 5 hops, no HTTPS-to-HTTP, no `Authorization` across hosts |
| Registry sources that are only available through git-protocol indexes | Cannot fetch from them | Low (crates.io and major registries offer sparse) | Explicit usage error suggesting the sparse URL; documented non-goal for v1 |

## 11. Definition of Done (Phase 1)

- [x] All M1–M3 work packages meet their acceptance criteria and are merged; the PR slicing above is illustrative, not a list of required PR numbers.
- [x] All four source inputs (git, tarball, local path, registry crate) fetch, verify, and cache as specified; registry fetches work against crates.io and against compatible private sparse registries, with and without authentication, and tokens never appear outside in-scope HTTPS `Authorization` headers.
- [x] `tsp-analyzer analyze` completes on positive fixtures; negative fixtures produce their expected rejection/status/exit code. `check`, `print` (incl. `--why`), and `export` work on the results.
- [x] Resume verified: interrupted run → re-run → all nodes `Complete`; identity mismatch → exit 3.
- [x] Limits verified: truncated graph → exit 5 with queryable non-`Complete` nodes.
- [x] Sandbox: fail-closed verified (exit 4 with diagnostics); bwrap and native backends pass the sandbox suite on a required capable runner; the allowlist proxy blocks non-allowlisted hosts. (Verified on `ubuntu-26.04` in CI with `ROB_REQUIRE_BWRAP=1`, `ROB_REQUIRE_NATIVE=1`, and `systemd-run -p Delegate=yes ROB_REQUIRE_CGROUP_V2=1`.)
- [x] Offline mode produces declared-but-unresolved graphs with `network_mode = "offline"`.
- [x] LLM sub-agents: opt-in only, anchor-verified, capped at L3, injection-resistant (tested).
- [ ] CI green on PR and push: fmt, clippy `-D warnings`, doc, test, audit, deny, MSRV 1.97.1; nightly fuzz running. (PR/push CI verified in run `48859231151`; `fuzz.yml` re-run pending after the `cpp_scanners` / `anchors.rs` UTF-8 escape fix.)
- [x] `robigus/Cargo.toml` carries full §18 metadata; `robigus/SECURITY.md` exists with its own reporting path (spec §17).
- [x] Differential and fuzz tests cover dpkg comparison; accepted-input and `Eq`/`Hash` fixes are implemented and verified in CI and nightly fuzz runs.
- [x] rustdoc complete for the current public API (enforced by `missing_docs`); README quickstart. Extended through M2 and M3 (`analyze`, `--sandbox native`, `--observe-build`, `[subagent]`, `--validate`).
- [x] Tag `v0.1.0` (commit `7b242e4`, "Phase 1 Complete").

## 12. Explicit non-goals during Phase 1

- No Ubuntu archive mapping, no `rapt` integration, no packaging templates (M4/M5).
- No cross-ecosystem version solving; no re-implementation of Cargo's resolver or feature unification.
- No `import` command (JSON export is lossless; import is future work).
- No ecosystems beyond Rust/Cargo and the C/C++/assembly used by Rust projects.
- No platforms other than `linux` expanded; unsupported architectures/platforms recorded as stubs only.
- No git-protocol registry indexes, and no version-requirement resolution ("latest", `^1.2`) for registry source inputs; registry inputs name an exact version in a sparse registry (WP-2.6).
- No token storage, `login`/`logout` commands, or use of Cargo's credential files, config or `CARGO_REGISTRIES_*` variables: robigus reads tokens only from its own configured sources (WP-2.6).
- No authentication for registry dependencies resolved inside the sandbox in Phase 1 (WP-2.2 follow-up).
