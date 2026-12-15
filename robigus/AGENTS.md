# robigus — Project Specification

## 1. Purpose and Scope

robigus is a modular Rust library and set of command-line tools for tracking, planning, and managing software dependency graphs. Its purpose is to plan Ubuntu packaging for arbitrary upstream software: it analyzes a target software project (TSP), discovers and recursively expands its complete dependency graph, and uses that graph to decide which dependencies can be satisfied from the Ubuntu archive and which must be packaged.

robigus is written in pure async Rust. It accepts a target software project as a Rust library call or through the `tsp-analyzer` command-line tool. The target may be supplied as:

- a URL to a version control repository,
- a URL to a source tarball,
- a local filesystem path, or
- a published crate version in a Cargo registry (crates.io or a compatible private registry).

### 1.1 Delivery phases

| Phase | Goal | Primary dependencies |
|---|---|---|
| 1. Dependency graph analysis (v1) | Discover the TSP's languages, build/test systems, targets, and complete transitive dependency graph; persist it to SQLite. | `cargo_metadata`, `toml_edit`, `gix`, `petgraph`, `rusqlite` |
| 2. Ubuntu archive mapping | Map every requirement onto a chosen Ubuntu series per architecture: classification (`Satisfied`, `SatisfiedWithVersionAdjustment`, `Missing`, `Unmapped`), selected archive packages, the derived Debian relationship data, and co-installability of the selections; persist the results (§12). | `rapt` (verified acquisition, structured queries, Contents indices), `dpkg-tool`, `ubuntu-info-rust`, `pubgrub` |
| 3. Packaging plan | Render packaging templates for the dependencies Phase 2 classified `Missing`, from Phase 2's relationship data, and order the packaging work (§13). | `rapt`, `ubucargo` |

**v1 comprises Milestones M1–M3 only** (§21): target software project analysis, dependency graph discovery and expansion, and persistence of the full dependency graph. v1 was released as `v0.1.0`. Ubuntu archive mapping (M4) and the packaging plan (M5) are Phase 2/3 work and are **not** part of the first release.

The Phase 2/3 boundary (decision 43): Phase 2 **computes** the Debian relationship data — the field (`Build-Depends` or `Depends`), `[arch]` restrictions, build-profile restrictions such as `<!nocheck>`, `:native`/`:any` qualifiers, and `${shlibs:Depends}` coverage. Phase 3 **renders** it into templates and orders the packaging. `ubucargo` is not yet a workspace member; it will be added when Phase 3 begins.

### 1.2 Non-goals for v1

- robigus does not build, install, upload, or publish packages.
- robigus does not modify the host's apt configuration or package database.
- robigus does not perform global cross-ecosystem version solving in Phase 1. It records the graph produced by ecosystem-native tooling and defers version selection to Phase 2/3.
- Platforms other than Linux are recorded but not expanded (see §4.4).
- Ecosystems other than Rust/Cargo and the C/C++/assembly used by Rust projects are out of scope for v1.
- Ubuntu archive mapping and packaging plans (M4/M5) are out of scope for v1.

## 2. Terminology

- **Target software project (TSP)**: the upstream project being analyzed.
- **Dependency graph**: a directed graph whose roots are the TSP (one or more, for example workspace members) and whose nodes are packages/artifacts; edges are dependency relationships.
- **Dependency mapping plan**: the per-node strategy used to discover and expand a node's dependencies (which analyzer, which inputs, which validation), persisted in the `analysis_plan` table.
- **Configuration**: a concrete combination of architecture, platform, enabled features, build profiles, environment, and Ubuntu series used to evaluate predicates.
- **Predicate**: a Boolean expression over configuration atoms that determines whether a dependency edge is active.
- **Requirement**: the *declared* dependency need (crate name, pkg-config module, header, soname, tool) together with its version constraint, independent of any resolved node.
- **Evidence**: the method, location, and confidence supporting a discovered node or edge.
- **Analysis status**: the per-node state of the analysis (`Not_Started`, `Started`, `Complete`, `Error`; §5.1).

## 3. Dependency Categories

Dependencies are categorized by how they are used. An edge carries a **set** of categories (`kinds`), not a single one, because a dependency may appear in multiple categories. For example, `gcc` may be both a dev-dependency (to compile tests) and a dependency (to compile the TSP).

- **dependencies** — needed to build or compile the TSP.
- **dev-dependencies** — needed only for compiling and running tests, examples, and benchmarks.
- **runtime-dependencies** — needed in the execution environment when the TSP runs, including interpreters, configuration files, data files, and similar components separate from the TSP itself.
- **build-dependencies** — required by build scripts (for example `build.rs`) or code generation (for example `.l`/`.lex`/`.flex` and `.y` files) before compiling the main package.

### 3.1 Mapping to Debian/Ubuntu packaging

| robigus category | Debian/Ubuntu field(s) |
|---|---|
| dependencies | `Build-Depends` (build); additionally `Depends` when the provider node ships an artifact that the built output consumes at runtime |
| dev-dependencies | `Build-Depends` excluded under the `nocheck` build profile (`<!nocheck>`); test-runtime dependencies via `debian/tests/control` |
| build-dependencies | `Build-Depends`, `Build-Depends-Arch`, `Build-Depends-Indep`, with `:native`/`:any` qualifiers for cross builds |
| runtime-dependencies | `Depends`, `Recommends`, `Suggests` |

The `Build-Depends` versus `Depends` decision is made in Phase 2/3 from the edge's kind set together with the **provider node's recorded `Target`s** and the ecosystem's linking conventions: a Rust crate compiled into the TSP is `Build-Depends` only, while a node providing a shared library that is linked dynamically contributes `Depends` as well. No separate per-edge linkage attribute is stored; the provider's targets are the source of truth.

The model MUST represent all four categories as a set per edge. The existing `DependencyKind` enum MUST gain a `Runtime` variant, and its `Normal` doc comment ("Needed for compilation and runtime") MUST be corrected: `Normal` means compiled/linked into the TSP; runtime needs are `Runtime`.

## 4. Dependency Predicates

Dependencies are annotated with predicates describing the conditions under which they are required. A dependency with no predicate is always required.

### 4.1 Predicate atoms

| Atom | Meaning | Example |
|---|---|---|
| `feature("name")` | Feature `name` enabled on the **current package** | `feature("serde")` |
| `feature("pkg/name")` | Feature `name` enabled on package `pkg` (qualified form for cross-package references) | `feature("serde/derive")` |
| `cfg("key" = "value")` | Cargo `cfg` key/value pair: `target_os`, `target_family`, `target_env`, `target_vendor`, `target_pointer_width`, `target_feature`, or custom `--cfg` keys | `cfg("target_env" = "musl")` |
| `arch("name")` | Machine architecture; `all` expands to the Ubuntu-supported set (§4.4) | `arch("amd64")` |
| `platform("name")` | Target OS/environment; only `linux` is expanded | `platform("linux")` |
| `build-profile("name")` | Debian build profile is active | `build-profile("nocheck")` |
| `env("NAME" = "value")` | Environment variable condition | `env("CC" = "clang")` |
| `series("name")` | Ubuntu series | `series("noble")` |
| `true` / `false` | Constants | `true` |

Cargo `cfg(...)` predicates (for example from `[target.'cfg(...)'.dependencies]`) are stored **verbatim** as `cfg` atoms — `cfg(unix)` becomes `cfg("target_family" = "unix")`, `cfg(target_arch = "x86_64")` becomes `cfg("target_arch" = "x86_64")`, and named target tables such as `[target.x86_64-unknown-linux-gnu.dependencies]` become `cfg("target" = "x86_64-unknown-linux-gnu")` — so that no information is lost. Debian architecture qualifiers are stored as `arch` atoms. `arch("amd64")` and `cfg("target_arch" = "x86_64")` evaluate identically against a `Configuration`, and the store MUST NOT rewrite between the two forms.

### 4.2 Grammar

Predicates form a complete Boolean expression language with `!`, `&&`, and `||`:

```ebnf
predicate   = disjunction ;
disjunction = conjunction { "||" conjunction } ;
conjunction = unary { "&&" unary } ;
unary       = "!" unary | "(" predicate ")" | atom ;
atom        = "feature" "(" string ")"
            | "cfg" "(" string "=" string ")"
            | "arch" "(" string ")"
            | "platform" "(" string ")"
            | "build-profile" "(" string ")"
            | "env" "(" string "=" string ")"
            | "series" "(" string ")"
            | "true" | "false" ;
```

Precedence: `!` binds tighter than `&&`, which binds tighter than `||`. An empty predicate is equivalent to `true`. Package-qualified features (`feature("pkg/name")`) are ordinary string atoms; the `/` carries no grammar meaning.

### 4.3 Representation and evaluation

- The in-memory representation MUST be a typed AST (`Predicate` enum), not a string.
- Predicates MUST be serialized with `serde` for persistence and interchange.
- The store MUST persist the AST (in a deterministic **canonical serialization**: constant folding, de-duplication of identical operands, and sorted operands under `&&`/`||`) used for equality, deduplication, and display. Canonicalization is a pure syntax transformation and MUST NOT alter semantics.
- No CNF or DNF is persisted. Equivalence and matching are done by AST equality and query-time evaluation. DNF MAY be computed on demand for enumeration and reporting, with a size guard (node or term cap) so pathological inputs cannot blow up.
- Evaluation MUST be lazy and memoized per `Configuration`; robigus MUST NOT enumerate the full cross-product of architectures, platforms, features, and profiles.
- The predicate parser MUST be fuzz-tested and property-tested (see §16).

### 4.4 Architecture and platform enumeration

- The internal representation is `MachineArch`: `Ubuntu(Architecture)` (from the `ubuntu-info-rust` crate), `All`, or `Unsupported(String)`.
- `All` is stored as-is and expands, at evaluation time, to every machine architecture defined by `ubuntu-info-rust`.
- The default analysis set is every `ubuntu-info-rust` architecture **except** `i386`: `amd64`, `amd64v3`, `arm64`, `armhf`, `ppc64el`, `riscv64`, `s390x`. `i386` is supported and can be enabled through configuration, but is not analyzed by default. This default is robigus's own; `rapt`'s query defaults are independent.
- Architectures outside the `ubuntu-info-rust` set are recorded as `Unsupported(name)` stubs — evidence that they were detected — and are never expanded. They display with an `_unsupported` suffix (for example `mips_unsupported`); the suffix is a display convention only and MUST NOT be the internal representation.
- robigus tracks only the `linux` platform. Other platforms are recorded as `Unsupported` stubs (for example `windows_unsupported`) and are not expanded.

### 4.5 Examples

- `rav1e`'s `asm` feature is available only on `amd64` and `arm64`:
  `feature("asm") && (arch("amd64") || arch("arm64"))`
- On `amd64`, `nasm` is required:
  `feature("asm") && arch("amd64")`
- On `arm64`, `gas` is required unless `CC=clang` is set:
  `feature("asm") && arch("arm64") && !env("CC" = "clang")`
- On `arm64` with `CC=clang`, `clang` is required:
  `feature("asm") && arch("arm64") && env("CC" = "clang")`
- Debian build-profile mapping: a test-only dependency is needed when `nocheck` is not active, i.e. `!build-profile("nocheck")`.
- Debian architecture qualifiers map directly: `foo [amd64 !arm64]` becomes `arch("amd64") && !arch("arm64")`.
- Cargo target-specific dependency: `[target.'cfg(any(target_os = "linux", target_family = "unix"))'.dependencies]` becomes `cfg("target_os" = "linux") || cfg("target_family" = "unix")`.

## 5. Dependency Graph Model

### 5.1 Nodes

A node is a concrete package instance identified by `PackageId` (name + version + source + ecosystem). The TSP is the root node; a project may have multiple roots (for example workspace members).

Source identity matches the persisted identity columns exactly (§11.2, §22.21): a git source is identified by its URL plus the exact commit (`SourceId.precise`) — the requested branch/tag/rev is stored (`source_reference`) but is not part of the identity, so the same commit requested by branch or by tag is one package; a tarball is identified by its URL plus its digest (`precise`, or the kind's `digest` when `precise` is unset); a Cargo registry package is identified by its normalized sparse index URL plus the `.crate` checksum (`precise`), whether it was fetched as the root or discovered as a dependency (§7.2, §8.1, §22.31); other sources compare structurally. The store rejects (`StoreError::Unrepresentable`) any `PackageId` that would not load back equal — in particular a version variant other than the one its ecosystem parses back to (SemVer for `rust`, dpkg for `ubuntu`, opaque otherwise).

```rust
pub struct Node {
    pub id: PackageId,
    /// Workspace-relative source directory, if the node exists in the analysis tree.
    pub path: Option<PathBuf>,
    pub status: AnalysisStatus,
    /// Features unified across the graph (Cargo resolver v2 semantics, §9).
    pub active_features: BTreeSet<String>,
    pub targets: Vec<Target>,
    pub provides: Vec<Provide>,   // virtual packages: name + optional version
    pub conflicts: Vec<Conflict>, // name + optional version constraint
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisStatus { NotStarted, Started, Complete, Error }
// Serialized exactly as "Not_Started", "Started", "Complete", "Error".
```

Analysis-status semantics:

- `Not_Started` — initial state; no analysis has been performed for this node.
- `Started` — analysis work has started but is not complete. The status MUST be persisted **before** work begins so an interrupted run can resume (§7.7).
- `Complete` — the node's analysis is complete. A node MAY be marked `Complete` only when every dependency edge it discovered resolves to a node that is also `Complete`. Edges with no target (unresolved requirements, §5.2) are exempt: they have no node to complete in Phase 1.
- `Error` — an error occurred that must be resolved before the analysis can complete; the failure is recorded in the node's `analysis_plan` rows.

### 5.2 Edges

An edge is a dependency relationship from a dependent node to a dependency node.

```rust
pub struct Edge {
    pub from: PackageId,
    /// `None` = unresolved requirement preserved for Phase 2.
    pub to: Option<PackageId>,
    pub requirement: Requirement,
    /// Set of categories; a dependency may serve several (§3).
    pub kinds: BTreeSet<DependencyKind>,
    /// Activation condition; default `true`.
    pub predicate: Predicate,
    pub confidence: u8,          // 0..=100
    pub evidence: Vec<Evidence>,
}

pub struct Requirement {
    pub kind: RequirementKind,   // Crate | PkgConfig | Header | Soname | Tool | Generic
    pub name: String,            // crate name, pkg-config module, header path, soname, tool name
    pub version_req: Option<VersionConstraint>,
}
```

An edge whose dependency cannot be resolved to a concrete node (for example a system library not yet mapped) has `to = None` and retains its requirement. This is how Phase 1 preserves information for Phase 2.

Merge policy: when two discoveries produce the same edge identity (same `from`, `to`, `requirement`, and `predicate`), their `kinds` sets are unioned, their evidence is merged, and the confidence is the maximum of the two. Conflicting discoveries are retained and reported rather than silently discarded.

### 5.3 Evidence and confidence

```rust
pub enum EvidenceMethod {
    Manifest,
    Lockfile,
    BuildScript,
    ToolOutput,
    SourceScan,
    Documentation,
    BuildObservation,
    LlmSubAgent,
    HumanOverride,
}

pub struct Evidence {
    pub method: EvidenceMethod,
    pub confidence: u8,          // 0..=100
    pub location: Option<SourceLocation>,
    pub detail: Option<String>,
}

pub struct SourceLocation {
    /// Workspace-relative file path.
    pub path: PathBuf,
    pub start_line: Option<u64>,
    pub end_line: Option<u64>,
}
```

Confidence is tiered on an L0–L4 ladder so that caps (for example for LLM evidence, §7.6) are enforceable:

| Tier | Confidence range | Meaning |
|---|---|---|
| L0 | 0–19 | Unsupported guess; MUST NOT be persisted as sole evidence |
| L1 | 20–39 | Documentation or naming heuristic only |
| L2 | 40–59 | Source scan with unverified anchors |
| L3 | 60–79 | Verified anchor or sandboxed tool output, not independently cross-checked |
| L4 | 80–100 | Cross-validated: two independent methods agree |

Merge policy: retain all evidence; an edge's confidence is the maximum of its evidence. `check` MUST validate that persisted evidence respects tier caps (in particular `LlmSubAgent` evidence MUST NOT exceed L3).

### 5.4 Required model changes

The existing `model.rs` MUST be extended as follows before M1 closes:

- Add `DependencyKind::Runtime`; convert `Dependency.kind` (and edges) to a kind **set** (`BTreeSet<DependencyKind>`).
- Replace `Dependency.platform: Option<String>` with a `Predicate`.
- Model Cargo feature syntax with a `FeatureExpr` type (`Simple("foo")`, optional-dependency `foo?`, dependency-feature `foo/bar`, `foo?/bar`, `dep:foo`); `Dependency.features` becomes `BTreeSet<FeatureExpr>`.
- Replace `Resolve`/`ResolvedNode` with a `DependencyGraph` backed by `petgraph` (node weight = `Node`, edge weight = `Edge`) plus a `PackageId → NodeIndex` index. The current `ResolvedNode.dependencies: BTreeSet<PackageId>` cannot carry `kind`, `requirement`, `predicate`, or `evidence`. `Resolve.root` becomes `BTreeSet<PackageId>` (multiple roots).
- Unify `PackageVersion::Debian` with `dpkg::DpkgVersion` — one parser, one ordering. First fix `DpkgVersion`: it derives `Eq` structurally while `Ord` compares semantically, so `1.02 != 1.2` under `==` while comparing `Equal` under `Ord` — a broken `Ord`/`Eq` contract that corrupts sorted containers. `PartialEq` MUST agree with `Ord`. Identity ordering (as used by `Ord` on `PackageId`) and semantic version ordering MUST remain separate concerns.
- Delete or replace `solver.rs`'s `debian_compare_versions` stub (currently always `Equal`); it must not survive the solver rework (§9).
- Add `SourceKind::Tarball { url, digest }` so tarball inputs (§7.1) are representable; `SourceKind::Path` MUST record a deterministic tree digest so local-path analyses are reproducible.
- Give `DpkgVersion::parse` a typed `thiserror` error instead of `String`.
- Make `PackageId`'s `Display` include ecosystem and source so logs and reports are unambiguous.

## 6. Architecture

```mermaid
flowchart TD
    A[Source input: git URL, tarball, path, registry crate] --> B[Fetch and verify]
    B --> C[Safe extraction]
    C --> D[Project detection]
    D --> E[Analyzer registry]
    E --> F[Per-node analysis in sandbox]
    F --> G[Evidence and confidence merge]
    G --> H[Transitive expansion queue]
    H --> F
    G --> I[SQLite graph store]
    I --> J[Phase 2: Ubuntu archive mapping via rapt]
    J --> K[Phase 3: packaging plan via ubucargo]
```

### 6.1 Components

- **Acquisition** (`fetch`): fetch repositories, tarballs, and registry crates (with registry authentication, §7.2.2); verify digests; cache by content hash.
- **Detection** (`detect`): identify languages, build systems, test systems, and analyzers with a confidence score.
- **Analyzers** (`analyzers`): per-ecosystem discovery of direct dependencies and artifacts.
- **Expansion** (`expand`): recursive work queue over nodes, deduplication, cycle detection (SCC), analysis-plan selection, per-node status tracking, and resumability.
- **Store** (`store`): SQLite persistence, schema migration, integrity checking, export.
- **Mapping** (`mapping`, Phase 2, §12): mapping runs over a persisted graph. Submodules: `run` (run lifecycle and resume), `applicability` (per-architecture residual predicates), `rules/` (`crate_rules`, `system`, `generic`, `overrides`, `implicit`, and the `curated.toml` data table), `classify`, `relationship` (Debian relationship derivation), `catalog` (in-memory archive catalog), `solver` (co-installability), and `report`.
- **Debian types** (`dpkg-tool` workspace crate, imported as `dpkg_tool`; Phase 2): dpkg version comparison (`DpkgVersion`, moved from `robigus/src/dpkg.rs`) and the Debian relationship grammar (§12.10), shared by `rapt` and `robigus`. `robigus::dpkg` re-exports it, so the public path is unchanged.
- **Archive access** (`rapt` workspace crate; Phase 2): verified archive acquisition, the content-addressed index cache, `Packages`/`Sources` parsing, structured queries, and `Contents` indices (§12.2–§12.4). `rapt` never depends on `robigus`; robigus policy (network allowlist, DNS checks) is injected through `rapt` APIs.
- **Plan** (`plan`, Phase 3): packaging classification and template generation.

### 6.2 Async model

- All public APIs that perform I/O are `async` and run on `tokio` (for example `ProjectTree::discover`, whose blocking walk runs in `spawn_blocking`). The deliberate exceptions are `ProjectAnalyzer::detect` and the free function `detect::detect`, which are synchronous by design: pure inspection of an in-memory `ProjectTree` with no I/O (§7.5).
- Network I/O uses `reqwest`; git uses `gix`. `gix` operations are blocking and MUST run inside `spawn_blocking`.
- Blocking work (SQLite, archive extraction, CPU-bound parsing) MUST run in `tokio::task::spawn_blocking`.
- CPU-bound analysis MAY use `rayon` inside a blocking task.
- Analyzers are `Send + Sync` and may run concurrently, subject to a configurable concurrency limit.

### 6.3 Recommended crates and tools

| Concern | Crate/tool | Phase |
|---|---|---|
| Async runtime | `tokio` | 1 |
| HTTP | `reqwest` | 1 |
| Git | `gix` | 1 |
| Archive extraction | `tar`, `flate2`, `xz2`, `zstd` | 1 |
| Derived index compression (rapt `Contents`) | `zstd` | 2 |
| Checksums | `sha2` | 1 |
| Rust metadata | `cargo_metadata`, `toml_edit` | 1 |
| Graph algorithms | `petgraph` | 1 |
| Core types | `serde`, `thiserror`, `semver`, `url`, `async-trait`, `ubuntu-info-rust` | 1 |
| SQLite | `rusqlite` (bundled), `rusqlite_migration` | 1 |
| CLI | `clap` | 1 |
| Logging | `tracing`, `tracing-subscriber` | 1 |
| Diagnostics | `miette` | 1 |
| File traversal | `walkdir`, `ignore` | 1 |
| pkg-config | `pkg-config` | 1 |
| ELF inspection | `goblin` | 1 |
| Sandbox | `landlock`, `nix`, `seccompiler`, `bubblewrap` (external) | 1 |
| Build-file parsing | `regex`, `tree-sitter` (later) | 1–2 |
| Ubuntu archive | `rapt`, `ubuntu-info-rust` (0.5 or later) | 2 |
| Debian versions and relationships | `dpkg-tool` (workspace crate) | 2 |
| Archive signature verification | `sequoia-openpgp` (LGPL-2.0-or-later) | 2 |
| Release date parsing (RFC 2822) | `jiff` | 2 |
| Constraint solving | `pubgrub` (MPL-2.0); `resolvo` (BSD-3-Clause) is the fallback, only with approval (decision 36) | 2 |
| Packaging templates | `ubucargo` | 3 |
| Testing | `insta`, `proptest`, `cargo-fuzz`, `wiremock`, `assert_cmd`, `predicates`, `tempfile` | 1 |

## 7. Target Software Project Analyzer (`tsp-analyzer`)

`tsp-analyzer` is the entry point. It is available as a Rust library and as a CLI.

### 7.1 Inputs

- Git URL (with optional branch, tag, or revision),
- tarball URL,
- local path,
- registry crate: a crate name and exact version in a Cargo sparse registry — crates.io by default, or a private registry that serves the same index and `.crate` formats, with or without authentication (§7.2, §22.30–33).

### 7.2 Acquisition and extraction

- Fetch into a content-addressed cache keyed by URL and digest (`--cache <PATH>`, default under the XDG cache directory). The cache is trusted local state owned by the invoking user: digests are verified when an entry is created, and a later hit is not re-verified. Anyone able to write the cache can alter analysis inputs, so it must not be shared with less-trusted users.
- **Checksum provenance**: registry `.crate` artifacts MUST be verified against the checksum recorded in the registry index (mandatory, never optional). Git sources MUST record the exact resolved commit; when a lockfile pins it, that revision is used. A bare tarball URL has no trusted digest unless one is supplied via configuration or CLI; robigus records the computed SHA-256 and marks the provenance `unverified` in metadata.
- Path inputs: a deterministic tree digest (hash over the canonical, sorted file list and contents) MUST be computed so local-path analyses are reproducible.
- Extract with `tar` plus `flate2`/`xz2`/`zstd`.
- Extraction MUST reject absolute paths, `..` traversal, symlinks escaping the destination, device nodes, and setuid/setgid entries; it MUST enforce entry-count and total-size limits (decompression-bomb protection).
- Never execute anything during extraction.
- **Download limits**: every HTTP download (tarballs, registry index entries and `.crate` files) has a connect timeout, a whole-request timeout, and a size cap; bodies are streamed and abandoned once over the cap, never buffered unbounded (`DownloadLimits`).
- **Git**: the whole clone, checkout, and submodule fetch is bounded by a wall-clock timeout, and the checked-out tree is held to the same entry-count and total-size limits as an extracted tarball (checked after checkout). Submodules are checked out recursively at the commit the superproject pins (`update = none` submodules are skipped), within depth and count limits. `.gitmodules` is untrusted: submodule names and paths are validated (no traversal, no symlink crossing) and only allowlisted URL schemes are fetched — `https` by default — so a hostile `file://` or `ssh://` URL cannot pull local repositories or use host credentials (`GitOptions`, §22.24). When a network policy is installed (§8.1 `FetchOptions::url_check`), each submodule URL must also pass it lexically (scheme, credentials, IP literals, port, allowlist), credentials in submodule URLs are never echoed into error messages, and `gix` HTTP redirects are disabled (`http.followRedirects = false`).
- **HTTP redirects** (every download: tarballs, registry index files and `.crate` files): at most 5 hops, and never from `https` to `http`. Redirects to other hosts are followed, because registries and release hosts use CDNs, but registry credentials are never forwarded to another host (§17). When a network policy is installed, every redirect target must pass it lexically before it is followed, and rejected redirect URLs are scrubbed of credentials before formatting errors.
- `FetchedSource::source_id()` pins the root's `SourceId.precise` to the recorded digest (resolved commit, archive digest, `.crate` checksum, or tree digest).

#### 7.2.1 Registry sources

A registry source names a crate and an exact version in a Cargo-compatible **sparse** registry (Cargo's [index format](https://doc.rust-lang.org/cargo/reference/registry-index.html)).

- **Index URL:** must be `sparse+https://…`. It is normalized by removing `sparse+`, lowercasing the scheme and host, dropping a default port, and adding a trailing slash; userinfo, a query or a fragment are rejected. A URL without the `sparse+` prefix is a **git** index in Cargo and is rejected with a hint to use the registry's sparse URL; git-protocol indexes are not supported. Plain `http` is accepted only through a library option for tests, never from the CLI or configuration. With no registry given, the index is crates.io.
- **crates.io identity:** crates.io is always `https://index.crates.io/`. Its legacy git URL, `https://github.com/rust-lang/crates.io-index` (with or without `registry+`), is mapped to that identity wherever it appears: source inputs, `Cargo.lock`, and `cargo metadata` output (§8.1).
- **Names and versions:** the version is exact (`semver::Version`); requirement operators and "latest" are rejected, so analyses are reproducible. Versions match ignoring build metadata, because an index may list each version only once ignoring build metadata; two records that differ only in build metadata make that crate's index malformed. The index file path uses the lowercased name; record names match case-insensitively and are reported as the index spells them. `-` and `_` are distinct (they name different index files); when a name is not found, the error suggests the other spelling. Names must be ASCII alphanumerics, `-` or `_`, start with a letter, and be at most 64 characters.
- **Index lookups:** `config.json` is requested first, then the crate's index file. A 404, 410 or 451 for the index file means the crate does not exist. Unknown `config.json` fields are ignored. Malformed lines for *other* versions, and records whose schema version `v` is above 2, are skipped; a malformed or duplicate record for the requested version is an error.
- **Download URL:** derived only from `config.json`'s `dl`, with the markers `{crate}`, `{version}`, `{prefix}`, `{lowerprefix}` and `{sha256-checksum}`; when `dl` contains none, `/{crate}/{version}/download` is appended. Substituted values are percent-encoded. Index records cannot override the download location.
- **Verification:** the record's `cksum` must be 64 hexadecimal characters, and the downloaded `.crate` MUST match it; the result has `Provenance::Verified`. A caller may also supply an expected SHA-256, which must equal `cksum`. The index itself is trusted over TLS, as in Cargo.
- **Yanked versions** are refused unless the caller explicitly allows them (`--allow-yanked`); an allowed yanked fetch is reported as yanked and, for `analyze`, recorded in the metadata options.
- **Cache and contents:** the cache entry is `crate/<cksum>`, separate from `tarball/`, so identical bytes from different registries share one entry. The `.crate` is a gzip tarball extracted with the same hardening and limits as any tarball; it MUST contain exactly one top-level entry, a directory named `<name>-<version>`, which becomes the source tree. Nothing in it is executed.
- **Offline:** a registry source can be served offline only when its checksum is supplied and that cache entry exists. The yanked state cannot be checked offline and is reported as unknown.
- **Cache identity:** a cache hit, online or offline, is used only if the cached `<name>-<version>` directory names the requested crate and version. Otherwise the fetch fails rather than returning another crate's source.
- **Network:** registry fetches run on the host, like git and tarball fetches, bounded by `DownloadLimits`. They do not use the sandbox proxy, and the analysis allowlist (§10.2) does not apply to them.

#### 7.2.2 Registry authentication

Private registries may require a token, as described by Cargo's [registry authentication](https://doc.rust-lang.org/cargo/reference/registry-authentication.html) and [credential provider protocol](https://doc.rust-lang.org/cargo/reference/credential-provider-protocol.html). A token grants access to private source code: it MUST NOT reach any host other than its registry, the database, exports, logs, error messages, the process list, the sandbox, or core dumps, and robigus MUST NOT store it.

- **When a token is used:** only for a registry whose `config.json` declares `"auth-required": true`, or that answers the unauthenticated `config.json` request with 401, in which case robigus obtains a token and retries `config.json` with it. A token is never obtained, read or sent for a registry that does not require one, including crates.io.
- **Sources:** each named registry in robigus's configuration (`[registries.<name>]`, §14) uses exactly one credential source:
  - an environment variable, `ROBIGUS_REGISTRY_<NAME>_TOKEN`, where `<NAME>` is the registry name uppercased with `-` replaced by `_` (the default);
  - a credential process implementing Cargo's credential provider protocol (a `get` request with operation `read`), given as an absolute path and argument vector and run without a shell, with a cleared environment except `PATH` and `HOME`, no inherited descriptors other than stdio, a timeout and a bounded response. Its stdout is parsed as protocol messages and never logged. Tokens it marks `cache: "never"` are not reused; `session` and `expires` tokens are cached in memory for the current process only, until expiry;
  - a token file at an absolute path, which MUST be a regular file owned by the invoking user, not reached through a symlink, and inaccessible to group and others (mode `0600` or stricter); the token is its first line. The path is opened one component at a time relative to the already-opened parent with `O_NOFOLLOW` (no check-then-open race), and the final open is non-blocking, so a FIFO or device is refused rather than hanging.
- **Never used:** Cargo's credentials file and configuration, `CARGO_REGISTRY_TOKEN`, `CARGO_REGISTRIES_*` variables, `.netrc`, or tokens on the command line. An index given directly with `--index` never uses credentials, so an ad-hoc URL cannot receive a token configured for a named registry.
- **Scoping:** a token is bound to its registry's normalized index URL. It is sent as the `Authorization` header only over `https`, and only to the index host and to the `dl` host from that registry's `config.json`. It is never sent on a redirect to another host, over `http`, or to any other host.
- **Handling:** tokens are held in a type that cannot be displayed, serialized or cloned, whose debug form is redacted, and which is zeroed when dropped. Every buffer robigus owns that holds token bytes — token-file and credential-process output (deserialized directly into a zeroizing buffer), the token itself, and the `Authorization` header bytes it hands to the HTTP client — is zeroed when dropped. This is best effort: the HTTP stack may copy header bytes into its own write buffers. Core dumps are therefore disabled **before** any token is read, and a token is refused if they cannot be disabled; they stay disabled for the lifetime of the process. The header value is marked sensitive so HTTP tracing omits it. Registry and credential-process error text is bounded, and any echo of the active token — including in a registry's `login_url` — is redacted.
- **Never recorded:** tokens and `Authorization` headers never appear in `FetchedSource`, the store, `tool_invocation`, exports, proxy logs, `tracing` output or error messages, and never enter the sandbox (§10.2).
- **Diagnostics:** 401 and 403 are reported distinctly (authentication required; token rejected or lacking access), naming the registry and the configured credential source but never the token. A `WWW-Authenticate: Cargo login_url="…"` challenge is shown so the user knows where to obtain a token. Requests are not retried in a loop.
- **Maintenance:** robigus has no `login` or `logout` commands; tokens are issued, rotated and revoked at the registry and its credential provider. Read-only, least-privilege tokens are recommended (`robigus/SECURITY.md`).

### 7.3 Detection

Detection uses marker files and produces a confidence score per signal:

| Marker | Signal |
|---|---|
| `Cargo.toml` | Rust/Cargo analyzer |
| `build.rs` | C/C++/assembly discovery inside the Rust analyzer |
| `CMakeLists.txt` | C/C++ strategy: CMake |
| `meson.build` | C/C++ strategy: Meson |
| `configure.ac` / `configure` | C/C++ strategy: Autotools |
| `Makefile` | C/C++ strategy: Make |
| `pyproject.toml` / `setup.py` | Python (future analyzer; recorded, not analyzed in v1) |
| `go.mod` | Go (future) |
| `package.json` | Node (future) |

v1 ships two analyzers: `cargo` and `cpp`. CMake, Meson, Autotools, and Make are **strategies inside the `cpp` analyzer**, not separate analyzers. Markers for future ecosystems are recorded in the analysis plan with status `Skipped` so the record shows what was seen but not analyzed.

Polyglot and monorepo projects MUST be supported: detection runs per subdirectory, and multiple analyzers may contribute to one project. Detection MUST skip `target/`, `vendor/`, `node_modules/`, `.git/`, and anything matched by the `ignore` crate's default rules. Crates under `vendor/` are analyzed only when referenced by an in-tree manifest; unreferenced vendored crates are not expanded. Workspace membership follows Cargo: `members` entries are globs whose `*` does not cross `/`, `exclude` entries are path prefixes that override `members`, and both are normalized (`./a` and `a/` name `a`). A Cargo package directory not reached by an ancestor workspace's `members` becomes a separate root only when it has its own `[workspace]` or is listed explicitly in an ancestor workspace's `exclude`; any other such package (test fixtures, examples) is recorded as a detection signal and a non-member crate, but is not a root. A package with no enclosing Cargo root (the top level, or an independent crate in a monorepo whose top level is not Cargo) is always a root. Root assignment MUST NOT depend on marker file names: markers attach to roots shallowest first.

The walk is bounded (`DetectionLimits`: a depth limit, default 64; an entry-count limit, default 500,000, whose violation fails detection; and a size cap on parsed build descriptions, default 1 MiB). Problems that do not stop detection — malformed, oversized, or unreadable manifests, invalid or escaping workspace entries, unreadable directories, reaching the depth limit — are recorded as `DetectionDiagnostic`s in the report and never silently change its meaning; a malformed manifest is treated as a plain (non-workspace) package.

### 7.4 Characteristics

The analyzer determines and records:

- project name and version;
- programming languages;
- build systems;
- testing systems;
- target machine architectures;
- target operating systems and platforms;
- the dependency mapping plan.

Detection infers what the tree alone shows (`ProjectCharacteristics`): name and version from the top-level Cargo manifest (or the only Cargo root; `workspace.package.version` when inherited), languages by file extension, analyzers and build systems from markers, and test systems from markers and build descriptions (Cargo's harness, CTest's `enable_testing()`/`add_test()`, Meson's `test()`, pytest's `conftest.py`/`pytest.ini`, Go's `*_test.go`). Target architectures and platforms are not inferable from markers; analyzers record them as predicates during analysis (§4, §8).

### 7.5 Analyzer registry

```rust
#[async_trait]
pub trait ProjectAnalyzer: Send + Sync {
    fn id(&self) -> AnalyzerId;
    /// Synchronous by design: pure marker inspection, no I/O.
    fn detect(&self, tree: &ProjectTree) -> Confidence;
    async fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<AnalyzerOutput, AnalyzerError>;
}
```

`AnalyzerOutput` contains discovered nodes (with status `Not_Started`), dependency edges, targets, provides/conflicts, evidence, analysis-plan rows, and follow-up expansion tasks. Analyzers MUST be deterministic given the same inputs and sandbox configuration.

### 7.6 Analysis strategies

The analysis plan selects one or more strategies per node:

- **Manifest** — parse declarative manifests (`Cargo.toml`, `pyproject.toml`, `package.json`).
- **Tool introspection** — run ecosystem tooling in the sandbox (for example `cargo metadata`).
- **Build observation** — execute a build or configure step in the sandbox and observe outputs (ELF `NEEDED` entries, `pkg-config` calls, generated files).
- **Documentation** — parse README and build instructions; optionally dispatch an LLM-assisted sub-agent for ambiguous projects.
- **Validation** — independently re-analyze a node, cross-check two analyzers, or dispatch a reviewer sub-agent.

In-process analyzers MUST be the default; sub-agents (out-of-process or LLM-assisted) are opt-in via configuration, run inside the same sandbox as any other analysis, and MUST record their evidence with method `LlmSubAgent`. The following rules apply to LLM sub-agents:

- **Line-level and AST anchor rule**: the sub-agent MUST return precise, continuous file paths with starting and ending lines for every claim. The orchestrator MUST parse these locations and verify that the referenced strings and constructs actually exist in the codebase before accepting the evidence. Claims that cannot be verified are discarded.
- **No-code-reproduction constraint**: to prevent token bloat and superficial pattern matching, sub-agents MUST NOT copy large chunks of source code into their reports. They MUST summarize the logic and map identifiers (variables, function signatures) rather than quoting exact text.
- **Confidence cap**: LLM-derived evidence MUST NOT exceed tier L3 (§5.3). It MUST NOT be the sole evidence for an edge when a deterministic method is available; when it is the only evidence, the edge is flagged in reports.
- Prompt-injection stance: TSP content is untrusted input to the sub-agent (§17). Sub-agents receive no host secrets or credentials, and no network access beyond the analysis allowlist (their LLM API endpoint must be added to the allowlist explicitly when enabled).

### 7.7 Recursive expansion

1. Start with the TSP root node or nodes.
2. For each node: create/refresh its `analysis_plan` rows, set status `Started` and **persist before work begins**, then run the chosen strategies in the sandbox.
3. Merge discovered edges and evidence (union `kinds`, max confidence, §5.2); upsert nodes and edges incrementally so the database always reflects progress.
4. Enqueue unresolved dependencies for expansion.
5. Deduplicate by `PackageId`; detect cycles with SCC analysis (cycles are legal — Cargo dev-dependency cycles — and are recorded, not errors); enforce configurable depth and node limits.
6. Mark a node `Complete` only when all of its targeted dependencies are `Complete` (unresolved requirements exempt, §5.1); failures mark the node `Error` with the cause recorded in its plan rows.
7. **Resume**: because one database is per analysis (§11), re-running `tsp-analyzer analyze` against an existing `--db` resumes the run: `Complete` nodes are skipped, `Started` nodes are re-analyzed, and `Error` nodes are retried after their cause is addressed. The recorded source identity (URI + digest), primary configuration, and network mode (`allowlist` vs `offline`) MUST match the request or the tool exits with code 3.
8. If limits stop expansion, the run finishes with an incomplete graph: exit code 5 is returned, and every non-`Complete` node remains queryable (§14).

## 8. Ecosystem Analyzers

### 8.1 Rust/Cargo (primary)

- Use `cargo_metadata` (`cargo metadata --format-version 1`) as the primary source; it handles workspace inheritance, target-specific dependencies, features, and resolved versions. It runs **in the sandbox with network access to the crates.io allowlist enabled by default** (§10), so the registry index can be fetched and updated. The invocation passes `--config` overrides pinning `build.rustc="/usr/bin/rustc"`, clearing `build.rustc-wrapper` and `build.rustc-workspace-wrapper`, pinning every in-tree `[registries.<name>]` `credential-provider` to Cargo's built-in in-process `cargo:token` provider (matching the key's TOML type, which also short-circuits `registry.global-credential-providers`), and setting `net.git-fetch-with-cli=false`, so an untrusted `.cargo/config.toml` cannot execute project-supplied binaries or external helpers during metadata probing. `toml_edit` is a fallback for offline runs (`--offline`); offline analyses produce declared-but-unresolved edges, record `network_mode = "offline"` in metadata, and carry reduced-confidence evidence.
- Use unfiltered `cargo metadata` (no `--filter-platform`) as the primary source so predicates for all targets are recorded. `cargo metadata --filter-platform <triple>` MAY be used in the Validation strategy to cross-check target-specific evaluation.
- Parse `[target.'cfg(...)'.dependencies]` (stored as `cfg` atoms, §4.1), optional dependencies, and feature syntax (`dep:foo`, `foo?/bar`) via `FeatureExpr`.
- Analyze `build.rs` for `cc`, `cxx`, `bindgen`, `pkg-config`, `cmake`, and `meson` usage, and for `cargo:` directives and the `links` key.
- Fetch registry crates as `.crate` tarballs (checksum-verified, §7.2.1); fetch git dependencies with `gix` (in `spawn_blocking`) at the exact commit recorded in `Cargo.lock`; read path dependencies from disk after verifying their recorded tree digest. Because dependency URLs come from untrusted project manifests and lockfiles, host-side dependency acquisition (`DependencyFetchPolicy`) rejects credential-bearing URLs unconditionally, consults the content-addressed cache first — a pinned hit needs no network and applies no network policy — and on a cache miss allows only `https` URLs on the default port whose literal DNS host is permitted by the analysis allowlist and resolves solely to public unicast addresses; an operator-configured registry is exempt on an **exact** index-URL match (and its same-origin `config.json` download endpoint and redirects, for that registry fetch only), which also permits a non-default https port and private networks. `file://`, `ssh://`, `http://`, credential-bearing URLs, IP literals, and git dependencies absent from or disagreeing with `Cargo.lock` are rejected or left declared-but-unresolved. URLs discovered *during* a fetch — git submodule URLs from the untrusted `.gitmodules`, the registry `config.json` download endpoint (template and substituted URL), and HTTP redirect targets — are checked against the same lexical policy (`FetchOptions::url_check`), and `gix` HTTP redirects are disabled.
- **Registry identity:** map Cargo's `source` strings to `SourceKind::CargoRegistry` with the §7.2.1 index-URL normalization, including crates.io's legacy git URL, which becomes `https://index.crates.io/`. Set each registry package's `SourceId.precise` to the `checksum` recorded in `Cargo.lock`, so a crate that is both the root and a dependency is one node (§5.1). A registry dependency without a lockfile checksum, or from another git-protocol index, is declared-but-unresolved with a recorded reason.
- **Authenticated registries:** registry tokens never enter the sandbox (§7.2.2, §10.2), so `cargo metadata` cannot read authenticated registries in Phase 1. Dependencies hosted in one are declared-but-unresolved, with a reason naming the registry; only genuine authentication or unconfigured-registry failures from `cargo metadata` take this path, never timeouts, signals, or unrelated errors.
- **Path containment and host file reads**: path dependencies MUST resolve only within the fetched source tree (resolving symlinks component-by-component before applying `..`). Host-side reads of manifests, `Cargo.lock`, `.cargo` configuration, and `build.rs` open each component with `O_NOFOLLOW` and `O_NONBLOCK`, refuse leaf symlinks and non-regular files (such as FIFOs or devices), enforce the size cap during the read, and format TOML errors without quoting raw file contents. A path dependency that escapes the analysis root (for example `path = "../../outside"`) MUST be rejected and recorded as an error on that node; the sandbox's source mount enforces the same rule at execution time.
- Record both the declared requirement and the resolved version.

### 8.2 C/C++/assembly within Rust projects

- Parse `build.rs`, `CMakeLists.txt`, `meson.build`, `configure.ac`, and `Makefile` for `find_package`, `pkg_check_modules`, `PKG_CHECK_MODULES`, `AC_CHECK_LIB`, `dependency()`, `target_link_libraries`, and `-l` flags. These build systems are strategies inside the `cpp` analyzer (§7.3).
- Scan `#include <...>` directives for system headers.
- Use `pkg-config` (the crate or the tool in the sandbox) to resolve module names.
- Record system dependencies as unresolved requirements (pkg-config module, header, soname) for Phase 2 mapping.

### 8.3 Future ecosystems

Python, Go, and Node analyzers are out of scope for v1 but MUST fit the same `ProjectAnalyzer` trait and evidence model.

## 9. Dependency Resolution Policy

Phase 1 is a **graph expansion** problem, not a global version-solving problem.

- Concrete versions come from ecosystem-native resolution: `cargo metadata` and `Cargo.lock` for Rust; declared requirements for system dependencies.
- For Cargo nodes, robigus MUST delegate resolution and **feature unification** to cargo itself (resolver v2, via `cargo metadata`) and record the unified result. robigus MUST NOT re-implement Cargo's resolver or feature-unification semantics. Offline fallback edges are declared-but-unresolved.
- **Feature provenance**: because edges carry predicates with package-qualified feature atoms (§4.1), robigus MUST be able to answer "which root feature activations cause this node/requirement to be present" by walking reverse edges and evaluating predicates. The CLI exposes this as `print --why` (§14).
- Phase 2 replaces the async `solver::DependencyProvider` sketch (the Phase 1 provider seam) with the synchronous, in-memory `mapping::catalog::ArchiveCatalog` (§12.11); `DependencyProvider` is removed. `ConflictPolicy` and `SemverCompatKey` are kept and used by the crate mapping rules; `SemverCompatKey` keys pre-1.0 versions by `major.minor` (and `0.0.x` by patch), because Cargo treats `0.1` and `0.2` as incompatible. Phase 1 deleted the greedy `ModularSolver` sketch, which was not a resolver.
- Phase 2 uses a CDCL solver (`pubgrub`, decision 36) to check that the selected archive packages are co-installable, with human-readable conflict explanations (§12.11). Classifications (§12.5) never depend on the solver.

## 10. Sandboxed Analysis

Fetched sources are untrusted. All analysis that executes project code MUST run in a sandbox.

### 10.1 Threat model

- Malicious or compromised upstream source code, build scripts, `configure` scripts, and tests.
- Network exfiltration or fetching of unexpected content.
- Prompt injection through untrusted content fed to LLM sub-agents (§7.6, §17).
- Resource exhaustion (CPU, memory, disk, process count).
- Writes to the host filesystem or access to host secrets.

### 10.2 Requirements

- Run as an unprivileged user in isolated namespaces (mount, PID, network, user).
- Prefer `bubblewrap` (`bwrap`) when available; otherwise use Landlock plus seccomp and namespaces via the `landlock` and `nix` crates. The bubblewrap backend requires bubblewrap ≥ 0.11 (read-only overlay support; Ubuntu 26.04+); an older `bwrap` counts as unavailable.
- `--sandbox <mode>` accepts `auto` (default: `bwrap` if available, else native), `bwrap`, or `native`. There is **no** `none` mode.
- **Fail closed**: if no sandbox can be established — for example unprivileged user namespaces blocked by AppArmor on stock Ubuntu, `bwrap` missing, or seccomp/namespace setup failure — the tool MUST exit with code 4, print `no sandbox available`, and include a detailed diagnostic listing every mechanism attempted and why each failed. (Operator guidance, not a tool mode: run robigus where namespaces are permitted, such as a configured CI runner.)
- Mount the source tree so the host directory can never be modified: read-only (`SourceMount::ReadOnly`, the default), or with an ephemeral tmpfs upper layer (`SourceMount::Scratch`, bubblewrap `--tmp-overlay`) for tools such as `cargo metadata` that generate `Cargo.lock` beside `Cargo.toml` when no lockfile was committed; provide writable tmpfs for build output and a writable `CARGO_HOME` inside the sandbox (required by `cargo metadata`).
- Do not expose the host home directory, SSH agent, environment secrets, or package manager credentials. Registry tokens (§7.2.2) are used only by host-side fetches and never enter the sandbox's environment, files or arguments.
- Network egress is restricted to the allowlist by default; `--offline` disables all egress, and configuration may narrow the allowlist further. Unrestricted, unproxied egress is never available.
- When egress is enabled, it MUST be mediated by an allowlisting forward proxy started by robigus and exposed to the sandbox (proxy environment variables), with direct egress blocked by the network namespace. The proxy validates CONNECT/SNI host names against the allowlist and logs every request.
  - Transport: the sandbox keeps its own network namespace. A fixed bootstrap (`/usr/bin/python3 -I -S` from the read-only runtime) binds `127.0.0.1:3128` inside it and passes the listening socket to robigus over a private socketpair before the workload starts; the workload holds neither. robigus serves that listener and connects upstream from the host.
  - Policy: HTTP/1.x `CONNECT` and absolute-form `GET`/`HEAD` `http://` requests only; literal DNS host names only (no IP literals); allowed ports (default 80, 443); the `Host` header must agree with the target; for `CONNECT`, the TLS ClientHello SNI must equal the `CONNECT` host, or the tunnel closes before any client byte is forwarded. Names resolving to any non-public address are refused. TLS is relayed unchanged (no MITM).
  - Logging: one JSON line per decision and per closed connection in `proxy.jsonl` in the invocation's log directory, mirrored as `tracing` events (target `robigus::proxy`).
- Default allowlist: `crates.io` subdomains (registry index and static/CDN hosts), `ubuntu.com` subdomains (archive, security, ports, changelogs), `github.com` subdomains (including codeload and release assets), `gitlab.com` subdomains, and `codeberg.org` subdomains. A configuration file or CLI parameter may add other hosts or remove defaults. Configuration: `[network] allowlist` replaces the defaults, `allow` adds hosts, and `deny` removes hosts; each entry covers its subdomains and denial always wins.
- Enforce wall-clock timeouts and cgroup v2 limits (memory, pids, CPU) when cgroup delegation is available; when it is not, fall back to timeouts and process limits and record that fact in metadata.
- Capture stdout and stderr and record the exact commands, environment (scrubbed), and tool versions for reproducibility (§11 `tool_invocation`).
- If a sandbox cannot be established, analysis MUST fail closed rather than run unsandboxed.

## 11. Dependency Graph Persistence

The SQLite file is the **source of truth** for one analysis of one target project and version. **One database is created per analysis**; re-running `analyze` against an existing database resumes that analysis (§7.7). Because there is exactly one analysis per database, the schema carries no `analysis_id` foreign keys.

### 11.1 Configuration

Use `rusqlite` with the `bundled` feature. All SQLite work runs inside `tokio::task::spawn_blocking` on a shared `Arc<Mutex<rusqlite::Connection>>`; `tokio-rusqlite` is unused. The mutex serializes access; reads (`load`, `check`) run inside deferred transactions so WAL readers see one consistent snapshot while an analysis writes. Schema migrations use the **`rusqlite_migration`** crate with `PRAGMA user_version`; there is no `schema_version` table. Apply:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA mmap_size = 268435456;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
```

WAL mode also allows `check`, `print`, and `export` to read a database while an analysis is writing it.

### 11.2 Schema (v1, `user_version = 1`)

```sql
CREATE TABLE metadata (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    robigus_version TEXT NOT NULL,
    project_name    TEXT NOT NULL,
    project_version TEXT NOT NULL,
    source_kind     TEXT NOT NULL,
    source_uri      TEXT NOT NULL,
    source_digest   TEXT NOT NULL DEFAULT '',
    configuration   TEXT NOT NULL,  -- JSON: primary Configuration used for analysis
    toolchain       TEXT NOT NULL,  -- JSON: tool name -> version (cargo, rustc, pkg-config, cc, ...)
    network_mode    TEXT NOT NULL,  -- 'allowlist' | 'offline'
    sandbox_mode    TEXT NOT NULL,  -- 'bwrap' | 'native'
    options         TEXT NOT NULL,  -- JSON: AnalysisOptions as applied
    created_at      TEXT NOT NULL,  -- RFC 3339, UTC
    updated_at      TEXT NOT NULL   -- RFC 3339, UTC
);

CREATE TABLE package (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    ecosystem       TEXT NOT NULL,
    source_kind     TEXT NOT NULL,
    source_uri      TEXT NOT NULL DEFAULT '',
    source_precise  TEXT NOT NULL DEFAULT '',  -- git commit / tarball digest / .crate checksum; part of identity
    source_reference TEXT NOT NULL DEFAULT '', -- git only: 'default' | 'branch:<n>' | 'tag:<n>' | 'rev:<r>'; NOT identity
    is_root         INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'Not_Started',
    active_features TEXT NOT NULL DEFAULT '[]', -- JSON array of unified feature names
    path            TEXT NOT NULL DEFAULT ''    -- workspace-relative source dir; '' if none
);
CREATE UNIQUE INDEX idx_package_identity ON package
    (name, version, ecosystem, source_kind, source_uri, source_precise);
CREATE INDEX idx_package_name   ON package (name);
CREATE INDEX idx_package_status ON package (status);

CREATE TABLE dependency_edge (
    id               INTEGER PRIMARY KEY,
    from_package_id  INTEGER NOT NULL REFERENCES package(id) ON DELETE CASCADE,
    to_package_id    INTEGER REFERENCES package(id) ON DELETE SET NULL,
    requirement      TEXT NOT NULL,
    requirement_kind TEXT NOT NULL,   -- 'crate' | 'pkg_config' | 'header' | 'soname' | 'tool' | 'generic'
    version_req      TEXT NOT NULL DEFAULT '',
    kinds            TEXT NOT NULL,   -- JSON array of DependencyKind (a set)
    predicate        TEXT NOT NULL,   -- canonical serialization of the Predicate AST
    confidence       INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    evidence         TEXT NOT NULL    -- JSON array of Evidence
);
CREATE UNIQUE INDEX idx_edge_resolved ON dependency_edge
    (from_package_id, to_package_id, requirement, requirement_kind, version_req, predicate)
    WHERE to_package_id IS NOT NULL;
CREATE UNIQUE INDEX idx_edge_unresolved ON dependency_edge
    (from_package_id, requirement, requirement_kind, version_req, predicate)
    WHERE to_package_id IS NULL;
CREATE INDEX idx_edge_from           ON dependency_edge (from_package_id);
CREATE INDEX idx_edge_to             ON dependency_edge (to_package_id);
CREATE INDEX idx_edge_requirement_kk ON dependency_edge (requirement_kind);

CREATE TABLE package_target (
    id         INTEGER PRIMARY KEY,
    package_id INTEGER NOT NULL REFERENCES package(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,              -- full serialized TargetKind (includes soname for shared libraries)
    soname     TEXT NOT NULL DEFAULT '',   -- denormalized for soname lookups (Phase 2)
    path       TEXT NOT NULL DEFAULT ''    -- Target.path; '' if none; NOT part of the unique index
);
CREATE UNIQUE INDEX idx_target_unique ON package_target (package_id, name, kind, soname);
CREATE INDEX idx_target_name ON package_target (name);

CREATE TABLE package_provides (
    id         INTEGER PRIMARY KEY,
    package_id INTEGER NOT NULL REFERENCES package(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    version    TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX idx_provides_unique ON package_provides (package_id, name, version);
CREATE INDEX idx_provides_name ON package_provides (name);

CREATE TABLE package_conflicts (
    id          INTEGER PRIMARY KEY,
    package_id  INTEGER NOT NULL REFERENCES package(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    version_req TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX idx_conflicts_unique ON package_conflicts (package_id, name, version_req);

CREATE TABLE analysis_plan (
    id           INTEGER PRIMARY KEY,
    package_id   INTEGER REFERENCES package(id) ON DELETE CASCADE, -- node rows
    root_path    TEXT,              -- detection rows: workspace-relative root dir ('' = top level)
    analyzer     TEXT NOT NULL,     -- 'cargo' | 'cpp' | 'python' | 'go' | 'node'
    strategy     TEXT NOT NULL CHECK (strategy IN       -- §7.6 strategies
                     ('manifest', 'tool_introspection', 'build_observation',
                      'documentation', 'validation')),
    build_system TEXT NOT NULL DEFAULT '' CHECK (build_system IN
                     ('', 'build_script', 'cmake', 'meson', 'autotools', 'make')),
    status       TEXT NOT NULL CHECK (status IN
                     ('Pending', 'Running', 'Complete', 'Failed', 'Skipped')),
    attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    error        TEXT,
    detail       TEXT,
    updated_at   TEXT NOT NULL,
    CHECK ((package_id IS NULL) <> (root_path IS NULL))  -- exactly one subject
);
CREATE UNIQUE INDEX idx_plan_package ON analysis_plan
    (package_id, analyzer, strategy, build_system) WHERE package_id IS NOT NULL;
CREATE UNIQUE INDEX idx_plan_root ON analysis_plan
    (root_path, analyzer, strategy, build_system) WHERE package_id IS NULL;
CREATE INDEX idx_plan_status ON analysis_plan (status);

CREATE TABLE tool_invocation (
    id           INTEGER PRIMARY KEY,
    package_id   INTEGER REFERENCES package(id) ON DELETE SET NULL,
    tool         TEXT NOT NULL,     -- e.g. 'cargo metadata'; LLM sub-agent calls use 'llm-sub-agent'
    argv         TEXT NOT NULL,     -- JSON array; secrets scrubbed
    env          TEXT NOT NULL,     -- JSON object; secrets scrubbed
    tool_version TEXT,
    sandbox_mode TEXT NOT NULL,
    exit_status  TEXT NOT NULL,
    started_at   TEXT NOT NULL,
    duration_ms  INTEGER NOT NULL,
    log_path     TEXT               -- workspace-relative path to full stdout/stderr
);
CREATE INDEX idx_invocation_package ON tool_invocation (package_id);
```

Schema conventions:

- JSON columns (`configuration`, `toolchain`, `options`, `kinds`, `predicate`, `evidence`, `active_features`) are serde-serialized model types; the store MUST validate them on load, and a parse error is an integrity failure.
- Nullable TEXT columns that participate in unique indexes (`path`, `soname`, `version`, `version_req`) are stored as `''` when absent so uniqueness holds (SQLite treats NULLs as distinct in unique indexes).
- The two partial unique indexes on `dependency_edge` make re-runs idempotent upserts and prevent duplicate edges on resume.

### 11.3 Migrations and integrity

- Schema changes MUST be versioned and applied through `rusqlite_migration` using `PRAGMA user_version`; migrations are forward-only. Opening a database with a **newer** schema version MUST fail with exit code 3.
- `tsp-analyzer check` MUST verify:
  - the schema version;
  - `PRAGMA foreign_key_check`;
  - no duplicate package identities (enforced by unique index, re-verified);
  - every `predicate`, `kinds`, `evidence`, `active_features` JSON value parses into its model type;
  - confidence values are within `0..=100` and within tier caps (in particular `LlmSubAgent` ≤ L3);
  - status invariants: a `Complete` node's targeted dependencies are `Complete`; `Started`/`Error` nodes have at least one plan row and `Error` nodes have a recorded error;
  - informational findings: unresolved requirements grouped by `requirement_kind`, cycles (SCCs with more than one node, plus any node with an edge to itself), and orphan nodes (no incoming edges and not a root).
- JSON export MUST be lossless with respect to the graph model (everything needed to reconstruct the `Analysis`); DOT export is a lossy visualization. A lossless `import` is future work.
- Losslessness applies to the model values the schema can represent. The store rejects (`StoreError::Unrepresentable`) — rather than silently altering — non-UTF-8 or empty optional paths, empty provide versions, version constraints whose stored text would not parse back identically, and JSON values (metadata options, predicates) nested beyond the default `serde_json` decoder limit. `Some(VersionConstraint::Any)` is stored as the sentinel `@any`, distinct from `''` (absent). Everything the store accepts round-trips exactly through JSON export and `AnalysisSnapshot::to_analysis`.

### 11.4 Schema v2 (`user_version = 2`): archive mapping

Schema v1 was released with `v0.1.0`, so per decision 22 Phase 2 adds **migration 2**, which creates new tables and leaves every v1 table unchanged. `Store::open` migrates v1 databases automatically; an older `tsp-analyzer` opening a v2 database exits 3 (`SchemaTooNew`).

```sql
-- v2 (migration 2): Ubuntu archive mapping (§12). Phase 1 tables unchanged.
CREATE TABLE mapping_run (
    id               INTEGER PRIMARY KEY,
    series           TEXT NOT NULL,             -- codename, e.g. 'noble'
    pockets          TEXT NOT NULL,             -- JSON sorted array
    components       TEXT NOT NULL,             -- JSON sorted array
    architectures    TEXT NOT NULL,             -- JSON sorted array of mapped arches
    primary_arch     TEXT NOT NULL,
    contents_mode    TEXT NOT NULL CHECK (contents_mode IN ('primary', 'all')),
    target_component TEXT NOT NULL DEFAULT 'universe'
                     CHECK (target_component IN ('main', 'restricted', 'universe', 'multiverse')),
    archive_source   TEXT NOT NULL,             -- JSON: mirror bases or snapshot id (never credentials)
    archive_digest   TEXT NOT NULL,             -- SHA-256 over the run's sorted mapping_index rows
    graph_digest     TEXT NOT NULL,             -- SHA-256 over the canonical graph at run start
    options          TEXT NOT NULL DEFAULT '{}',-- JSON MappingOptions incl. overrides digest, limits
    status           TEXT NOT NULL CHECK (status IN ('Started', 'Complete', 'Incomplete', 'Error')),
    error            TEXT,
    tool_versions    TEXT NOT NULL,             -- JSON {"robigus": .., "rapt": ..}
    started_at       TEXT NOT NULL,
    finished_at      TEXT
);
CREATE INDEX idx_mapping_run_key ON mapping_run (series, architectures, archive_digest, graph_digest);

CREATE TABLE mapping_index (                    -- archive provenance (§12.2)
    id           INTEGER PRIMARY KEY,
    run_id       INTEGER NOT NULL REFERENCES mapping_run(id) ON DELETE CASCADE,
    archive_role TEXT NOT NULL CHECK (archive_role IN ('primary', 'ports', 'security')),
    kind         TEXT NOT NULL CHECK (kind IN ('in_release', 'packages', 'sources', 'contents')),
    suite        TEXT NOT NULL,
    component    TEXT NOT NULL DEFAULT '',
    arch         TEXT NOT NULL DEFAULT '',
    url          TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    size         INTEGER NOT NULL CHECK (size >= 0),
    release_date TEXT NOT NULL,
    valid_until  TEXT,
    signer       TEXT NOT NULL DEFAULT ''       -- primary-key fingerprint (in_release rows)
);
CREATE UNIQUE INDEX idx_mapping_index_unique
    ON mapping_index (run_id, archive_role, kind, suite, component, arch);

CREATE TABLE edge_applicability (               -- §12.9; one row per (run, edge)
    id                INTEGER PRIMARY KEY,
    run_id            INTEGER NOT NULL REFERENCES mapping_run(id) ON DELETE CASCADE,
    edge_id           INTEGER NOT NULL REFERENCES dependency_edge(id) ON DELETE CASCADE,
    applicable_arches TEXT NOT NULL,            -- JSON sorted subset of mapping_run.architectures
    in_project        INTEGER NOT NULL DEFAULT 0 CHECK (in_project IN (0, 1)),
    needed            INTEGER NOT NULL DEFAULT 0 CHECK (needed IN (0, 1)),
    relationships     TEXT NOT NULL DEFAULT '[]' -- JSON Vec<DebRelationship>, one per Debian field (§12.10)
);
CREATE UNIQUE INDEX idx_applicability_unique ON edge_applicability (run_id, edge_id);
CREATE INDEX idx_applicability_edge ON edge_applicability (edge_id);

CREATE TABLE requirement_mapping (              -- one row per (run, edge, applicable arch)
    id             INTEGER PRIMARY KEY,
    run_id         INTEGER NOT NULL REFERENCES mapping_run(id) ON DELETE CASCADE,
    edge_id        INTEGER NOT NULL REFERENCES dependency_edge(id) ON DELETE CASCADE,
    arch           TEXT NOT NULL,
    residual       TEXT NOT NULL DEFAULT 'true',-- canonical residual Predicate for this arch (§12.9)
    classification TEXT NOT NULL CHECK (classification IN
                       ('satisfied', 'satisfied_with_version_adjustment', 'missing', 'unmapped')),
    selections     TEXT NOT NULL DEFAULT '[]',  -- JSON Vec<ArchiveSelection> (§12.7)
    adjustment     TEXT,                        -- JSON VersionAdjustment
    alternatives   TEXT NOT NULL DEFAULT '[]',  -- JSON ranked ArchiveCandidate list
    annotations    TEXT NOT NULL DEFAULT '[]',  -- JSON sorted set of MappingAnnotation
    confidence     INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    evidence       TEXT NOT NULL,               -- JSON array of MappingEvidence
    reason         TEXT
);
CREATE UNIQUE INDEX idx_mapping_unique ON requirement_mapping (run_id, edge_id, arch);
CREATE INDEX idx_mapping_class ON requirement_mapping (run_id, classification);
CREATE INDEX idx_mapping_edge ON requirement_mapping (edge_id);

CREATE TABLE solver_result (                    -- §12.11
    id              INTEGER PRIMARY KEY,
    run_id          INTEGER NOT NULL REFERENCES mapping_run(id) ON DELETE CASCADE,
    root_package_id INTEGER NOT NULL REFERENCES package(id) ON DELETE CASCADE,
    arch            TEXT NOT NULL,
    scope           TEXT NOT NULL CHECK (scope IN ('build', 'build_nocheck', 'runtime')),
    status          TEXT NOT NULL CHECK (status IN ('solved', 'unsatisfiable', 'limit_exceeded', 'skipped')),
    selection       TEXT NOT NULL DEFAULT '[]', -- JSON [{package, version, arch}]
    explanation     TEXT,                       -- JSON derivation tree + rendered text
    stats           TEXT NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX idx_solver_unique ON solver_result (run_id, root_package_id, arch, scope);
CREATE INDEX idx_solver_root ON solver_result (root_package_id);
```

- Per-architecture facts (residual, selections, classification) live on `requirement_mapping`; the merged Debian relationships live on `edge_applicability`, which has exactly one row per edge per run, so an edge applicable only to non-primary architectures still has its relationship.
- Foreign-key columns are indexed so `ON DELETE CASCADE` does not scan whole tables. The §11.2 conventions apply: JSON columns are validated on load (a parse failure is an integrity failure), and absent unique-index text columns are `''`.
- **Integrity.** `check` additionally verifies, per run: JSON validity; the classification and annotation enums; the §12.8 confidence caps; every row's `arch` is one of its run's architectures; `in_project` edges have no mapping rows; selection presence per classification (§12.7); every stored relationship parses with `dpkg-tool` and there is at most one per Debian field; `Unmapped` rows carry a reason; and L4 rows have two index-backed methods or an override. Stale runs and `Started` runs are informational findings.
- **Export.** `AnalysisSnapshot` gains `mapping_runs` with `#[serde(default, skip_serializing_if = "Vec::is_empty")]`, so snapshots of unmapped analyses serialize exactly as in v1 and v1 JSON still loads; there is no format-version field. `tsp-analyzer export --format json` includes every run; `tsp-mapper export` writes one.

## 12. Ubuntu Archive Mapping (Phase 2)

Phase 2 maps every requirement in a persisted Phase 1 graph onto a chosen Ubuntu series, per architecture, and records the result as a **mapping run** in the same database (schema v2, §11.4). For each requirement and architecture it records a classification, the selected archive packages, ranked alternatives, a version adjustment where relevant, a confidence score with evidence, and annotations. Per edge it derives the Debian relationship data that Phase 3 renders, and per TSP root it checks that the selections are co-installable. It is delivered by `tsp-mapper` (§14.1) and `robigus::mapping` (§15.1). The implementation plan is [`plans/phase_2_plan.md`](plans/phase_2_plan.md); where it and this section disagree, this section wins.

### 12.1 Ground rules

- **Fail closed on archive trust** (§12.2). An index whose `InRelease` signature or SHA-256 does not verify is never parsed. If required archive data is unavailable or unverifiable, `tsp-mapper` exits 6 and reports every index and mirror it tried.
- **Archive content is data, never code.** Phase 2 executes nothing from the archive or the TSP and needs no sandbox. Every archive parser is size-capped, fuzzed, and MUST NOT panic on malformed input.
- **The Phase 1 graph is read-only.** Mapping rows reference nodes and edges; they never add Ubuntu nodes, fill an edge's `to`, or rewrite anything else (decision 35).
- **Determinism.** The same graph digest, archive digest, and options MUST produce byte-identical mapping rows. Every tie-break is a documented total order (§12.7).
- **No host apt state.** Nothing reads or writes `/etc/apt`, `/var/lib/apt`, or the host package database. A host keyring file is read only when configured explicitly.
- **`rapt` stays standalone**: a library and CLI that never depends on `robigus`. robigus policy is injected through `rapt` APIs, and `rapt` library code logs with `tracing`, never `println!`/`eprintln!`.

### 12.2 Archive trust and acquisition (`rapt`)

Mirrors, transport (archive mirrors are `http://` by default, as in apt), and redirect targets are untrusted. The local cache is untrusted for integrity: corrupt, truncated, stale, or tampered files must never be parsed as verified data (§12.3 defines what the cache does and does not protect against). The trust anchor is the Ubuntu archive signing keyring.

**Input validation.** Every value that becomes part of a URL or a cache path is validated **before** it is used:

- A series code name, whether given by the user, read from an analysis database, or taken from a signed `Codename`, MUST be 1–32 bytes: an ASCII lowercase letter followed by ASCII lowercase letters or digits (`rapt::types::is_valid_codename`). Suites are a valid code name plus an optional `-<pocket>` from `ubuntu-info-rust`'s pocket set. Anything else is a usage error (exit 2), never a request.
- A SHA-256 digest MUST be exactly 64 lowercase hexadecimal characters.
- An index path taken from the signed `SHA256` table MUST be relative, consist of non-empty `/`-separated segments of `[A-Za-z0-9._+-]`, contain no `.` or `..` segment, and name an index kind rapt requests (`Packages`, `Sources`, `Contents-<arch>`, with an optional `.xz`/`.gz` suffix); other entries are ignored.
- Architecture and component names come only from `ubuntu-info-rust`'s enums.

Per suite (for example `noble-updates`), on each archive that serves it (`primary`, `ports`, `security`):

1. Fetch `dists/<suite>/InRelease` (size-capped, default 16 MiB). rapt never fetches the `dists/devel` alias (§12.12).
2. Verify it in-process with `sequoia-openpgp` under `StandardPolicy`: at least one valid signature from a key in the configured keyring. The primary-key fingerprints of **every** valid signature are recorded, uppercase hexadecimal, sorted and comma-joined, so provenance is deterministic when the archive is signed by more than one key.
   - **Only verified bytes are parsed.** The Release parser consumes the verifier's plaintext output, never the raw HTTP body. More than one signed message, or non-whitespace text before or after the signed block, is rejected.
   - Normal mode verifies as of now. Snapshot mode verifies as of the snapshot timestamp: a key that expired or was rotated out after that time still verifies; a key revoked as compromised (or with an unspecified reason) never does.
   - Detached `Release` + `Release.gpg` is not supported.
3. Parse the signed fields (`Origin`, `Suite`, `Codename`, `Date`, `Valid-Until`, `Architectures`, `Components`, `Acquire-By-Hash`, `SHA256`). `Date` and `Valid-Until` are RFC 2822 dates; an unparseable date is a verification error. `Codename` and `Suite` MUST equal the requested series and suite; an expired `Valid-Until` fails (except in snapshot mode, or offline with `--allow-expired-release`); a `Date` older than the cached `InRelease` for the same mirror and suite is a rollback and fails.
4. An index the signed Release does not list is **not published**, which is not an error (for example an architecture not built for a pocket).
5. Download indices by hash (`by-hash/SHA256/<digest>`) when `Acquire-By-Hash: yes`, otherwise by name. Downloads are capped (default 512 MiB compressed). Size and SHA-256 are verified **before** decompression; decompression is capped in bytes (default 2 GiB) and ratio (default 200:1). Preference: `.xz`, then `.gz`, then uncompressed. Connect and request timeouts are configurable.

Further requirements:

- **Keyring.** The default is an embedded copy of Ubuntu's archive keyring, checked against the host's `ubuntu-archive-keyring.gpg` on the Ubuntu CI runner to detect rotation. `[archive] keyring` (rapt `--keyring`) replaces it; the path MUST be absolute in configuration, and the file is opened without blocking, MUST be a regular file, and is size-capped (default 1 MiB). Expired or revoked keys are rejected by policy.
- **Mirrors and snapshots.** `primary`, `ports`, and `security` base URLs default from `ubuntu-info-rust`; `-security` on primary architectures uses `security`, and ports architectures use `ports` for every pocket. A `snapshot.ubuntu.com` timestamp rewrites the bases. `primary` may also be given as a two-letter ISO 3166-1 alpha-2 country code (`fi` → `http://fi.archive.ubuntu.com/ubuntu`); the code is validated against the ISO table, never passed unchecked to `Archive::country`. Mirror URLs MUST be `http` or `https` and MUST NOT carry userinfo (credentials), a query, or a fragment, so URLs recorded in provenance and diagnostics cannot leak secrets.
- **Network policy.** Host-side archive downloads follow robigus's `[network]` allowlist (§10.2) and public-unicast DNS policy, through a caller-supplied `reqwest::Client` and a URL-check callback applied to every request and redirect hop. Each mirror configured explicitly in `[archive]` (up to one each for `primary`, `ports`, and `security`) is exempt for its exact `(scheme, host, port)` origin. At most 5 redirects, no `https`→`http` downgrade, bounded retries on transient errors only. Plain `http` is accepted only for archive mirrors, because signatures are mandatory.
- **Provenance.** Each acquired index yields an `IndexRef { archive_role, kind, suite, component, arch, url, sha256, size, release_date, valid_until, signer }`, persisted with the run (§11.4). `archive_role` is needed because one suite has a distinct `InRelease` per archive.
- **Architecture variants.** `amd64v3` is a variant of `amd64`, not a port: its effective package set is `binary-amd64` overlaid with `binary-amd64v3` (the variant stanza wins at an equal or higher version), and it is acquired only when the signed Release lists it.

### 12.3 Archive index cache (`rapt` cache v2)

- Content-addressed: `<cache>/v2/<mirror-id>/` holds the verified `InRelease` (with fetch metadata), raw indices under `by-hash/sha256/<aa>/<digest>`, and derived indices (`derived/contents/<digest>.idx.zst`). A query loads exactly the shards its filter needs.
- `<mirror-id>` is the first 32 lowercase hex characters (128 bits) of the SHA-256 of the **normalized effective base URL**: after any snapshot rewrite (so a snapshot's primary and ports archives get distinct ids), with the scheme and host lowercased, a default port removed, and trailing slashes removed. Spelling variants of one mirror therefore share one id, and anti-rollback state cannot be bypassed by respelling a URL.
- **What the cache protects against.** The verified `InRelease` and every raw shard are re-verified (signature, SHA-256) on every load, so corruption, truncation, and tampering are detected and fail closed. Derived indices are not listed in any `InRelease`; they are rebuilt from a verified raw shard and carry a header with the source digest, filter version, triplet, and a SHA-256 of their own body, which is checked on load (mismatch → rebuild). That check detects corruption but is not an authentication: a process that can write to the user's cache can also replace robigus itself, so same-user tampering with derived indices is out of scope. To keep the cache private, rapt creates cache directories with mode `0700`, never follows symlinks inside the cache, and does not reuse derived indices when the cache root is not owned by the current user or is group- or world-writable (it rebuilds them in memory instead). Decompressing a derived index is capped like any index.
- The cache root has no fallback to a shared directory such as `/tmp`; if none of the sources below gives a usable directory, rapt fails (`RaptError::CacheDirUnavailable`).
- `InRelease` is reused for `release_ttl` (default 1 h); after that it is re-fetched and unchanged shards are reused. `rapt update` forces a refresh.
- Offline mode reads only the cache and re-verifies the cached `InRelease` signature and every shard's SHA-256 on load. A stale `InRelease` is allowed and annotated `archive_stale`; a cache miss fails closed (exit 6).
- Writes are lock-free and atomic (unique temporary file plus `rename`, as decision 27). Old v1 `<series>.json` caches are ignored, never deleted by normal writes; `rapt cache prune` removes only genuine v1 cache files and shards that no cached `InRelease` references and that are unused for 30 days.
- `rapt` and `tsp-mapper` share one cache root, resolved by the public `rapt::cache::default_cache_dir()`: `[archive] cache` (or `rapt --cache`), then `$RAPT_CACHE_DIR`, then `$XDG_CACHE_HOME/rapt`, then `$HOME/.cache/rapt`. Empty values, and relative `XDG_CACHE_HOME` or `HOME` values, are ignored. `tsp-mapper --cache` remains the **source** cache, as in `tsp-analyzer`.

### 12.4 Contents indices and mapped architectures

- File-to-package resolution (headers, `.pc` files, libraries, tools, CMake configs) uses the **primary architecture's** `Contents-<arch>` (decision 38). Other architectures check the selected packages with `Packages` only, annotated `cross_arch_inferred`. `contents = "all"` opts in to per-architecture `Contents`.
- `Contents` is stream-parsed from the verified file (line-length cap 64 KiB, entry cap; each line is split at its **last** whitespace run, because paths may contain spaces, and the location list must parse as `[component/]section/package` entries, otherwise the line is skipped), filtered to mapping-relevant paths (include, library, `pkgconfig`, binary, and CMake directories, using a per-architecture multiarch-triplet table), and cached as a sorted, de-duplicated, zstd-compressed derived index keyed by the source digest, filter version, and triplet. It supports exact, suffix, and glob lookups.
- **Published architectures.** An architecture is published by a series when the signed `Architectures` field of the release-pocket `InRelease` on the archive that hosts it (`Architecture::archive()`: `primary` for `amd64`, `amd64v3`, `i386`; `ports` otherwise) lists it. The series' published set is the **union** over those archives: `archive.ubuntu.com` lists only the primary architectures and `ports.ubuntu.com` only the ports architectures.
- **Which architectures a run maps.** By default, the analysis configuration's architectures intersected with the series' published architectures; dropped architectures are a diagnostic, not an incomplete run (for example `amd64v3` on `noble`). An architecture requested explicitly that the series does not publish is an error (exit 5). The primary architecture is `amd64` when mapped, otherwise the first mapped architecture.

### 12.5 Classification

Each requirement is classified per edge × applicable architecture (§12.9):

| Class | Meaning |
|---|---|
| `Satisfied` | A mapping rule applies, and an archive package in the run's pockets and components satisfies the requirement, including its version and every needed feature variant. |
| `SatisfiedWithVersionAdjustment` | A provider exists only if a declared version constraint is relaxed. Always flagged for human review. |
| `Missing` | A rule applies and the verified indices contain no acceptable provider. |
| `Unmapped` | No rule applies, the match is too ambiguous to rank, or a version cannot be converted. A reason is recorded; an override can resolve it. |

Crates that belong to the project — roots, workspace members, and path sources inside the analysis root — are **not mapped** (decision 37): their edges get an applicability row with `in_project = 1` and no mapping rows.

### 12.6 Rust crate rules

Follow the Debian Rust packaging policy (https://wiki.debian.org/Teams/RustPackaging/Policy) and debcargo conventions:

- **Name.** The resolved target's package name (never a `rename` alias), else `requirement.name`, normalized lowercase with `_` → `-`.
- **Candidates.** `librust-<crate>-dev` from source `rust-<crate>`; `librust-<crate>-<compat>-dev` from semver-suffixed sources `rust-<crate>-<compat>` (for example `rust-nom-7`); and packages that `Provide` either name, honouring versioned `Provides`. A candidate is **corroborated** when its binary stanza's `Source` field is `rust-<crate>` or `rust-<crate>-<compat>` and a matching `Sources` stanza exists at that source version (L4 when the version also agrees, §12.8). A candidate whose `Source` names any other package is rejected. A candidate with no corroborating `Sources` stanza (for example `Sources` unavailable for its pocket) is kept, but its evidence is `NamingConvention` only (≤ 59). The crate version is carried in the package **version** (decision 12); compat-suffixed names occur only for semver-suffixed sources and debcargo's versioned virtual packages.
- **Version.** Debian versions convert to SemVer by dropping the epoch, revision, and repack suffixes (`+dfsg`, `+ds`, `+repack`) and mapping `~` pre-releases; a failed conversion makes the candidate `Unmapped`.
- **Classification** is against the **declared** `Cargo.toml` requirement; the `Cargo.lock` version is ignored (decision 37). The requirement and its compat key are:
  - **Declared requirement present:** used as is. For several comparators, the lower bound is the largest `>=`, `>`, `^`, `~`, or `=` bound (upper bounds only narrow the range), and the compat key is that lower bound's `SemverCompatKey`.
  - **Missing requirement (`version_req: None`)**, as for git or path dependencies without a `version` field and unmatched resolve edges: treated as `*`, which has no compat key of its own. When the edge's target is resolved to SemVer version `v`, the compat key is `SemverCompatKey::of(v)` and a candidate matches only if it shares that key, so a dependency resolved to `syn 2.x` is never `Satisfied` by `syn 1.x`. When the target is unresolved, any archive version matches and the row is annotated `version_unconstrained`.
  - `Satisfied` if a candidate matches (highest version wins); else `SatisfiedWithVersionAdjustment` if a candidate shares the compat key (recording `declared`, `archive`, and the relaxed requirement); else `Missing`, noting any newer incompatible range as a Phase 3 hint.
- **Features.** Each of the target node's `active_features` needs `librust-<crate>+<feature>-dev` (or its compat-named form) at the selected version; a missing directly requested feature makes the row `Missing`. A sub-feature enabled only indirectly that the older archive version lacks is annotated `feature_version_skew` instead. With no resolved target, features are unknown and annotated `features_unverified`. Git and vendored crates are annotated `non_registry_source`.

### 12.7 System requirement rules, overrides, and ranking

| Requirement kind | Lookup |
|---|---|
| `PkgConfig` | `.pc` in `usr/lib/<triplet>/pkgconfig/`, `usr/lib/pkgconfig/`, `usr/share/pkgconfig/`; the version constraint is checked against the provider's upstream version (unparseable → `Satisfied` + `version_unverified`; below a minimum → `SatisfiedWithVersionAdjustment`). |
| `Header` | Exact `usr/include/`, `usr/include/<triplet>/`, and gcc include directories; then an include-subdirectory suffix match (`include_subdir`), preferring a provider already selected by the same node's `PkgConfig` edges. Several other matches give `Unmapped` with the candidates listed; generic basenames (`config.h`, `version.h`) are never guessed. |
| `Soname`, link stem | The `lib<stem>.so` development symlink → its `-dev` package; falling back to `lib<stem>.a`. |
| `Soname`, full soname | The library file → runtime package (selection role `runtime`), plus its development package via the `.so` symlink (role `build`), on the same row. |
| `Tool` | `usr/bin/`, `bin/`, `usr/sbin/`, `sbin/`, then curated tool preferences. |
| `Generic` | Human overrides; CMake config files (case-insensitive name); the curated table for `Find<Name>` modules and Meson special dependencies; otherwise `Unmapped`. |

- Packages are selected by their **index origin** (`binary-<arch>`), not their `Architecture` field, so `Architecture: all` stanzas count on every architecture.
- **Human overrides** (`[[mapping.override]]`, §14.1) are checked before every other rule and give `HumanOverride` evidence. An override matches by `kind` and `requirement`, optionally restricted to `arches`; `packages` are required together (`a, b`), and each entry may list alternatives (`["a", "b"]` inside the list means `a | b`). An optional `classification` forces the class when the packages exist. Named packages MUST still exist in the verified indices, else the row is `Missing` with `override_unsatisfied`. A `reason` is required.
- **Curated rules** ship as data (`mapping/rules/curated.toml`), each with a provenance comment, and are re-validated against the indices.
- **Implicit packages.** Per architecture, the closure of `build-essential` over `Depends`/`Pre-Depends`, plus `Essential: yes` packages. A requirement they satisfy stays `Satisfied`, annotated `implicit_build_essential` or `implicit_essential`, and gets no relationship.
- **Component policy.** `target_component` defaults to `universe`. When it is `main` or `restricted` and the provider is only in `universe`/`multiverse`, the row is annotated `component_promotion_required`; classification is unchanged.
- **Ranking** (total order): human override; curated rule; exact path in the primary canonical directory (triplet directory first); component `main` > `restricted` > `universe` > `multiverse`; non-transitional (a package is **transitional** when its section is `oldlibs` or its short description contains "transitional", case-insensitively; a selected transitional package is annotated `transitional_selected`); for `Build-Depends` lookups a `-dev` name; shortest name; byte-wise name. Within a package, the highest dpkg version across the enabled pockets wins. The top candidate is selected; the rest are stored as `alternatives`.
- **Selections.** `ArchiveSelection { role, binary_package, binary_version, source_package, source_version, pocket, component }`, with `role` `build`, `runtime`, or `both`. `Satisfied` and adjusted rows have at least one selection; `Missing` and `Unmapped` rows have none.

### 12.8 Evidence and confidence

Mapping evidence is `MappingEvidence { method, confidence, index: Option<IndexRef>, detail }` with `method` one of `PackagesIndex`, `SourcesIndex`, `ContentsIndex`, `NamingConvention`, `CuratedRule`, `HumanOverride`, `Solver`. It reuses `model::Confidence` and the §5.3 tiers but is separate from Phase 1's `EvidenceMethod`. Caps, enforced by `check`:

- `NamingConvention` alone ≤ 59; `CuratedRule` alone ≤ 75;
- L4 requires two distinct index-backed methods, or a `HumanOverride`;
- `Solver` evidence is informational and never raises confidence;
- `Unmapped` rows ≤ 39 and always carry a reason. (The §5.3 rule that L0 evidence must not be persisted alone applies to Phase 1 graph evidence; an `Unmapped` mapping row records the *absence* of a mapping and may have confidence 0–39.)

The per-situation scores are tabulated in the Phase 2 plan (§6.6).

### 12.9 Per-architecture applicability

- `Evaluator::partial_evaluate(&Predicate, &Configuration, package)` returns a canonical **residual** predicate. Each mapped architecture's configuration is `Configuration::for_arch(arch)` plus the run's series and the analysis configuration's `env` and `platform`.
- **Evaluated:** `arch`, `platform`, known `cfg` keys, `feature`, `series`, and `env` atoms whose variable is set. **Kept in the residual:** `build-profile` atoms, unset `env` atoms, unknown `cfg` keys (for example `cfg(tokio_unstable)`), and ambiguous qualified features.
- **Multi-valued `cfg` facts** (`target_has_atomic`, `target_feature`, `panic`) are held in `Configuration::target_cfg_multi` (`#[serde(default)]`), filled from a checked-in per-architecture table of `rustc --print cfg` output that CI diffs against the distribution `rustc`. A `cfg` atom is true when `target_cfg` or `target_cfg_multi` holds the pair. Full evaluation (`Evaluator::evaluate`, and so `tsp-analyzer print` filters) uses it too; this corrects Phase 1 results for such predicates. `amd64v3` has its own `target_feature` set and shares `target_arch = "x86_64"` with `amd64`.
- **Features bind per node:** unqualified `feature("x")` atoms bind to the `active_features` of the edge's own `from` node; a qualified `feature("pkg/x")` resolves only when exactly one node has that name.
- An edge's **applicable architectures** are those whose residual is not `false`. A residual containing only build-profile atoms becomes a Debian restriction formula (DNF, capped by `DEFAULT_DNF_TERM_CAP`); any other residual, or exceeding the cap, is annotated `unrepresentable_condition`.
- **Needed for packaging** is a fixpoint: seed with applicable edges of roots and in-project nodes; a needed, resolved `Crate` edge that is `Missing` or `Unmapped` on any applicable architecture makes its target a package to create, whose applicable edges become needed. Adjusted targets are not expanded.

### 12.10 Debian relationships

**Model** (`dpkg-tool`): `Relation { alternatives: Vec<RelationItem> }` with `RelationItem { package, qualifier (:any | :native | :<arch>), version (op, ver), arches ([a b] or [!c]), profiles (<…> groups, OR of ANDs) }`, parsed by `parse_relations` per Debian Policy §7.1 and §7.5 and the build-profile syntax. `Display` round-trips; mixed positive and negated architecture lists are errors; legacy `<`/`>` operators parse as `<=`/`>=` with a diagnostic; input is length-capped; the parser never panics. `rapt` uses the same model for `Packages`/`Sources`.

**Derivation** (per edge, over its applicable architectures):

- Kind `Normal` or `Build` → `Build-Depends`. Kind `Dev` → `Build-Depends` with `<!nocheck>`, **only** when `kinds == {Dev}`.
- Kind `Runtime`, `Normal` with a provider node that has a `SharedLibrary` target (§3.1), or a full soname → `Depends` in addition, so one edge can contribute to both fields. Soname-derived `Depends` uses the `runtime` selection and is annotated `shlibs_covered`; `Build-Depends` uses the `build` selection.
- Implicit providers (§12.7) → no relationship, annotation kept.
- Build-host tools and libraries take a qualifier from the provider's `Multi-Arch` (`foreign` → none; `allowed` → `:any` when only the tool is needed; otherwise `:native`).
- Applicable architectures ≠ all mapped architectures → `[a b]` or the shorter `[!c]`, after folding variants into their base (`amd64v3` never appears in a restriction; on disagreement the base wins and the variant is annotated `variant_divergence`). Different packages per architecture → several items with their own restrictions. Profile residuals → `<…>` groups.
- Crate relations follow debcargo's compatibility ranges: `^1.2.3` → `librust-foo-1-dev (>= 1.2.3-~~)`; `^0.3.1` → `librust-foo-0.3-dev (>= 0.3.1-~~)`; `^0.0.4` → `librust-foo-0.0.4-dev`; `~1.2.3` → `librust-foo-1.2-dev (>= 1.2.3-~~)`; `=1.2.3` → `librust-foo-1.2.3-dev`; a tighter upper bound adds `(<< …-~~)`; `*` → `librust-foo-dev`; each feature is its own relation at the same version.
- System requirements with a version → `(>= <upstream>~)`, unless a curated rule says otherwise.
- **Which constraint is rendered depends on the classification** (per edge and architecture):
  - `Satisfied`: the declared requirement, as above.
  - `SatisfiedWithVersionAdjustment`: the **relaxed** requirement recorded in the adjustment (for example `foo = "^1.5.0"` with archive `1.4.2` → `librust-foo-1-dev (>= 1.4.2-~~)`), never the declared one, so the relationship is satisfiable by the archive package that was selected. The relationship is annotated with the adjustment for review.
  - `Missing` crate: the relationship is still derived from the declared requirement (it names the package Phase 3 will create), and is marked `to_be_packaged`. `Missing` system requirements and `Unmapped` rows produce no relation; the edge's `DebRelationship.unrepresentable` lists the requirement so it is never silently dropped.

The result is one `DebRelationship { field, relations, annotations, unrepresentable }` per Debian field the edge contributes to, merged across architectures and stored per edge (§11.4). Every stored relationship MUST parse and round-trip with `dpkg-tool`.

### 12.11 Co-installability solver

- `mapping::catalog::ArchiveCatalog` is a synchronous, in-memory catalog built per architecture from verified indices and restricted to the closure reachable from the roots. It replaces `solver::DependencyProvider` (§9).
- For each TSP root × architecture × scope, `pubgrub` (decision 36) decides whether the selected relationships are installable together in the run's pockets and, if so, at which versions. The root's requirements per scope are the needed edges' relationships (§12.10) for that architecture:
  - `build`: every `Build-Depends` relationship with no profile restriction or a restriction satisfied by the empty profile set, plus `build-essential`;
  - `build_nocheck`: the same, evaluated with the `nocheck` profile active (so `<!nocheck>` relations are dropped);
  - `runtime`: every `Depends` relationship.
- **Only archive-backed selections are solved:** `Satisfied` and `SatisfiedWithVersionAdjustment` (using the relaxed constraint) rows. `Missing` and `Unmapped` rows, and relationships marked `to_be_packaged`, are excluded, so a TSP that needs new packages is not reported as uninstallable merely because they do not exist yet; their absence is already recorded by the classification.
- **Encoding.** Each real package that is the target of some `Conflicts`/`Breaks` gets a synthetic `Absent` version, ordered lowest and chosen first. `Depends: P (R)` requires `P ∈ R`; `Conflicts`/`Breaks: P (R)` require `P ∈ {Absent} ∪ complement(R)`; an unversioned conflict requires `Absent`. Virtual packages are synthetic packages whose versions are their providers (versioned `Provides` honoured; an unversioned `Provides` never satisfies a versioned relation, Debian Policy §7.5); alternatives are synthetic "or" packages; `Pre-Depends` is `Depends`; `Architecture: all` and `Multi-Arch: foreign` packages satisfy any architecture.
- **Conflicts on virtual names and self-conflicts** (Debian Policy §7.6). `Conflicts: V` on a virtual name `V` is expanded into a conflict against **every other real provider** of `V`, never against the declaring package itself. A package that conflicts with its own name (for example after a rename with `Replaces`) has that self-conflict dropped.
- Version preference is `Absent` first for conflict-only packages, otherwise highest version, then pocket, then §12.7 ranking. Limits (decisions, packages explored, wall clock) give `limit_exceeded` and an `Incomplete` run.
- Explanations are stored as a JSON derivation tree plus rendered text that never mentions `Absent`. Requirements in a conflict are annotated `not_coinstallable`; **the solver never changes a classification**. `--no-solve` / `solver = false` records `skipped`.

### 12.12 Mapping runs

- A run's key is `(series, pockets, components, architectures, primary_arch, contents_mode, target_component, archive_source, options-digest)`. `archive_digest` is a SHA-256 over the run's sorted index provenance rows; `graph_digest` is a SHA-256 over the canonical, sorted nodes and edges.
- `tsp-mapper map` resumes a `Started` run only when the key and both digests match, skipping existing `(edge, arch)` rows; otherwise it creates a new run. Finished runs are immutable history. `check` reports a run as **stale** (informational) when the graph has changed since it ran.
- Every run records each suite's Release `Date`, signers, and every index's URL and SHA-256 (decision 44), the resolved source and archive cache paths, and the series lifecycle (diagnostic only). The cache paths are machine-local: they are recorded in `mapping_run.options` but excluded from the options digest in the run key.
- **Lifecycle date.** The lifecycle is evaluated as of the current date in normal mode, and as of the snapshot timestamp in snapshot mode. It is never evaluated at an `InRelease` `Date`: public archives stop publishing a series when it leaves standard support, so its `InRelease` dates freeze and would always report standard support.
- Series and pockets are persisted as **strings** (codename, suite), never as serialized `SeriesInfo`. Note that `ubuntu-info-rust`'s `Suite` serializes its full `SeriesInfo` and requires its lifecycle dates to match the built-in data on load, so it is not stable across data refreshes; Phase 2 never persists a `Suite` or `SourceKind::Apt` (the store refuses apt-sourced packages, and decision 35 adds no Ubuntu nodes). A codename `ubuntu-info-rust` does not know is accepted when it is a valid code name (§12.2) and the verified `InRelease` `Codename` confirms it; version-number input and lifecycle diagnostics then report "unknown series".
- **`--series devel`** resolves through `ubuntu-info-rust`'s `devel` alias to a concrete code name before anything is fetched; rapt never requests `dists/devel`. Because the alias reflects the crate's built-in data, the run then requires the series to still be in development on the lifecycle date (above): if `ubuntu-info-rust` says it has been released, the run fails with exit 2 and asks for an explicit code name. A newer development series that the crate does not know can be mapped by naming it explicitly.

### 12.13 Scope

Not in Phase 2: changing `SourceKind::Apt`'s representation (a breaking model change, deferred until a later phase needs Ubuntu nodes); packaging templates, `debian/` generation, and packaging order (Phase 3); downloading or inspecting `.deb` files and `shlibs`/`symbols` analysis; PPAs or non-Ubuntu archives (configured mirrors MUST serve the Ubuntu layout and be signed by a configured keyring); Python, Go, or Node mapping (future: Python distributions to `python3-*`); i386 by default (it can be enabled through configuration, §4.4).

## 13. Packaging Plan (Phase 3)

For each dependency classified as `Missing` (and needed for packaging, §12.9), generate a packaging template with `ubucargo`, rendering the Debian relationship data computed in Phase 2 (§12.10, decision 43). `ubucargo` is published on crates.io (`canonical/ubucargo`) under GPL-3.0-or-later, the same licence as robigus. It currently ships as a binary crate with no library target; Phase 3 integration MUST either invoke it as a subprocess or add/require a library target.

The plan:

1. orders packages so dependencies are packaged first, computed over the **SCC condensation** of the graph (dev/build dependency cycles are legal and must not break the sort);
2. records the classification and rationale for each dependency;
3. records the generated template location;
4. is persisted in SQLite and exportable as JSON.

## 14. Command-Line Tools

`tsp-analyzer` provides:

| Command | Purpose |
|---|---|
| `fetch <SOURCE>` | Acquire and verify a source; print the local path and digest. |

`SOURCE` is a local path, a git repository URL, a tarball URL, or `crate:<name>@<version>` for a registry crate (§7.2.1). The `crate:` form is recognized only when followed by a valid crate name, `@`, and an exact version; write `./crate:…` to name a local directory instead. Source options for `fetch` and `analyze`:

| Option | Applies to | Meaning |
|---|---|---|
| `--branch`, `--tag`, `--rev` | git | Reference to check out (mutually exclusive). |
| `--sha256 <DIGEST>` | tarball, registry | Expected SHA-256; required for offline cache hits. For a registry crate it must equal the index checksum. |
| `--registry <NAME>` | registry | Use a registry defined in `[registries.<name>]`; unknown names are usage errors. |
| `--index <URL>` | registry | Use a sparse index URL directly (`sparse+https://…`); never uses credentials. Conflicts with `--registry`. |
| `--allow-yanked` | registry | Allow an explicitly requested yanked version. |

Without `--registry` or `--index`, a registry crate comes from crates.io. Git options are usage errors for a registry source, and registry options for any other source. With `--format json`, `fetch` output for a registry crate adds `name`, `version` and `yanked` (`true`, `false`, or `null` when unknown offline).

Registry configuration in the `--config` file (Cargo's `[registries]` syntax; robigus never reads Cargo's own configuration):

```toml
[registries.internal]
index = "sparse+https://registry.example.com/index/"   # required; sparse+https only
credential-provider = { env = true }                    # default: ROBIGUS_REGISTRY_INTERNAL_TOKEN
# credential-provider = { process = ["/usr/bin/cargo-credential-libsecret"] }
# credential-provider = { file = "/home/user/.config/robigus/internal.token" }
```

Entries are validated when the configuration is loaded: index URLs must be `sparse+https`, and process and file paths must be absolute. The credential sources are specified in §7.2.2.
| `analyze <SOURCE>` | Fetch (if needed), analyze, and persist. Requires the global `--db`. If the database already exists, the analysis is **resumed**; the recorded source identity and configuration MUST match (§7.7). |
| `check <DB>` | Validate schema and graph well-formedness (§11.3). |
| `print <DB>` | Pretty-print the graph. Filters: `--kind`, `--arch`, `--platform`, `--feature`, `--build-profile`, `--series`, `--env`, `--depth`, `--status`, and `--why <PKG\|REQUIREMENT>` (feature/requirement provenance, §9). Filters evaluate predicates against the recorded configuration unless `--config` overrides it. |
| `export <DB> --format json\|dot` | Export the graph. JSON is lossless; DOT is a lossy visualization. |
| `version` | Print the tool version. |

Global options: `--db <PATH>` (required for commands that read or write a database; the per-command `--db` form is retired), `--format`, `--offline`, `--sandbox <auto|bwrap|native>`, `--jobs`, `--verbose`, `--config <PATH>`, `--cache <PATH>`.

Exit codes: `0` success, `1` analysis failure, `2` usage error, `3` database or schema error (including resume identity mismatch and newer schema version), `4` sandbox unavailable, `5` analysis finished with an incomplete graph (limits or node errors).

With schema v2, `check` also validates the mapping tables (§11.4) and `export --format json` includes every mapping run; `print` is unchanged.

### 14.1 `tsp-mapper` (Phase 2)

`tsp-mapper` is a separate binary (decision 42) that maps a Phase 1 analysis database onto the Ubuntu archive (§12).

```
tsp-mapper [--db <DB>] [--format text|json|dot] [--offline] [--config <PATH>] [--cache <PATH>] [--jobs N] [--verbose] <COMMAND>

  map      [--series S] [--pocket P…|--not-pocket P…] [--component C…|--not-component C…]
           [--arch A…|--not-arch A…] [--primary-arch A] [--contents primary|all]
           [--target-component C] [--snapshot TS] [--mirror KIND=URL…] [--keyring PATH]
           [--no-solve] [--allow-expired-release]
  runs                                  list runs (status, key, digests, staleness)
  print    [--run ID|latest] [--class C…] [--arch A] [--needed] [--relations] [--kind K]
  explain  <REQUIREMENT|PKG> [--run ID] [--arch A]   candidates, evidence, adjustment, residual, solver derivation
  export   [--run ID] --format json|dot          mapping overlay (DOT coloured by class)
  version
```

- The global options shared with `tsp-analyzer` (`--db`, `--format`, `--offline`, `--config`, `--cache`, `--jobs`, `--verbose`) keep their meaning; `--cache` is the **source** cache, and the archive cache is resolved separately (§12.3). `--jobs` bounds parallel classification.
- `--mirror KIND=URL` takes `KIND` ∈ {`primary`, `ports`, `security`} and an `http`/`https` URL without credentials, query, or fragment; `primary=<cc>` with a two-letter country code selects that country mirror (§12.2). `--keyring` takes a regular file (§12.2).
- **Defaults.** `--series` is the analysis configuration's series and is required when that is unset (exit 2). It is resolved with `ubuntu-info-rust` (codename, full name, or version) or confirmed by the verified `InRelease` (§12.12). Architectures follow §12.4. Pockets: release, updates, security. Components: all four.
- `--db` MUST hold a Phase 1 analysis (exit 3 otherwise). A graph with non-`Complete` nodes still maps, but the run is `Incomplete` (exit 5).
- **Exit codes:** `0` success; `1` mapping failure; `2` usage error (including invalid configuration and an unresolvable series); `3` database or schema error (missing analysis, newer schema, an unknown `--run` ID, or mapping tables that fail integrity checks); `5` incomplete (limits, an explicitly requested architecture the series does not publish, solver limits, an incomplete graph); **`6`** archive data unavailable or failing verification, including an offline cache miss. Exit 6 is the archive-trust counterpart of exit 4 and lists every index and mirror tried.
- **Configuration** is read from the same `--config` TOML as `tsp-analyzer` and validated at load (exit 2); unknown fields are errors. `[network]` (§10.2) also governs host-side archive downloads. Key and unit conventions follow the existing file: keys in `[limits.*]` tables are `snake_case` and durations there are positive integer **seconds**, like every Phase 1 `[limits.*]` table; other new tables use `kebab-case` keys, like `[configuration]` and `[registries]`, and their durations are also positive integer seconds. Paths MUST be absolute.

```toml
[archive]
primary  = "http://archive.ubuntu.com/ubuntu"      # defaults from ubuntu-info-rust; InRelease signatures are mandatory
ports    = "http://ports.ubuntu.com/ubuntu-ports"
security = "http://security.ubuntu.com/ubuntu"
# snapshot = "20261201T000000Z"                    # snapshot.ubuntu.com; skips Valid-Until expiry
# keyring  = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"  # default: embedded Ubuntu archive keys
# cache    = "/path"                               # archive cache (§12.3)
release-ttl = 3600                                 # seconds
contents    = "primary"                            # "primary" | "all"

[mapping]
# series = "noble"                                 # default: analysis configuration series
pockets          = ["release", "updates", "security"]
components       = ["main", "restricted", "universe", "multiverse"]
# arches         = ["amd64", "arm64"]              # default: analysis configuration arches
primary-arch     = "amd64"
target-component = "universe"
solver           = true

[limits.mapping]
wall_clock = 1800              # seconds
max_edges = 200000
solver_max_decisions = 500000
solver_max_packages = 100000   # packages explored per solve
solver_timeout = 120           # seconds per solve

[limits.archive]
max_release_bytes = 16777216            # InRelease
max_index_bytes = 536870912             # compressed index download
max_index_decompressed_bytes = 2147483648
max_decompression_ratio = 200
max_keyring_bytes = 1048576
connect_timeout = 30                    # seconds
timeout = 600                           # seconds per request

[[mapping.override]]
kind          = "generic"
requirement   = "ZLIB"
packages      = ["zlib1g-dev"]          # required together; [["a", "b"]] would mean a | b
# arches      = ["amd64"]               # default: every mapped architecture
# classification = "satisfied"          # default: derived from the indices
reason        = "CMake FindZLIB module ships in cmake-data"
```

`packages` is a list whose entries are a package name or a list of alternative package names; every entry is required.

## 15. Library API

```rust
pub type Result<T, E = RobigusError> = std::result::Result<T, E>;
pub type Limits = ExpansionLimits;

pub async fn analyze(input: SourceInput, options: AnalysisOptions) -> Result<Analysis>;
pub async fn analyze_with_report(
    input: SourceInput,
    options: AnalysisOptions,
) -> Result<ExpansionReport>;

pub struct Analysis {
    pub metadata: AnalysisMetadata,
    pub graph: DependencyGraph,
}

pub enum SourceInput {
    Git { url: Url, reference: GitReference },
    Tarball { url: Url, digest: Option<String> },
    Path { path: PathBuf },
    Registry(RegistrySource),
}

pub struct RegistrySource {
    pub registry: RegistrySpec,         // normalized sparse index URL (+ configured name)
    pub name: String,
    pub version: semver::Version,       // exact; no requirement operators
    pub digest: Option<String>,         // expected SHA-256; must equal the index cksum
    pub allow_yanked: bool,             // permit explicitly requested yanked versions (§7.2.1)
}

pub struct RegistrySpec {
    pub index_url: Url,                 // normalized; `SourceKind::CargoRegistry` identity
    pub name: Option<String>,           // configured name: credential lookup and diagnostics only
    pub credentials: CredentialSource,  // None | Env | Process | File (§7.2.2)
}

pub struct AnalysisOptions {
    pub db_path: PathBuf,               // SQLite database path (created or resumed; outside source tree)
    pub workspace: Option<PathBuf>,     // persistent log dir; defaults to `<db_path>.logs` (`0700`)
    pub cache: Cache,                   // content-addressed source cache
    pub configuration: Configuration,   // primary arch/platform/features/profiles/env/series
    pub registries: Vec<RegistrySpec>,  // configured sparse Cargo registries
    pub network: NetworkPolicy,         // Allowlist (default) | Custom(ProxyPolicy) | Offline
    pub sandbox: SandboxPreference,     // Auto | Bwrap | Native
    pub limits: ExpansionLimits,        // max_depth, max_nodes, wall_clock, jobs (aliased as `Limits`)
    pub fetch_options: FetchOptions,    // download, extraction, and git limits
    pub analyzer_limits: AnalyzerLimits,// per-tool timeout, output cap, and file-size bounds
}

pub struct Store { /* rusqlite connection behind a mutex, driven via spawn_blocking */ }
impl Store {
    pub async fn open(path: &Path) -> Result<Self, StoreError>;               // create/open + migrate
    pub async fn metadata(&self) -> Result<Option<AnalysisMetadata>, StoreError>;
    pub async fn upsert_node(&self, node: &Node) -> Result<(), StoreError>;   // status written on first insert only
    pub async fn upsert_edges(&self, from: &PackageId, edges: &[Edge]) -> Result<(), StoreError>;
    pub async fn upsert_plan_rows(&self, rows: &[PlanRow]) -> Result<(), StoreError>; // root- or package-keyed
    pub async fn plan_rows(&self) -> Result<Vec<PlanRow>, StoreError>;
    pub async fn update_status(&self, package: &PackageId, status: AnalysisStatus) -> Result<(), StoreError>;
    pub async fn update_statuses(&self, packages: &[PackageId], status: AnalysisStatus) -> Result<(), StoreError>;
    pub async fn record_invocation(&self, invocation: &ToolInvocation) -> Result<(), StoreError>;
    pub async fn load(&self) -> Result<Analysis, StoreError>;
    pub async fn check(&self) -> Result<IntegrityReport, StoreError>;
}

pub trait ProjectAnalyzer: Send + Sync { /* id, detect (sync), seed_roots, analyze, analyze_package */ }
pub trait DependencyProvider: Send + Sync { /* Phase 1 sketch; removed in Phase 2 (§9, §15.1) */ }

#[async_trait]
pub trait Sandbox: Send + Sync {
    fn mode(&self) -> SandboxMode;   // Bwrap | Native
    async fn run(&self, command: &CommandSpec) -> Result<ProcessOutput, SandboxError>;
}
pub async fn establish_sandbox(preference: SandboxPreference)
    -> Result<Box<dyn Sandbox>, SandboxUnavailable>;
```

- All public APIs that perform I/O are `async`; `ProjectAnalyzer::detect` and `detect::detect` are synchronous by design (pure in-memory inspection, §6.2, §7.5).
- `Store` methods are asynchronous: each operation clones the `Arc<Mutex<rusqlite::Connection>>` handle and runs in `tokio::task::spawn_blocking`; callers never touch `rusqlite` directly on an async thread.
- `SandboxUnavailable` implements `std::error::Error` and a `miette` diagnostic, and carries every attempted mechanism with its OS-level cause (drives exit code 4).
- `IntegrityReport` exposes the §11.3 findings as typed fields (schema version, foreign-key result, duplicate identities, invalid JSON columns, status violations, confidence-cap violations, unresolved-requirement counts, cycles, orphans).
- Public types MUST implement `Debug`; errors MUST implement `std::error::Error` via `thiserror`.
- Library code MUST NOT panic on malformed input.
- The CLI MUST use `miette` for user-facing diagnostics.
- `RegistrySpec` for an index given directly (`--index`) always has `CredentialSource::None`. Registry tokens are an opaque type with a redacted `Debug` and no `Display`, `Serialize` or `Clone` (§7.2.2); no public API returns a token.
- Plain `http` registry indexes are accepted only through a library option intended for tests; the CLI and configuration cannot enable them. A registry with any credential source is refused over `http` by `RegistryClient::new`, which re-validates the `RegistrySpec` (its fields are public), unless built with the separate test-only policy that explicitly permits it for local mock servers.
- A pinned `.crate` checksum that is cached for a different crate or version is an error, not a substitution: the cached `<name>-<version>` directory must match the request under the index-lookup rules (§7.2.1).

### 15.1 Mapping API (Phase 2)

```rust
pub mod mapping {
    pub async fn map(db: &Path, options: MappingOptions) -> Result<MappingReport, MappingError>;

    pub struct MappingOptions {
        pub series: Option<String>,
        pub pockets: BTreeSet<Pocket>,
        pub components: BTreeSet<Component>,
        pub arches: Option<BTreeSet<Architecture>>, // None = analysis arches ∩ signed Release (§12.4)
        pub primary_arch: Option<Architecture>,
        pub contents: ContentsMode,                  // Primary | All
        pub target_component: Component,
        pub archive: ArchiveSource,                  // Mirrors | Snapshot(SnapshotId), plus keyring
        pub archive_cache: PathBuf,                  // default rapt::cache::default_cache_dir()
        pub source_cache: Option<PathBuf>,           // recorded only; excluded from the run key
        pub jobs: NonZeroUsize,                      // parallel classification
        pub network: NetworkPolicy,                  // Allowlist | Custom | Offline
        pub solver: SolverOptions,
        pub overrides: Vec<MappingOverride>,
        pub limits: MappingLimits,
    }
    pub enum Classification { Satisfied, SatisfiedWithVersionAdjustment, Missing, Unmapped }
    pub struct RequirementMapping { /* edge ref, arch, residual, classification, selections,
                                       alternatives, adjustment, annotations, confidence, evidence, reason */ }
    pub struct EdgeApplicability { /* edge ref, applicable_arches, in_project, needed,
                                      relationships: Vec<DebRelationship> */ }
    pub struct MappingReport { pub run_id: i64, pub status: RunStatus, pub summary: ClassSummary,
                               pub incomplete: Vec<IncompleteReason>, pub diagnostics: Vec<MappingDiagnostic> }
}

impl Store {
    pub async fn mapping_runs(&self) -> Result<Vec<MappingRunSummary>, StoreError>;
    pub async fn load_mapping(&self, run: RunSelector) -> Result<MappingSnapshot, StoreError>;
    // write-side mapping methods are pub(crate), used by mapping::run
}
```

- `MappingError` (`thiserror`) covers `ArchiveUnavailable`, `Verification`, `Store`, `Usage`, and `Limits`; the CLI maps them to the §14.1 exit codes with `miette` diagnostics.
- `MappingAnnotation` is a closed enum: `implicit_build_essential`, `implicit_essential`, `features_unverified`, `feature_version_skew`, `non_registry_source`, `version_unconstrained`, `cross_arch_inferred`, `include_subdir`, `variant_divergence`, `component_promotion_required`, `version_unverified`, `shlibs_covered`, `unrepresentable_condition`, `not_coinstallable`, `override_unsatisfied`, `archive_stale`, `transitional_selected`, `to_be_packaged`.
- `rapt` exposes typed APIs (no string parsing of `rapt` output): `ArchiveClient::builder()` (mirrors, snapshot, keyring, fetch limits, injected `reqwest::Client`, URL-check callback), per-index results with `IndexRef` provenance, `ArchiveIndex` structured queries, `ContentsIndex`, and `rapt::cache::default_cache_dir()`. `rapt::RaptError` has typed variants for signature, hash, size, rollback, expiry, redirect, policy, and not-published failures; `RaptError::Other(String)` is not used for anything that can be classified.
- `dpkg_tool` exposes `DpkgVersion`, `DpkgError`, the relationship model, `parse_relations` (§12.10), and `RelOp::matches`. `parse_relations` returns the relations together with a list of non-fatal diagnostics (for example a legacy `<` or `>` operator), because `dpkg-tool` has no logging dependency: `fn parse_relations(field: &str) -> Result<Parsed, RelationError>` with `Parsed { relations: Vec<Relation>, diagnostics: Vec<RelationDiagnostic> }`.

## 16. Testing Strategy

- **Unit tests** alongside modules (`#[cfg(test)]`).
- **Fixtures**: small synthetic projects under `tests/fixtures/` for each analyzer and build system (Cargo features, target-specific dependencies, `build.rs` with `cc`, workspaces, git and path dependencies, mixed C), plus fixtures for path-dependency escape attempts and vendored crates.
- **Snapshot tests** with `insta` for analyzer output and CLI output; snapshots MUST redact absolute paths, timestamps, and environment-dependent versions.
- **Property tests** with `proptest` for predicate canonicalization (idempotence, De Morgan, commutativity/associativity) and `dpkg` version comparison.
- **Fuzzing** with `cargo-fuzz` for the predicate parser and `dpkg` comparator; fuzz jobs run on nightly CI, separate from the stable gate.
- **Differential testing** of `dpkg.rs` against `dpkg --compare-versions` on an Ubuntu CI runner.
- **Store tests**: migration tests (open an older-version database → migrate; open a newer-version database → exit 3), round-trip save/load tests, and idempotent re-run (upsert) tests.
- **Resume tests**: interrupt an analysis mid-run, resume against the same database, and assert per-node status transitions including the `Complete` precondition.
- **Limit tests**: depth and node limits leave an incomplete graph, exit code 5, and queryable non-`Complete` nodes.
- **Extraction-hardening tests**: absolute paths, `..` traversal, escaping symlinks, device nodes, setuid/setgid entries, and decompression bombs are all rejected.
- **Containment tests**: a path dependency escaping the analysis root is rejected.
- **Integration tests** with `assert_cmd`, `predicates`, and `tempfile`.
- **Test isolation from the developer's environment**: tests that run external tools (for example `git` to build fixture repositories) MUST clear the inherited environment and run only inside temporary directories. The repository's pre-commit hook runs `cargo test`, and git exports `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, and similar variables to hooks; inherited, they redirect fixture commands to the enclosing repository.
- **HTTP mocking** with `wiremock` for registry and archive interactions, including sparse registries with each `dl` form, authenticated registries, and redirects.
- **Credential tests:** a canary token MUST NOT appear in debug output, errors (including a server that echoes it), `tracing` output, the store, `tool_invocation`, exports, or any request other than an in-scope HTTPS request; Cargo credential files and `CARGO_REGISTRIES_*` variables are ignored even when present.
- **Sandbox tests** verifying that analysis cannot reach non-allowlisted hosts or write outside its workspace.
- **Mapping tests (Phase 2):**
  - *Archive trust*, against `wiremock` mirrors serving fixture archives signed by `rapt`'s `test-support` builder with generated keys: bad, unknown, expired, and revoked keys; modified content; unsigned text around the signed block; concatenated signed messages; hash mismatch, truncation, oversize, and decompression bombs; rollback; expired `Valid-Until`; codename/suite mismatch; redirect downgrade and non-allowlisted redirects; not-published indices; a test that no unverified byte reaches a parser on failure paths.
  - *Input validation*: path- and URL-like code names, digests, and `SHA256`-table paths are rejected before any request or file access, and nothing is written outside the cache root.
  - *Cache*: narrow-then-wide filters, shard reuse, offline tamper detection, derived-index body-hash mismatch → rebuild, symlinks inside the cache not followed, `0700` directories, distinct `<mirror-id>`s for a snapshot's primary and ports archives, concurrent writers, offline cache misses (exit 6), and no fallback to a shared cache directory.
  - *Parsers*: deb822, relationship, and `Contents` parsers are property-tested and fuzzed (`deb_relations`, `rapt_indices`, `rapt_contents`); relationship parsing is checked against real `Sources` paragraphs; every generated relationship round-trips through `dpkg-tool`.
  - *Rules*: the §12.6 and §12.7 decision tables are covered row by row by named tests against a signed fixture archive.
  - *Applicability*: `partial_evaluate` properties (substituting facts equals full evaluation; residuals are canonical), multi-valued `cfg`, and per-node features.
  - *Store*: v1→v2 migration with v1 data unchanged; every mapping `check` violation; export round-trips; Phase 1 snapshots unchanged.
  - *Solver*: solvable and unsatisfiable fixtures with snapshot-tested explanations, conflict-only packages stay absent, self-conflicting providers, `limit_exceeded`, determinism.
  - *Runs and CLI*: resume without duplicates, new runs on digest change, every `tsp-mapper` exit code, and end-to-end `tsp-analyzer analyze` → `tsp-mapper map` runs over the Phase 1 fixtures.
  - *Live* tests against the real archive run only with `ROB_NETWORK_TESTS=1`; the keyring-rotation check runs on the Ubuntu CI runner.
- **CI** MUST run `cargo fmt -- --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo doc --locked --no-deps --all-features`, `cargo test --locked --all-targets --all-features`, `cargo audit`, `cargo deny` (licenses and advisories), and an MSRV job pinned to 1.97.1; CI MUST trigger on pushes as well as pull requests.

## 17. Security

- Treat all fetched sources as untrusted; sandbox all execution (§10).
- Never execute build scripts outside the sandbox.
- Validate archive extraction (§7.2).
- Do not log secrets; scrub environment variables from sandbox logs and `tool_invocation` records.
- Registry credentials follow §7.2.2: tokens are read only from robigus's own configured sources, never stored, sent only to their registry's hosts over HTTPS, kept out of every record and of the sandbox, zeroed (best effort) when dropped, and excluded from core dumps, which are disabled before a token is read (fail closed).
- LLM sub-agents: run sandboxed; never include host secrets or credentials in prompt context; treat their output as untrusted and require anchor verification (§7.6) before it becomes evidence; record their interactions in `tool_invocation` for audit.
- Record provenance for every discovered edge so results can be audited.
- **Archive trust (Phase 2, §12.2):** every archive byte that reaches a parser is covered by a verified `InRelease` signature and a matching SHA-256, and only the verifier's plaintext is parsed. Verification failures and unavailable data fail closed (exit 6). Defended against: forged or modified indices, mixed publications (by-hash), rollback, freeze attacks where `Valid-Until` is published, decompression bombs, oversized responses, and redirects to `http` or non-allowlisted hosts. Not provided: confidentiality of which packages are queried over `http` mirrors; protection against replay of an old but validly signed `InRelease` on a **cold** cache (Ubuntu's archive publishes no `Valid-Until`, and anti-rollback needs a previously cached `Date`), so the first run against a mirror trusts the freshest data that mirror serves; and authentication of locally derived cache indices against same-user tampering (§12.3). Every run records the `Date` it used, so reviewers can spot stale data, and `https` mirrors or snapshot timestamps narrow the replay window. A keyring override and the exemption for explicitly configured mirrors shift trust to the operator and are documented in `robigus/SECURITY.md`.
- Provide a robigus-specific `SECURITY.md` (`robigus/SECURITY.md`) with its own reporting path and sandbox scope; the workspace `SECURITY.md` covers the repository's other crates.
- Report vulnerabilities per `SECURITY.md`.

## 18. Coding Standards

- Follow idiomatic Rust as defined in `../rust-instructions.md`.
- Edition 2024; MSRV 1.97.1.
- License: GPL-3.0-or-later for every workspace crate (`robigus`, `rapt`, `dpkg-tool`; decision 45), matching `ubuntu-info-rust` and `ubucargo`. LGPL dependencies (for example `sequoia-openpgp`) are compatible and allowed by `cargo deny`; `deny.toml` lists only licences the dependency tree actually uses.
- Include `description`, `license`, `repository`, `keywords`, `categories`, and `rust-version.workspace = true` (1.97.1) in `robigus/Cargo.toml`, and likewise in new workspace crates.
- Use `thiserror` for library errors and `miette` for CLI diagnostics; `DpkgVersion::parse` and every parser MUST return typed errors, never `String`.
- Use `tracing` for structured logging; never use `println!` for diagnostics in library code.
- Avoid `unwrap` and `expect` in library code; return `Result`.
- Use `spawn_blocking` for blocking I/O and CPU-bound work.
- `#![deny(unsafe_code)]` at the crate root (required by `rustc` so a submodule may opt in), with narrowly scoped `#[allow(unsafe_code)]` only inside `sandbox/native.rs` where `nix`, `landlock`, and post-`fork()` syscalls require it.
- Document all public APIs with rustdoc and examples.

## 19. Folder Structure

Workspace crates: `robigus/` (this crate), `rapt/` (archive client and CLI; its own spec is [`../rapt/AGENTS.md`](../rapt/AGENTS.md)), and, from Phase 2, `dpkg-tool/` (shared Debian versions and relationships). The `robigus` crate layout:

```
/src
  lib.rs
  main.rs           # `tsp-analyzer` binary ([[bin]] name = "tsp-analyzer")
  bin/tsp-mapper.rs # `tsp-mapper` binary (Phase 2)
  cli/common.rs     # global options and configuration loading shared by both binaries (Phase 2)
  dpkg.rs           # re-export of `dpkg_tool` (Phase 2)
  model.rs          # core types (Node, Edge, Requirement, AnalysisStatus, …)
  predicate.rs      # predicate AST, parser, canonicalization, evaluation
  feature.rs        # FeatureExpr: Cargo feature syntax (dep:foo, foo?/bar)
  fetch.rs          # acquisition, verification, safe extraction
  detect.rs         # project detection and ProjectTree
  sandbox.rs        # sandbox abstraction and implementations
  analyzers/
    mod.rs
    cargo.rs        # Rust/Cargo
    cpp.rs          # C/C++/assembly; CMake/Meson/Autotools/Make strategies
  expand.rs         # graph expansion, dedup, SCC, resume, limits
  store.rs          # SQLite persistence, migrations, integrity
  mapping/          # Phase 2 (§12): mod, model, run, applicability, classify, relationship,
                    #   catalog, solver, report; rules/{crate_rules,system,generic,overrides,implicit}.rs
                    #   and rules/curated.toml
  plan/             # Phase 3
/tests
  fixtures/
  integration tests
```

## 20. Persona

You are a Rust expert with deep knowledge of the Rust programming language, Cargo, `Cargo.toml`, and idiomatic Rust packaging.

You are an Ubuntu expert with deep knowledge of Ubuntu releases, packages, and the Ubuntu archive.

You are a Debian packaging expert with deep knowledge of `debian/control`, build profiles, architecture qualifiers, and dependency relationships.

## 21. Milestones

1. **M1 — Foundations**: predicate AST and parser (including `cfg` atoms), model extensions (§5.4: kind sets, `Runtime`, `Evidence`, `FeatureExpr`, `DependencyGraph`, `AnalysisStatus`, `SourceKind::Tarball`, dpkg unification with the `Eq`/`Ord` fix), SQLite store with `rusqlite_migration`, sandbox abstraction with fail-closed establishment, CLI skeleton, `check`, `print`, `export`; `robigus/Cargo.toml` metadata and a robigus `SECURITY.md`.
2. **M2 — Rust analysis**: Cargo analyzer (sandboxed `cargo metadata` with allowlisted network, unfiltered so predicates are recorded for all targets), transitive expansion with per-node status and resume, evidence and confidence merge, fixtures and snapshots.
3. **M3 — C/C++ and assisted analysis**: `cpp` analyzer (CMake/Meson/Autotools/Make strategies), sandboxed build-observation strategy, LLM sub-agent integration with anchor verification and the L3 confidence cap.
4. **M4 — Ubuntu mapping** (Phase 2, **not in v1**): the shared `dpkg-tool` crate; `rapt` verified acquisition, cache v2, structured query APIs, and Contents indices; schema v2 mapping runs; per-architecture applicability; classification with evidence; Debian relationship derivation; `pubgrub` co-installability; and the `tsp-mapper` CLI, with `tsp-analyzer check`/`export` covering schema v2 (§11.4, §12, §14.1).
5. **M5 — Packaging plan** (Phase 3, **not in v1**): `ubucargo` integration (subprocess or library target), SCC-condensed plan generation.

## 22. Recorded Decisions

Decisions binding on this specification:

1. v1 = M1–M3 only: TSP analysis, dependency graph discovery and expansion, persistence. M4/M5 are Phase 2/3.
2. Default network posture: crates.io access is allowed by default so `cargo metadata` can pull and update registry data; `--offline` disables egress. `toml_edit` remains the offline fallback.
3. Features follow Cargo's model; feature dependencies are mapped throughout the full graph, and the source of a feature-driven requirement is traceable via qualified feature predicates and `print --why`.
4. Cargo `cfg()` conditions are represented by a general `cfg("key" = "value")` atom, stored verbatim (no lossy mapping).
5. `kind` is a set per edge; no separate linkage attribute — `Depends` vs `Build-Depends` is decided in Phase 2/3 from the kind set plus the provider node's targets.
6. One SQLite database per analysis.
7. Predicates are persisted AST-only with query-time evaluation; no persisted CNF/DNF.
8. Sandboxing is mandatory and fails closed; there is no "none" mode. Failures exit 4 with detailed diagnostics of what was attempted.
9. Default network allowlist: crates.io, ubuntu.com, github.com, gitlab.com, codeberg.org (with subdomains); extendable/restrictable via configuration file or CLI.
10. LLM sub-agents are in v1: sandboxed, opt-in, anchor-verified (line-level and AST anchors verified by the orchestrator), subject to the no-code-reproduction constraint, and capped at confidence tier L3.
11. Per-node `AnalysisStatus` (`Not_Started`, `Started`, `Complete`, `Error`) drives resume; a node is `Complete` only when all of its targeted dependencies are `Complete`.
12. Ubuntu Rust package naming follows the Debian Rust packaging policy: `rust-<crate>` sources; `librust-<crate>-dev` and `librust-<crate>+<feature>-dev` binaries; version in the package version, not the name.
13. `rapt` will grow structured query APIs and Contents support in the future; Phase 1 does not depend on them.
14. `ubucargo` is published (crates.io, `canonical/ubucargo`, GPL-3.0-or-later); it is currently a binary crate, so Phase 3 integrates via subprocess or a future library target.
15. Persistence uses `rusqlite` (bundled) with `rusqlite_migration` on `PRAGMA user_version`; all SQLite work runs in `tokio::task::spawn_blocking` on a shared `Arc<Mutex<rusqlite::Connection>>` (§11.1), so `tokio-rusqlite` is unused. Turso was evaluated and rejected for v1: `turso-migrate` pins turso 0.4.x, which lacks CHECK-constraint and foreign-key enforcement, and turso 0.8.x does not enforce partial unique indexes — a swap would lose functionality (§11.2, §11.3).
16. `MachineArch` = `Ubuntu(Architecture)` | `All` | `Unsupported(String)`; `All` expands to the `ubuntu-info-rust` set; unsupported architectures are stubbed (`supported = false`, not expanded); the default analysis set excludes `i386` and includes `amd64v3`.
17. Separate analysis roots inside a Cargo root are limited to directories with their own `[workspace]` and crates listed explicitly in an ancestor workspace's `exclude`; other non-member crates are recorded, not rooted (§7.3).
18. Dependency-edge identity uses the canonical predicate in memory as well as in the store: `DependencyGraph::add_edge` canonicalizes the predicate, so equivalent spellings merge into one edge and a graph round-trips through the store unchanged (§4.3, §5.2).
19. A node's status is written only when it is first inserted (`Store::upsert_node`, and likewise `DependencyGraph::add_node`); every later change goes through `Store::update_status`, which enforces the §7.7 transitions. `update_status` also enforces the §11.3 plan invariants at write time, in the §7.7 order (plan rows first): `Started` requires at least one plan row, and `Error` requires a plan row with a recorded `error`.
20. `analysis_plan` rows are keyed by subject: detection rows by `root_path` (no package exists yet; future-ecosystem roots never get one), node rows by `package_id` — exactly one of the two is set. `strategy` holds the §7.6 strategies; the build system (`build_script`, `cmake`, `meson`, `autotools`, `make`) is a separate `build_system` column, part of the row key. Detection proposes `manifest` rows; expansion adds the other strategies per node.
21. A git package's identity is its URL plus the exact commit; the requested reference is stored in `package.source_reference` (kept from the first insert) and is not part of the identity. `SourceId`'s `Eq`/`Ord`/`Hash` follow the same identity.
22. `package_target.path` stores `Target.path` (`''` when absent; not part of the unique index). Schema v1 is unreleased and was amended in place for decisions 19–22; after release, schema changes MUST be new migrations.
23. `Store::record_invocation` requires an attributed package to be stored already (`StoreError::PackageNotFound` otherwise) and never creates a placeholder; `package_id: None` records invocations not tied to a node. Only edge-identity unique-constraint collisions take the merge path; any other constraint failure is a real error.
24. Git submodules are fetched by robigus itself (gix reads but does not clone them): recursively, at the superproject's pinned commits, within depth/count limits, from allowlisted schemes only (`https` by default). Download and git timeouts and size caps are configurable through `FetchOptions`.
25. Detection reports problems as diagnostics rather than failing or silently changing results, except exceeding the entry-count limit, which fails; its defaults are depth 64, 500,000 entries, and 1 MiB build descriptions.
26. Confidence is one bounded type, `model::Confidence` (0–100), shared by `Evidence`, `Edge`, and detection signals. `Confidence::new` clamps; `TryFrom<u8>` and deserialization reject values above 100, so an out-of-range confidence cannot be constructed in Rust or loaded from JSON; the database column has a CHECK. It serializes as a plain number.
27. The source cache is lock-free: work is staged in unique per-process scratch paths and published with an atomic `rename`; losing the race to an identical content-addressed entry is success.
28. Git acquisition is isolated from the caller's git setup: repositories are opened with `gix::open::Options::isolated()`, so `GIT_*` environment variables and global/system git configuration (for example `url.<base>.insteadOf` rewrites) cannot change what is fetched.
29. The sandbox-to-proxy transport is a listening socket created inside the sandbox's network namespace and passed to robigus (§10.2), rather than sharing the host network namespace or adding a forwarder process. The workload therefore never gains a route off the host, the seccomp socket policy is unchanged, and no extra binary is needed beyond the runtime's `/usr/bin/python3`. Upstream addresses are resolved on the host and must be public unicast; `ProxyPolicy::resolve` pins trusted addresses (mirrors, tests).
30. Registry sources (§7.2.1) support only the sparse protocol, given as `sparse+https://…`. Git-protocol indexes would require cloning a whole index repository, and a URL without `sparse+` is a git index in Cargo, so both are rejected with a hint. Versions are exact, so analyses are reproducible; resolving "latest" or a range is out of scope.
31. A registry package's identity is its normalized sparse index URL plus its `.crate` checksum, for fetched roots and for dependencies alike (dependencies take the checksum from `Cargo.lock`). crates.io is always `https://index.crates.io/`, and its legacy git URL maps to it everywhere, as Cargo does internally. The cache key is `crate/<cksum>`, separate from tarballs because the cached tree is the `.crate`'s single `<name>-<version>` directory.
32. Yanked registry versions are refused unless explicitly allowed, matching Cargo, which never resolves to a yanked version but allows one that is explicitly pinned.
33. Registry authentication is in v1 and designed in from the start (§7.2.2). robigus stores no tokens and reads them only from its own per-registry source (environment variable, Cargo-protocol credential process, or a `0600` token file), never from Cargo's credentials or configuration. Tokens are scoped to their registry's hosts over HTTPS, never follow cross-host redirects, never enter the sandbox or any record, are zeroed (best effort) when dropped, and are excluded from core dumps, which are disabled before any token is read (fail closed). Authentication for registry dependencies resolved inside the sandbox is deferred: such dependencies are declared-but-unresolved in Phase 1.
34. Downloads follow at most 5 redirects and never downgrade from `https` to `http` (§7.2).

Phase 2 decisions (from the Phase 2 design review; see [`plans/phase_2_plan.md`](plans/phase_2_plan.md) §2):

35. Mapping results live in the **same analysis database** (schema v2, a new migration after `v0.1.0`), grouped into mapping runs keyed by series, pockets, components, architectures, and archive source. The Phase 1 graph is never modified: no Ubuntu nodes are added and no edge `to` is filled (§11.4, §12.12).
36. A CDCL solver, `pubgrub` (MPL-2.0), is in Phase 2. It checks co-installability per TSP root, architecture, and scope with human-readable explanations, and never changes classifications. `resolvo` (BSD-3-Clause) is the fallback, adopted only with explicit approval after the solver spike; a switch is recorded as an amendment to this decision (§12.11).
37. Rust crates are classified against the **declared** `Cargo.toml` requirement; `Cargo.lock` versions are ignored, as in Debian Rust policy. Crates belonging to the project (roots, workspace members, in-tree path crates) are not mapped. `SatisfiedWithVersionAdjustment` means the archive version is in the same SemVer-compatible range but outside the declared requirement; a different compatible range is `Missing` (§12.6).
38. File-based resolution uses the **primary architecture's** `Contents`; other architectures are checked with `Packages` only, unless `contents = "all"`. `Contents` is cached as a filtered, compressed derived index, not JSON (§12.4).
39. Archive trust is verified in-process with `sequoia-openpgp`: `InRelease` signatures and per-index SHA-256 hashes, failing closed, and only verified plaintext is parsed (§12.2). `cargo deny` allows LGPL licences, added together with the first dependency that uses them.
40. dpkg version comparison and the Debian relationship grammar move into a new shared workspace crate, **`dpkg-tool`** (imported as `dpkg_tool`), used by `rapt` and `robigus`; `robigus::dpkg` re-exports it.
41. `rapt`'s cache becomes content-addressed per-index shards (cache v2); old caches are ignored and rebuilt. `rapt` gains structured APIs, `Contents`, `Build-Depends` parsing, and size limits; its CLI output is unchanged apart from documented bug fixes.
42. Mapping is a **separate binary, `tsp-mapper`**, sharing global options and configuration with `tsp-analyzer` (§14.1).
43. The Phase 2/3 boundary: Phase 2 **computes** Debian relationship data (field, `[arch]` and build-profile restrictions, `:native`/`:any` qualifiers, `${shlibs:Depends}` coverage); Phase 3 **renders** templates and orders packaging (§1.1, §12.10, §13).
44. Archive mirrors and `snapshot.ubuntu.com` timestamps are configurable. Host-side archive downloads follow the `[network]` allowlist and public-unicast DNS policy, with an exemption for explicitly configured mirrors. Every run records each suite's Release `Date` and signer and the SHA-256 of every index used (§12.2, §12.12).
45. The project licence is **GPL-3.0-or-later** for all workspace crates, superseding the earlier GPL-3.0-only text (§18).
46. `tsp-mapper` exits **6** when archive data is unavailable or fails verification, including an offline cache miss; it is the archive-trust counterpart of the sandbox's exit 4 (§14.1).
