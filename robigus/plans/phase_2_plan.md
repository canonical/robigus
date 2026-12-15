# robigus — Phase 2 Implementation Plan (Ubuntu archive mapping)

Status: **in progress (WP-4.0).** Phase 2 is Milestone **M4** (spec §1.1, §12, §21). It starts after the Phase 1 `v0.1.0` tag (WP-4.0).
Scope: map every requirement in a persisted Phase 1 dependency graph onto a chosen Ubuntu series, and record the results.
- Classify each requirement per architecture as `Satisfied`, `SatisfiedWithVersionAdjustment`, `Missing`, or `Unmapped`.
- Check that the selected archive packages can be installed together, with explanations when they cannot.
- Derive the Debian relationship data that Phase 3 will render into packaging templates.

Normative reference: [`../AGENTS.md`](../AGENTS.md); `rapt`'s own spec is [`../../rapt/AGENTS.md`](../../rapt/AGENTS.md). If this plan and the spec disagree, the spec wins. WP-4.0 amends the spec to match the decisions recorded here.

All paths are relative to the workspace root (the directory containing `Cargo.toml`, `rapt/`, and `robigus/`).

---

## 1. Summary

Phase 2 adds:

1. **Verified archive data.** `rapt` gains:
   - a secure acquisition layer:
     - `InRelease` signature verification with `sequoia-openpgp`, failing closed;
     - by-hash index downloads;
     - size and decompression limits;
     - configurable mirrors and `snapshot.ubuntu.com`;
   - a content-addressed index cache;
   - complete `Packages` and `Sources` parsing;
   - structured (non-string) query APIs;
   - `Contents-<arch>` indices.
2. **A shared Debian types crate.** It holds dpkg version comparison and the Debian relationship grammar, and both `rapt` and `robigus` use it.
3. **A mapping engine** in `robigus::mapping`. For each requirement in the graph and each target architecture, it produces a classification, the selected archive package, ranked alternatives, a version adjustment where relevant, a confidence score with evidence, annotations, and the derived Debian relationship.
4. **An archive solver** built on `pubgrub`. It checks that the selected `Build-Depends` and runtime sets of each TSP root can be installed together in the target series, and explains conflicts in plain language.
5. **Persistence.** Mapping runs are stored in the same analysis database through schema **v2**, with full archive provenance and no change to the Phase 1 graph.
6. **A new binary, `tsp-mapper`**, which runs, inspects, explains, and exports mapping runs. `tsp-analyzer check` and `export` cover the new tables.

robigus does not download or inspect `.deb` files, does not generate packaging templates, and does not touch the host's apt configuration (§14).

## 2. Decisions recorded for Phase 2

These come from the Phase 2 design Q&A. WP-4.0 adds them to the spec as decisions 35–46.

| # | Question | Decision |
|---|---|---|
| D1 | Where mapping results live | New tables in the **same analysis database** (schema v2), grouped into **mapping runs** keyed by series × pockets × components × architectures × archive snapshot. The Phase 1 graph is not modified: no Ubuntu nodes are added and no edge `to` is filled. |
| D2 | Solver | A **CDCL solver (`pubgrub`, MPL-2.0)** is in Phase 2. It checks co-installability per TSP root and architecture and produces human-readable explanations. It is the last implementation WP. `resolvo` (BSD-3-Clause) is the documented fallback (§13, O5). |
| D3 | Rust crate classification | Map against the **declared `Cargo.toml` requirement**; the `Cargo.lock` version is **ignored**, as Debian Rust policy does. Crates belonging to the project itself (roots, workspace members, in-tree path crates) are **not mapped**. `SatisfiedWithVersionAdjustment` means the archive version is in the same SemVer-compatible range but outside the declared requirement. A different SemVer-compatible range means `Missing`. |
| D4 | Contents and architectures | Resolve files (headers, `.pc`, libraries, tools, CMake configs) on the **primary architecture's** `Contents`. Check the other architectures with `Packages` only. Downloading `Contents` for every architecture is opt-in (`contents = "all"`). `Contents` is cached as a compact, filtered, derived index, not JSON. |
| D5 | Archive trust | Verify `InRelease` signatures and per-index SHA-256 hashes in-process with **`sequoia-openpgp`**, failing closed. Allow **LGPL** in `cargo deny`. The project licence becomes **GPL-3.0-or-later**: the `rapt` and `robigus` `Cargo.toml` files already say so, and WP-4.0 updates the docs to match. |
| D6 | dpkg version comparison | Move robigus's fuzzed and differentially tested `dpkg.rs` into a **new shared workspace crate, `dpkg-tool`** (imported as `dpkg_tool`), used by both `rapt` and `robigus`. |
| D7 | rapt rework | Change rapt's cache format to **per-index shards keyed by hash**; old caches are rebuilt automatically. Add structured APIs, `Contents`, `Build-Depends` parsing, and size limits. The rapt CLI output stays the same, apart from documented bug fixes. |
| D8 | CLI | A **separate binary, `tsp-mapper`**, handles mapping. |
| D9 | Phase 2/3 boundary | Phase 2 **computes** the Debian relationship data: the field (`Build-Depends` / `Depends`), `[arch]` qualifiers, `<!nocheck>`, `:native`, and `${shlibs:Depends}` coverage. Phase 3 **renders** templates and orders packaging. The spec is amended so §1.1 agrees with §12. |
| D10 | Archive source and reproducibility | Mirrors and `snapshot.ubuntu.com` timestamps are configurable. Host-side archive downloads follow robigus's `[network]` allowlist and public-address DNS policy. Every run records each suite's `Release` `Date`, signer, and the SHA-256 of every index used. |

## 3. Ground rules

Phase 1's ground rules still apply: spec sections are binding, errors are returned rather than panicking, output is deterministic, blocking work runs in `spawn_blocking`, and there is one database per analysis. Phase 2 adds:

- **Fail closed on archive trust.** An index whose `InRelease` signature or SHA-256 does not verify is never parsed. If required archive data is unavailable or unverifiable, `tsp-mapper` exits **6** and reports every index and mirror it tried.
- **Archive content is data, never code.** Phase 2 runs nothing from the archive or the TSP, so it needs no sandbox. All parsers are size-capped, fuzzed, and must not panic on malformed input.
- **Determinism.** The same graph digest, archive digest, and options must produce byte-identical mapping rows. Every tie-break is a documented total order (§6.5.6).
- **The Phase 1 graph is read-only to Phase 2.** Mapping rows refer to edges and nodes; they never rewrite them (D1).
- **`rapt` stays a standalone library and CLI.**
  - It never depends on `robigus`.
  - robigus-specific policy (allowlist, DNS checks) is injected through `rapt` APIs.
  - Library code uses `tracing`, never `println!` or `eprintln!`.
- **No host apt state.** Nothing reads or writes `/etc/apt`, `/var/lib/apt`, or the host package database. The host keyring file is read only when configured explicitly (§6.1.3).

## 4. Architecture

```mermaid
flowchart TD
    DB[(Analysis DB: Phase 1 graph)] --> M[tsp-mapper / robigus::mapping]
    CFG[Config: archive, mapping, network, overrides] --> M
    M --> ACQ[rapt: verified acquisition]
    ACQ --> NET[Mirrors or snapshot.ubuntu.com]
    ACQ --> CACHE[rapt: content-addressed cache v2]
    CACHE --> IDX[rapt: structured Packages and Sources]
    CACHE --> CNT[rapt: filtered Contents index]
    M --> APP[Per-arch applicability]
    APP --> RULES[Mapping rules: crates, pkg-config, headers, sonames, tools, generic]
    IDX --> RULES
    CNT --> RULES
    RULES --> CLS[Classification and confidence]
    CLS --> REL[Debian relationship derivation]
    REL --> SOLV[pubgrub co-installability]
    IDX --> SOLV
    SOLV --> STORE[(Schema v2 mapping tables)]
    CLS --> STORE
    STORE --> OUT[print, explain, export, check]
```

### 4.1 Crate layout

```mermaid
flowchart TD
    DEB[dpkg-tool: DpkgVersion and relation grammar] --> RAPT[rapt]
    DEB --> ROB[robigus]
    RAPT --> ROB
    ROB --> TA[tsp-analyzer binary]
    ROB --> TM[tsp-mapper binary]
    RAPT --> RB[rapt binary]
```

- **`dpkg-tool/`** (new workspace crate, imported as `dpkg_tool`):
  - `DpkgVersion` and `DpkgError`, moved from `robigus/src/dpkg.rs`;
  - the Debian relationship model and parser (§6.8.1);
  - `#![forbid(unsafe_code)]` and `missing_docs`.
  `robigus` re-exports it as `robigus::dpkg`, so the public API path stays the same.
- **`rapt/`**: acquisition, cache, parsing, structured queries, and `Contents`. It has a `test-support` feature that provides the signed fixture-archive builder (§9).
- **`robigus/src/mapping/`**, new modules:
  - `mod.rs`: the `map()` API;
  - `run.rs`: the run lifecycle;
  - `applicability.rs`;
  - `rules/{crate_rules,system,generic,overrides,implicit}.rs`;
  - `classify.rs`;
  - `relationship.rs`;
  - `solver.rs`;
  - `catalog.rs`;
  - `report.rs`.
- **`robigus/src/bin/tsp-mapper.rs`**: the second `[[bin]]`. The global options it shares with `tsp-analyzer` (`--db`, `--format`, `--offline`, `--config`, `--cache`, `--jobs`, `--verbose`) are moved into `robigus/src/cli/common.rs`.

---

## 5. Sequencing

### 5.1 Work-package dependency graph

```mermaid
flowchart TD
    WP40[WP-4.0 Prerequisites, licence, spec] --> WP41[WP-4.1 Shared Debian types crate]
    WP40 --> WP42[WP-4.2 rapt verified acquisition]
    WP42 --> WP43[WP-4.3 rapt cache v2]
    WP41 --> WP44[WP-4.4 rapt parsing and structured API]
    WP43 --> WP44
    WP44 --> WP45[WP-4.5 rapt Contents]
    WP40 --> WP46[WP-4.6 Mapping model and schema v2]
    WP41 --> WP47[WP-4.7 Per-arch applicability]
    WP46 --> WP410[WP-4.10 Mapping engine and runs]
    WP47 --> WP410
    WP44 --> WP410
    WP410 --> WP48[WP-4.8 Rust crate rules]
    WP410 --> WP49[WP-4.9 System requirement rules]
    WP45 --> WP49
    WP410 --> WP413A[WP-4.13 part 1: core CLI]
    WP48 --> WP411[WP-4.11 Relationship derivation]
    WP49 --> WP411
    WP411 --> WP412[WP-4.12 pubgrub solver]
    WP413A --> WP413B[WP-4.13 part 2: relations and solver output]
    WP411 --> WP413B
    WP412 --> WP413B
    WP413B --> WP414[WP-4.14 Fixtures, E2E, docs]
```

WP numbers follow topic order. The engine (WP-4.10) comes before the rule packages (WP-4.8, WP-4.9) because the rules plug into its `MappingRule` trait.

WP-4.13 has two parts:
- **Part 1** (`map`, `runs`, `print` by class, `export`, exit codes) needs only the engine (WP-4.10).
- **Part 2** (`print --relations` and the solver output of `explain` and `print`) renders data produced by WP-4.11 and WP-4.12, so it lands after them.

### 5.2 Indicative schedule

Dates are estimates. There are two parallel tracks: rapt (WP-4.2–4.5) and robigus (WP-4.6, 4.7, 4.10).

```mermaid
gantt
    title Phase 2 indicative schedule
    dateFormat YYYY-MM-DD
    axisFormat %b %d
    section Foundations
    WP-4.0 Prerequisites and spec        :p0, 2027-01-04, 2d
    WP-4.1 Shared Debian types crate     :p1, after p0, 4d
    section rapt
    WP-4.2 Verified acquisition          :p2, after p0, 6d
    WP-4.3 Cache v2                      :p3, after p2, 3d
    WP-4.4 Parsing and structured API    :p4, after p3, 5d
    WP-4.5 Contents indices              :p5, after p4, 4d
    section Mapping
    WP-4.6 Model and schema v2           :p6, after p0, 4d
    WP-4.7 Per-arch applicability        :p7, after p1, 3d
    WP-4.10 Engine and runs              :p10, after p4, 4d
    WP-4.8 Rust crate rules              :p8, after p10, 5d
    WP-4.9 System requirement rules      :p9, after p5, 5d
    WP-4.11 Relationship derivation      :p11, after p9, 4d
    section Solver and CLI
    WP-4.13 part 1 core CLI              :p13, after p10, 3d
    WP-4.12 pubgrub solver               :p12, after p11, 6d
    WP-4.13 part 2 relations and solver  :p13b, after p12, 1d
    WP-4.14 Fixtures, E2E, docs          :p14, after p13b, 4d
    M4 complete                          :milestone, after p14, 0d
```

---

## 6. Detailed design

### 6.1 Archive trust and acquisition (rapt; WP-4.2)

#### 6.1.1 Threat model

Mirrors, transport (archive mirrors are `http://` by default, as in apt), caches written by earlier runs, and redirect targets are all untrusted. The trust anchor is the Ubuntu archive signing keyring.

The design defends against:
- forged or modified indices;
- mixing indices from different publications (by-hash);
- rollback to an older `InRelease` (a monotonic `Date` check);
- freeze attacks where `Valid-Until` is published;
- decompression bombs;
- oversized responses;
- redirects to `http` or non-allowlisted hosts.

It does **not** provide confidentiality of which packages are queried over `http` mirrors. This is documented in `robigus/SECURITY.md`.

#### 6.1.2 Acquisition flow (per suite, e.g. `noble-updates`)

0. **Validate inputs** before they reach a URL or a cache path (spec §12.2): series code names (`rapt::types::is_valid_codename`, already implemented in WP-4.0 for the existing cache), suites, digests (64 lowercase hex), and index paths from the signed `SHA256` table (relative, no empty, `.`, or `..` segment, `[A-Za-z0-9._+-]` only, a known index kind). This applies to code names that `ubuntu-info-rust` does not know, which are accepted only after this check.
1. Fetch `dists/<suite>/InRelease`, capped by `max_release_bytes` (default 16 MiB). `dists/devel` is never fetched (§6.12).
2. Verify it with `sequoia-openpgp`:
   - The policy is `StandardPolicy`.
   - At least one valid signature must come from a key in the configured keyring.
   - The primary-key fingerprints of every valid signature are recorded, sorted and comma-joined, so `signer` and `archive_digest` are deterministic for dual-signed releases.
   - Detached `Release` + `Release.gpg` is not supported, because Ubuntu publishes `InRelease` (open decision O3).
   - **Only verified bytes are parsed.** The Release parser consumes the plaintext that `sequoia-openpgp`'s verifier emits, never the raw HTTP body. Text outside the cleartext-signature armor is discarded. A response with more than one signed message, or with a non-whitespace prefix or suffix, is rejected (`RaptError::UnsignedContent`). This stops a mirror from adding unsigned fields before or after the signed block.
   - **Reference time.**
     - Normal mode verifies signatures as of the current time.
     - Snapshot mode verifies them as of the snapshot timestamp (`StandardPolicy::at`). A key that expired, or was retired by key rotation, *after* that point still verifies. A key whose revocation reason is "compromised" or unspecified is rejected at any time.
3. Parse the signed Release fields: `Origin`, `Suite`, `Codename`, `Date`, optional `Valid-Until`, `Architectures`, `Components`, `Acquire-By-Hash`, and the `SHA256` table.
   - `Date` and `Valid-Until` are **RFC 2822** dates, for example `Thu, 25 Apr 2024 15:12:03 UTC`, not RFC 3339. They are parsed with `jiff`'s RFC 2822 support, and a date that cannot be parsed is a verification error.
   - Then check:
     - `Codename` must equal the requested series and `Suite` must equal the requested suite;
     - `Valid-Until`, if present, must not have passed (snapshot mode skips this check, as apt's `Check-Valid-Until=no` does);
     - `Date` must not be older than the previously cached `InRelease` for the same mirror and suite (anti-rollback).
   - The signed `Architectures` field is authoritative for the archive that signed it. The primary archive lists only `amd64`, `amd64v3`, and `i386`, and the ports archive only the ports architectures, so §6.4.1 takes the union over the archives that host each architecture.
4. Look up each needed index (`main/binary-amd64/Packages.xz`, `main/source/Sources.xz`, `Contents-amd64.gz`) in the `SHA256` table. An index the Release does not list is **NotPublished**, which is not an error. Examples: an architecture not built for a pocket, or `i386` in a newer series.
5. Download via `by-hash/SHA256/<digest>` when `Acquire-By-Hash: yes`, and otherwise by name. Verify the size and SHA-256 **before** decompressing. Decompress with a byte cap (`max_index_decompressed_bytes`, default 2 GiB) and a ratio cap (default 200:1). Preference order: `.xz`, then `.gz`, then uncompressed (`Contents` is `.gz`).
6. Publish into the cache atomically (§6.2).

#### 6.1.3 Keyring

- The default is an **embedded copy** of the public keys in Ubuntu's `ubuntu-keyring` archive keyring, vendored in `rapt/keys/ubuntu-archive-keyring.pgp`.
- It is tested against the host's `/usr/share/keyrings/ubuntu-archive-keyring.gpg` on the Ubuntu CI runner, to detect key rotation.
- `[archive] keyring = "/path"` (and rapt's `--keyring`) replaces it, for test mirrors and private mirrors.
- The `test-support` feature generates test keys.
- A configured keyring path must be absolute; the file is opened without blocking, must be a regular file, and is capped at 1 MiB.
- Expired or revoked keys are rejected by policy.

#### 6.1.4 Mirrors, snapshot, network policy

- **`Mirrors`**:
  - `primary`, `ports`, and `security` base URLs.
    - Defaults come from `ubuntu-info-rust` (`Archive::PRIMARY_URL`, `Archive::PORTS_URL`, `Archive::SECURITY_URL`, `Architecture::archive()`, `Architecture::security_archive()`).
    - `ubuntu-info-rust` builds only the `dists/<suite>/<component>/binary-<arch>/` path. rapt builds `InRelease`, `by-hash`, `source/Sources`, and `Contents` paths itself.
    - `Archive::Country(code)` (for example `http://fi.archive.ubuntu.com/ubuntu`) is accepted as a `primary` mirror shorthand; `ports` and `security` are unaffected (§6.12). `Archive::country` does not validate its input, so the code is first checked as two ASCII letters in the ISO 3166-1 table (as `Archive`'s serde implementation does).
    - Mirror URLs must be `http` or `https` and must not carry userinfo, a query, or a fragment.
  - `security` applies to `-security` on primary architectures; ports architectures use `ports` for every pocket, as `rapt::archive_for` does today.
  - `snapshot: Option<SnapshotId>`, which rewrites the bases to `https://snapshot.ubuntu.com/ubuntu/<YYYYMMDDTHHMMSSZ>/` and `.../ubuntu-ports/<ts>/`. The URL format is confirmed in the WP-4.2 spike.
- **`FetchLimits`**: connect timeout, request timeout, `max_release_bytes`, `max_index_bytes` (default 512 MiB compressed), decompressed and ratio caps, at most 5 redirects, no `https`→`http` downgrade, and up to 2 bounded retries with backoff on transient network errors only.
- **Policy injection.** `ArchiveClient::builder()` accepts a caller-supplied `reqwest::Client` and a `UrlCheck` callback that runs on every request URL and redirect target. robigus uses these to apply:
  - the `[network]` allowlist (the default allowlist already covers `*.ubuntu.com`);
  - public-unicast DNS through its custom `reqwest::dns::Resolve`.

  A mirror configured explicitly in `[archive]` is exempt from the allowlist and public-unicast checks for its exact `(scheme, host, port)` origin, which allows internal mirrors. This is the same model as for configured registries (spec §8.1).
- `http` is accepted only for archive mirrors, never for other robigus fetches, because signatures are mandatory.
- **Provenance.** Each acquisition returns an `IndexRef { archive_role, kind, suite, component, arch, url, sha256, size, release_date, valid_until, signer }`, which mapping runs persist (§6.3).
  - `archive_role` is `primary`, `ports`, or `security`.
  - It is needed because the same suite has a different `InRelease` on each archive: for example `noble` on `archive.ubuntu.com` (amd64) and on `ports.ubuntu.com` (arm64).

#### 6.1.5 Architecture variants (`amd64v3`)

`amd64v3` (Ubuntu 25.10 and later) is an **architecture variant** of `amd64`, not a separate port.
- `binary-amd64v3/Packages` lists only the packages rebuilt for x86-64-v3.
- Every other package is installed from `binary-amd64`, plus `Architecture: all`.
- Debian relationship syntax has no `amd64v3` architecture; `[amd64]` covers it.

rapt therefore models a variant as an **overlay**:
- The effective package set for `amd64v3` is `binary-amd64` overlaid with `binary-amd64v3`. For the same package name, the variant stanza wins when its version is equal or higher.
- The variant is acquired only when the signed Release lists it (§6.1.2, step 3).
- The WP-4.2 spike confirms how the variant is published: the `Architectures` value and the `Architecture-Variant` field.
- Mapping and relationship derivation treat `amd64v3` as `amd64` for `[arch]` restrictions (§6.8.2). `amd64v3` mapping rows exist only to report packages that are missing from, or older in, the variant.

### 6.2 rapt cache v2 (WP-4.3)

```
<cache>/v2/<mirror-id>/                      # mirror-id = first 32 hex chars of sha256(normalized effective base URL)
  dists/<suite>/InRelease                    # verified copy + InRelease.meta.json (fetched_at, Date, signer)
  by-hash/sha256/<aa>/<digest>               # raw compressed index exactly as listed in InRelease
  derived/contents/<digest>.idx.zst          # filtered Contents index (§6.4), keyed by source digest
```

- **`<mirror-id>`** hashes the effective base URL *after* any snapshot rewrite, so a snapshot's primary (`…/ubuntu/<ts>/`) and ports (`…/ubuntu-ports/<ts>/`) archives never share a directory, which would overwrite each other's `InRelease` and trigger false rollback errors. Normalization lowercases scheme and host and removes a default port and trailing slashes.
- **Trust boundary.** The verified `InRelease` and raw shards are re-verified on every load. Derived indices are not in any `InRelease`: their header carries the source digest, filter version, triplet, and a SHA-256 of the body, which detects corruption (mismatch → rebuild) but not same-user tampering, which is out of scope (spec §12.3, §17). Directories are created `0700`, symlinks in the cache are never followed, derived indices are not reused from a cache root that is not owned by the user or is group- or world-writable, and derived-index decompression is capped.
- **No shared fallback.** The cache root never falls back to `/tmp`; empty and relative environment values are ignored (implemented for the existing cache in WP-4.0).
- **Fixes the series-filter bug.** A query loads exactly the shards its `QueryFilter` needs. The old one-file-per-series JSON cache let a narrow first query hide data from later, wider queries.
- **Freshness.** `InRelease` is reused for `release_ttl` (default 1 h, which preserves rapt's current behaviour). When it expires it is fetched again, and shards whose digest is unchanged are reused. `rapt update` forces an `InRelease` refresh.
- **Offline mode** reads only from the cache. It re-verifies the cached `InRelease` signature and every shard's SHA-256 on load (cheap, and it detects cache tampering).
  - A stale `InRelease` is allowed, with annotation `archive_stale` and its age recorded.
  - An expired `Valid-Until` fails unless `--allow-expired-release` is given.
  - A cache miss fails closed (exit 6).
- Writes are lock-free and atomic, using a unique temporary file and `rename`, as in robigus decision 27. Losing the race to an identical digest counts as success.
- **Migration.** Old `<series>.json` files are **ignored**, never deleted on a normal write, because the cache directory may be one the user chose. `rapt cache prune` removes only files that match the exact v1 name pattern (`<known-series>.json`) and parse as a v1 `SeriesCache`. Nothing breaks, because `rapt` re-downloads.
- **Garbage collection.** `rapt cache prune` removes shards that no cached `InRelease` references and that have not been used in 30 days.
- **One cache shared by `rapt` and `tsp-mapper`.** Both resolve the archive cache root the same way, so `rapt -s noble update` followed by `tsp-mapper --offline map --series noble` finds a warm cache:
  1. `[archive] cache = "/path"` in `--config` (`tsp-mapper` only), or `rapt --cache`;
  2. `$RAPT_CACHE_DIR`;
  3. `$XDG_CACHE_HOME/rapt`;
  4. `~/.cache/rapt`.

  `tsp-mapper --cache` keeps the meaning it has in `tsp-analyzer`: it is the **source** cache, not the archive cache. Both resolved paths are recorded in `mapping_run.options`, and `tsp-mapper runs` shows them.
  The resolution logic is a public `rapt::cache::default_cache_dir()`, so the two tools cannot drift apart.

### 6.3 Data model and schema v2 (robigus; WP-4.6)

Migration 2 adds tables and leaves the v1 tables unchanged. `Store::open` migrates v1→v2 automatically. Because decision 22 forbids in-place edits after release, `v0.1.0` must be tagged first (WP-4.0). An older `tsp-analyzer` that opens a v2 database exits 3 (`SchemaTooNew`).

```sql
-- v2 (migration 2): Ubuntu archive mapping (spec §12). Phase 1 tables unchanged.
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

CREATE TABLE mapping_index (                    -- archive provenance (§6.1.4)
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
-- The same suite has a distinct InRelease per archive (e.g. noble on archive.ubuntu.com
-- for amd64 and on ports.ubuntu.com for arm64), so archive_role is part of the key.
CREATE UNIQUE INDEX idx_mapping_index_unique
    ON mapping_index (run_id, archive_role, kind, suite, component, arch);

CREATE TABLE edge_applicability (               -- §6.7; one row per (run, edge)
    id                INTEGER PRIMARY KEY,
    run_id            INTEGER NOT NULL REFERENCES mapping_run(id) ON DELETE CASCADE,
    edge_id           INTEGER NOT NULL REFERENCES dependency_edge(id) ON DELETE CASCADE,
    applicable_arches TEXT NOT NULL,            -- JSON sorted subset of mapping_run.architectures
    in_project        INTEGER NOT NULL DEFAULT 0 CHECK (in_project IN (0, 1)),
    needed            INTEGER NOT NULL DEFAULT 0 CHECK (needed IN (0, 1)),
    relationships     TEXT NOT NULL DEFAULT '[]' -- JSON Vec<DebRelationship> merged across arches (§6.8);
                                                -- one entry per Debian field, so an edge can feed
                                                -- both Build-Depends and Depends
);
CREATE UNIQUE INDEX idx_applicability_unique ON edge_applicability (run_id, edge_id);
CREATE INDEX idx_applicability_edge ON edge_applicability (edge_id);   -- FK cascade lookups

CREATE TABLE requirement_mapping (              -- one row per (run, edge, applicable arch)
    id             INTEGER PRIMARY KEY,
    run_id         INTEGER NOT NULL REFERENCES mapping_run(id) ON DELETE CASCADE,
    edge_id        INTEGER NOT NULL REFERENCES dependency_edge(id) ON DELETE CASCADE,
    arch           TEXT NOT NULL,
    residual       TEXT NOT NULL DEFAULT 'true',-- canonical residual Predicate for THIS arch (§6.7)
    classification TEXT NOT NULL CHECK (classification IN
                       ('satisfied', 'satisfied_with_version_adjustment', 'missing', 'unmapped')),
    selections     TEXT NOT NULL DEFAULT '[]',  -- JSON Vec<ArchiveSelection> (§6.5.7); a full soname
                                                -- selects both its runtime and -dev package
    adjustment     TEXT,                        -- JSON VersionAdjustment
    alternatives   TEXT NOT NULL DEFAULT '[]',  -- JSON ranked ArchiveCandidate list
    annotations    TEXT NOT NULL DEFAULT '[]',  -- JSON sorted set of MappingAnnotation
    confidence     INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    evidence       TEXT NOT NULL,               -- JSON array of MappingEvidence
    reason         TEXT
);
CREATE UNIQUE INDEX idx_mapping_unique ON requirement_mapping (run_id, edge_id, arch);
CREATE INDEX idx_mapping_class ON requirement_mapping (run_id, classification);
CREATE INDEX idx_mapping_edge ON requirement_mapping (edge_id);        -- FK cascade lookups

CREATE TABLE solver_result (                    -- §6.9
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
CREATE INDEX idx_solver_root ON solver_result (root_package_id);      -- FK cascade lookups
```

Why per-architecture data is split across two tables:
- **Per-architecture facts live on `requirement_mapping`:** the residual condition, the selected packages, and the classification. One predicate can leave different residuals on different architectures. For example, `arch("amd64") || (arch("arm64") && !build-profile("nocheck"))` leaves `true` on amd64 and `!build-profile("nocheck")` on arm64.
- **The merged Debian relationships live on `edge_applicability`,** which has exactly one row per edge per run. An edge that applies only to non-primary architectures, such as an arm64-only `gas`, still has somewhere to store its relationship.

**Run identity, resume, staleness.**
- A run's key is `(series, pockets, components, architectures, primary_arch, contents_mode, target_component, archive_source, options-digest)`.
- `tsp-mapper map` resumes an existing `Started` run only when the key, `archive_digest`, and `graph_digest` all match. It then skips `(edge, arch)` rows that already exist.
- If the archive or the graph has changed, a new run is created. Old runs are kept as history; runs are immutable once finished.
- `graph_digest` is a SHA-256 over the canonical, sorted nodes and edges. `check` reports a run as **stale** when the graph has changed since it ran, for example after resuming `analyze`. This is informational.
- Edge rows are referenced by `dependency_edge.id` with `ON DELETE CASCADE`, so deleted edges cannot leave orphan rows.
- The JSON columns follow §11.2 conventions: they are validated on load, and a parse failure is an integrity failure. Absent unique-index text columns are stored as `''`.

**Lossless export.**
- `AnalysisSnapshot` gains `mapping_runs: Vec<MappingRunSnapshot>` with `#[serde(default, skip_serializing_if = "Vec::is_empty")]`.
  - Snapshots of unmapped analyses serialize exactly as in v1, so the 17 Phase 1 `.snap` files do not change.
  - v1 JSON still deserializes.
- No separate format-version field is added. The presence of `mapping_runs` is the only difference, and `AnalysisSnapshot` does not reject unknown fields, so older readers ignore it.
- `tsp-analyzer export --format json` includes every run.
- `tsp-mapper export` writes a single run.

### 6.4 Contents indices (rapt; WP-4.5)

- **Location.** Ubuntu publishes `dists/<suite>/Contents-<arch>.gz` per suite and architecture. Ports architectures are on `ports.ubuntu.com`. Some archives use per-component `<component>/Contents-<arch>.gz` instead. The WP-4.5 spike confirms the layout for each pocket (including `-security` and `amd64v3`), and the implementation accepts whichever paths the signed Release lists.
- **Line format.** `<path><whitespace><location>[,<location>…]`, where a location is `[component/]section/package`. Each line is split at its **last** whitespace run, because paths may contain spaces; a line whose location list does not parse is skipped. Lines without a location (header text in old formats) are skipped. Parsing streams from the verified `.gz` and enforces a line-length cap (64 KiB) and an entry cap.
- **Filtering.** Only paths useful for mapping are kept. This shrinks the derived index by roughly two orders of magnitude; the actual ratio is measured in the spike. Paths are kept when they start with:
  - `usr/include/`;
  - `usr/lib/gcc/<triplet>/*/include/`;
  - `usr/lib/<triplet>/`, `lib/<triplet>/`, `usr/lib/` and `lib/`, for `*.so`, `*.so.*`, and `*.a` files;
  - `usr/lib/<triplet>/pkgconfig/`, `usr/lib/pkgconfig/`, `usr/share/pkgconfig/`;
  - `usr/bin/`, `usr/sbin/`, `bin/`, `sbin/`;
  - `usr/lib/<triplet>/cmake/`, `usr/lib/cmake/`, `usr/share/cmake*/`.

  The triplet comes from a per-architecture table: amd64 and amd64v3 → `x86_64-linux-gnu`, arm64 → `aarch64-linux-gnu`, armhf → `arm-linux-gnueabihf`, ppc64el → `powerpc64le-linux-gnu`, riscv64 → `riscv64-linux-gnu`, s390x → `s390x-linux-gnu`, i386 → `i386-linux-gnu`.
- **Derived index.** Sorted, de-duplicated `(path, packages)` records, compressed with zstd, with a header carrying the source `Contents` digest, the filter version, and the triplet. It is rebuilt when any of those change.
- **API.** `ContentsIndex::{packages_for_path, find_suffix, find_glob}`.
  - Exact lookups use a binary search over a sorted in-memory array.
  - `find_suffix` uses a second array sorted by reversed path, so suffix matches such as `*/glib.h` under `usr/include/` also take `O(log n + k)`.
- **Variants.** `amd64v3` lookups use the `amd64` `Contents`, overlaid with `Contents-amd64v3` when the Release lists one (§6.1.5).
- **CLI.** A new `rapt file PATTERN... [--arch]` subcommand, similar to `apt-file search`.

#### 6.4.1 Which architectures a run maps

The architectures a run maps depend on whether the user named them:
- **Published set:** the union, over the archives that host each architecture (`Architecture::archive()`), of the release-pocket `InRelease` `Architectures` field. `archive.ubuntu.com` lists only primary architectures and `ports.ubuntu.com` only ports architectures, so a single Release is never enough.
- **Defaults:** when no architectures are given, the analysis architectures are **intersected with the published set**. Dropped architectures are reported as a diagnostic and recorded in `mapping_run.options`, but they do not make the run incomplete.
  - Example: the default analysis set includes `amd64v3`, but `noble` does not publish it. A default `tsp-mapper map --series noble` maps the remaining architectures and exits 0.
- **Explicit:** an architecture named with `--arch`, or with `[mapping] arches`, that the series does not publish is an error: exit 5, with `IncompleteReason::ArchitectureNotPublished`.
- **Variants:** `amd64v3` is mapped only when the series publishes it. Otherwise it is dropped like any other unpublished default.

### 6.5 Mapping rules and classification (robigus; WP-4.8, WP-4.9)

#### 6.5.1 Classification definitions (per edge × applicable architecture)

| Class | Meaning |
|---|---|
| `Satisfied` | A mapping rule applies, and an archive package in the run's pockets and components satisfies the requirement, including the version and every needed feature variant. |
| `SatisfiedWithVersionAdjustment` | A provider exists, but only if a declared version constraint is relaxed. For crates, the archive version is in the same SemVer-compatible range (`SemverCompatKey`) but outside the declared requirement. For system requirements, the provider's upstream version is below a declared minimum. Always flagged for human review. |
| `Missing` | A rule applies and the verified indices contain no acceptable provider. Examples: no package; only an incompatible SemVer range; a needed `+feature` variant is absent. |
| `Unmapped` | No rule applies, the match is too ambiguous to rank, or a version cannot be converted. The reason is recorded and the row can be resolved with an override. |

Crates that belong to the project are **not mapped** (D3). Their edges get an `edge_applicability` row with `in_project = 1` and no `requirement_mapping` rows. A crate is in-project when its target node is:
- a root;
- a workspace member;
- or a path source inside the analysis root.

#### 6.5.2 Rust crates (`RequirementKind::Crate`; WP-4.8)

1. **Name.**
   - Use the resolved target node's package name when `to` is set; otherwise use `requirement.name`.
   - Phase 1 already records the real package name, not the `rename` alias, on both paths: `cargo metadata` uses `decl.name`, and offline `toml_edit` uses `DeclaredDep::crate_name`, which honours `package = "…"`. A WP-4.8 regression test pins this for renamed dependencies.
   - Normalize Debian-style: lowercase, `_` → `-`.
2. **Candidates** in the union of the run's pockets, per architecture:
   - real packages `librust-<crate>-dev`;
   - real packages `librust-<crate>-<compat>-dev` from semver-suffixed sources `rust-<crate>-<compat>`, for example `rust-nom-7`;
   - packages that provide `librust-<crate>-dev` or `librust-<crate>-<compat>-dev`, honouring versioned `Provides`.
   - Each candidate's `Source` must be `rust-<crate>` or `rust-<crate>-<compat>`; when it is, `Packages` and `Sources` corroborate each other.
   - These debcargo conventions are checked against live noble/resolute data in the WP-4.8 spike. Exceptions found there go into the curated rule table (§6.5.4).
3. **Version.** Convert the Debian version to SemVer:
   - drop the epoch, the Debian revision, and repack suffixes (`+dfsg…`, `+ds…`, `+repack…`);
   - map `~` pre-releases to SemVer pre-releases;
   - if the result does not convert, the candidate is `Unmapped`, with the reason.
4. **Classify** against the declared requirement (`VersionConstraint::SemVer`). `Cargo.lock` is ignored (D3).
   - **The requirement used:**
     - When the declared requirement is present, it is used as is.
     - When it is missing (`version_req: None`), it is treated as `*`. This happens for git or path dependencies with no `version` field, and for the unmatched resolve edges that `cargo metadata` records with `version_req: None`.
     - `*` sets no lower bound. It has no compat key of its own: the resolved target's SemVer version supplies one when `to` is set; otherwise the requirement accepts any archive version and the row is annotated `version_unconstrained`.
     - **With `to` set, `*` is not matched literally.** `semver`'s `*` matches every version, so a git dependency resolved to `syn 2.0.90` would otherwise be `Satisfied` by `librust-syn-1-dev`. A candidate matches only if `SemverCompatKey::of(candidate) == SemverCompatKey::of(v)` for the resolved version `v`; candidates in another compat range make the row `Missing`.
   - **Lower bound and compat key** for a requirement with several comparators (`>= 1.2, < 2.0`):
     - The lower bound is the largest `>=`, `>`, `^`, `~`, or `=` bound.
     - Upper bounds (`<`, `<=`) only make the declared range narrower.
     - The compat key is the lower bound's `SemverCompatKey`.
   - `Satisfied` if some candidate matches the requirement.
   - Otherwise `SatisfiedWithVersionAdjustment` if a candidate shares that compat key. The adjustment records `declared`, `archive`, and the proposed relaxed requirement.
   - Otherwise `Missing`, noting any newer incompatible range found as a Phase 3 patching hint.
   - Among several matching candidates, the highest version wins.
5. **Features.**
   - Needed features are the target node's `active_features` (unified, Cargo resolver v2), normalized `_` → `-`. Each needs `librust-<crate>+<feature>-dev`, or its compat-named form, as a real package or a `Provides` at the selected version.
   - A missing variant makes the row `Missing`, with `missing_features` recorded.
   - **Limitation:** unified features over-approximate what each dependent asks for, which is acceptable for TSP build sets.
   - **Version skew.** `active_features` comes from the version locked in `Cargo.lock`, which can be newer than the archive's compatible version. Internal sub-features reached through `default` (or another feature) may not exist in the older version.
     - A feature that the crate's `[features]` table enables only *indirectly*, and that the archive version does not ship as a `+feature` package, is annotated `feature_version_skew`. It does not make the row `Missing`.
     - Only features named directly, either by a dependent or on the command line, can make the row `Missing`.
     - The WP-4.8 spike measures how often this happens.
   - When `to = None` (offline analyses), features are unknown. Only the base package is checked, with annotation `features_unverified`.
6. **Source notes.** Git and vendored crates are mapped by name and version, with annotation `non_registry_source`.

#### 6.5.3 System requirements (WP-4.9)

File resolution uses the primary architecture's `ContentsIndex` (D4). Other architectures check that the selected binary package exists in their `Packages` (or `Architecture: all`), with annotation `cross_arch_inferred` and a lower confidence. With `contents = "all"`, every architecture resolves files itself.

| Requirement kind | Lookup | Version check |
|---|---|---|
| `PkgConfig` (module `m`) | `usr/lib/<triplet>/pkgconfig/m.pc`, `usr/lib/pkgconfig/m.pc`, `usr/share/pkgconfig/m.pc` | Constraint against the provider's upstream version (epoch, revision, repack stripped). Unparseable → `Satisfied` + `version_unverified`. Lower than a minimum → `SatisfiedWithVersionAdjustment`. |
| `Header` (`h`, possibly `dir/h`) | In order:<br>1. exact `usr/include/h`, `usr/include/<triplet>/h`, `usr/lib/gcc/<triplet>/*/include/h`;<br>2. **include-subdirectory suffix** `usr/include/**/h` (via `find_suffix`). This covers headers whose include root comes from `pkg-config --cflags`, for example `glib.h` in `usr/include/glib-2.0/`, `libxml/parser.h` in `usr/include/libxml2/`, `ft2build.h` in `usr/include/freetype2/`, and `SDL.h` in `usr/include/SDL2/`.<br>Rules for suffix matches:<br>- A provider already selected by one of the same node's `PkgConfig` edges is preferred.<br>- If several other packages match, the row is `Unmapped` with the candidates listed. For generic basenames (`config.h`, `version.h`), the match is never guessed.<br>- Suffix matches carry annotation `include_subdir` and score lower (§6.6). | — |
| `Soname`, link stem (`z` from `-lz`, `AC_CHECK_LIB`) | `lib<stem>.so` development symlink in library directories → `-dev` package (`Build-Depends`); falls back to `lib<stem>.a` | — |
| `Soname`, full soname (`libz.so.1`, from ELF `NEEDED`) | the library file → runtime package (selection role `runtime`; `Depends`, `shlibs_covered`), plus its development package via the `lib<stem>.so` symlink (selection role `build`; `Build-Depends`). Both selections are stored on the same row (§6.5.7). | — |
| `Tool` (`t`) | `usr/bin/t`, `bin/t`, `usr/sbin/t`, `sbin/t`, then the curated tool preferences (for example `python3` → `python3`, `pkg-config` → `pkgconf`) | Only when the requirement carries a version |
| `Generic` (CMake/Meson names) | Human overrides; then CMake config files `.../cmake/<Name>/<Name>Config.cmake` or `<name>-config.cmake` (name matched case-insensitively); then the curated table for `Find<Name>` modules and Meson special dependencies (for example `ZLIB`, `OpenSSL`, `Threads`, `CURL`); else `Unmapped` | When a curated entry defines one |

Notes on the table:
- **Variants.** `amd64v3` rows use the overlaid package set and `Contents` (§6.1.5).
- **`Architecture: all`.** Packages are selected by their index origin (`binary-<arch>`), not by their `Architecture` field, so `Architecture: all` stanzas listed under every `binary-<arch>` count on every architecture.

#### 6.5.4 Overrides, curated rules, implicit packages

- **Human overrides.** `[[mapping.override]]` in `--config` (§6.10) lists packages or alternatives (`packages = ["a", ["b", "c"]]` means `a, b | c`), an optional classification, optional architectures (`arches`), and a required reason. They give `HumanOverride` evidence, and the named packages must still exist in the verified indices. If they don't, the row is `Missing`, with annotation `override_unsatisfied`.
- **Curated rules.** Shipped as data in `robigus/src/mapping/rules/curated.toml`. Each entry carries a provenance comment. Entries add `CuratedRule` evidence and are re-validated against the indices.
- **Implicit packages** (Debian Policy §4.2 and Essential):
  - The implicit set for each architecture is the closure of `build-essential`'s dependencies over the archive's `Depends` and `Pre-Depends`, plus `Essential: yes` packages.
  - A requirement satisfied by a package in that set is still `Satisfied`, with annotation `implicit_build_essential` or `implicit_essential`. Its relationship is omitted (§6.8).
  - This stops header-scan noise (`stdint.h`, `stddef.h`, `linux/*.h`) from turning into `Build-Depends`.

#### 6.5.5 Component policy

`target_component` defaults to `universe`. When it is `main` (or `restricted`) and the selected provider is only in `universe` or `multiverse`, the row is annotated `component_promotion_required` (a Main Inclusion Request would be needed). Classification is unchanged.

#### 6.5.6 Deterministic candidate ranking

When several packages qualify, rank them by:
1. a human override;
2. a curated rule;
3. an exact path in the primary canonical directory: the multiarch triplet directory first, then the generic one;
4. component: `main` > `restricted` > `universe` > `multiverse`;
5. not transitional (section `oldlibs`, or a short description containing "transitional", case-insensitively, ranks last; a selected transitional package is annotated `transitional_selected`);
6. for `Build-Depends` lookups, a name ending in `-dev`;
7. the shortest name;
8. byte-wise lexicographic order.

Within one package, the highest dpkg version across the enabled pockets wins, which matches apt's default pin for release, updates, and security. The top-ranked package is selected and the others are stored as `alternatives`. Phase 3 may render them as `a | b`.

#### 6.5.7 Selections

A row's `selections` is a list of `ArchiveSelection { role, binary_package, binary_version, source_package, source_version, pocket, component }`, where `role` is `build`, `runtime`, or `both`.
- Most requirements produce one selection with role `both`. Relationship derivation (§6.8.2) then decides the field from the edge kinds.
- A full soname produces two selections: the runtime library (`runtime`) and its development package (`build`).
- `check` requires at least one selection on `Satisfied` and adjusted rows, and none on `Missing` and `Unmapped` rows.

### 6.6 Evidence and confidence (WP-4.6)

`MappingEvidence { method, confidence, index: Option<IndexRef>, detail }`, where `method` is one of:
- `PackagesIndex`, `SourcesIndex`, `ContentsIndex`;
- `NamingConvention`;
- `CuratedRule`;
- `HumanOverride`;
- `Solver`.

It reuses `model::Confidence` and the L0–L4 tiers (spec §5.3). It is deliberately separate from the Phase 1 `EvidenceMethod`, so Phase 1 evidence semantics are unchanged.

| Situation | Confidence |
|---|---|
| Crate: name + `Source` field + version agree (`PackagesIndex` + `SourcesIndex`) | 90 (L4) |
| Crate: binary `Source` field matches, but no corroborating `Sources` stanza (for example `Sources` unavailable for the pocket) | 50 (L2) |
| File match in `Contents` + package present in `Packages` for that architecture | 85 (L4) |
| Header found only by include-subdirectory suffix match (`include_subdir`), unique or confirmed by `PkgConfig` | 70 (L3); 85 when the same node's `PkgConfig` edge selected the same package |
| File match on the primary architecture, package inferred for another architecture (`cross_arch_inferred`) | 70 (L3) |
| `CuratedRule` + package present | 70 (L3); 85 when `Contents` also corroborates |
| `HumanOverride` + package present | 95 (L4) |
| `Missing`: absent from both `Contents` and `Packages` (or `Packages` + `Sources` for crates) | 85 (L4) |
| `Missing`: absent from one index only | 70 (L3) |
| `Unmapped` | 0–39 (L0–L1), always with a `reason` |

**Caps.** `check` enforces them:
- `NamingConvention` alone is at most 59 and `CuratedRule` alone at most 75.
- L4 requires two distinct index-backed methods, or a `HumanOverride`.
- `Solver` evidence is informational and never raises confidence.
- `Unmapped` rows are at most 39.

### 6.7 Per-architecture applicability (WP-4.7)

The new `Evaluator::partial_evaluate(&Predicate, &Configuration, package) -> Predicate` returns a canonical **residual** predicate.

- **Mapping configuration per architecture.** The base is `Configuration::for_arch(arch)`, which supplies `arch` and `target_cfg` facts. Added to it:
  - the run's series;
  - the analysis configuration's `env` and `platform`;
  - features (see the feature-binding point below).
- **Multi-valued `cfg` facts.**
  - `Configuration::target_cfg` holds one value per key, so rustc's multi-valued keys cannot be represented today. These are `target_has_atomic` (`8`, `16`, `32`, `64`, `ptr`), `target_feature` (for example `sse2` on amd64; `avx2`, `fma`, and `bmi2` on amd64v3), and `panic`.
  - Without this fix, `cfg(target_has_atomic = "64")` would evaluate to `false` on every architecture and silently drop real dependencies, and its negation would wrongly evaluate to `true`. This is the same gap that the Phase 1 `validation_divergence` fixture exposes.
  - WP-4.7 adds `Configuration::target_cfg_multi: BTreeMap<String, BTreeSet<String>>`, which `#[serde(default)]` keeps backwards compatible. It is filled from a checked-in table of each Ubuntu architecture's baseline `rustc --print cfg` output; the table is regenerated and diffed in CI on the Ubuntu runner.
  - A `cfg` atom is true when either `target_cfg` or `target_cfg_multi` holds the key/value pair.
- **Unknown `cfg` keys** stay in the residual instead of being evaluated to `false`. These are keys that are neither in either map nor among rustc's known keys, for example custom `--cfg` flags such as `cfg(tokio_unstable)`. They are annotated `unrepresentable_condition`.
- **Feature binding is per node, not per name.**
  - `Configuration::features` is keyed by crate name. Two SemVer-incompatible versions of one crate in the same graph, such as `syn 1` and `syn 2`, would therefore share one feature set.
  - `partial_evaluate` binds unqualified `feature("x")` atoms to the `active_features` of the edge's own `from` node, identified by its `PackageId`.
  - Qualified `feature("pkg/x")` atoms resolve to that package's node when exactly one node has that name. Otherwise they stay in the residual and are annotated `unrepresentable_condition`.
- **Atoms evaluated:** `arch`, `platform`, known `cfg` keys, `feature`, `series`, and `env` atoms whose variable is set.
- **Atoms kept** in the residual: `build-profile(..)` atoms, `env` atoms whose variable is not set, unknown `cfg` keys, and ambiguous qualified features.
- **Variants.** `amd64v3` is evaluated with its own `target_feature` set but shares `target_arch = "x86_64"` with `amd64`.
- **Applicable architectures** for an edge are the mapped architectures whose residual is not `false`.
- **Representability.** A residual that contains only build-profile atoms becomes a Debian restriction formula (§6.8). Any other residual atom (for example an unset `env`) gets annotation `unrepresentable_condition` for human review.
- DNF conversion for restriction formulas uses the existing term cap (`DEFAULT_DNF_TERM_CAP`). Exceeding it is recorded as `unrepresentable_condition`, not as a failure.

**Needed for packaging** is a fixpoint over the graph:
1. Seed with the applicable edges of roots and in-project nodes.
2. When a needed `Crate` edge is `Missing` (or `Unmapped`) on any applicable architecture and its target is resolved, the target is a package to be created. Its applicable outgoing edges become needed.
3. `SatisfiedWithVersionAdjustment` targets are not expanded, because the archive version is used.

The fixpoint is iterated over sets, so cycles terminate. `tsp-mapper print --needed` shows exactly what Phase 3 must package or depend on.

### 6.8 Debian relationship derivation (WP-4.1, WP-4.11)

#### 6.8.1 Shared relationship model (`dpkg-tool`)

```rust
pub enum RelOp { Lt, Le, Eq, Ge, Gt }                   // <<  <=  =  >=  >>
pub enum ArchQualifier { Any, Native, Arch(String) }    // :any :native :<arch>
pub struct ArchRestriction { negated: bool, arches: BTreeSet<String> } // [amd64 arm64] / [!s390x]
pub struct ProfileTerm { negated: bool, profile: String }
pub struct RelationItem {
    pub package: String,
    pub qualifier: Option<ArchQualifier>,
    pub version: Option<(RelOp, String)>,
    pub arches: Option<ArchRestriction>,
    pub profiles: Vec<Vec<ProfileTerm>>,                // <a !b> <c>  (OR of ANDs)
}
pub struct Relation { pub alternatives: Vec<RelationItem> }   // a | b
pub struct Parsed { pub relations: Vec<Relation>, pub diagnostics: Vec<RelationDiagnostic> } // e.g. legacy `<`/`>`
pub fn parse_relations(field: &str) -> Result<Parsed, RelationError>; // dpkg-tool has no logging dependency
```

`Display` round-trips with `parse_relations`. rapt's `Packages` and `Sources` parsing uses this model, which fixes today's mis-parsing of `<stage1>`, `<!nocheck>`, and `:any`.

#### 6.8.2 Derivation rules (per edge, over its applicable architectures)

| Input | Output |
|---|---|
| Kind `Normal` or `Build` | `Build-Depends` |
| Kind `Dev` | `Build-Depends` with `<!nocheck>`, **only** when `kinds == {Dev}`. If `kinds` also contains `Normal` or `Build`, those take precedence and no `<!nocheck>` is added. |
| Kind `Runtime`, or `Normal` whose provider node has a `SharedLibrary` target (spec §3.1), or a full-soname requirement | `Depends`, in addition to any `Build-Depends` from the rows above. One edge can therefore produce two `DebRelationship`s, one per field.<br>For full sonames, `Depends` uses the `runtime` selection and `Build-Depends` uses the `build` selection (§6.5.7). Soname-derived entries are annotated `shlibs_covered`, because `${shlibs:Depends}` will provide them. |
| Provider in the implicit set (§6.5.4) | Relationship omitted, annotation kept |
| Build-only tool or library that runs on the build host | Qualifier from the provider's `Multi-Arch`: `foreign` → none; `allowed` → `:any` when only the tool is needed; otherwise `:native`. The rule table is reviewed by a Debian packager in WP-4.11. |
| Applicable architectures ≠ all mapped architectures | `[a b]`, or the shorter negated form `[!c]`.<br>Variants are folded into their base architecture first: `amd64v3` → `amd64`. Debian has no `amd64v3` architecture name. When a variant and its base disagree, the base wins and the variant gets annotation `variant_divergence`. |
| Different packages per architecture | Several items, each with its own architecture restriction |
| Residual build-profile formula | `<…>` restriction groups |
| Crate version requirement | debcargo style: the compat-named virtual package matches the requirement's **SemVer compatibility range**, not the narrowest name available.<br>- `^1.2.3` (and `1.2.3`) → `librust-foo-1-dev (>= 1.2.3-~~)`, not `librust-foo-1.2-dev`, which would wrongly reject 1.3.0.<br>- `^0.3.1` → `librust-foo-0.3-dev (>= 0.3.1-~~)`.<br>- `^0.0.4` → `librust-foo-0.0.4-dev`.<br>- `~1.2.3` → `librust-foo-1.2-dev (>= 1.2.3-~~)`.<br>- `=1.2.3` → `librust-foo-1.2.3-dev`.<br>- An explicit upper bound tighter than the compat range adds `librust-foo-1-dev (<< 1.5-~~)`.<br>- `*` → the unversioned `librust-foo-dev`.<br>Each required feature is its own comma-separated relation at the same version, for example `librust-foo-1+a-dev (>= 1.2.3-~~), librust-foo-1+b-dev (>= 1.2.3-~~)`.<br>These conventions are checked against reviewed expected strings for three fixture crates. |
| System requirement with a version | `(>= <upstream>~)`, or as the curated rule specifies |
| Classification `SatisfiedWithVersionAdjustment` | The **relaxed** requirement from the adjustment is rendered, never the declared one (for example `foo = "^1.5.0"`, archive `1.4.2` → `librust-foo-1-dev (>= 1.4.2-~~)`), so the relationship is satisfiable by the selected package. |
| Classification `Missing` (crate) | Derived from the declared requirement (it names the package Phase 3 will create) and annotated `to_be_packaged`. |
| Classification `Missing` (system) or `Unmapped` | No relation; the requirement is listed in `unrepresentable`, so nothing is silently dropped. |

The result is a list of `DebRelationship { field, relations, annotations, unrepresentable: Vec<String> }`, one per Debian field the edge contributes to.
- It is stored in `edge_applicability.relationships` (§6.3), merged across all applicable architectures.
- This works whatever the edge's architectures are. An arm64-only edge, for example, still gets its relationship even when the primary architecture is amd64.
- `tsp-mapper print --relations` renders it, and Phase 3 consumes it.

### 6.9 Archive solver (`pubgrub`; WP-4.12)

- **Catalog seam.** A synchronous, in-memory `mapping::catalog::ArchiveCatalog`, built per architecture from verified indices. It replaces `solver::DependencyProvider`, the unused async sketch, which is removed. `ConflictPolicy` and `SemverCompatKey` stay and are used by the crate rules.
- **Problem.** For each TSP root, architecture, and scope: is the set of selected relationships installable together in the run's pockets? If yes, which concrete versions?
  - **Scopes:** `build` = needed `Build-Depends` relationships active with no build profile, plus `build-essential`; `build_nocheck` = the same with the `nocheck` profile active; `runtime` = needed `Depends` relationships.
  - **Only archive-backed rows are solved:** `Satisfied`, and `SatisfiedWithVersionAdjustment` with its relaxed constraint. `Missing` and `Unmapped` rows and `to_be_packaged` relationships are excluded, otherwise every TSP that needs a new package would be reported uninstallable.
- **Encoding Debian semantics in `pubgrub`.**

  In `pubgrub`, every `(package, range)` that `DependencyProvider::get_dependencies` returns is a **positive requirement**: the package must be installed, at a version in that range. It has no negative "constrains" relation. A naive encoding is therefore wrong:
  - `Conflicts: foo (<< 2)` encoded as `(foo, >= 2)` would *force* `foo` to be installed;
  - unversioned `Conflicts: foo` encoded as an empty range would make the declaring package impossible to install.

  The encoding instead adds an **`Absent` version**:
  - Each real package `P` that appears in some `Conflicts` or `Breaks` gets one extra synthetic version, `SolverVersion::Absent`.
  - `Absent` is ordered below every real version and is the **first** choice in `choose_version`, so packages nothing needs stay uninstalled.
  - `Depends: P (R)` requires `P` in `R`, which excludes `Absent`.
  - `Conflicts: P (R)` and `Breaks: P (R)` require `P` in `{Absent} ∪ complement(R)`. An unversioned conflict means `P` must be `Absent`.
  - Packages that are never the target of a conflict do not get an `Absent` version.
  - `Breaks` is encoded like `Conflicts`. Within a single-root installability check, the distinction (unpack ordering) does not matter.

  The remaining Debian semantics:
  - `Packages` versions are `DpkgVersion`s ordered by `dpkg-tool`, with `Ranges` over `SolverVersion = Absent | Real(DpkgVersion)`.
  - **Virtual packages** become synthetic packages whose versions are their providers, with versions taken from versioned `Provides`. An unversioned `Provides` never satisfies a versioned relation (Debian Policy §7.5).
  - **Self-conflicts through `Provides` are dropped** (Debian Policy §7.6). A package that both `Provides: V` and `Conflicts: V` conflicts only with *other* providers of `V`. Examples are `mail-transport-agent` providers and mutually exclusive `-dev` flavours. The encoding expands `Conflicts: V` into conflicts against every other provider and never against the package itself. The same applies when a package conflicts with its own name, for example after a rename with `Replaces`.
  - **Alternatives** (`a | b`) become synthetic "or" packages, with one version per alternative.
  - **`Depends` and `Pre-Depends`** become positive dependencies.
  - **`Multi-Arch`:** within a single-architecture solve, `Architecture: all` and `foreign` packages satisfy dependencies from any architecture.
  - Only packages reachable from the root set are added, so the problem stays bounded.
- **Version preference:** `Absent` first for conflict-only packages; otherwise the highest version first, then pocket, then the ranking in §6.5.6. This makes results deterministic.
- **Limits:** maximum decisions, maximum packages explored, and wall-clock time. When a limit is exceeded the result is `limit_exceeded` and the run is `Incomplete`. Classifications from §6.5 stand on their own.
- **Explanations.** The derivation tree is stored as JSON along with the rendered text. Requirements involved in a conflict get annotation `not_coinstallable`, which never changes their classification.
- **Spike with a go/no-go decision** before the full implementation.
  - Encode a fixture that contains virtual packages, alternatives, `Conflicts`, `Breaks`, versioned `Provides`, and a provider of `V` that also conflicts with `V`.
  - Check that the `Absent` encoding:
    - never installs a package only because it is a conflict target;
    - rejects a real conflict, with a readable explanation that does not mention `Absent`;
    - leaves self-conflicting providers installable.
  - In the same spike, evaluate `resolvo`, which has native `constrains`, on the same fixture, so the comparison happens up front rather than only on failure.
  - If `pubgrub` fails a check, or its explanations are much worse, switch to `resolvo` (BSD-3-Clause). That switch needs explicit approval and is recorded as an amendment to decision 36.

### 6.10 `tsp-mapper` CLI and configuration (WP-4.13)

```
tsp-mapper [--db <DB>] [--format text|json|dot] [--offline] [--config <PATH>] [--cache <PATH>] [--jobs N] [--verbose] <COMMAND>

  map      [--series S] [--pocket P…|--not-pocket P…] [--component C…|--not-component C…]
           [--arch A…|--not-arch A…] [--primary-arch A] [--contents primary|all]
           [--target-component C] [--snapshot TS] [--mirror KIND=URL…] [--keyring PATH]
           [--no-solve] [--allow-expired-release]
  runs                                  list runs (status, key, digests, staleness)
  print    [--run ID|latest] [--class C…] [--arch A] [--needed] [--relations] [--kind K]
  explain  <REQUIREMENT|PKG> [--run ID] [--arch A]   candidates, evidence, adjustment, solver derivation
  export   [--run ID] --format json|dot          mapping overlay (DOT coloured by class)
  version
```

- **Defaults:**
  - `--series` is the analysis configuration's `series`; if that is unset, `--series` is required (exit 2).
    - It is resolved with `ubuntu-info-rust` (codename, full name, or version).
    - A codename the crate does not know is still accepted, provided the verified `InRelease` `Codename` matches it. A version number that the crate cannot resolve is a usage error (exit 2).
    - See §6.12 for `devel` and the lifecycle diagnostics (end-of-life, development, ESM).
  - Architectures come from the analysis configuration (the default set excludes i386, spec §4.4), **intersected with the series' signed Release `Architectures`** (§6.4.1). Unpublished defaults, such as `amd64v3` on `noble`, are dropped with a diagnostic.
  - Pockets: release, updates, security. Components: all four, with each package's component recorded.
  - The primary architecture is `amd64` when mapped, otherwise the first mapped architecture.
- `--db` must hold a Phase 1 analysis (exit 3 otherwise). If the graph contains non-`Complete` nodes, the run still proceeds, is marked `Incomplete`, and exits 5.
- **Exit codes:**
  - `0` success;
  - `1` mapping failure;
  - `2` usage error;
  - `3` database or schema error (a missing analysis, a newer schema, an unknown `--run` ID, or mapping tables that fail integrity checks);
  - `5` incomplete (limits, an **explicitly requested** architecture that the series does not publish, solver limits, an incomplete graph);
  - **`6`** archive data unavailable or failing verification. This is new. It plays the same fail-closed role for archive data that exit 4 plays for the sandbox in `tsp-analyzer`.
- `tsp-analyzer check` validates the mapping tables (WP-4.6), and `tsp-analyzer export --format json` includes them. `tsp-analyzer print` is unchanged.
- **Configuration** goes in the same `--config` TOML as `tsp-analyzer`. `[network]` is reused for host-side archive downloads.

```toml
[archive]
primary  = "http://archive.ubuntu.com/ubuntu"      # defaults from ubuntu-info-rust; InRelease signatures are mandatory
ports    = "http://ports.ubuntu.com/ubuntu-ports"
security = "http://security.ubuntu.com/ubuntu"
# snapshot = "20261201T000000Z"                    # snapshot.ubuntu.com; skips Valid-Until expiry
# keyring  = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"  # default: embedded Ubuntu archive keys
# cache    = "/path"                             # archive cache; default $RAPT_CACHE_DIR, then $XDG_CACHE_HOME/rapt (shared with rapt, §6.2)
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

[limits.mapping]                                   # snake_case and integer seconds, like every Phase 1 [limits.*] table
wall_clock = 1800
max_edges = 200000
solver_max_decisions = 500000
solver_max_packages = 100000
solver_timeout = 120

[limits.archive]
max_release_bytes = 16777216
max_index_bytes = 536870912
max_index_decompressed_bytes = 2147483648
max_decompression_ratio = 200
max_keyring_bytes = 1048576
connect_timeout = 30
timeout = 600

[[mapping.override]]
kind        = "generic"
requirement = "ZLIB"
packages    = ["zlib1g-dev"]                       # required together; [["a", "b"]] means a | b
# arches    = ["amd64"]
# classification = "satisfied"
reason      = "CMake FindZLIB module ships in cmake-data"
```

All configuration paths must be absolute, unknown fields are errors, and durations are positive integer seconds (the Phase 1 convention; no duration-string grammar is introduced).

### 6.11 Library API (WP-4.10)

```rust
pub mod mapping {
    pub async fn map(db: &Path, options: MappingOptions) -> Result<MappingReport, MappingError>;

    pub struct MappingOptions {
        pub series: Option<String>,
        pub pockets: BTreeSet<Pocket>,
        pub components: BTreeSet<Component>,
        pub arches: Option<BTreeSet<Architecture>>,
        pub primary_arch: Option<Architecture>,
        pub contents: ContentsMode,              // Primary | All
        pub target_component: Component,
        pub archive: ArchiveSource,              // Mirrors | Snapshot(SnapshotId) (+ keyring)
        pub archive_cache: PathBuf,              // rapt v2 cache root; default rapt::cache::default_cache_dir()
        pub source_cache: Option<PathBuf>,       // recorded only; excluded from the options digest
        pub jobs: NonZeroUsize,
        pub network: NetworkPolicy,              // Allowlist | Custom | Offline
        pub solver: SolverOptions,
        pub overrides: Vec<MappingOverride>,
        pub limits: MappingLimits,
    }
    pub enum Classification { Satisfied, SatisfiedWithVersionAdjustment, Missing, Unmapped }
    pub struct RequirementMapping { /* edge ref, arch, residual, classification, selections: Vec<ArchiveSelection>,
                                       alternatives, adjustment, annotations, confidence, evidence, reason */ }
    pub struct EdgeApplicability { /* edge ref, applicable_arches, in_project, needed,
                                      relationships: Vec<DebRelationship> (one per Debian field) */ }
    pub struct MappingReport { pub run_id: i64, pub status: RunStatus, pub summary: ClassSummary,
                               pub incomplete: Vec<IncompleteReason>, pub diagnostics: Vec<MappingDiagnostic> }
}

impl Store {
    pub async fn mapping_runs(&self) -> Result<Vec<MappingRunSummary>, StoreError>;
    pub async fn load_mapping(&self, run: RunSelector) -> Result<MappingSnapshot, StoreError>;
    // write-side methods are pub(crate), used by mapping::run
}
```

`MappingError` (`thiserror`) covers `ArchiveUnavailable`, `Verification`, `Store`, `Usage`, and `Limits`. `miette` diagnostics map them to the exit codes in §6.10. `rapt::RaptError` gains typed variants for signature, hash, size, rollback, expiry, redirect, policy, and not-published failures. `RaptError::Other(String)` is retired for anything that can be classified.

### 6.12 External dependency: `ubuntu-info-rust`

`ubuntu-info-rust` is Canonical's static model of Ubuntu series, pockets, suites, components, architectures, and archive hosts. Both `rapt` and `robigus` already depend on it. It suits Phase 2:
- it is `GPL-3.0-or-later`;
- it does no I/O;
- its only runtime dependency is `phf`, which is already in the lockfile;
- releases are published through crates.io trusted publishing from `canonical/ubuntu-info-rust`;
- since 0.5.0 its series table is regenerated weekly from `distro-info-data`'s `ubuntu.csv`.

**Version.** Before WP-4.0 the workspace pinned `0.3` (locked at 0.3.1). Phase 2 moves to **`0.5`** in WP-4.0 (done; locked at 0.5.0), for three reasons:
- **Bug fix (security-relevant).**
  - In 0.3.1, `SeriesInfo::from_version` sliced strings at byte offsets and panicked on multi-byte UTF-8 input, at both the `"Ubuntu "` prefix and the `" LTS"` suffix. For example, `rapt -s 'üüüü' stats` panicked with "byte index 7 is not a char boundary". 0.5.0 uses checked slicing; WP-4.0 regression tests cover both sites.
  - `tsp-mapper` resolves user-supplied `--series` values, and series names recorded in analysis configurations, through these lookups, so it must not panic on hostile input (ground rules, §3).
- **MSRV.** 0.5.0 declares `rust-version = "1.97.1"`, the workspace MSRV, which 0.3.x did not.
- **Data accuracy.** 0.5.0 replaces approximate month-end lifecycle dates with exact `distro-info-data` dates. For example, noble's end of standard support moves from 2029-06-30 to 2029-05-31.

**Upgrade check.** With `ubuntu-info-rust = 0.5`, the current workspace builds with `clippy -D warnings`, passes every test and doctest, and passes `cargo deny check`. I checked this in a scratch copy. The `Architecture`, `Pocket`, `Component`, and `Suite` APIs and their serde formats are unchanged.

The serde-visible changes are:
- `SeriesInfo` deserialization checks every lifecycle date against the built-in data. A JSON `SeriesInfo` that a 0.3.x build serialized with the old dates no longer loads under 0.5.x.
  - **`Suite` serializes `SeriesInfo`.** `Suite` is `{ series: &'static SeriesInfo, pocket }`, so serializing a `Suite`, and therefore robigus's `SourceKind::Apt { suite, .. }`, embeds the full `SeriesInfo` with its lifecycle dates, and deserializing requires those dates to match the built-in data exactly. Such JSON is not stable across `ubuntu-info-rust` data refreshes, and `Suite` cannot represent a series the crate does not know. Today this is harmless: the store refuses apt-sourced packages (`StoreError::Unrepresentable`), and no Phase 1 snapshot contains one. rapt stores series names as strings. Regression tests (`model::tests::apt_source_serializes_series_info_and_is_sensitive_to_its_dates`, `store::snapshot_tests::apt_sourced_packages_are_refused_and_never_stored`) pin both facts.
  - Phase 2 keeps stored data independent of data refreshes:
    - mapping runs and `IndexRef` persist the codename and suite as **strings** (`"noble"`, `"noble-updates"`), resolved to `SeriesInfo` only when needed;
    - Phase 2 never persists a `Suite` or `SourceKind::Apt` (decision 35 adds no Ubuntu nodes). Changing `SourceKind::Apt` to a string representation is a breaking change to the `v0.1.0` public model and is deferred until a later phase needs Ubuntu nodes;
    - a codename the crate does not know (a newer series) is accepted when it is a valid code name (§6.1.2, step 0) and appears in a verified `InRelease` `Codename`.
- `Archive::Country` deserialization now rejects codes that are not ISO 3166-1 alpha-2, where it previously leaked memory. The `Archive::country` constructor does **not** validate, so Phase 2 validates country codes itself (§6.1.4).
- `ubuntu_info_rust::Date::new` asserts its arguments and panics when they are out of range; convert dates with `Date::from_str` (or validate first), never by passing parsed `InRelease` fields to `Date::new`.

**What Phase 2 uses it for.**

| Need | `ubuntu-info-rust` API |
|---|---|
| Parse `--series` and `[mapping] series` (codename, full name, or version, including `26.04 LTS`) | `SeriesInfo::from_short_name`, `from_code_name`, `from_version`, already used by `rapt::QueryFilterBuilder` |
| Suites for pockets | `Suite::new(series, pocket)`, `Pocket::suffix()` |
| Default mirrors per architecture | `Architecture::archive()`, `security_archive()`, `Archive::*_URL` |
| The `Architecture`, `Pocket`, and `Component` enums used in configuration, the schema, and `MachineArch` | `Architecture::ALL`, `Pocket::ALL`, `Component::ALL`, serde lowercase names |
| Lifecycle diagnostics (§6.10) | `SeriesInfo::lifecycle_on(Date)`, `Lifecycle` |

**What it does not provide, and Phase 2 builds:**
- **Which architectures a series publishes.** The crate's `Architecture::ALL` is not per series; for example, it lists `amd64v3` for `noble`. The signed Release `Architectures` fields of the primary and ports archives are authoritative (§6.4.1).
- **Variant relationships.** There is no "`amd64v3` is a variant of `amd64`" API; §6.1.5 keeps that mapping in rapt.
- **Multiarch triplets, Rust target triples, and rustc `cfg` facts.** These stay in robigus (`predicate.rs`) and in the §6.4 triplet table.
- **Release, `InRelease`, `by-hash`, `Sources`, and `Contents` URL layouts**, and HTTPS or snapshot mirrors. These are rapt's (§6.1).
- **Keyrings or signing keys.**

**Lifecycle diagnostics.**
- `tsp-mapper map` reports the target series' `Lifecycle` as of the **current date** in normal mode, and as of the **snapshot timestamp** in snapshot mode. It does not use the crate's compile-time `REFERENCE_DATE`, and it does not use an `InRelease` `Date`: public archives stop publishing a series when it leaves standard support, so its `InRelease` dates freeze inside standard support and would never report ESM, legacy support, or end of life. A run fetches several `InRelease` files with different dates anyway.
  - It warns when the series is `EndOfLife`, or `Development` (not yet released).
  - It notes `ExpandedSecurityMaintenance` and `LegacySupport`: ESM and legacy updates live in separate Ubuntu Pro archives that Phase 2 does not read.
- The `Lifecycle` is recorded in `mapping_run.options`. These are diagnostics only and never change classification.
- `--series devel` resolves through the crate's `devel` alias to a concrete code name **before** anything is fetched; `dists/devel` is never requested (its `Suite` field names the real series, which would fail the suite check with exit 6). Because the alias reflects the crate's built-in data, the run requires that series to be `Development` on the lifecycle date above; if the crate says it has been released, the run fails with exit 2 and asks for an explicit code name.

**Data freshness.**
- A series released after the pinned crate version (an unknown codename) is still mapped when the user names it explicitly: rapt resolves it from the verified `InRelease` `Codename`.
- `SeriesInfo`-only features, namely version-number input and lifecycle diagnostics, report "unknown series" instead of failing the run.
- Dependabot or `cargo update` keeps the pin current. The weekly data refresh upstream means that minor-version bumps carry data changes only.

---

## 7. Milestone M4 — Ubuntu archive mapping

Goal (spec §21, as amended): `rapt` integration, structured `rapt` query APIs, `Contents` indices, classification, relationship data, and co-installability. These are delivered through `tsp-mapper` and stored in schema v2.

### WP-4.0 — Prerequisites, licence, spec amendments (S, ~2d)

**Spec refs:** §1.1, §6, §9, §11, §12, §14, §15, §16, §18, §19, §21, §22.

Tasks:

- [x] **First,** tag `v0.1.0` on `main` *before* any change in this WP is merged, so the tag matches the Phase 1 spec and schema v1. This closes the last Phase 1 Definition of Done item, and from then on schema v2 must be a new migration (decision 22). Done: `v0.1.0` is commit `7b242e4` ("Phase 1 Complete"), an ancestor of `main`; nothing since touches the schema.
- [x] **Licence sweep to GPL-3.0-or-later (D5).** The `Cargo.toml` files already say `GPL-3.0-or-later`. Update the remaining `GPL-3.0-only` text:
  - `README.md` (Licence section);
  - `robigus/AGENTS.md` §13 and §18;
  - the `deny.toml` comment;
  - `robigus/plans/phase_1_plan.md` (historical note only).
  Add SPDX `GPL-3.0-or-later` to the new crate (WP-4.1). Check that the root `LICENSE` file (GPL v3 text) is unchanged.
- [x] **Upgrade `ubuntu-info-rust` to `0.5`** (§6.12), in the same PR, after the tag:
  - in the workspace `Cargo.toml`: `ubuntu-info-rust = { version = "0.5", features = ["serde"] }`;
  - `cargo update -p ubuntu-info-rust` for the root `Cargo.lock` and `fuzz/Cargo.lock`;
  - add a `rapt` regression test: a multi-byte UTF-8 `--series` (for example `üüüü`) gives `RaptError::InvalidSeries` (exit 1), not a panic.
  Done: both lockfiles lock 0.5.0; regression tests are `types::tests::test_multibyte_utf8_series_is_rejected_without_panic` and `test_cli_multibyte_utf8_series_is_invalid_not_a_panic`.
- [x] **`deny.toml` comment, and drop the unused `GPL-3.0-only` entry.** Update the comment to describe the GPL-3.0-or-later project licence and the LGPL policy. **Do not** add LGPL entries to `allow` yet: `cargo deny` warns about allowed licences that no dependency uses (`deny.toml` says so explicitly). The entries are added in WP-4.2, in the same PR as `sequoia-openpgp`. `GPL-3.0-only` stays in `allow` only while some dependency still uses it; today none does, because `ubuntu-info-rust` is `GPL-3.0-or-later`. Done: `GPL-3.0-only` was removed from `allow`, because `cargo deny` reported it as `license-not-encountered`.
- [x] **Spec amendments** (`robigus/AGENTS.md`):
  - §1.1: Phase 2 covers mapping, classification, relationship data, and co-installability; Phase 3 covers templates and packaging order (D9).
  - §6.1 and §6.3: add the `mapping/` submodules, `dpkg-tool`, `sequoia-openpgp`, `pubgrub`, and `zstd` for derived indices.
  - §9: `solver::DependencyProvider` is replaced by `mapping::catalog`.
  - §11: schema v2 (§6.3 of this plan).
  - Rewrite §12 to match §6.
  - New §14.1 for `tsp-mapper` with exit code 6.
  - §15 mapping API.
  - §16 mapping tests.
  - §17 archive trust.
  - §19 folder structure.
  - §21: M4 scope.
  - §22: decisions 35–46 (D1–D10, plus licence and exit code 6).
  Done. Spec layout: §11.4 schema v2; §12.1–§12.13 (ground rules, trust and acquisition, cache, Contents and architectures, classification, crate rules, system rules and ranking, evidence, applicability, relationships, solver, runs, scope); §14.1 `tsp-mapper`; §15.1 mapping API; decisions 35–44 are D1–D10 in order, 45 is the licence, and 46 is exit code 6.
- [x] **`rapt/AGENTS.md`**: verified acquisition, cache v2, `file` and `cache prune` subcommands, `--keyring`, `--snapshot`, `--mirror`, `--offline`, and structured APIs.
- [x] **Review fixes** (WP-4.0 code review). Spec, plan, and `rapt/AGENTS.md` now agree on: input validation before URL or cache-path use; the cache trust boundary; `<mirror-id>`; the union of primary and ports `Architectures`; lifecycle date; `--series devel`; `version_req: None` with a resolved target; adjusted, `Missing`, and `Unmapped` rows in relationships and the solver; solver scopes and virtual-name conflicts; overrides; transitional packages; configuration key and unit conventions; signer determinism; cold-cache replay; and the `Suite` serialization fact. Implemented now in `rapt`, because the existing v1 cache already builds file paths from series names:
  - `rapt::types::is_valid_codename`, enforced by `QueryFilterBuilder::build` and by every `CacheManager` path (`cache_file_path` now returns `Result`);
  - `rapt::default_cache_dir()` ignores empty and relative values and has no `/tmp` fallback (`RaptError::CacheDirUnavailable`; `CacheManager::try_default`);
  - cache directories are created `0700`, cache files are written atomically (temporary file plus `rename`, replacing rather than following a planted symlink), and `load_cache` rejects a file recorded for another series.
  Regression tests: `rapt` `types`/`cache` unit tests, `test_cli_path_like_series_is_rejected`, `test_cli_without_a_cache_dir_fails_instead_of_using_tmp`, and the extended UTF-8 tests (both 0.3.x slicing sites); `robigus` `apt_source_serializes_series_info_and_is_sensitive_to_its_dates` and `apt_sourced_packages_are_refused_and_never_stored`; and `robigus/tests/spec_consistency.rs`, which checks that the spec, plan, and `rapt/AGENTS.md` keep these decisions.

Acceptance:
- `v0.1.0` is tagged before the PR merges;
- `ubuntu-info-rust` 0.5 is locked in both lockfiles, the MSRV job passes, and the UTF-8 series regression test passes;
- `cargo deny check` passes without warnings about unused licences;
- the spec and plan agree.

### WP-4.1 — Shared Debian types crate (M, ~4d)

**Spec refs:** §5.4, §12, §16; D6.

Files: `dpkg-tool/{Cargo.toml,src/lib.rs,src/version.rs,src/relation.rs}`, `Cargo.toml` (workspace member and `[workspace.dependencies]` entry), `robigus/src/dpkg.rs` (becomes a re-export), `fuzz/fuzz_targets/{dpkg_comparator,deb_relations}.rs`.

Tasks:

- [ ] Create the `dpkg-tool` crate (`dpkg_tool` in Rust paths): edition 2024, MSRV 1.97.1, `GPL-3.0-or-later`, `#![forbid(unsafe_code)]`, `missing_docs`. Its only dependencies are `thiserror` and `serde` (optional feature).
- [ ] Move `DpkgVersion` and `DpkgError` there unchanged: the same `Eq`/`Ord`/`Hash` contract and the same canonical form. `robigus::dpkg` and `robigus::error::DpkgError` re-export them so existing paths and doctests still work. Move the property tests, the differential test against `dpkg --compare-versions`, and the fuzz target's import.
- [ ] Add the Debian relationship model and parser (§6.8.1), following Debian Policy §7.1 (relationship syntax), §7.5 (architecture restrictions), and the build-profile restriction syntax:
  - Accept `pkg:any`, `pkg:native`, and `pkg:<arch>`.
  - Parse `(op ver)` with or without surrounding spaces, including the legacy `<`/`>` operators, which map to `<=`/`>=` with a deprecation diagnostic.
  - Parse `[arch …]` and `[!arch …]`; mixing positive and negated entries is an error.
  - Parse multiple `<…>` groups.
  - Errors are typed, `Display` round-trips, and the parser never panics. Cap the input length (default 1 MiB).
- [ ] Add `RelOp::matches(&DpkgVersion, &DpkgVersion)`, used by rapt's queries and the solver.

Tests:

- Unit tests for each relation form.
- `proptest` round-trips (`parse(display(x)) == x`).
- A differential check of relation parsing against `dpkg-checkbuilddeps`-style fixtures taken from real `Sources` paragraphs (noble `rustc`, `systemd`, `gcc-14`).
- A `deb_relations` fuzz target that checks round-trips.
- All existing dpkg tests pass unchanged.

Acceptance: no change to `robigus`'s public API; the fuzz targets are registered; workspace CI is green.

### WP-4.2 — rapt verified acquisition (L, ~6d)

**Spec refs:** §10.2 (network policy), §12, §17; D5, D10.

Files: `rapt/src/acquire/{mod,release,verify,limits,mirrors}.rs`, `rapt/src/archive.rs`, `rapt/src/error.rs`, `rapt/keys/ubuntu-archive-keyring.pgp`, `rapt/src/test_support.rs` (`test-support` feature).

Tasks:

- [ ] **Spike, ~1d.** Confirm:
  - the `sequoia-openpgp` crypto backend and feature set that builds on MSRV 1.97.1 without system libraries, or else accept `nettle` as a build dependency and record that in the CI runner setup (O2);
  - the `snapshot.ubuntu.com` URL format and its behaviour for ports architectures;
  - that by-hash is available for each pocket.
- [ ] **`cargo deny`.** In the same PR that adds `sequoia-openpgp`:
  - add `LGPL-2.0-or-later`, plus whatever licences the chosen crypto backend pulls in, to `allow`;
  - add a comment explaining that LGPL is compatible with GPL-3.0-or-later;
  - keep `confidence-threshold`.
- [ ] Implement `InRelease` fetch and verification (§6.1.2) with the embedded keyring and the `keyring` override (§6.1.3). The Release parser takes only the verifier's plaintext output. Snapshot mode verifies at the snapshot time, rejecting compromise revocations at any time.
- [ ] Parse the signed Release fields, including RFC 2822 `Date` and `Valid-Until`, check them (codename/suite match, `Valid-Until`, anti-rollback `Date`), and record `IndexRef` provenance with `archive_role`.
- [ ] Acquire architecture variants as overlays (§6.1.5), and expose the signed `Architectures` list for §6.4.1.
- [ ] Download indices by hash, verifying size and SHA-256 before decompressing, with decompression and ratio caps. Treat unlisted indices as `NotPublished`.
- [ ] `ArchiveClient::builder()`: mirrors, snapshot, `FetchLimits`, an injected `reqwest::Client`, the `UrlCheck` callback, and a redirect policy (at most 5 hops, no `https`→`http` downgrade, and the callback checks every hop).
- [ ] Replace the `eprintln!` calls in `populate_cache` with `tracing` and typed per-index results. `NotPublished` is not an error; other failures are errors, not silent skips.
- [ ] Validate every URL and cache-path input (§6.1.2 step 0): code names, suites, digests, and signed `SHA256`-table paths. Mirror URLs: `http`/`https`, no userinfo, query, or fragment; country-code shorthand checked against the ISO table. Keyring: absolute path, regular file, ≤ 1 MiB. Record every valid signer fingerprint, sorted.
- [ ] Add CLI flags `--keyring`, `--snapshot`, `--mirror KIND=URL`, `--offline`, and `--allow-expired-release` (the last is rejected without `--offline`). Keep current output for successful queries; signature failures exit nonzero with the index URL and the reason.
- [ ] Add a `test-support` builder that signs fixture archives (InRelease, Packages, Sources, Contents) with a generated key, for `wiremock` mirrors.

Tests (all against `wiremock` with generated keys):

- a valid signature;
- a bad signature, an unknown key, an expired key, and a revoked key;
- a signature by a valid key over modified content;
- unsigned fields placed before and after the signed block, rejected or ignored, never parsed (§6.1.2);
- two concatenated signed messages, rejected;
- RFC 2822 `Date` and `Valid-Until` parsing, including a malformed date;
- snapshot mode with a key that expired after the snapshot date (accepted), and with a key revoked as compromised (rejected);
- the `amd64v3` overlay: a variant stanza overrides `amd64`, and a package missing from the variant falls back to `amd64`;
- one suite (for example `noble`) acquired from both the primary archive (amd64) and the ports archive (arm64) produces two distinct `in_release` `IndexRef`s, told apart by `archive_role`;
- an index whose SHA-256 mismatches;
- a truncated index, an oversized index, and a decompression bomb;
- a rollback to an older `Date`;
- an expired `Valid-Until` (snapshot mode allows it);
- codename and suite mismatches;
- by-hash versus by-name download;
- a redirect downgrade, too many redirects, and a redirect to a non-allowlisted host;
- `NotPublished` for an unlisted architecture;
- a signed `Codename: ../x`, a path-like unknown `--series`, a non-hex or short digest, and `SHA256`-table paths with `..`, a leading `/`, or `\` are rejected before any request or file write;
- a mirror URL with userinfo, and an invalid country code, are usage errors; userinfo never appears in an error or `IndexRef`;
- a dual-signed `InRelease` records both fingerprints in sorted order;
- published architectures are the union of the primary and ports `InRelease` `Architectures` (an arm64 default is not dropped);
- a keyring rotation check against the host keyring on the Ubuntu CI runner;
- a live smoke test (`ROB_NETWORK_TESTS=1`) of `noble` `InRelease` plus `main/binary-amd64/Packages.xz`.

Acceptance: no unverified byte reaches a parser, which is shown by a test that counts parser invocations on failure paths; every failure class has a typed error.

### WP-4.3 — rapt cache v2 (M, ~3d)

**Spec refs:** §6.2 of this plan; D7.

Files: `rapt/src/cache.rs` (rewritten), `rapt/src/cache/{layout,shard,gc}.rs`, `rapt/src/bin/rapt.rs`.

Tasks:

- [ ] Lay out the content-addressed cache (§6.2) with atomic, lock-free publication and verification on load.
- [ ] Load only the shards the `QueryFilter` needs. This fixes the series-filter bug, and a regression test covers it.
- [ ] Compute `<mirror-id>` from the normalized effective base URL (§6.2); create directories `0700`; never follow symlinks inside the cache; store a body SHA-256 in each derived-index header and rebuild on mismatch; do not reuse derived indices from a cache root that is not owned by the user or is group- or world-writable; cap derived-index decompression.
- [ ] Implement `release_ttl` freshness, `rapt update` forcing a refresh, and offline behaviour (stale allowed with annotation; cache miss fails closed).
- [ ] Ignore old v1 JSON caches on write, and add `rapt cache prune`, which removes shards that nothing references and only files that really are v1 caches (§6.2).
- [ ] Add a public `rapt::cache::default_cache_dir()` with the shared resolution order (§6.2), used by both `rapt` and `tsp-mapper`.
- [ ] Parse index shards in `spawn_blocking`, and memoize parsed shards per process with an LRU bounded by memory budget (default 1 GiB, configurable).

Tests:

- a narrow-then-wide filter returns the wider data;
- shard reuse when the digest is unchanged;
- tampered shards and a tampered cached `InRelease` are both detected offline;
- concurrent writers race to the same digest;
- an offline cache miss gives a typed error;
- prune keeps shards that are still referenced;
- old caches are ignored on write and removed only by `prune`;
- `prune` never removes unrelated files in a user-chosen cache directory, and never follows a symlink out of the cache;
- a snapshot's primary and ports archives get distinct `<mirror-id>`s, and URL spelling variants (`HTTP://Archive.Ubuntu.com:80/ubuntu/`) share one;
- a derived index whose body hash does not match is rebuilt, and one in a group-writable cache root is not reused;
- `rapt update` followed by an offline `tsp-mapper` lookup in a separate process hits the same cache.

Acceptance: `rapt` CLI integration tests pass unchanged apart from the documented bug fix; for a filter, a warm-cache query makes no network requests (checked with a `wiremock` request counter).

### WP-4.4 — rapt parsing and structured query API (L, ~5d)

**Spec refs:** §12 (structured query APIs); D7.

Files: `rapt/src/parser.rs`, `rapt/src/models.rs`, `rapt/src/index.rs` (new), `rapt/src/query.rs` (string formatters rebuilt on the structured API), `fuzz/fuzz_targets/rapt_indices.rs`.

Tasks:

- [ ] Make deb822 parsing strict but tolerant of real data:
  - continuation lines and comment lines;
  - CRLF line endings;
  - repeated fields (last one wins, with a diagnostic);
  - field and paragraph size caps.
  Paragraph errors are collected as diagnostics instead of being dropped silently.
- [ ] `BinaryPackage` gains:
  - typed `Vec<Relation>` per relationship field;
  - `Multi-Arch`, `Essential`, `Priority`, `Section`, `Source`, and the `Source` version (`Source: foo (1.2-1)`);
  - `Built-Using`;
  - `Static-Built-Using`;
  - the `Provides` relation with its version;
  - the parsed `DpkgVersion`.
- [ ] `SourcePackage` gains:
  - `Build-Depends`, `Build-Depends-Arch`, `Build-Depends-Indep`;
  - `Build-Conflicts*`;
  - the binary list;
  - `Package-List` (package, type, section, priority, architectures, profiles);
  - `Architecture`, `Section`, `Testsuite`, `Vcs-*`.
- [ ] Build an `ArchiveIndex` per (series, architecture):
  - packages are filtered by index **origin** (`origin.architecture()`, the `binary-<arch>` directory), never by the stanza's `Architecture` field, so `Architecture: all` stanzas count on every architecture;
  - `amd64v3` is built as an overlay on `amd64` (§6.1.5);
  - name → versions;
  - provider maps (virtual name → `(provider, version, provided version)`);
  - source → binaries, and binary → source;
  - essential and priority sets.
  Results are sorted deterministically.
- [ ] Structured queries:
  - `packages(name)`, `versions_satisfying(name, &Relation)`, `providers(virtual)`;
  - `source_of(bin)`, `binaries_of(src)`;
  - `reverse_depends(name)`;
  - `madison(name) -> Vec<MadisonRow>`;
  - `essential_set()`;
  - `closure(roots, fields)`, which `implicit` sets need.
- [ ] Rewrite the existing string-returning `RaptQuery` methods as formatters over the structured API. This fixes the `rdepends` version-matching approximation and the `madison` source rows that always say `main`, both of which are documented as bug fixes.

Tests:

- parser fixtures taken from real noble paragraphs (`libc6`, `librust-serde-dev`, `zlib1g-dev`, `python3`, a `Package-List` with profiles);
- relation edge cases;
- `proptest` deb822 round-trips;
- a `rapt_indices` fuzz target;
- snapshot tests (`insta`) of the CLI output for `show`, `depends`, `rdepends`, `madison`, and `showsrc` against a fixture archive;
- a parse-performance benchmark on the real noble `main/binary-amd64` index, run in CI as an ignored test with a time budget.

Acceptance: robigus can map using structured APIs only, with no string parsing of rapt output.

### WP-4.5 — rapt Contents indices (M, ~4d)

**Spec refs:** §12 (Contents); D4.

Files: `rapt/src/contents.rs`, `rapt/src/bin/rapt.rs` (`file` subcommand), `fuzz/fuzz_targets/rapt_contents.rs`.

Tasks:

- [ ] **Spike, ~0.5d.** Check:
  - whether `Contents` is per suite or per component, for each pocket and for ports;
  - `amd64v3` availability;
  - the measured ratio between the filtered and full indices.
- [ ] Stream-parse verified `.gz` `Contents` (§6.4): locations, multiple packages per path, line caps, and skipping header lines.
- [ ] Filter paths using the per-architecture triplet table, and build the derived zstd index keyed by the source digest and the filter version.
- [ ] Implement the `ContentsIndex` query API, and `rapt file PATTERN... [--arch]`.

Tests:

- fixture `Contents` with multiple locations;
- `component/section/package` and `section/package` forms;
- a long-line cap;
- the derived index is rebuilt when the filter version changes;
- suffix and glob lookups;
- a `rapt_contents` fuzz target;
- a live smoke test (`ROB_NETWORK_TESTS=1`) that `usr/include/zlib.h` maps to `zlib1g-dev` on noble amd64.

Acceptance: a warm lookup takes under 10 ms; the derived index size is recorded in the plan after the spike.

### WP-4.6 — Mapping model and schema v2 (M, ~4d)

**Spec refs:** §5.3, §11; D1.

Files: `robigus/src/mapping/model.rs`, `robigus/src/store/{migrations,schema}.rs`, `robigus/src/store.rs`, `robigus/src/export.rs`.

Tasks:

- [ ] Add the mapping model types, all `Serialize`/`Deserialize` with `Debug`:
  - `Classification`, `MappingAnnotation`, `VersionAdjustment`;
  - `ArchiveCandidate`, `MappingEvidence`, `MappingMethod`;
  - `DebRelationship`;
  - `MappingRunKey`, `RunStatus`.
  Annotations form a closed enum:
  - `implicit_build_essential`, `implicit_essential`;
  - `features_unverified`, `feature_version_skew`, `non_registry_source`, `version_unconstrained`;
  - `cross_arch_inferred`, `include_subdir`, `variant_divergence`;
  - `component_promotion_required`;
  - `version_unverified`;
  - `shlibs_covered`;
  - `unrepresentable_condition`;
  - `not_coinstallable`;
  - `override_unsatisfied`;
  - `archive_stale`;
  - `transitional_selected`;
  - `to_be_packaged`.
- [ ] Add migration 2 with the §6.3 DDL, set `SUPPORTED_SCHEMA_VERSION = 2`, and migrate v1 databases automatically on `Store::open`. The DDL includes:
  - `archive_role` in `mapping_index` and its unique key;
  - `residual` and `selections` on `requirement_mapping`;
  - `relationships` on `edge_applicability`;
  - indexes on the foreign-key columns, so `ON DELETE CASCADE` does not scan whole tables.
- [ ] Add store methods: create and resume a run, record index provenance, upsert applicability, mapping, and solver rows idempotently, finish a run, `mapping_runs`, and `load_mapping`. Everything runs in `spawn_blocking`.
- [ ] Compute `graph_digest`: SHA-256 over the canonical, sorted serialization of nodes and edges. It must be unchanged across load/store round-trips.
- [ ] Extend `Store::check` and `IntegrityReport` with a `mapping` section:
  - JSON validity;
  - classification and annotation enums;
  - confidence caps (§6.6);
  - every row's `arch` is in its run's architectures;
  - `in_project` edges have no mapping rows;
  - `Satisfied` and adjusted rows have at least one selection, and `Missing` and `Unmapped` rows have none;
  - each `edge_applicability.relationships` entry parses with `dpkg-tool`, and has at most one entry per Debian field;
  - `Unmapped` rows carry a reason;
  - L4 rows have two index-backed methods or an override;
  - stale runs (informational);
  - `Started` runs (informational).
- [ ] Extend lossless JSON export with `mapping_runs`, using `#[serde(default, skip_serializing_if = "Vec::is_empty")]`. There is no format-version field. Unmapped snapshots stay byte-identical to v1 (§6.3).

Tests:

- migrate a v1 database to v2 and confirm v1 data is byte-identical;
- an old binary opening a v2 database gets `SchemaTooNew` (exit 3);
- idempotent upserts;
- cascade deletes;
- every `check` violation class, using hand-built invalid rows;
- an export round-trip with mapping runs;
- the existing Phase 1 `.snap` files are unchanged;
- two `in_release` rows for the same suite with different `archive_role` values do not collide;
- `EXPLAIN QUERY PLAN` shows that a cascade delete of an edge uses the new indexes;
- `graph_digest` stability under permutation.

Acceptance: every Phase 1 store test passes unchanged against v2.

### WP-4.7 — Per-architecture applicability (M, ~3d)

**Spec refs:** §4.3, §4.4; §6.7 of this plan.

Files: `robigus/src/predicate.rs` (`partial_evaluate`, `target_cfg_multi`), `robigus/src/predicate/rustc_cfg.rs` (per-architecture rustc cfg table), `robigus/src/mapping/applicability.rs`.

Tasks:

- [ ] Add `Configuration::target_cfg_multi` (`#[serde(default)]`), filled by `Configuration::for_arch` from a checked-in table of each Ubuntu architecture's baseline `rustc --print cfg` output (`target_has_atomic`, `target_feature`, `panic`). On the Ubuntu runner, CI compares the table with the distribution `rustc`.
  - Full evaluation (`Evaluator::evaluate`) also uses it.
  - This changes Phase 1 `print` filters for `cfg(target_has_atomic = …)` predicates. The change is noted in the release notes and covered by a regression test.
- [ ] Implement `Evaluator::partial_evaluate`, which returns a canonical residual and is memoized per configuration and `from` node.
  - Unknown `cfg` keys stay in the residual.
  - Unqualified `feature` atoms bind to the `from` node's own `active_features`, identified by its `PackageId` (§6.7).
- [ ] Build the per-architecture mapping configurations (§6.7), and compute `applicable_arches` for every edge and the residual for every `(edge, arch)` pair. The residual is stored on `requirement_mapping`.
- [ ] Mark in-project edges: the target node is a root, a workspace member, or a path source inside the analysis root.
- [ ] Compute the "needed for packaging" fixpoint once classifications exist. This runs as phase 2 of the engine (WP-4.10).
- [ ] Convert residuals to restriction formulas: profile-only residuals → DNF → `<…>` groups, using the term cap; anything else is annotated.

Tests:

- `proptest` properties:
  - substituting the same facts into the residual gives the same result as full evaluation;
  - a residual contains only atoms that were left unevaluated;
  - residuals are canonical.
- the rav1e examples from spec §4.5 per architecture;
- `cfg(target_os = "windows")` gives no applicable architectures;
- `cfg(target_has_atomic = "64")` is true on amd64 and arm64, and `cfg(not(target_has_atomic = "64"))` is false there (this repeats the Phase 1 `validation_divergence` case);
- `cfg(target_feature = "avx2")` is true on amd64v3 and false on amd64;
- `cfg(tokio_unstable)` stays in the residual with `unrepresentable_condition`;
- `syn 1` and `syn 2` with different `active_features` in one graph each evaluate their own `feature("full")`;
- `arch("amd64") || (arch("arm64") && !build-profile("nocheck"))` gives residual `true` on amd64 and `!build-profile("nocheck")` on arm64;
- `!build-profile("nocheck")` gives `<!nocheck>`;
- an unset `env` atom gives `unrepresentable_condition`;
- the fixpoint terminates on cycles and expands only `Missing` crate targets.

Acceptance: predicate fuzz and property suites pass, with new properties for `partial_evaluate`.

### WP-4.10 — Mapping engine and runs (M, ~4d)

**Spec refs:** §6.2, §7.7 (resume semantics), §12; §6.3 and §6.11 of this plan.

Files: `robigus/src/mapping/{mod,run,classify,report}.rs`, `robigus/src/mapping/rules/mod.rs`.

Tasks:

- [ ] Define the `MappingRule` trait: `applies(&Requirement) -> bool` and `map(&RuleContext, edge, arch) -> RuleOutcome`. The engine dispatches each requirement to its rule kind: crate, pkg-config, header, soname, tool, generic, override, or implicit. Overrides are checked before every other rule.
- [ ] Run lifecycle:
  1. open the database;
  2. require a Phase 1 analysis (`metadata` present);
  3. resolve options against the analysis configuration;
  4. acquire verified indices through rapt, honouring the network policy and `--offline`; intersect default architectures with the signed Release `Architectures`, and fail only for architectures requested explicitly (§6.4.1);
  5. compute `archive_digest`;
  6. create or resume the run;
  7. applicability;
  8. classify every applicable `(edge, arch)`, in parallel with `--jobs`, using `spawn_blocking` for CPU-bound work;
  9. needed fixpoint;
  10. relationships (WP-4.11);
  11. solver (WP-4.12);
  12. finish the run.
  Rows are persisted in batches so an interrupted run can resume.
- [ ] Build the implicit-package sets per architecture (§6.5.4) once per run, using `rapt` `closure`.
- [ ] Enforce limits (`wall-clock`, `max-edges`). Exceeding one marks the run `Incomplete` with the reason (exit 5).
- [ ] `MappingReport` and the class summary per architecture and requirement kind.

Tests:

- dispatch order (override before rule);
- resume after interruption with no duplicate rows;
- a changed archive digest creates a new run;
- an unchanged digest and key resume the old run;
- `--offline` with a cold cache exits 6;
- a default run on a `noble`-like fixture that does not publish `amd64v3` drops it with a diagnostic and exits 0, while an explicit `--arch amd64v3` exits 5;
- the wall-clock limit gives an `Incomplete` run;
- determinism: two runs over the same inputs produce byte-identical rows.

Acceptance: the engine is runnable end to end with a stub rule set, ahead of WP-4.8 and WP-4.9.

### WP-4.8 — Rust crate mapping rules (L, ~5d)

**Spec refs:** §12 (Debian Rust packaging policy), §22 decision 12; §6.5.2 of this plan; D3.

Files: `robigus/src/mapping/rules/crate_rules.rs`, `robigus/src/mapping/rules/curated.toml`.

Tasks:

- [ ] **Spike, ~1d, on live noble and resolute indices.** Measure:
  - `librust-*-dev` naming;
  - semver-suffixed sources (`rust-*-<compat>`);
  - versioned `Provides` for `+feature` variants;
  - Debian→SemVer conversion failures (repack suffixes, `~` pre-releases);
  - how often unified `active_features` from newer `Cargo.lock` versions name sub-features that the archive's compatible version lacks (`feature_version_skew`, §6.5.2).
  Record the numbers and every exception in the plan.
- [ ] Normalize names, gather candidates (real packages, compat-named packages, `Provides`), and corroborate them with `Source`.
- [ ] Convert Debian versions to SemVer. Classify against the declared requirement, ignoring `Cargo.lock`:
  - a missing `version_req` is treated as `*`;
  - for a requirement with several comparators, the lower bound comes from the largest lower comparator;
  - compute `SatisfiedWithVersionAdjustment` with `SemverCompatKey`;
  - record newer incompatible ranges as hints.
- [ ] Check feature variants from the target node's `active_features`:
  - `features_unverified` when the target is unresolved;
  - `feature_version_skew` for indirectly enabled sub-features that the archive version lacks.
- [ ] Exclude in-project crates (no rows).
- [ ] Confidence and evidence follow §6.6.

Tests (fixture archive):

- exact match;
- the highest of several matching versions wins;
- an adjustment within the compat range, both pre- and post-1.0, including `0.0.x`;
- an incompatible range gives `Missing` with a hint;
- a missing feature variant;
- a feature satisfied through a versioned `Provides`;
- a semver-suffixed source (`rust-nom-7`);
- an unconvertible version gives `Unmapped`;
- an `_` vs `-` crate name;
- a renamed dependency (`foo = { package = "bar" }`) maps `bar` on both the online and offline paths;
- a git dependency with no `version` field (`version_req: None`) maps as `*`, using the resolved target's compat key: resolved to `syn 2.0.90`, an archive with only `librust-syn-1-dev 1.0.109` gives `Missing`, not `Satisfied`;
- an unresolved `version_req: None` crate accepts any version and is annotated `version_unconstrained`;
- a binary whose `Source` names an unrelated package is rejected, and one with no corroborating `Sources` stanza scores ≤ 59;
- `>= 1.2, < 1.5` against an archive `1.6.0` gives `SatisfiedWithVersionAdjustment`, and against `2.0.0` gives `Missing`;
- an indirectly enabled sub-feature that the older archive version lacks gives `feature_version_skew`, not `Missing`;
- in-project path crates and workspace members produce no rows;
- git and vendored crates are annotated;
- `to = None` gives `features_unverified`.

Acceptance: the decision table in §6.5.2 is covered row by row by named tests.

### WP-4.9 — System requirement mapping rules (L, ~5d)

**Spec refs:** §8.2, §12; §6.5.3–§6.5.6 of this plan; D4.

Files: `robigus/src/mapping/rules/{system,generic,overrides,implicit}.rs`, `robigus/src/mapping/rules/curated.toml`.

Tasks:

- [ ] Map each kind as §6.5.3 describes:
  - pkg-config `.pc` paths;
  - headers: exact multiarch and gcc include directories, then the include-subdirectory suffix match, preferring the node's own `PkgConfig` providers and refusing to guess generic basenames;
  - link stems (`-dev` package via the `.so` symlink);
  - full sonames: `runtime` and `build` selections on the same row (§6.5.7);
  - tools;
  - CMake config files.
- [ ] Version checks for pkg-config and system requirements against the provider's upstream version (§6.5.3).
- [ ] Non-primary architectures: check the selected package's presence in `Packages` (`cross_arch_inferred`), or resolve with that architecture's `Contents` in `contents = "all"` mode.
- [ ] A curated table for `Find<Name>` modules, Meson special dependencies, and tool preferences. Every entry must name its source (Debian or Ubuntu package documentation) and is re-validated against the indices.
- [ ] Human overrides (`[[mapping.override]]`) and `override_unsatisfied`.
- [ ] Implicit sets (`build-essential` closure, `Essential: yes`).
- [ ] Component policy (`component_promotion_required`) and the deterministic ranking (§6.5.6), with alternatives stored.

Tests (fixture archive with matching `Contents`):

- `zlib.pc` gives `zlib1g-dev`;
- a `pkg-config` version below the minimum gives an adjustment, and an unparseable one gives `version_unverified`;
- `openssl/ssl.h` gives `libssl-dev`;
- `glib.h`, found only at `usr/include/glib-2.0/glib.h`, gives `libglib2.0-dev` (`include_subdir`). With a `glib-2.0` `PkgConfig` edge on the same node, it scores 85;
- `libxml/parser.h` under `usr/include/libxml2/` gives `libxml2-dev`;
- `config.h` provided by several packages gives `Unmapped`, with the candidates listed;
- `stdint.h` gives an implicit annotation and no relationship;
- `-lz` gives `zlib1g-dev`;
- `libz.so.1` gives `zlib1g` (`runtime`) and `zlib1g-dev` (`build`) selections on one row, with the `Depends` relationship marked `shlibs_covered`;
- an `Architecture: all` provider listed under `binary-arm64` is found on arm64;
- the `nasm` tool;
- a CMake `ZLIB` lookup via the curated table;
- an unknown generic name gives `Unmapped` with a reason;
- an override that wins;
- an override naming an absent package gives `override_unsatisfied`;
- several candidates are ranked deterministically, and transitional packages rank last;
- the main-vs-universe annotation;
- cross-architecture inference with lower confidence;
- an architecture where the package is missing gives `Missing` for that architecture only.

Acceptance: every requirement kind produced by the Phase 1 analyzers has a rule or an explicit `Unmapped` reason.

### WP-4.11 — Debian relationship derivation (M, ~4d)

**Spec refs:** §3.1, §4.5; §6.8 of this plan; D9.

Files: `robigus/src/mapping/relationship.rs`.

Tasks:

- [ ] Apply the derivation rules in §6.8.2:
  - the field or fields, from the edge kinds plus the provider's `SharedLibrary` targets. One edge can produce both `Build-Depends` and `Depends`;
  - `<!nocheck>` only when `kinds == {Dev}`;
  - architecture restrictions from the applicable architectures, after folding `amd64v3` into `amd64`, choosing the shorter positive or negated form;
  - per-architecture package splits;
  - profile groups from residuals;
  - `:native`/`:any` from the provider's `Multi-Arch`;
  - debcargo-style crate relations;
  - system version relations;
  - leaving implicit packages out.
- [ ] Merge per-architecture rows into one `DebRelationship` per edge and field, stored in `edge_applicability.relationships`. De-duplicate relations across edges per root and field, so Phase 3 gets one list per field.
- [ ] `unrepresentable` diagnostics for conditions that cannot be represented.
- [ ] Get a Debian packager to review the qualifier and crate-relation rule tables, and record the reviewer's sign-off in the PR.

Tests:

- golden `Build-Depends` and `Depends` strings for three fixture TSPs (pure Rust, Rust plus C, and polyglot with architecture-specific `nasm`/`gas`);
- `proptest`: every generated relation string parses with `dpkg-tool` and round-trips;
- spec §4.5 examples: `nasm [amd64]`, `gas` vs `clang` on arm64 with `env` gives `unrepresentable_condition`, and `<!nocheck>`;
- an arm64-only edge in a run whose primary architecture is amd64 still gets its relationship;
- an edge with `kinds = {Normal, Dev}` gets no `<!nocheck>`;
- an adjusted crate (`^1.5.0`, archive `1.4.2`) renders `librust-foo-1-dev (>= 1.4.2-~~)`, not `>= 1.5.0`;
- a `Missing` crate renders a relationship annotated `to_be_packaged`; a `Missing` system requirement lists the requirement in `unrepresentable`;
- an edge with `kinds = {Normal, Runtime}` and a `SharedLibrary` provider produces both a `Build-Depends` and a `Depends` entry;
- crate relations: `^1.2.3` → `librust-foo-1-dev (>= 1.2.3-~~)`; `~1.2.3` → `librust-foo-1.2-dev`; `^0.3.1` → `librust-foo-0.3-dev`; two features give two comma-separated relations;
- `amd64v3` never appears in an `[arch]` restriction;
- multiarch qualifier cases.

Acceptance: every relationship that is stored parses and round-trips; the packager review is recorded.

### WP-4.12 — pubgrub archive solver (L, ~6d)

**Spec refs:** §9, §12; §6.9 of this plan; D2.

Files: `robigus/src/mapping/{catalog,solver}.rs`, `robigus/src/solver.rs` (`DependencyProvider` removed; `ConflictPolicy` and `SemverCompatKey` kept).

Tasks:

- [ ] **Spike with a go/no-go decision, ~2d** (§6.9). On one fixture, encode virtual packages, alternatives, `Conflicts`, `Breaks`, versioned `Provides`, and a self-conflicting provider. Use the `pubgrub` version that builds on MSRV 1.97.1, with the `Absent`-version encoding, and evaluate `resolvo` on the same fixture. Record the decision. Switching to `resolvo` needs your approval.
- [ ] Build a synchronous `ArchiveCatalog` per architecture from `ArchiveIndex`, restricted to the closure reachable from the roots.
- [ ] Implement the `pubgrub::DependencyProvider` encoding:
  - `SolverVersion = Absent | Real(DpkgVersion)`, with `Absent` only for conflict targets and chosen first;
  - synthetic virtual and "or" packages;
  - conflict constraints as `{Absent} ∪ complement(R)`;
  - self-conflicts through `Provides` dropped;
  - `Multi-Arch` handling;
  - the version-preference order;
  - explanations rendered without `Absent` ("`foo` must not be installed").
- [ ] Solve each TSP root × architecture × scope (`build`, `build_nocheck`, `runtime`, defined in §6.9) with limits, over archive-backed rows only (`Satisfied`, and adjusted rows with their relaxed constraint). Expand `Conflicts: V` on a virtual name onto every other real provider of `V`. Persist the selection or the explanation. Annotate conflicting requirements `not_coinstallable` without changing their classification.
- [ ] Make the solver skippable (`--no-solve`, `solver = false`), which records `skipped`.

Tests:

- a solvable fixture with the expected selection;
- unsatisfiable fixtures: `Conflicts`, `Breaks`, versions that cannot be met, and a missing virtual provider, each with its expected explanation text (`insta`);
- alternatives fall back to the second choice;
- a package that is only a conflict target is not installed (it stays `Absent`);
- unversioned and versioned `Conflicts` both reject a real conflict;
- a provider of `mail-transport-agent` that also conflicts with `mail-transport-agent` is installable;
- versioned `Provides`;
- `Architecture: all` and `foreign`;
- `limit_exceeded`;
- a root with one `Missing` crate and otherwise satisfiable dependencies is `solved`, and the `Missing` edge is not annotated `not_coinstallable`;
- an adjusted crate is solved with its relaxed constraint;
- `Conflicts: V` against a virtual name blocks a direct dependency on a real provider of `V`;
- an unversioned `Provides` does not satisfy a versioned `Depends`;
- determinism over 20 runs.
- A live smoke test (`ROB_NETWORK_TESTS=1`) that `build-essential` + `zlib1g-dev` + `libssl-dev` is solvable on noble amd64.

Acceptance: every unsatisfiable result carries a non-empty explanation that names the conflicting packages and versions.

### WP-4.13 — `tsp-mapper` CLI (M, ~4d)

**Spec refs:** §14; §6.10 of this plan; D8.

Files: `robigus/src/bin/tsp-mapper.rs`, `robigus/src/cli/{common,mapper}.rs`, `robigus/src/commands/mapper/{map,runs,print,explain,export}.rs`, `robigus/Cargo.toml` (second `[[bin]]`).

This WP is delivered in two parts (§5.1):
- **Part 1** (~3d, after WP-4.10) covers everything except relationship and solver rendering.
- **Part 2** (~1d, after WP-4.11 and WP-4.12) adds `print --relations`, the solver sections of `explain`, and the solver status in `print` and `runs`.

Tasks:

- [ ] Move the shared global options and configuration loading into `cli/common.rs` without changing `tsp-analyzer`'s behaviour; its CLI tests must pass unchanged.
- [ ] Resolve the archive cache with `rapt::cache::default_cache_dir()`, or `[archive] cache` when set; this is separate from the source cache given by `--cache` (§6.2).
- [ ] Resolve series and pockets through `ubuntu-info-rust`, accepting unknown codenames that the verified `InRelease` confirms. Emit the §6.12 lifecycle diagnostics, evaluated at the archive's `Date`, and record them in `mapping_run.options`.
- [ ] Add the `map`, `runs`, `print`, `explain`, `export`, and `version` subcommands (§6.10), including the default resolution from the analysis configuration and the `[archive]`, `[mapping]`, `[limits.mapping]`, and `[[mapping.override]]` configuration, validated at load (exit 2).
- [ ] Text output:
  - a table per architecture with the class, the selected package and version, and annotations;
  - `--relations` renders `Build-Depends`/`Depends` blocks;
  - `--needed` limits output to packaging-relevant edges.
  JSON is lossless per run. DOT colours the graph by class.
- [ ] `explain` shows:
  - every candidate considered, and why it was rejected;
  - the evidence;
  - the adjustment;
  - the residual predicate;
  - the solver derivation.
- [ ] Map errors to exit codes (0, 1, 2, 3, 5, 6) with `miette` diagnostics; exit 6 lists every index and mirror tried.
- [ ] Update `tsp-analyzer check` and `export` for schema v2.

Tests (`assert_cmd`):

- every subcommand;
- each exit code, including 6 for a signature failure and an offline cache miss;
- an `--series` default from the analysis and a missing series (exit 2);
- a cache warmed with `rapt update` is used by `tsp-mapper --offline map`;
- `--series 24.04`, `--series "Noble Numbat"`, and `--series noble` resolve to the same run key;
- a fixture series whose codename `ubuntu-info-rust` does not know maps successfully, with a lifecycle diagnostic of "unknown series";
- an end-of-life fixture series warns, but still maps;
- `--series devel` resolves to a concrete code name and never requests `dists/devel`; when the crate data says that series is released on the lifecycle date, it exits 2;
- lifecycle diagnostics use the current date (normal mode) or the snapshot time (snapshot mode), never an `InRelease` `Date`: an end-of-life fixture series whose `InRelease` `Date` is inside standard support still warns;
- `--mirror` with userinfo, and a relative `[archive] keyring`, exit 2;
- a multi-byte UTF-8 `--series` value exits 2 without panicking;
- invalid configuration (exit 2);
- snapshot tests of the text output (`insta`, redacted);
- the JSON export round-trips through `load_mapping`.

Acceptance: `tsp-mapper --help` documents every option; the README quickstart covers `tsp-mapper`.

### WP-4.14 — Fixtures, end-to-end, and documentation (M, ~4d)

**Spec refs:** §16.

Files: `robigus/tests/fixtures/archive/**` (signed fixture archive), `robigus/tests/mapping.rs`, `robigus/tests/mapper_cli.rs`, `robigus/tests/snapshots/wp4*_*.snap`, `robigus/tests/README.md`, `README.md`, `robigus/SECURITY.md`, `rapt/README.md`.

Tasks:

- [ ] Generate the fixture archive deterministically with `rapt`'s `test-support` builder. It covers two series (`noble`-like, `resolute`-like), the release and updates pockets, the main and universe components, the amd64 and arm64 architectures, and `Contents`. Its packages cover every rule-table row and solver case. Generation is a test helper, not checked-in binaries; only the expected snapshots are checked in.
- [ ] End-to-end runs of `tsp-analyzer analyze --offline` then `tsp-mapper map` against a `wiremock` mirror serving the fixture archive, then `print`, `explain`, `export`, and `tsp-analyzer check`, for these fixtures:
  - `feature_gated` (crate features);
  - `build_script_cc` (pkg-config, `links`);
  - `cpp_cmake` (headers, `find_package`);
  - `mixed_c`;
  - `target_cfg` (per-architecture applicability);
  - `workspace_members` (in-project exclusion).
- [ ] Live end-to-end test (`ROB_NETWORK_TESTS=1`): map the `cpp_make` fixture against the real noble archive, and check that `zlib` is `Satisfied` with L4 evidence.
- [ ] CI:
  - add `dpkg-tool` and `rapt` with `test-support` to the main job;
  - add the new fuzz targets to the nightly job;
  - add the keyring rotation check to the Ubuntu runner;
  - run `tsp-mapper` tests in the main gate (no sandbox needed).
- [ ] Documentation:
  - README (`tsp-mapper` quickstart, archive trust, exit code 6);
  - `robigus/SECURITY.md` (archive trust scope, `http` mirror confidentiality limits, keyring override risks, mirror exemption);
  - `rapt/README.md` (new subcommands and flags, cache v2);
  - `tests/README.md` (fixture archive, snapshot checklist additions: no real mirror URLs, redacted dates and digests).

Acceptance: all M4 Definition of Done items (§12) are met locally, and CI is green on PR and push.

---

## 8. Cross-cutting work

| Item | Where | Notes |
|---|---|---|
| Licence change to GPL-3.0-or-later | WP-4.0 | `Cargo.toml` files already changed; update the README, spec, `deny.toml` comment, and new crates |
| `cargo deny` LGPL allowance | WP-4.0, WP-4.2 | Allow `LGPL-2.0-or-later` for `sequoia-openpgp`, plus any backend licences confirmed in the WP-4.2 spike |
| MSRV 1.97.1 for new dependencies | WP-4.2, WP-4.12 | `sequoia-openpgp`, `pubgrub`, and `zstd` must build on the MSRV job; pin versions if needed |
| `ubuntu-info-rust` 0.3 → 0.5 | WP-4.0 | Fixes a UTF-8 panic in `SeriesInfo::from_version`, declares MSRV 1.97.1, and uses exact `distro-info-data` lifecycle dates (§6.12). Keep the pin current; upstream refreshes the data weekly. |
| Nightly fuzz targets | WP-4.1, WP-4.4, WP-4.5 | `deb_relations`, `rapt_indices`, `rapt_contents` |
| `tracing` in rapt | WP-4.2 | Replace every library `eprintln!` |
| rustdoc + `missing_docs` | each WP | `dpkg-tool`, new rapt modules, `robigus::mapping`; doctests for `parse_relations`, `ContentsIndex`, `mapping::map` |
| Live archive tests | WP-4.2, 4.5, 4.12, 4.14 | Run only with `ROB_NETWORK_TESTS=1`; consider a scheduled CI job that enables them (O6) |
| Spec and plan sync | WP-4.0, WP-4.14 | Decisions 35–46; DoD tracked in §12 |

## 9. Test matrix (spec §16 → work packages)

| §16 category | WPs |
|---|---|
| Unit tests | all |
| Fixtures | WP-4.14 (signed fixture archive + Phase 1 project fixtures) |
| Snapshot tests (insta, redacted) | WP-4.4 (rapt CLI), WP-4.12 (explanations), WP-4.13 (`tsp-mapper` output), WP-4.14 (E2E) |
| Property tests (proptest) | WP-4.1 (relations), WP-4.4 (deb822), WP-4.7 (`partial_evaluate`), WP-4.11 (relation round-trip) |
| Fuzzing (cargo-fuzz, nightly) | WP-4.1, WP-4.4, WP-4.5 |
| Differential testing | WP-4.1 (dpkg, relation fixtures from real `Sources`) |
| Store: migrations, round-trip, idempotent upsert | WP-4.6 |
| Resume | WP-4.10 |
| Limits → exit 5 | WP-4.10, WP-4.12 |
| Archive trust / fail-closed (exit 6) | WP-4.2, WP-4.3, WP-4.13 |
| HTTP mocking (wiremock) | WP-4.2, WP-4.3, WP-4.13, WP-4.14 |
| Integration (assert_cmd) | WP-4.13, WP-4.14 |
| Determinism | WP-4.10, WP-4.12 |
| Live archive (`ROB_NETWORK_TESTS=1`) | WP-4.2, WP-4.5, WP-4.12, WP-4.14 |

## 10. PR slicing

This is a proposed split, not a record of real PRs. Each PR keeps the full CI gate green.

| PR | Contents | Gate |
|---|---|---|
| 19 | WP-4.0 prerequisites, licence text, `deny.toml` comment, spec amendments | `v0.1.0` tagged **before** this merges; deny clean, with no unused-licence warnings |
| 20 | WP-4.1 `dpkg-tool` crate + relation parser | dpkg suite unchanged; relation proptest/fuzz |
| 21 | WP-4.2 rapt verified acquisition, `sequoia-openpgp`, and the LGPL `deny.toml` entries | trust test suite; deny clean |
| 22 | WP-4.3 rapt cache v2 | cache tests; rapt CLI tests |
| 23 | WP-4.4 rapt parsing + structured API | parser fixtures; rapt CLI snapshots |
| 24 | WP-4.5 rapt Contents | Contents tests |
| 25 | WP-4.6 mapping model + schema v2 | store suite (v1 + v2) |
| 26 | WP-4.7 applicability | predicate properties |
| 27 | WP-4.10 engine and runs (stub rules) | resume/determinism |
| 28 | WP-4.8 crate rules | crate decision table |
| 29 | WP-4.9 system rules | system decision table |
| 30 | WP-4.11 relationship derivation | golden relations; packager review |
| 31 | WP-4.13 part 1: `tsp-mapper` core CLI (`map`, `runs`, `print`, `explain` without solver output, `export`) | CLI tests |
| 32 | WP-4.12 pubgrub solver | solver suite |
| 32a | WP-4.13 part 2: `print --relations` and solver rendering in `print`, `explain`, and `runs` | CLI snapshot tests |
| 33 | WP-4.14 fixtures, E2E, docs | full gate — **M4 done** |

## 11. Risk register

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| `sequoia-openpgp` backend needs system crypto libraries (`nettle`) or a newer MSRV | Build or CI breakage | Medium | WP-4.2 spike picks the backend; record runner packages; pin versions; fall back to `gpgv` only with approval (O2) |
| Ubuntu archive key rotation | Valid archives rejected | Low | Embedded keyring checked against the host keyring in CI; `[archive] keyring` override; documented update procedure |
| Contents size (tens of MB per arch, much more uncompressed) | Slow runs, disk use | High | Primary-arch only by default (D4); filtered derived zstd index; content-addressed reuse; measured in WP-4.5 |
| debcargo naming exceptions (compat-named sources, renamed crates, merged features) | Wrong `Missing` or `Satisfied` | Medium | WP-4.8 spike on live data; `Source` corroboration; curated exceptions; overrides; L2 cap without corroboration |
| Debian→SemVer conversion failures | `Unmapped` crates | Medium | Documented conversion; measured failure rate; overrides |
| Feature over-approximation from unified `active_features` | False `Missing` feature variants | Medium | Documented; `explain` lists the required features; overrides |
| Header-scan noise (libc/kernel headers) inflating `Build-Depends` | Noisy plans | High without mitigation | Implicit `build-essential`/Essential closure (§6.5.4) |
| Wrong `Multi-Arch` qualifier choice | Broken cross builds in Phase 3 | Medium | Debian packager review in WP-4.11; per-rule tests |
| `pubgrub` cannot express `Conflicts`/`Breaks` or explanations are unreadable | Solver unusable | Medium | `Absent`-version encoding (§6.9); go/no-go spike that evaluates `resolvo` side by side; switch with approval |
| Default architectures not published for the target series (`amd64v3` on `noble`) | Every default run incomplete (exit 5) | Certain without mitigation | Defaults intersected with the signed Release `Architectures`; only explicit requests fail (§6.4.1) |
| Architecture variants treated as full ports | Most packages `Missing` on `amd64v3` | High without mitigation | Overlay model (§6.1.5); variants folded into their base for `[arch]` |
| Headers installed under `pkg-config` include subdirectories (`glib-2.0/`, `libxml2/`) | False `Missing` headers | High without mitigation | Include-subdirectory suffix lookup, preferring the node's own `PkgConfig` providers, with no guessing on generic names (§6.5.3) |
| Multi-valued rustc `cfg` facts (`target_has_atomic`, `target_feature`) evaluated as false | Dependencies silently dropped or wrongly included | High without mitigation | `target_cfg_multi`, filled from the rustc table and checked in CI; unknown keys stay in the residual (§6.7) |
| Unsigned text outside the `InRelease` signed block | Forged Release fields | Medium | Parse only the verifier's output; reject extra signed messages and non-whitespace framing (§6.1.2) |
| Path or URL injection through series names, signed `Codename`, digests, or `SHA256`-table paths | Writes outside the cache; requests to unexpected paths | Medium | Validate before use (§6.1.2 step 0); code-name check already enforced by the existing cache (WP-4.0) |
| Replay of an old, validly signed `InRelease` on a cold cache (Ubuntu publishes no `Valid-Until`) | Stale archive data accepted | Medium | Documented limitation (spec §17); `Date` recorded per run; `https` mirrors and snapshots narrow it |
| Same-user tampering with derived cache indices | Forged file-to-package mappings | Low | Out of scope (same-user can replace the binary); body hash detects corruption; `0700` directories; no reuse from insecure cache roots (§6.2) |
| Solver blow-up on large closures | Long runs | Medium | Root-reachable catalog; decision/time limits; `limit_exceeded` → exit 5 |
| `http` mirrors leak which packages are queried | Privacy | Certain (by design) | Documented in `SECURITY.md`; configurable https mirrors |
| Stale mapping after the graph changes | Misleading plans | Medium | `graph_digest`; `check` flags stale runs; runs are immutable history |
| Schema v2 before `v0.1.0` is tagged | Violates decision 22 | Low | WP-4.0 tags first |
| rapt cache format change breaks users | Re-download cost | Certain, low impact | Automatic rebuild; prune command; release note |
| `ubuntu-info-rust` series data lags a new Ubuntu release, or its lifecycle dates change between versions | A new series can't be named by version, and stored `SeriesInfo` JSON fails to load | Medium (weekly upstream refresh) | Series stored as codename strings, never as serialized `SeriesInfo`; unknown codenames accepted when the verified `InRelease` confirms them; lifecycle diagnostics never fail a run (§6.12) |
| Live archive drift breaks live tests | CI noise | Medium | Live tests gated behind `ROB_NETWORK_TESTS=1`; snapshot-pinned option |

## 12. Definition of Done (Phase 2 / M4)

- [ ] `v0.1.0` tagged before any Phase 2 change merged; licence is GPL-3.0-or-later everywhere; `cargo deny` allows LGPL (added together with `sequoia-openpgp`) and passes with no unused-licence warnings.
- [ ] `dpkg-tool` is shared by `rapt` and `robigus`; the dpkg differential and fuzz suites pass unchanged.
- [ ] Every archive byte that reaches a parser has a verified `InRelease` signature and a matching SHA-256, and only the verifier's plaintext is parsed. Failures exit 6 with full diagnostics, and offline mode fails closed on a cache miss.
- [ ] Default runs map only architectures that the target series publishes. `amd64v3` is handled as an overlay on `amd64` and never appears in `[arch]` restrictions.
- [ ] rapt has cache v2, structured APIs, `Build-Depends` parsing, Contents, and size limits; its CLI behaviour is otherwise unchanged (bug fixes documented).
- [ ] Schema v2 migrates v1 databases. Mapping runs record full archive provenance, are resumable and immutable, and stale runs are detected.
- [ ] Every edge requirement kind has a mapping rule or an explicit `Unmapped` reason. In-project crates are not mapped, and `Cargo.lock` versions are ignored.
- [ ] Multi-valued rustc `cfg` facts are evaluated correctly, unknown `cfg` keys stay in residuals, and `feature` atoms bind to the edge's own source node.
- [ ] Classification, confidence caps, and annotations are enforced by `check`.
- [ ] Debian relationships are derived as data (field, architecture and profile restrictions, qualifiers, crate relations), and each one round-trips through `dpkg-tool`.
- [ ] The solver (`pubgrub`, or `resolvo` if approved after the spike) reports co-installability per root, architecture, and scope. Conflicts are encoded correctly, self-conflicts through `Provides` are ignored, explanations are readable, and limits are enforced.
- [ ] `tsp-mapper` provides `map`, `runs`, `print`, `explain`, and `export` with documented exit codes; `tsp-analyzer check`/`export` cover schema v2.
- [ ] E2E fixtures pass against the signed fixture archive; the live noble smoke test passes with `ROB_NETWORK_TESTS=1`.
- [ ] CI is green on PR and push, including MSRV, deny, the new fuzz targets in the nightly job, and the keyring rotation check.
- [ ] Docs updated: README, `robigus/SECURITY.md`, `rapt/README.md`, `rapt/AGENTS.md`, `robigus/AGENTS.md` (decisions 35–46), and `tests/README.md`.

## 13. Open decisions

These have defaults and do not block the start. Confirm or change them before the WP that needs them.

| # | Decision | Default | Needed by |
|---|---|---|---|
| O1 | Name of the shared Debian types crate | **Resolved:** `dpkg-tool` (D6) | WP-4.1 |
| O2 | `sequoia-openpgp` crypto backend | Whichever builds on MSRV without system libraries; otherwise `nettle` with runner packages | WP-4.2 |
| O3 | Detached `Release` + `Release.gpg` support | Not supported (Ubuntu publishes `InRelease`) | WP-4.2 |
| O4 | Default `target-component` | `universe` | WP-4.9 |
| O5 | Solver fallback | `resolvo`, only with your approval after the spike | WP-4.12 |
| O6 | Scheduled CI job for live archive tests | Weekly, non-blocking | WP-4.14 |
| O7 | Report crates that match only the `Cargo.lock` version | No (D3: lock version ignored) | WP-4.8 |
| O8 | How `amd64v3` variants are published (`Architectures` value and `Architecture-Variant` field) | Overlay on `amd64` (§6.1.5); confirmed by the WP-4.2 spike | WP-4.2 |
| O9 | Whether `target_cfg_multi` changes Phase 1 `print` filter results for existing databases | Yes. This is a bug fix, noted in the release notes | WP-4.7 |
| O10 | Ask `ubuntu-info-rust` upstream for per-series architecture lists and a variant→base mapping (`Architecture::base()`) | Optional. Phase 2 derives both from the signed Release and rapt (§6.12), and would switch if upstream adds them | WP-4.2 |

## 14. Explicit non-goals during Phase 2

- No packaging templates, `debian/` directory generation, or packaging order (Phase 3 / M5).
- No downloading or inspecting `.deb` files, and no `shlibs`/`symbols` file analysis.
- No reading or writing of the host's apt configuration, sources, or package database.
- No PPAs or non-Ubuntu archives. Configured mirrors must serve the Ubuntu archive layout and be signed by a configured keyring.
- No Python, Go, or Node mapping (spec §12 "future").
- No changes to the Phase 1 graph: no Ubuntu nodes and no edge `to` filled (D1).
- No i386 by default; it can be enabled through configuration (spec §4.4).