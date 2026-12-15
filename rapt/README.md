# rapt

`rapt` is an Ubuntu Linux command-line client and Rust library for querying the Ubuntu archive.

Written in pure async Rust, `rapt` performs network requests directly against the Ubuntu archive to retrieve package and index metadata. It only queries the Ubuntu archive and downloads index data for local caching; it never installs or removes packages, nor does it modify system `apt` configurations or host package caches.

## Overview

- **Library crate (`rapt`)**: Provides ergonomic Rust abstractions around Ubuntu package and archive queries, including parsers for RFC 822 / Deb822 index files (`Packages` and `Sources`), query filtering, and cache management.
- **CLI binary (`rapt`)**: Command-line interface with sub-commands inspired by `apt-cache` and `madison`, formatted for terminal display and scripted workflows.
- **Local Caching**: Index data is cached locally per Ubuntu series (e.g. `resolute.json`) and kept fresh (re-queried if older than 1 hour or when explicitly running `update`).
- **Ubuntu Metadata**: Series, pockets, components, architectures, and archive locations come from the [`ubuntu-info-rust`](https://crates.io/crates/ubuntu-info-rust) crate, which is the source of truth for Ubuntu distribution information.
- **Archive Mirrors**: Uses the archive locations from `ubuntu-info-rust`: `http://archive.ubuntu.com/ubuntu` for `amd64`, `amd64v3`, and `i386`; `http://security.ubuntu.com/ubuntu` for the security pocket on those architectures; and `http://ports.ubuntu.com/ubuntu-ports` for `arm64`, `armhf`, `ppc64el`, `s390x`, and `riscv64`.

## Upgrading: cache directory hardening

- `CacheManager::cache_file_path` now returns `Result<PathBuf>` and rejects anything that is not a valid series code name (`rapt::types::is_valid_codename`: an ASCII lowercase letter followed by lowercase letters or digits), so a series name can never escape the cache directory. `load_cache` and `save_cache` apply the same check.
- The cache directory is resolved by `rapt::default_cache_dir()` (`$RAPT_CACHE_DIR`, then `$XDG_CACHE_HOME/rapt`, then `$HOME/.cache/rapt`). Empty values, and relative `XDG_CACHE_HOME` or `HOME` values, are ignored. The old fallback to the shared, world-writable `/tmp/rapt-cache` is removed: use `CacheManager::try_default()`, which returns `RaptError::CacheDirUnavailable` instead. The CLI exits 1 with that error.
- Cache directories that rapt creates have mode `0700`, and cache files are written atomically (temporary file plus `rename`), so a symlink planted at the destination is replaced rather than followed.
- `load_cache` rejects a cache file whose recorded series differs from the requested one.

## Upgrading: chrono replaced by jiff

`rapt` no longer depends on `chrono`, which is unmaintained ([RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543)). `SeriesCache::updated_at` is now a [`jiff::Timestamp`](https://docs.rs/jiff/latest/jiff/struct.Timestamp.html) instead of `chrono::DateTime<chrono::Utc>`. This is a breaking change for Rust code that reads or sets that field:

| Before (chrono) | After (jiff) |
|---|---|
| `chrono::Utc::now()` | `jiff::Timestamp::now()` |
| `dt.to_rfc3339()` | `ts.to_string()` |
| `DateTime::parse_from_rfc3339(s)` | `s.parse::<jiff::Timestamp>()` |
| `a.signed_duration_since(b)` | `a.duration_since(b)` (a `jiff::SignedDuration`) |

Existing cache files need no migration: timestamps written by chrono (`+00:00` or `Z`, with or without fractional seconds) load unchanged, and are rewritten in jiff's `Z` form the next time the cache is saved. `SeriesCache::is_fresh` keeps its behavior: a cache is fresh for one hour, and a timestamp in the future counts as fresh.

`rapt` uses jiff 1.x. Because `SeriesCache::updated_at` is a jiff type, code that sets or compares it must also use jiff 1.x; a `jiff` 0.2 `Timestamp` is a different type. The cache file format is unchanged.

## Installation & Build

Build the project using Cargo:

```bash
cargo build --release
```

Run tests:

```bash
cargo test
```

## Command-Line Usage

All queries require a target Ubuntu series specified via `-s` / `--series`:

```bash
rapt -s noble <COMMAND> [OPTIONS]
```

The series may be given as a short code name (`noble`), a full code name (`Noble Numbat`), or a version (`24.04`, `24.04 LTS`). It is validated and normalized to the short code name before use.

### Global Query Filter Options

Filter which pockets, components, and architectures are queried:

| Flag | Long Flag | Description | Values / Examples |
|------|-----------|-------------|-------------------|
| `-s` | `--series` | Target Ubuntu series (required) | `noble`, `resolute`, `jammy` |
| `-p` | `--pocket` | Include specific pockets | `release`, `proposed`, `updates`, `security`, `backports` |
| `-q` | `--not-pocket` | Exclude specific pockets (inverse filter) | Accepts 1 to 4 pockets |
| `-c` | `--component` | Include specific components | `main`, `universe`, `restricted`, `multiverse` |
| `-d` | `--not-component` | Exclude specific components (inverse filter) | Accepts 1 to 3 components |
| `-a` | `--arch` | Include specific CPU architectures | `amd64`, `amd64v3`, `arm64`, `armhf`, `i386`, `ppc64el`, `s390x`, `riscv64` |
| `-b` | `--not-arch` | Exclude specific architectures (inverse filter) | Accepts 1 to 5 architectures |

*Note: Positive and inverse filter flags (e.g. `--pocket` and `--not-pocket` / `-q`) are mutually exclusive.*

### Sub-Commands

- `update`: Update the local rapt package cache for the target series.
- `showpkg <PKG...>`: Display package details, versions, forward dependencies, and reverse dependencies.
- `showsrc <PKG...>`: Display source package records.
- `stats`: Display statistical totals for the series cache (total packages, normal, virtual, missing, dependencies).
- `dump`: Short listing of every package in the cache (for debugging).
- `unmet`: Display a summary of all unmet dependencies in the local cache.
- `show <PKG[=VERSION]...>`: Show full package record(s).
- `search [OPTIONS] <REGEX...>`: Regular expression search over package names and descriptions.
  - `-f`, `--full`: Output full package records identical to `show`.
  - `-n`, `--names-only`: Search package names and provided packages only.
- `depends <PKG[=VERSION]...>`: List dependencies and fulfilling packages.
- `rdepends <PKG[=VERSION]...>`: List reverse dependencies of a package.
- `pkgnames [PREFIX]`: Print names of packages in the cache, optionally filtered by prefix.
- `madison <PKG...>`: Mimic the Debian/Ubuntu `madison` archive management tool output.
- `version`: Print `rapt` version and exit.

## Examples

```bash
# Print package statistics for Ubuntu 26.04 (resolute)
rapt -s resolute stats

# Show package record for curl
rapt -s resolute show curl

# Search for packages matching regexes with names-only
rapt -s resolute search -n "curl"

# Exclude proposed pocket using -q and restricted component using -d
rapt -s resolute -q proposed -d restricted stats

# Madison table output for hello
rapt -s resolute madison hello
```

