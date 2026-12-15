# robigus Security Policy

This policy covers the `robigus` crate and its `tsp-analyzer` command-line tool. The repository-wide [`SECURITY.md`](../SECURITY.md) covers the other crates in this workspace.

robigus fetches and analyzes untrusted upstream source code. Vulnerabilities in source acquisition and extraction, the analysis sandbox, the SQLite store, or exported analysis data are in scope.

## Supported Versions

| Version | Supported |
|---|---|
| `main` | ✅ |
| `0.1.x` | ✅ |

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities.

Report privately through [GitHub Private Vulnerability Reporting for robigus](https://github.com/canonical/robigus/security/advisories/new).

Please include:

1. A description of the vulnerability and its potential impact.
2. Steps to reproduce it, including the `tsp-analyzer` command and source, if applicable.
3. A proof of concept, if available.
4. Relevant configuration: kernel version, bubblewrap version, and whether unprivileged user namespaces are enabled.

You can expect an acknowledgment within 48 hours. We follow coordinated disclosure and will agree a disclosure date with you.

## Sandbox Scope

Project code executed during analysis runs inside a mandatory Linux sandbox (`--sandbox auto`, `--sandbox bwrap`, or `--sandbox native`, preferring bubblewrap ≥ 0.11 and falling back to the native Linux backend): unprivileged user, mount, PID, network, IPC and UTS namespaces; private `nodev,nosuid` read-only overlays of the source and system runtime (or, for tools such as `cargo metadata` that write a lockfile beside `Cargo.toml`, a private `SourceMount::Scratch` overlay whose upper layer is an ephemeral tmpfs discarded on exit so the host source tree is never modified); a `HardRequirement` Landlock filesystem ruleset on the native backend; capability drop and nested user-namespace disabling; a seccomp socket/keyring/`io_uring` policy; closure of inherited descriptors; and cgroup v2 (`memory.max`, `pids.max`, `cpu.max`) or `rlimit` resource bounds. Bypasses of this boundary — including any write reaching the host source tree — are security vulnerabilities.

Network-enabled runs stay in their own network namespace. Egress is possible only through robigus's allowlisting forward proxy, whose listener is created inside the namespace and handed to robigus. The proxy enforces the host allowlist, allowed ports, `Host`/`CONNECT`/TLS SNI agreement, and refuses names that resolve to non-public addresses; TLS is relayed without interception. Reaching a host the policy forbids, or anything on the host or its network, is a security vulnerability.

Known limitations that are **not** yet in scope:

- When unprivileged cgroup v2 subtree delegation is available (for example under `systemd-run --user --scope -p Delegate=yes`), robigus migrates itself into a sibling supervisor leaf to satisfy cgroup v2's no-internal-processes rule and pre-enrolls each sandboxed invocation into a transient leaf cgroup enforcing `memory.max`, `pids.max`, and `cpu.max`. When cgroup delegation is unavailable on the host, robigus degrades to wall-clock timeouts, per-user-namespace `RLIMIT_NPROC` (`pids_max` on Linux ≥ 5.14), per-process `rlimit` bounds (`RLIMIT_CORE = 0`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, 1:1 `RLIMIT_AS`), and `size=`-bounded tmpfs mounts on both backends, recording `cgroup_degraded = true` under `metadata.options["resource_limits"]`; in that fallback mode, `RLIMIT_AS` and `RLIMIT_CPU` bound individual processes' virtual address space and CPU time rather than an aggregate anonymous-memory or CPU quota across a multi-process subtree.
- Opt-in build observation (`--observe-build` or `[observation] enabled = true` in `--config`) executes untrusted project build scripts (`./configure`, `CMakeLists.txt`, `meson.build`, `Makefile`, `build.rs`) inside the sandbox. When run without `--offline`, the sandbox's allowlisted proxy egress is active during the build, so untrusted build code could transmit project contents to a host on the allowlist (and `tsp-analyzer` prints a stderr notice when online build observation is selected); prefer `--offline --observe-build` or a narrowed `[network] allowlist` for untrusted sources. Combining `--offline` with `--observe-build` intentionally establishes the sandbox (with `NetworkAccess::Offline`) so build steps never execute unsandboxed on the host.
- Build-observation findings are claims made by the analyzed project, not independent evidence. The `pkg-config` shim frames its records on the host pipe with a per-run random nonce, but build code can read that nonce and inherits the pipe, so it can report arbitrary `pkg-config` calls (as it already could by invoking the shim directly) and choose its build's exit status. A hostile project can therefore add L3 (`70`) requirements or raise its own statically declared requirements to L4 (`85`). Toolchain versions are taken only from records the harness writes before project code starts. Forging observation records is not considered a sandbox bypass.
- Opt-in LLM sub-agent analysis (`[subagent] enabled = true` in `--config`, WP-3.6) sends bounded, secret-scrubbed project file inventories and documentation/build files through the sandbox proxy to an operator-configured `https://` LLM endpoint whose host must be added explicitly under `[network]`. Each sub-agent invocation runs inside the sandbox (`SourceMount::ReadOnly`, Python `-I` isolated mode) with proxy egress narrowed exclusively to that single endpoint; any configured `credential-provider` API key stays on the host (after disabling core dumps), is cached per run, is attached without redirect following, and is redacted from upstream responses before entering the sandbox. The scoped proxy validates the target `(host, port, path)`, `Content-Type: application/json`, and a 256 KiB request cap (recording host-computed SHA-256 request/response digests on `tool_invocation`), but does not inspect prompt semantics inside the JSON payload — so repository content reaches the configured LLM endpoint and incurs API usage up to `max_calls`. LLM outputs are treated as untrusted: responses reproducing verbatim code are rejected, claims must pass construct/AST and exact word-boundary verification against the source tree, AST-anchored `LlmSubAgent` confidence is capped at tier L3 (`79`) while prose `DocSectionItem` claims are capped at tier L1 (`39`), corroboration never raises a deterministic edge's confidence, uncorroborated `crate` claims are rejected where deterministic Cargo analysis is authoritative, and edges relying solely on `LlmSubAgent` evidence are flagged `[llm-only]` in reports. Because enabled sub-agent runs transmit repository documentation and build files to the configured LLM service, enable `[subagent]` only with an approved endpoint for the target source's sensitivity.
- Opt-in cross-method validation (`--validate` or `[validation] enabled = true` in `--config`, WP-3.7) re-runs `cargo metadata --filter-platform <triple>` (for up to `max_platforms <= 8` representative Ubuntu target triples) and `pkg-config --modversion` inside the same mandatory sandbox under the run's configured network policy (`--offline` skips platform `cargo metadata` re-runs rather than contacting the network). Disagreements are recorded as informational findings (`metadata.options["validation_findings"]` and `IntegrityReport::validation_disagreements`) and never elevate edge confidence or alter the primary dependency graph.
- Domain fronting: inside a TLS tunnel the encrypted HTTP `Host` header cannot be checked, so a client can address another site served by the same allowlisted endpoint.
- Exfiltration *to* allowlisted hosts (for example a public repository on an allowlisted forge) is not prevented; narrow the allowlist for untrusted analyses.
- Host-side HTTP dependency, registry, and tarball fetches executed under a network policy validate URLs lexically (including registry `config.json` download endpoints and HTTP redirect targets) and enforce public-unicast DNS at connection time via a custom `reqwest::dns::Resolve` resolver, closing HTTP DNS rebinding and dynamic redirect/`dl` DNS gaps (with same-origin exemption only for an operator-configured registry; registry-provided download endpoints may receive that registry's token by Cargo's design). For host-side git (`gix`) clones and `.gitmodules` submodule fetches, URLs are checked lexically against the network policy, `gix` HTTP redirects are disabled, and DNS is validated for public-unicast addresses *before* `gix` connects; because `gix` resolves names again when connecting, a git host whose DNS answer changes between validation and connection (DNS rebinding) is not prevented on the host side. In-sandbox traffic does not share this limitation — the proxy resolves, validates, and connects itself.
- Network-enabled runs need `/usr/bin/python3` on the host to bind the proxy listener inside the sandbox; without it they fail closed.
- The tool refuses to run as root; running it under other privileged configurations is unsupported.
- The `--sandbox bwrap` backend requires bubblewrap 0.11 or newer (Ubuntu 26.04 or later) for read-only overlays; when bubblewrap is absent or older (such as Ubuntu 24.04's 0.9.0), `--sandbox bwrap` fails closed while `--sandbox auto` falls back to the `--sandbox native` backend (which requires Linux unprivileged user/mount/PID/net namespaces, userns OverlayFS, Landlock LSM, and seccomp).

Exported JSON includes recorded tool arguments and environments. Treat exports as potentially sensitive.

## Registry Credentials

robigus can fetch crates from authenticated private registries (spec §7.2.2). Any of the following is a security vulnerability:

- a registry token sent to a host other than its registry's index or download host, sent over `http`, or forwarded on a cross-host redirect;
- a token appearing in the database, exports, `tool_invocation` records, proxy logs, `tracing` output, error messages, the process list, a core dump, or the sandbox;
- a token being sent over plain `http`, including through the library API (a registry with a credential source is refused over `http`);
- a pinned `--sha256` checksum returning a cached crate other than the one requested;
- robigus writing a token to disk, or reading tokens from Cargo's credentials file, Cargo configuration, or `CARGO_REGISTRIES_*` variables.

robigus does not store tokens. Each registry's token comes from one source configured in robigus's own configuration: an environment variable (for CI secret stores), a credential process using Cargo's credential provider protocol, or a token file that must be owned by you and have mode `0600`. Prefer a credential process or a CI secret store over a token file, use read-only tokens with the least privilege your registry offers, and rotate or revoke them at the registry; robigus has no `login` or `logout` commands. Public registries, including crates.io, never receive a token.

Known limitation: zeroing token memory is best effort. robigus zeroes every buffer it owns that holds token bytes, but the HTTP stack may copy the `Authorization` header into its own buffers. Core dumps are disabled before any token is read and robigus refuses to read a token if they cannot be disabled, so such copies cannot reach a core dump; a process able to read robigus's memory directly is out of scope.
