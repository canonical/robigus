//! robigus: dependency graph analysis for planning Ubuntu packaging of
//! upstream software (spec §1).
//!
//! Phase 1 discovers and persists the complete transitive dependency graph of
//! a target software project. Ubuntu archive mapping and packaging plans are
//! Phase 2/3.

// Spec §18: `unsafe_code` is denied crate-wide, with a narrowly scoped
// `#[allow(unsafe_code)]` only inside `sandbox/native.rs` where namespace,
// mount, Landlock, capability, rlimit, and seccomp syscalls after `fork()`
// require it.
#![deny(unsafe_code)]
// Spec §18: every public API is documented; CI denies warnings, so a new
// undocumented public item fails the build.
#![warn(missing_docs)]

pub mod analyzers;
mod clock;
pub mod credentials;
pub mod detect;
pub mod dpkg;
pub mod error;
pub mod expand;
pub mod export;
pub mod feature;
pub mod fetch;
pub mod model;
pub mod predicate;
pub mod registry;
pub mod sandbox;
#[cfg(target_os = "linux")]
mod sandbox_seccomp;
pub mod solver;
pub mod store;

pub use analyzers::{
    AnalysisContext, AnalyzerDiagnostic, AnalyzerLimits, AnalyzerOutput, AnchorConstruct,
    AnchorVerificationError, BuildObservationReport, BuildScriptFinding, CppFinding,
    DependencyFetchPolicy, ExpansionTask, MAX_DOC_SUBAGENT_CONFIDENCE, MAX_SUBAGENT_CONFIDENCE,
    MAX_VALIDATION_PLATFORMS, NetworkMode, NoCodeReproductionError, ObservedElf,
    ObservedPkgConfigCall, ResolvedDependencySource, SubagentClaim, SubagentEndpointPolicy,
    SubagentResponse, SubagentSpec, ValidationCheckKind, ValidationDisagreementKind,
    ValidationFinding, ValidationReport, acquire_dependency, acquire_dependency_with_policy,
    check_no_code_reproduction, diff_node_edge_sets, parse_elf_artifact,
    parse_llm_response_payload, parse_pkg_config_invocation, scan_build_script, scan_headers,
    scrub_prompt_text, soname_link_stem, verify_claim_anchor,
};
pub use credentials::{CredentialSource, SUBAGENT_API_KEY_ENV, SubagentCredentialSource};
pub use detect::{
    CargoAnalyzer, Confidence, CppAnalyzer, DetectionDiagnostic, DetectionLimits, DetectionReport,
    DetectionSignal, Language, ProjectAnalyzer, ProjectCharacteristics, ProjectRoot, ProjectTree,
    TestSystem, analyzers, detect,
};
pub use error::{
    AnalyzerError, ClockError, DetectError, DpkgError, FetchError, IncompleteError,
    IncompleteReason, InvalidHost, InvalidProxyPolicy, PredicateError, RobigusError,
    SandboxAttempt, SandboxUnavailable, StoreError,
};
pub use expand::{
    AnalysisOptions, ExpandConfig, ExpansionLimits, ExpansionReport, NetworkPolicy, analyze,
    analyze_with_report, expand,
};
/// Alias for [`ExpansionLimits`] matching the spec §15 summary name.
pub type Limits = ExpansionLimits;
/// Crate-wide result alias defaulting to [`RobigusError`] (spec §15).
pub type Result<T, E = RobigusError> = std::result::Result<T, E>;
pub use feature::{FeatureExpr, FeatureExprError};
pub use fetch::{
    Cache, DnsPolicy, DownloadLimits, ExtractionLimits, FetchOptions, FetchedSource, GitOptions,
    Provenance, RegistryCrate, RegistrySource, SourceInput, UrlCheck, fetch_offline,
};
pub use model::{
    AnalysisStatus, AnalysisStrategy, AnalyzerId, BuildSystem, ConfidenceTier, Conflict,
    Dependency, DependencyGraph, DependencyKind, Edge, Evidence, EvidenceMethod, MachineArch, Node,
    PackageId, PlanRow, PlanStatus, PlanSubject, Provide, Requirement, RequirementKind, SourceId,
    SourceKind, Target, TargetKind, VersionConstraint, path_tree_digest,
    path_tree_digest_with_limits,
};
pub use predicate::{Atom, Configuration, DEFAULT_DNF_TERM_CAP, DnfError, Evaluator, Predicate};
pub use registry::{CRATES_IO_INDEX, IndexRecord, RegistryClient, RegistrySpec};
pub use sandbox::proxy::{Allowlist, DEFAULT_ALLOWLIST, HostName, ProxyPolicy};
pub use sandbox::{
    CommandSpec, NetworkAccess, ObservationMount, ObservedProcessOutput, ProcessOutput,
    ProcessStatus, ResourceLimits, ResourceLimitsMode, ResourceLimitsStatus, Sandbox, SandboxError,
    SandboxMode, SandboxPreference, SourceMount, establish_sandbox, establish_sandbox_with_limits,
};
pub use solver::DependencyProvider;
pub use store::{
    Analysis, AnalysisMetadata, AnalysisSnapshot, IntegrityReport, SnapshotEdge,
    SnapshotInvocation, SnapshotNode, SnapshotPlan, Store, ToolInvocation,
};
