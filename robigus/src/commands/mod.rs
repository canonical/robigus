//! Dispatch for the independently implemented acquisition and graph renderers.

pub mod analyze;
pub mod check;
pub mod fetch;
pub mod print;

use crate::cli::{Cli, CliError, Command, Config, OutputFormat};
use robigus::fetch::{Cache, FetchedSource};
use robigus::{Store, StoreError};
use std::path::Path;

#[derive(Debug)]
pub struct CommandOutput {
    pub text: String,
    pub exit_code: u8,
}

impl CommandOutput {
    fn success(text: String) -> Self {
        Self { text, exit_code: 0 }
    }
}

pub async fn run(cli: &Cli, config: &Config) -> Result<CommandOutput, CliError> {
    cli.validate()?;
    let json = cli.format == OutputFormat::Json;
    match &cli.command {
        Command::Fetch(args) => {
            let cache = Cache::new(cli.cache.clone().unwrap_or_else(Cache::default_dir));
            let options = config.fetch_options();
            let source = fetch::run(args, cli.offline, &cache, config, &options).await?;
            Ok(CommandOutput::success(render_fetch(&source, json)?))
        }
        Command::Check => {
            let store = open_reader(database_path(cli)?).await?;
            let report = store.check().await?;
            let text = check::render(&report, json).map_err(output_error)?;
            Ok(CommandOutput {
                text,
                exit_code: if report.is_ok() { 0 } else { 3 },
            })
        }
        Command::Print(args) => {
            let store = open_reader(database_path(cli)?).await?;
            let analysis = store.load().await?;
            let cfg_override =
                config.print_configuration_override(&analysis.metadata.configuration)?;
            let text = print::render_analysis(&analysis, cfg_override.as_ref(), args, json)
                .map_err(output_error)?;
            Ok(CommandOutput::success(text))
        }
        Command::Analyze(args) => {
            let db = database_path(cli)?;
            let text = analyze::run(args, db, cli, config, json).await?;
            Ok(CommandOutput::success(text))
        }
        Command::Export => {
            let store = open_reader(database_path(cli)?).await?;
            let snapshot = store.export_snapshot().await?;
            let text = match cli.format {
                OutputFormat::Json => robigus::export::json(&snapshot).map_err(output_error)?,
                OutputFormat::Dot => robigus::export::dot(&snapshot)?,
                OutputFormat::Text => {
                    return Err(CliError::Usage(
                        "export requires --format json or --format dot".into(),
                    ));
                }
            };
            Ok(CommandOutput::success(text))
        }
        Command::Version => {
            let text = if json {
                format!(
                    "{}\n",
                    serde_json::to_string(&serde_json::json!({
                        "name": "tsp-analyzer",
                        "version": env!("CARGO_PKG_VERSION"),
                    }))
                    .map_err(output_error)?
                )
            } else {
                format!("tsp-analyzer {}\n", env!("CARGO_PKG_VERSION"))
            };
            Ok(CommandOutput::success(text))
        }
    }
}

fn database_path(cli: &Cli) -> Result<&Path, CliError> {
    cli.db
        .as_deref()
        .ok_or_else(|| CliError::Usage("--db <PATH> is required for this command".into()))
}

async fn open_reader(path: &Path) -> Result<Store, CliError> {
    // Store::open creates/migrates databases. Readers must reject a missing
    // path before calling it, rather than create an empty database by accident.
    let metadata = tokio::fs::metadata(path).await.map_err(|error| {
        StoreError::Sqlite(format!(
            "cannot read database '{}': {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(StoreError::Sqlite(format!(
            "database '{}' is not a regular file",
            path.display()
        ))
        .into());
    }
    Ok(Store::open(path).await?)
}

fn output_error(error: serde_json::Error) -> CliError {
    CliError::Analysis(format!("cannot serialize command output: {error}"))
}

#[derive(serde::Serialize)]
struct FetchOutput<'a> {
    path: &'a Path,
    digest: &'a str,
    provenance: robigus::fetch::Provenance,
    /// Registry sources only: name, version and yanked state.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    registry_crate: Option<&'a robigus::fetch::RegistryCrate>,
}

fn render_fetch(source: &FetchedSource, json: bool) -> Result<String, CliError> {
    if json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string(&FetchOutput {
                path: &source.tree,
                digest: &source.digest,
                provenance: source.provenance,
                registry_crate: source.registry_crate.as_ref(),
            })
            .map_err(output_error)?
        ));
    }
    let mut text = format!(
        "path: {}\ndigest: {}\n",
        source.tree.display(),
        source.digest
    );
    if let Some(registry) = &source.registry_crate {
        let yanked = match registry.yanked {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown (served from the cache)",
        };
        text.push_str(&format!(
            "crate: {} {}\nyanked: {yanked}\n",
            registry.name, registry.version
        ));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use robigus::fetch::Provenance;
    use robigus::model::SourceKind;

    #[test]
    fn fetch_output_contract() {
        let source = FetchedSource {
            tree: "source-tree".into(),
            digest: "abc123".into(),
            provenance: Provenance::Verified,
            kind: SourceKind::Path {
                path: "source-tree".into(),
            },
            registry_crate: None,
        };
        assert_eq!(
            render_fetch(&source, false).unwrap(),
            "path: source-tree\ndigest: abc123\n"
        );
        let value: serde_json::Value =
            serde_json::from_str(&render_fetch(&source, true).unwrap()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "path": "source-tree", "digest": "abc123", "provenance": "Verified",
            })
        );

        let mut registry = source.clone();
        registry.registry_crate = Some(robigus::fetch::RegistryCrate {
            name: "itoa".into(),
            version: "1.0.11".into(),
            yanked: None,
        });
        assert!(
            render_fetch(&registry, false)
                .unwrap()
                .ends_with("crate: itoa 1.0.11\nyanked: unknown (served from the cache)\n")
        );
        let value: serde_json::Value =
            serde_json::from_str(&render_fetch(&registry, true).unwrap()).unwrap();
        assert_eq!(value["name"], "itoa");
        assert_eq!(value["version"], "1.0.11");
        assert_eq!(value["yanked"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn readers_do_not_create_missing_databases() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.db");
        for command in ["check", "print"] {
            let cli =
                Cli::try_parse_from(["tsp-analyzer", "--db", path.to_str().unwrap(), command])
                    .unwrap();
            let error = run(&cli, &Config::default()).await.unwrap_err();
            assert_eq!(error.exit_code(), 3);
            assert!(!path.exists());
        }
    }

    #[tokio::test]
    async fn analyze_fails_closed_before_opening_database_when_sandbox_unavailable() {
        let bwrap_unavailable = robigus::establish_sandbox(robigus::SandboxPreference::Bwrap)
            .await
            .is_err();
        let native_unavailable = robigus::establish_sandbox(robigus::SandboxPreference::Native)
            .await
            .is_err();

        let sandbox_flag = if bwrap_unavailable && native_unavailable {
            "auto"
        } else if bwrap_unavailable {
            "bwrap"
        } else if native_unavailable {
            "native"
        } else {
            // Both `bwrap` and `native` are available on this host: re-invoke
            // this test inside a user namespace with nested user namespaces
            // disabled (`user.max_user_namespaces = 0`) so both mechanisms
            // genuinely fail closed.
            assert!(
                std::env::var_os("ROB_TEST_FORCE_NO_USERNS").is_none(),
                "nested user namespaces unexpectedly succeeded inside disabled-userns scope"
            );
            let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
            let exe_dir = exe.parent().unwrap();
            let mut cmd = std::process::Command::new("/usr/bin/bwrap");
            cmd.args([
                "--unshare-user",
                "--disable-userns",
                "--assert-userns-disabled",
                "--unshare-pid",
                "--ro-bind",
                "/usr",
                "/usr",
            ]);
            for rt_path in ["/bin", "/lib", "/lib64"] {
                let p = Path::new(rt_path);
                if let Ok(meta) = std::fs::symlink_metadata(p) {
                    if meta.file_type().is_symlink() {
                        let target = std::fs::read_link(p).unwrap();
                        cmd.arg("--symlink").arg(target).arg(rt_path);
                    } else if meta.is_dir() {
                        cmd.args(["--ro-bind", rt_path, rt_path]);
                    }
                }
            }
            cmd.args([
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--ro-bind",
            ])
            .arg(exe_dir)
            .arg(exe_dir)
            .arg("--")
            .arg(&exe)
            .args([
                "--exact",
                "commands::tests::analyze_fails_closed_before_opening_database_when_sandbox_unavailable",
            ])
            .env("TMPDIR", "/tmp")
            .env("ROB_TEST_FORCE_NO_USERNS", "1");
            let output = cmd.output().unwrap();
            assert!(
                output.status.success(),
                "nested fail-closed check failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.db");
        let cli = Cli::try_parse_from([
            "tsp-analyzer",
            "--db",
            path.to_str().unwrap(),
            "--sandbox",
            sandbox_flag,
            "analyze",
            "https://example.invalid/source.tar.gz",
        ])
        .unwrap();
        let error = run(&cli, &Config::default()).await.unwrap_err();
        assert!(
            matches!(error, CliError::Sandbox(_)),
            "expected CliError::Sandbox, got {error:?}"
        );
        assert_eq!(error.exit_code(), 4);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn check_exit_status_comes_from_integrity_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.db");
        Store::open(&path).await.unwrap();
        let cli = Cli::try_parse_from([
            "tsp-analyzer",
            "check",
            "--db",
            path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .unwrap();
        let report = Store::open(&path).await.unwrap().check().await.unwrap();
        let output = run(&cli, &Config::default()).await.unwrap();
        assert_eq!(output.exit_code, if report.is_ok() { 0 } else { 3 });
        serde_json::from_str::<serde_json::Value>(&output.text).unwrap();
    }

    #[tokio::test]
    async fn version_succeeds_without_a_database() {
        let cli = Cli::try_parse_from(["tsp-analyzer", "version"]).unwrap();
        let output = run(&cli, &Config::default()).await.unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(
            output.text,
            format!("tsp-analyzer {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}
