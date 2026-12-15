//! Local cache management for rapt.
//!
//! Stores series-specific cache files timestamped with last update date/time.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::error::{RaptError, Result};
use crate::models::SeriesCache;
use crate::types::is_valid_codename;

/// Cache directory manager.
#[derive(Debug, Clone)]
pub struct CacheManager {
    cache_dir: PathBuf,
}

impl Default for CacheManager {
    /// Uses [`default_cache_dir`].
    ///
    /// When no cache directory can be determined, this falls back to a
    /// relative `.rapt-cache` directory in the current working directory
    /// rather than a shared, world-writable location such as `/tmp`. Prefer
    /// [`CacheManager::try_default`], which reports that case as an error.
    fn default() -> Self {
        Self::new(default_cache_dir().unwrap_or_else(|_| PathBuf::from(".rapt-cache")))
    }
}

impl CacheManager {
    /// Creates a new `CacheManager` with a custom directory.
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
        }
    }

    /// Creates a `CacheManager` for [`default_cache_dir`].
    ///
    /// # Errors
    ///
    /// Returns [`RaptError::CacheDirUnavailable`] when no cache directory can
    /// be determined.
    pub fn try_default() -> Result<Self> {
        default_cache_dir().map(Self::new)
    }

    /// Returns the cache directory path.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Cache file path for a specific series.
    ///
    /// # Errors
    ///
    /// Returns [`RaptError::InvalidSeries`] unless `series` is a valid code
    /// name ([`is_valid_codename`]), so the path can never escape the cache
    /// directory.
    pub fn cache_file_path(&self, series: &str) -> Result<PathBuf> {
        if !is_valid_codename(series) {
            return Err(RaptError::InvalidSeries(series.to_string()));
        }
        Ok(self.cache_dir.join(format!("{series}.json")))
    }

    /// Loads the cache file for the given series if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid series name, an unreadable file, or a
    /// cache file that does not parse.
    pub fn load_cache(&self, series: &str) -> Result<Option<SeriesCache>> {
        let path = self.cache_file_path(series)?;
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(RaptError::Io { path, source }),
        };
        let reader = BufReader::new(file);
        let cache: SeriesCache = serde_json::from_reader(reader)?;
        if cache.series != series {
            return Err(RaptError::Other(format!(
                "cache file '{}' is for series '{}', not '{series}'",
                path.display(),
                cache.series
            )));
        }
        Ok(Some(cache))
    }

    /// Saves the cache for the given series to disk.
    ///
    /// The cache directory is created with mode `0700` when it does not exist.
    /// The file is written to a unique temporary file in the same directory
    /// and renamed into place, so readers never see a partial file and a
    /// pre-existing symlink at the destination is replaced, not followed.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid series name or any I/O failure.
    pub fn save_cache(&self, cache: &SeriesCache) -> Result<()> {
        let path = self.cache_file_path(&cache.series)?;
        create_private_dir_all(&self.cache_dir)?;

        let io_error = |path: &Path| {
            let path = path.to_path_buf();
            move |source| RaptError::Io { path, source }
        };
        let mut temp = tempfile::Builder::new()
            .prefix(&format!(".{}.", cache.series))
            .suffix(".tmp")
            .tempfile_in(&self.cache_dir)
            .map_err(io_error(&self.cache_dir))?;
        let temp_path = temp.path().to_path_buf();
        {
            let mut writer = BufWriter::new(temp.as_file_mut());
            serde_json::to_writer(&mut writer, cache)?;
            writer.flush().map_err(io_error(&temp_path))?;
        }
        temp.persist(&path).map_err(|error| RaptError::Io {
            path: path.clone(),
            source: error.error,
        })?;
        Ok(())
    }
}

/// Resolves the default rapt cache directory.
///
/// In order: `$RAPT_CACHE_DIR`; `$XDG_CACHE_HOME/rapt`; `$HOME/.cache/rapt`.
/// Empty values are ignored, as are relative `XDG_CACHE_HOME` and `HOME`
/// values (the XDG Base Directory specification requires absolute paths).
/// There is deliberately no fallback to a shared directory such as `/tmp`,
/// where another local user could pre-create or replace the cache.
///
/// # Errors
///
/// Returns [`RaptError::CacheDirUnavailable`] when none of the variables
/// gives a usable directory.
pub fn default_cache_dir() -> Result<PathBuf> {
    resolve_cache_dir(|name| std::env::var_os(name))
}

/// [`default_cache_dir`] with an injectable environment, for tests.
fn resolve_cache_dir(var: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf> {
    let non_empty = |name: &str| {
        var(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if let Some(dir) = non_empty("RAPT_CACHE_DIR") {
        return Ok(dir);
    }
    if let Some(xdg) = non_empty("XDG_CACHE_HOME").filter(|path| path.is_absolute()) {
        return Ok(xdg.join("rapt"));
    }
    if let Some(home) = non_empty("HOME").filter(|path| path.is_absolute()) {
        return Ok(home.join(".cache").join("rapt"));
    }
    Err(RaptError::CacheDirUnavailable)
}

/// Creates `dir` and any missing parents; directories created here get mode
/// `0700` on Unix. Existing directories are left unchanged.
fn create_private_dir_all(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| RaptError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: BTreeMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn test_cache_save_and_load() {
        let dir = tempdir().unwrap();
        let manager = CacheManager::new(dir.path());

        assert!(manager.load_cache("resolute").unwrap().is_none());

        let cache = SeriesCache::new("resolute");
        manager.save_cache(&cache).unwrap();

        let loaded = manager.load_cache("resolute").unwrap();
        assert!(loaded.is_some());
        let loaded = loaded.unwrap();
        assert_eq!(loaded.series, "resolute");
        assert!(loaded.is_fresh());
        assert_eq!(loaded.updated_at, cache.updated_at);
    }

    #[test]
    fn test_cache_dir_resolution_order() {
        let resolve = |pairs: &[(&str, &str)]| resolve_cache_dir(env(pairs)).ok();
        let all = [
            ("RAPT_CACHE_DIR", "/r"),
            ("XDG_CACHE_HOME", "/x"),
            ("HOME", "/h"),
        ];
        assert_eq!(resolve(&all), Some(PathBuf::from("/r")));
        assert_eq!(resolve(&all[1..]), Some(PathBuf::from("/x/rapt")));
        assert_eq!(resolve(&all[2..]), Some(PathBuf::from("/h/.cache/rapt")));
    }

    /// Regression: empty variables used to resolve to the current directory,
    /// and an empty environment fell back to world-writable `/tmp/rapt-cache`.
    #[test]
    fn test_cache_dir_ignores_empty_and_relative_values_and_never_uses_tmp() {
        let resolve = |pairs: &[(&str, &str)]| resolve_cache_dir(env(pairs));
        assert_eq!(
            resolve(&[
                ("RAPT_CACHE_DIR", ""),
                ("XDG_CACHE_HOME", ""),
                ("HOME", "/h")
            ])
            .unwrap(),
            PathBuf::from("/h/.cache/rapt")
        );
        assert_eq!(
            resolve(&[("XDG_CACHE_HOME", "relative/cache"), ("HOME", "/h")]).unwrap(),
            PathBuf::from("/h/.cache/rapt")
        );
        for pairs in [
            &[][..],
            &[("RAPT_CACHE_DIR", ""), ("XDG_CACHE_HOME", ""), ("HOME", "")][..],
            &[("XDG_CACHE_HOME", "rel"), ("HOME", "also-rel")][..],
        ] {
            assert!(matches!(
                resolve(pairs),
                Err(RaptError::CacheDirUnavailable)
            ));
        }
    }

    #[test]
    fn test_cache_file_path_rejects_traversal() {
        let dir = tempdir().unwrap();
        let manager = CacheManager::new(dir.path());
        for series in [
            "../evil",
            "a/b",
            "",
            "..",
            "/etc/passwd",
            "Noble",
            "noble.json",
        ] {
            assert!(
                matches!(
                    manager.cache_file_path(series),
                    Err(RaptError::InvalidSeries(_))
                ),
                "{series:?}"
            );
            assert!(manager.load_cache(series).is_err(), "{series:?}");
            assert!(
                manager.save_cache(&SeriesCache::new(series)).is_err(),
                "{series:?}"
            );
        }
        // Nothing was written anywhere, including outside the cache dir.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(!dir.path().parent().unwrap().join("evil.json").exists());
    }

    #[test]
    fn test_load_rejects_a_cache_for_another_series() {
        let dir = tempdir().unwrap();
        let manager = CacheManager::new(dir.path());
        manager.save_cache(&SeriesCache::new("noble")).unwrap();
        fs::rename(dir.path().join("noble.json"), dir.path().join("jammy.json")).unwrap();
        assert!(manager.load_cache("jammy").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_save_creates_a_private_dir_and_replaces_symlinks_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempdir().unwrap();
        let cache_dir = root.path().join("new").join("rapt");
        let manager = CacheManager::new(&cache_dir);
        let victim = root.path().join("victim");
        fs::write(&victim, "keep").unwrap();

        manager.save_cache(&SeriesCache::new("noble")).unwrap();
        let mode = fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{mode:o}");

        // A planted symlink at the destination is replaced, not followed.
        let dest = cache_dir.join("noble.json");
        fs::remove_file(&dest).unwrap();
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        manager.save_cache(&SeriesCache::new("noble")).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert!(
            !fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(manager.load_cache("noble").unwrap().is_some());

        // No temporary files are left behind.
        let names: Vec<_> = fs::read_dir(&cache_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("noble.json")]);
    }

    #[test]
    fn test_caches_written_by_chrono_still_load() {
        // Timestamps as chrono's serde wrote them (RFC 3339, `Z` or `+00:00`,
        // up to nanosecond precision), plus a non-UTC offset.
        for (stamp, expected) in [
            (
                "2026-11-17T14:00:00.123456789Z",
                "2026-11-17T14:00:00.123456789Z",
            ),
            ("2026-11-17T14:00:00+00:00", "2026-11-17T14:00:00Z"),
            ("2026-11-17T16:00:00+02:00", "2026-11-17T14:00:00Z"),
        ] {
            let json = format!(
                r#"{{"series":"resolute","updated_at":"{stamp}","packages":{{}},"source_packages":{{}},"provides":{{}}}}"#
            );
            let cache: SeriesCache = serde_json::from_str(&json).unwrap();
            assert_eq!(cache.updated_at.to_string(), expected, "{stamp}");
            // Re-saving writes the normalized UTC form, which loads back
            // to the same instant.
            let saved = serde_json::to_string(&cache).unwrap();
            assert!(
                saved.contains(&format!("\"updated_at\":\"{expected}\"")),
                "{saved}"
            );
            let reloaded: SeriesCache = serde_json::from_str(&saved).unwrap();
            assert_eq!(reloaded.updated_at, cache.updated_at, "{stamp}");
        }
        let invalid = r#"{"series":"resolute","updated_at":"yesterday","packages":{},"source_packages":{},"provides":{}}"#;
        assert!(serde_json::from_str::<SeriesCache>(invalid).is_err());
    }
}
