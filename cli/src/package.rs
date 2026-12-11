//! Verifiable rule packages.
//!
//! A rule package is a single file that bundles compiled rules with a
//! manifest that allows verifying both the integrity of the compiled rules
//! and the freshness of the source files (including `include` dependencies)
//! that produced them. This closes the gap between rule compilation and
//! sample scanning: instead of each side rebuilding its own view of the
//! dependencies, the scanner consumes exactly the artifact that the compiler
//! produced, and can prove that the artifact is complete and matches the
//! sources it was built from.
//!
//! # File layout
//!
//! ```text
//! offset  size  content
//! 0       8     magic: b"YRXPKG\x00\x01"
//! 8       4     manifest length in bytes (little-endian u32)
//! 12      N     manifest (UTF-8 JSON, see [`PackageManifest`])
//! 12+N    ...   compiled rules, as produced by [`Rules::serialize`]
//! ```
//!
//! # Lifecycle guarantees
//!
//! * Atomic swap: packages are written to a temporary file in the same
//!   directory and atomically renamed over the destination, so concurrent
//!   readers always see either the complete old package or the complete new
//!   one, never a mixture. A cancelled or failed build leaves the previous
//!   package untouched.
//! * Integrity: the manifest contains the SHA-256 of the compiled rules
//!   blob. [`read_package`] refuses to load a package whose blob doesn't
//!   match the manifest (bad cache, truncation, corruption).
//! * Freshness: the manifest contains the SHA-256 of every source file that
//!   contributed to the package. [`verify_sources`] detects dependency
//!   changes after the package was built.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use yara_x::Rules;

/// Magic bytes at the start of every rule package. The last byte is a
/// structural version that changes if the layout itself ever changes.
pub const PACKAGE_MAGIC: &[u8; 8] = b"YRXPKG\x00\x01";

/// Version of the manifest schema stored inside the package.
pub const MANIFEST_FORMAT: u32 = 1;

/// A source file (or included file) that contributed to a rule package,
/// together with the hash of its content at build time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceDigest {
    /// Path of the file, as seen by the compiler at build time. Relative
    /// paths are resolved against the current directory at verification
    /// time.
    pub path: String,
    /// Hex-encoded SHA-256 of the file content.
    pub sha256: String,
    /// Size of the file in bytes.
    pub size: u64,
}

/// Metadata stored at the head of a rule package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageManifest {
    /// Manifest schema version, currently [`MANIFEST_FORMAT`].
    pub format: u32,
    /// Version of YARA-X that produced the package.
    pub yara_x_version: String,
    /// Creation time, as seconds since the Unix epoch.
    pub created_at: u64,
    /// Hex-encoded SHA-256 of the compiled rules blob that follows the
    /// manifest.
    pub rules_sha256: String,
    /// Number of compiled rules in the package.
    pub num_rules: usize,
    /// Digests of every source file that contributed to the package,
    /// including files pulled in via `include` statements.
    pub sources: Vec<SourceDigest>,
}

/// Returns `true` if `bytes` starts with the rule package magic.
pub fn is_package(bytes: &[u8]) -> bool {
    bytes.starts_with(PACKAGE_MAGIC)
}

/// Computes the hex-encoded SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Hashes a source file for inclusion in a manifest.
pub fn digest_source(path: &Path) -> anyhow::Result<SourceDigest> {
    let content = fs::read(path)
        .with_context(|| format!("can not read `{}`", path.display()))?;
    Ok(SourceDigest {
        path: path.to_string_lossy().into_owned(),
        sha256: sha256_hex(&content),
        size: content.len() as u64,
    })
}

/// Serializes `rules` together with a manifest covering `sources` and writes
/// the result to `output_path` atomically.
///
/// The package is first written to a temporary file in the same directory
/// and then renamed over `output_path`, so a process that is cancelled or
/// fails midway never leaves a partially written package behind: readers
/// keep seeing the previous complete package (or no package at all).
pub fn write_package(
    output_path: &Path,
    rules: &Rules,
    sources: Vec<SourceDigest>,
) -> anyhow::Result<PackageManifest> {
    let rules_blob = rules.serialize().map_err(|err| anyhow!(err))?;

    let manifest = PackageManifest {
        format: MANIFEST_FORMAT,
        yara_x_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        rules_sha256: sha256_hex(&rules_blob),
        num_rules: rules.iter().count(),
        sources,
    };

    let manifest_json = serde_json::to_vec(&manifest)?;

    let mut package = Vec::with_capacity(
        PACKAGE_MAGIC.len() + 4 + manifest_json.len() + rules_blob.len(),
    );
    package.extend_from_slice(PACKAGE_MAGIC);
    package.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    package.extend_from_slice(&manifest_json);
    package.extend_from_slice(&rules_blob);

    // Write to a temporary file in the same directory as the destination,
    // so that the rename below stays within the same filesystem and is
    // atomic.
    let file_name = output_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rules.yarx".to_string());
    let tmp_path = output_path
        .with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));

    let write_result = (|| -> anyhow::Result<()> {
        let mut file = fs::File::create(&tmp_path).with_context(|| {
            format!("can not write `{}`", tmp_path.display())
        })?;
        file.write_all(&package)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        // A failed or cancelled build must not leave a partial package
        // behind; the destination (if any) keeps its previous content.
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    rename_replace(&tmp_path, output_path).with_context(|| {
        format!("can not write `{}`", output_path.display())
    })?;

    Ok(manifest)
}

/// Atomically replaces `dest` with `src`.
///
/// On Unix `rename` atomically replaces an existing destination. On Windows
/// the destination must be removed first, which opens a small non-atomic
/// window, but keeps the same overall contract.
fn rename_replace(src: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    if dest.exists() {
        fs::remove_file(dest)?;
    }
    fs::rename(src, dest)
}

/// Reads and verifies a rule package.
///
/// Returns the manifest and the compiled rules. The SHA-256 of the compiled
/// rules blob is checked against the manifest before deserializing, so a
/// corrupt or truncated package (bad cache) is rejected instead of producing
/// matches from a partially valid artifact.
pub fn read_package(bytes: &[u8]) -> anyhow::Result<(PackageManifest, Rules)> {
    if !is_package(bytes) {
        bail!("not a rule package (bad magic)");
    }

    let header_len = PACKAGE_MAGIC.len() + 4;
    if bytes.len() < header_len {
        bail!("truncated rule package");
    }

    let manifest_len = u32::from_le_bytes(
        bytes[PACKAGE_MAGIC.len()..header_len].try_into().unwrap(),
    ) as usize;

    let rules_offset = header_len
        .checked_add(manifest_len)
        .filter(|offset| *offset <= bytes.len())
        .ok_or_else(|| anyhow!("truncated rule package"))?;

    let manifest: PackageManifest =
        serde_json::from_slice(&bytes[header_len..rules_offset])
            .context("invalid rule package manifest")?;

    if manifest.format != MANIFEST_FORMAT {
        bail!(
            "unsupported rule package format: expected {}, found {}",
            MANIFEST_FORMAT,
            manifest.format
        );
    }

    let rules_blob = &bytes[rules_offset..];

    // Integrity check: the compiled rules blob must match the digest stored
    // in the manifest. This is what prevents a bad cache from silently
    // producing matches from a different rule version.
    let actual_sha256 = sha256_hex(rules_blob);
    if actual_sha256 != manifest.rules_sha256 {
        bail!(
            "rule package integrity check failed: expected rules SHA-256 {}, got {}",
            manifest.rules_sha256,
            actual_sha256
        );
    }

    let rules = Rules::deserialize(rules_blob).map_err(|err| anyhow!(err))?;

    Ok((manifest, rules))
}

/// Re-hashes the source files recorded in `manifest` and returns the paths
/// of those that are missing or whose content has changed since the package
/// was built.
pub fn verify_sources(manifest: &PackageManifest) -> Vec<String> {
    let mut drifted = Vec::new();
    for source in &manifest.sources {
        let path = PathBuf::from(&source.path);
        match digest_source(&path) {
            Ok(digest) if digest.sha256 == source.sha256 => {}
            _ => drifted.push(source.path.clone()),
        }
    }
    drifted
}
