//! SHA-256-verified GitHub Release fetching, caching, and safe archive
//! extraction shared by `falsim-test` and `falsim-core`.
//!
//! Implements the release contract documented in `docs/releases.md`:
//! - Fetches `manifest.json` (`schema_version == 1`), validates release vs
//!   snapshot mode, follows one-hop `reused_binaries: true` ->
//!   `binary_release_tag` pointers on stable releases, fetches `SHA256SUMS`,
//!   and cross-checks digests across both manifests.
//! - Keeps HTTPS release transfers on HTTPS across redirects.
//! - Streams assets with bounded byte limits and computes SHA-256 on the fly
//!   before extracting any archive or promoting any file.
//! - Extracts `.tar.gz` archives safely in pure Rust with a bounded decoded
//!   stream and entry budget, rejecting absolute paths, `..` components,
//!   duplicate destinations, escaping or dangling symlinks, escaping
//!   hardlinks, writes through symlinked directories, special device/FIFO
//!   nodes, and group/world-writable or special mode bits.
//! - Stages into a private (`0700`) per-platform sibling directory under a
//!   per-target lock and commits atomically via directory rename so concurrent
//!   processes and sibling npm/cross-arch installs never collide.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default base URL for Falsim GitHub Release asset downloads.
pub const DEFAULT_RELEASE_BASE_URL: &str =
    "https://github.com/semistrict/falsim/releases/download";

/// Overrides the base cache directory (`releases/`, `bpf-toolchain/`, `ebpf/`).
pub const ENV_CACHE_DIR: &str = "FALSIM_CACHE_DIR";

/// Overrides the release download base URL (for mirrors and tests).
pub const ENV_RELEASE_BASE_URL: &str = "FALSIM_RELEASE_BASE_URL";

/// Disables all network downloads when set to a truthy value (such as `1`).
pub const ENV_OFFLINE: &str = "FALSIM_OFFLINE";

/// Cached manifest filename for the requested release tag.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Cached manifest filename for the target release when `reused_binaries` is true.
pub const BINARY_MANIFEST_FILE: &str = "binary-manifest.json";

/// Cached GNU `sha256sum` manifest filename.
pub const SHA256SUMS_FILE: &str = "SHA256SUMS";

/// Cached integrity inventory written alongside extracted release tarballs.
pub const EXTRACTED_FILE: &str = "extracted.json";

/// Maximum accepted size for metadata files (`manifest.json`, `SHA256SUMS`).
pub const MAX_META_BYTES: u64 = 1024 * 1024;

/// Maximum accepted size for a single release binary or tarball asset.
pub const MAX_ASSET_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum decoded tar stream bytes allowed while extracting a `.tar.gz` archive.
pub const MAX_EXTRACTED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum number of entries allowed in a single extracted `.tar.gz` archive.
pub const MAX_EXTRACTED_ENTRIES: usize = 100_000;

const DEFAULT_RETRIES: usize = 3;
const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const RECV_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const RECV_BODY_TIMEOUT: Duration = Duration::from_secs(300);
const DOWNLOAD_CHUNK_BYTES: usize = 256 * 1024;
const SCHEMA_VERSION: u64 = 1;
const BPF_BUNDLE_MARKER: &str = ".falsim-bpf-toolchain";

/// Sentinel error returned when a release asset or manifest returns HTTP 404.
#[derive(Debug)]
struct HttpNotFound {
    url: String,
}

impl fmt::Display for HttpNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "release asset not found (HTTP 404): {}", self.url)
    }
}

impl std::error::Error for HttpNotFound {}

/// Supported host platforms for prebuilt Falsim releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPlatform {
    LinuxX86_64,
    LinuxAarch64,
    DarwinAarch64,
}

impl HostPlatform {
    /// Detects the current host platform.
    pub fn current() -> Result<Self> {
        Self::from_os_arch(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Maps Rust `OS` and `ARCH` strings to a supported release platform.
    pub fn from_os_arch(os: &str, arch: &str) -> Result<Self> {
        match (os, arch) {
            ("linux", "x86_64") => Ok(Self::LinuxX86_64),
            ("linux", "aarch64") => Ok(Self::LinuxAarch64),
            ("macos", "aarch64") => Ok(Self::DarwinAarch64),
            _ => bail!(
                "unsupported host platform {os}/{arch} for prebuilt Falsim releases \
                 (supported: linux/x86_64, linux/aarch64, macos/aarch64)"
            ),
        }
    }

    /// Per-platform subdirectory name under `<cache>/releases/<tag>/`, kept
    /// distinct from npm's `<cache>/releases/<tag>/{linux-x64,linux-arm64,darwin-arm64}`.
    pub fn engine_cache_key(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "rust-linux-amd64",
            Self::LinuxAarch64 => "rust-linux-arm64",
            Self::DarwinAarch64 => "rust-darwin-arm64",
        }
    }

    /// Per-platform subdirectory name under `<cache>/bpf-toolchain/<tag>/`.
    pub fn bpf_cache_key(self) -> Option<&'static str> {
        match self {
            Self::LinuxX86_64 => Some("linux-amd64"),
            Self::LinuxAarch64 => Some("linux-arm64"),
            Self::DarwinAarch64 => None,
        }
    }

    /// Flat engine asset names on Linux, or `None` on macOS (which uses a tarball).
    fn linux_engine_assets(self) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Self::LinuxX86_64 => Some((
                "falsim-linux-amd64",
                "vmlinux-linux-amd64",
                "initrd-linux-amd64",
            )),
            Self::LinuxAarch64 => Some((
                "falsim-linux-arm64",
                "Image-linux-arm64",
                "initrd-linux-arm64",
            )),
            Self::DarwinAarch64 => None,
        }
    }

    /// Prebuilt relocatable BPF toolchain archive name for this host, if published.
    pub fn bpf_toolchain_asset(self) -> Option<&'static str> {
        match self {
            Self::LinuxX86_64 => Some("falsim-bpf-toolchain-linux-amd64.tar.gz"),
            Self::LinuxAarch64 => Some("falsim-bpf-toolchain-linux-arm64.tar.gz"),
            Self::DarwinAarch64 => None,
        }
    }
}

/// Configuration controlling release cache paths, download mirror, and offline mode.
#[derive(Clone, Debug)]
pub struct FetchConfig {
    pub cache_dir: PathBuf,
    pub base_url: String,
    pub offline: bool,
    pub retries: usize,
    pub retry_backoff: Duration,
}

impl FetchConfig {
    /// Builds configuration from process environment variables.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|k| std::env::var_os(k))
    }

    /// Builds configuration from a caller-provided environment lookup.
    pub fn from_lookup(var: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        Ok(Self {
            cache_dir: cache_dir_from(&var)?,
            base_url: release_base_url_from(&var)?,
            offline: is_offline_from(&var),
            retries: DEFAULT_RETRIES,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
        })
    }

    /// Builds a configuration with fast retries for unit tests.
    pub fn for_test(cache_dir: PathBuf, base_url: impl Into<String>, offline: bool) -> Result<Self> {
        Ok(Self {
            cache_dir: std::path::absolute(&cache_dir).unwrap_or(cache_dir),
            base_url: validate_release_base_url(&base_url.into())?,
            offline,
            retries: 2,
            retry_backoff: Duration::from_millis(10),
        })
    }

    fn https_only(&self) -> bool {
        self.base_url
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    }
}

/// Parsed `manifest.json` published alongside every Falsim release or snapshot.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema_version: u64,
    #[serde(default)]
    pub mode: Option<String>,
    pub tag: String,
    #[serde(default)]
    pub version: Option<String>,
    pub commit: String,
    #[serde(default)]
    pub short_commit: Option<String>,
    #[serde(default)]
    pub reused_binaries: bool,
    #[serde(default)]
    pub binary_release_tag: Option<String>,
    pub assets: BTreeMap<String, ManifestAsset>,
}

/// Asset digest and optional byte size recorded in `manifest.json`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ManifestAsset {
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
}

/// Full integrity inventory stored inside an extracted tarball cache directory.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct ExtractedRecord {
    schema_version: u64,
    asset: String,
    archive_sha256: String,
    archive_size: u64,
    root_rel: String,
    entries: BTreeMap<String, RecordedEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RecordedEntry {
    Dir,
    File {
        sha256: String,
        size: u64,
        executable: bool,
    },
    Symlink {
        target: String,
    },
}

/// Verified engine binary and matching guest kernel/initrd in the local cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineRelease {
    pub dir: PathBuf,
    pub bin: PathBuf,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub tag: String,
    pub binary_tag: String,
    pub commit: String,
    pub cache_hit: bool,
}

/// Verified relocatable offline BPF toolchain directory in the local cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BpfToolchainRelease {
    pub dir: PathBuf,
    pub toolchain_root: PathBuf,
    pub tag: String,
    pub binary_tag: String,
    pub commit: String,
    pub cache_hit: bool,
}

/// Resolves the Falsim cache directory:
/// `${FALSIM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/falsim}`.
pub fn cache_dir() -> Result<PathBuf> {
    cache_dir_from(|k| std::env::var_os(k))
}

/// Resolves the Falsim cache directory using a custom environment lookup.
pub fn cache_dir_from(var: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf> {
    let set = |name: &str| var(name).filter(|v| !v.is_empty());
    let raw = if let Some(dir) = set(ENV_CACHE_DIR) {
        PathBuf::from(dir)
    } else if let Some(xdg) = set("XDG_CACHE_HOME") {
        PathBuf::from(xdg).join("falsim")
    } else if let Some(home) = set("HOME") {
        PathBuf::from(home).join(".cache").join("falsim")
    } else {
        bail!(
            "cannot determine Falsim cache directory: none of FALSIM_CACHE_DIR, XDG_CACHE_HOME, or HOME is set"
        );
    };
    std::path::absolute(&raw)
        .with_context(|| format!("resolving absolute cache path {}", raw.display()))
}

/// Resolves and validates the release download base URL from the environment.
pub fn release_base_url() -> Result<String> {
    release_base_url_from(|k| std::env::var_os(k))
}

/// Resolves and validates the release download base URL from a custom lookup.
pub fn release_base_url_from(var: impl Fn(&str) -> Option<OsString>) -> Result<String> {
    let raw = var(ENV_RELEASE_BASE_URL)
        .and_then(|v| v.into_string().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE_URL.to_owned());
    validate_release_base_url(&raw)
}

/// Validates that a release base URL is a well-formed `http://` or `https://`
/// URL with a host, no userinfo, no query, and no fragment, stripping trailing slashes.
pub fn validate_release_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(
        !trimmed.contains('#'),
        "invalid {ENV_RELEASE_BASE_URL} {raw:?}: URL fragments are not allowed"
    );
    let uri: ureq::http::Uri = trimmed
        .parse()
        .with_context(|| format!("invalid {ENV_RELEASE_BASE_URL} {raw:?}"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    let normalized_scheme = if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        bail!(
            "invalid {ENV_RELEASE_BASE_URL} {raw:?}: only http:// and https:// URLs are allowed"
        );
    };
    let authority = uri
        .authority()
        .with_context(|| format!("invalid {ENV_RELEASE_BASE_URL} {raw:?}: missing host"))?;
    ensure!(
        !authority.host().is_empty() && !authority.as_str().contains('@'),
        "invalid {ENV_RELEASE_BASE_URL} {raw:?}: invalid host authority"
    );
    ensure!(
        uri.query().is_none(),
        "invalid {ENV_RELEASE_BASE_URL} {raw:?}: query parameters are not allowed"
    );
    let rest = &trimmed[scheme.len()..];
    Ok(format!("{normalized_scheme}{rest}"))
}

/// Returns true when `FALSIM_OFFLINE` disables network fetches.
pub fn is_offline() -> bool {
    is_offline_from(|k| std::env::var_os(k))
}

/// Returns true when `FALSIM_OFFLINE` is set to a truthy value in `var`.
pub fn is_offline_from(var: impl Fn(&str) -> Option<OsString>) -> bool {
    let Some(raw) = var(ENV_OFFLINE) else {
        return false;
    };
    let val = raw.to_string_lossy();
    let norm = val.trim().to_ascii_lowercase();
    !matches!(norm.as_str(), "" | "0" | "false" | "no" | "off")
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a GitHub Release tag name (`v<digit>...` or `sha-<12hex>`).
pub fn validate_tag(tag: &str) -> Result<()> {
    ensure!(!tag.is_empty(), "release tag must not be empty");
    ensure!(
        !tag.contains("..")
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')),
        "unsafe release tag {tag:?}"
    );
    if let Some(hex) = tag.strip_prefix("sha-") {
        ensure!(is_lower_hex(hex, 12), "invalid snapshot tag {tag:?}");
        return Ok(());
    }
    ensure!(
        tag.starts_with('v') && tag.as_bytes().get(1).is_some_and(u8::is_ascii_digit),
        "invalid release tag {tag:?} (expected v<version> or sha-<12hex>)"
    );
    Ok(())
}

fn validate_binary_release_tag(tag: &str) -> Result<()> {
    validate_tag(tag)?;
    ensure!(
        tag.starts_with('v'),
        "binary_release_tag must be a v* release tag, got {tag:?}"
    );
    Ok(())
}

/// Parses and validates `manifest.json` against `expected_tag`.
pub fn parse_and_validate_manifest(raw: &[u8], expected_tag: &str) -> Result<ReleaseManifest> {
    validate_tag(expected_tag)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(raw).context("parsing release manifest.json")?;
    ensure!(
        manifest.schema_version == SCHEMA_VERSION,
        "unsupported manifest.json schema_version {} (expected {SCHEMA_VERSION})",
        manifest.schema_version
    );
    ensure!(
        manifest.tag == expected_tag,
        "manifest.json tag mismatch: got {:?}, expected {expected_tag:?}",
        manifest.tag
    );
    let is_snapshot = expected_tag.starts_with("sha-");
    let expected_mode = if is_snapshot { "snapshot" } else { "release" };
    ensure!(
        manifest.mode.as_deref() == Some(expected_mode),
        "manifest.json mode mismatch for {expected_tag:?}: got {:?}, expected {:?}",
        manifest.mode,
        expected_mode
    );
    ensure!(
        is_lower_hex(&manifest.commit, 40),
        "manifest.json has invalid commit SHA {:?}",
        manifest.commit
    );
    if let Some(short) = &manifest.short_commit {
        ensure!(
            is_lower_hex(short, 12) && manifest.commit.starts_with(short),
            "manifest.json short_commit {short:?} does not match commit {:?}",
            manifest.commit
        );
    }
    if let Some(prefix) = expected_tag.strip_prefix("sha-") {
        ensure!(
            manifest.commit.starts_with(prefix),
            "manifest.json commit {:?} does not match snapshot tag {expected_tag:?}",
            manifest.commit
        );
    }
    for (name, asset) in &manifest.assets {
        validate_asset_filename(name)?;
        ensure!(
            is_lower_hex(&asset.sha256, 64),
            "manifest.json has invalid sha256 for {name:?}: {:?}",
            asset.sha256
        );
        if let Some(size) = asset.size {
            ensure!(
                (1..=MAX_ASSET_BYTES).contains(&size),
                "manifest.json has invalid size {size} for {name:?}"
            );
        }
    }
    if is_snapshot {
        ensure!(
            !manifest.reused_binaries && manifest.binary_release_tag.is_none(),
            "snapshot manifest {expected_tag:?} must not set reused_binaries or binary_release_tag"
        );
    } else if manifest.reused_binaries {
        let target = manifest
            .binary_release_tag
            .as_deref()
            .context("manifest.json sets reused_binaries=true without binary_release_tag")?;
        validate_binary_release_tag(target)?;
        ensure!(
            target != expected_tag,
            "manifest.json reused_binaries points to itself ({expected_tag:?})"
        );
    } else if let Some(ref target) = manifest.binary_release_tag {
        ensure!(
            target == expected_tag,
            "manifest.json has binary_release_tag {target:?} without reused_binaries=true"
        );
    }
    Ok(manifest)
}

fn validate_asset_filename(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.bytes().any(|b| b < 0x20 || b == 0x7f),
        "unsafe asset filename {name:?}"
    );
    Ok(())
}

/// Parses GNU `SHA256SUMS`, rejecting malformed lines, unsafe filenames,
/// duplicates, or missing required assets.
pub fn parse_sha256sums(
    raw: &[u8],
    required_assets: &[&str],
) -> Result<BTreeMap<String, String>> {
    let text = std::str::from_utf8(raw).context("SHA256SUMS is not valid UTF-8")?;
    let mut entries = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let bytes = line.as_bytes();
        if bytes.len() < 67 || bytes[64] != b' ' || !matches!(bytes[65], b' ' | b'*') {
            bail!("malformed SHA256SUMS line {lineno}: {line:?}");
        }
        let digest = &line[..64];
        let filename = &line[66..];
        ensure!(
            is_lower_hex(digest, 64),
            "malformed SHA256SUMS digest on line {lineno}: {digest:?}"
        );
        validate_asset_filename(filename)
            .with_context(|| format!("unsafe filename in SHA256SUMS line {lineno}"))?;
        ensure!(
            entries
                .insert(filename.to_owned(), digest.to_owned())
                .is_none(),
            "duplicate SHA256SUMS entry for {filename:?} on line {lineno}"
        );
    }
    for &req in required_assets {
        ensure!(
            entries.contains_key(req),
            "SHA256SUMS is missing required asset {req:?}"
        );
    }
    Ok(entries)
}

fn validate_required_assets_in_manifest<'a>(
    manifest: &'a ReleaseManifest,
    sums: &BTreeMap<String, String>,
    required_assets: &[&str],
) -> Result<Vec<(&'a str, &'a str, u64)>> {
    let mut resolved = Vec::with_capacity(required_assets.len());
    for &name in required_assets {
        let (key, entry) = manifest
            .assets
            .get_key_value(name)
            .with_context(|| format!("manifest.json is missing asset {name:?}"))?;
        let size = entry
            .size
            .with_context(|| format!("manifest.json is missing size for {name:?}"))?;
        ensure!(
            (1..=MAX_ASSET_BYTES).contains(&size),
            "manifest.json has out-of-range size {size} for {name:?}"
        );
        let sum_sha = sums
            .get(name)
            .with_context(|| format!("SHA256SUMS is missing asset {name:?}"))?;
        ensure!(
            sum_sha == &entry.sha256,
            "checksum mismatch between SHA256SUMS ({sum_sha}) and manifest.json ({}) for {name:?}",
            entry.sha256
        );
        resolved.push((key.as_str(), entry.sha256.as_str(), size));
    }
    Ok(resolved)
}

fn cross_check_reused_manifest(
    outer: &ReleaseManifest,
    binary: &ReleaseManifest,
) -> Result<()> {
    ensure!(
        !binary.reused_binaries,
        "binary release {:?} also sets reused_binaries=true (chained reuse is not allowed)",
        binary.tag
    );
    for (name, outer_asset) in &outer.assets {
        let target_asset = binary.assets.get(name).with_context(|| {
            format!(
                "binary release {:?} is missing asset {name:?} listed in {:?}",
                binary.tag, outer.tag
            )
        })?;
        ensure!(
            target_asset.sha256 == outer_asset.sha256,
            "sha256 mismatch for {name:?} between {:?} ({}) and {:?} ({})",
            outer.tag,
            outer_asset.sha256,
            binary.tag,
            target_asset.sha256
        );
    }
    Ok(())
}

fn sha256_and_size_file(path: &Path) -> Result<(String, u64)> {
    let mut file =
        File::open(path).with_context(|| format!("opening {} for SHA-256 check", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DOWNLOAD_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .context("file size overflow during SHA-256 calculation")?;
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn build_http_agent(https_only: bool) -> ureq::Agent {
    #[allow(
        deprecated,
        reason = "ring avoids cmake/aws-lc-sys build dependencies in downstream sandboxes"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(provider))
        .build();
    ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .tls_config(tls)
            .https_only(https_only)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_recv_response(Some(RECV_RESPONSE_TIMEOUT))
            .timeout_recv_body(Some(RECV_BODY_TIMEOUT))
            .http_status_as_error(false)
            .build(),
    )
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

fn fetch_bytes_bounded(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: u64,
    config: &FetchConfig,
) -> Result<Vec<u8>> {
    validate_release_base_url(url)?;
    let attempts = config.retries.max(1);
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 1..=attempts {
        match agent.get(url).call() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status == 404 {
                    return Err(anyhow!(HttpNotFound {
                        url: url.to_owned(),
                    }));
                }
                if is_retryable_status(status) && attempt < attempts {
                    last_err = Some(anyhow!("HTTP {status} fetching {url}"));
                    thread::sleep(config.retry_backoff * attempt as u32);
                    continue;
                }
                if !(200..300).contains(&status) {
                    bail!("HTTP {status} fetching {url}");
                }
                let mut buf = Vec::new();
                let mut reader = resp.into_body().into_reader().take(max_bytes + 1);
                reader
                    .read_to_end(&mut buf)
                    .with_context(|| format!("reading response body from {url}"))?;
                ensure!(
                    (buf.len() as u64) <= max_bytes,
                    "response from {url} exceeded limit of {max_bytes} bytes"
                );
                return Ok(buf);
            }
            Err(err) => {
                last_err = Some(anyhow!("requesting {url}: {err}"));
                if attempt < attempts {
                    thread::sleep(config.retry_backoff * attempt as u32);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to fetch {url}")))
}

fn download_verified_asset(
    agent: &ureq::Agent,
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: u64,
    config: &FetchConfig,
) -> Result<()> {
    validate_release_base_url(url)?;
    ensure!(
        (1..=MAX_ASSET_BYTES).contains(&expected_size),
        "refusing asset with out-of-range expected size {expected_size}"
    );
    let attempts = config.retries.max(1);
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 1..=attempts {
        let attempt_res: Result<Result<(), Retryable>> = (|| {
            let resp = match agent.get(url).call() {
                Ok(r) => r,
                Err(e) => {
                    return Ok(Err(Retryable(anyhow!("requesting {url}: {e}"))));
                }
            };
            let status = resp.status().as_u16();
            if status == 404 {
                return Err(anyhow!(HttpNotFound {
                    url: url.to_owned(),
                }));
            }
            if is_retryable_status(status) {
                return Ok(Err(Retryable(anyhow!("HTTP {status} downloading {url}"))));
            }
            if !(200..300).contains(&status) {
                bail!("HTTP {status} downloading {url}");
            }

            let mut file = File::create(dest)
                .with_context(|| format!("creating staging file {}", dest.display()))?;
            let mut reader = resp.into_body().into_reader();
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; DOWNLOAD_CHUNK_BYTES];
            let mut written = 0u64;

            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        let _ = fs::remove_file(dest);
                        return Ok(Err(Retryable(anyhow!(
                            "reading response stream from {url}: {e}"
                        ))));
                    }
                };
                written = written
                    .checked_add(n as u64)
                    .context("download size overflow")?;
                if written > expected_size {
                    let _ = fs::remove_file(dest);
                    bail!(
                        "download size mismatch for {url}: stream exceeded expected {expected_size} bytes"
                    );
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n])
                    .with_context(|| format!("writing staging file {}", dest.display()))?;
            }
            file.flush()
                .with_context(|| format!("flushing staging file {}", dest.display()))?;

            if written != expected_size {
                let _ = fs::remove_file(dest);
                bail!(
                    "download size mismatch for {url}: got {written} bytes, expected {expected_size}"
                );
            }
            let actual_sha = hex_lower(&hasher.finalize());
            if actual_sha != expected_sha256 {
                let _ = fs::remove_file(dest);
                bail!(
                    "SHA-256 mismatch for {url}: got {actual_sha}, expected {expected_sha256}"
                );
            }
            Ok(Ok(()))
        })();

        match attempt_res? {
            Ok(()) => return Ok(()),
            Err(Retryable(err)) => {
                last_err = Some(err);
                if attempt < attempts {
                    thread::sleep(config.retry_backoff * attempt as u32);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("failed to download {url}")))
}

struct Retryable(anyhow::Error);

/// Reader wrapper that enforces a hard ceiling on decoded stream bytes before
/// tar header/entry parsing so metadata-heavy or sparse-padded gzip streams
/// cannot bypass extraction budgets.
struct BoundedReader<R> {
    inner: R,
    read: u64,
    limit: u64,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            read: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        self.read = self.read.saturating_add(n as u64);
        if self.read > self.limit {
            return Err(io::Error::other(format!(
                "decoded archive stream exceeded limit of {} bytes",
                self.limit
            )));
        }
        Ok(n)
    }
}

fn clean_relative_path(path: &Path) -> Result<PathBuf> {
    let raw = path.as_os_str().as_encoded_bytes();
    ensure!(
        !raw.contains(&0),
        "archive entry path contains NUL byte: {}",
        path.display()
    );
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("unsafe path in archive: {}", path.display());
            }
        }
    }
    Ok(clean)
}

fn ensure_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(part) = comp {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        ensure!(
                            !meta.file_type().is_symlink(),
                            "archive writes through symlinked ancestor {}",
                            cur.display()
                        );
                        ensure!(
                            meta.is_dir(),
                            "archive ancestor {} is not a directory",
                            cur.display()
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("inspecting archive ancestor {}", cur.display()));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_relative_symlink_lexical(entry_rel: &Path, link_target: &Path) -> Result<()> {
    let raw = link_target.as_os_str().as_encoded_bytes();
    ensure!(!raw.is_empty(), "empty symlink target in archive");
    ensure!(
        !raw.contains(&0),
        "symlink target contains NUL byte: {}",
        link_target.display()
    );
    ensure!(
        !link_target.is_absolute(),
        "absolute symlink target in archive: {} -> {}",
        entry_rel.display(),
        link_target.display()
    );

    let mut stack: Vec<OsString> = entry_rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_os_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => stack.push(s.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    bail!(
                        "symlink escapes archive destination: {} -> {}",
                        entry_rel.display(),
                        link_target.display()
                    );
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "absolute symlink target in archive: {} -> {}",
                    entry_rel.display(),
                    link_target.display()
                );
            }
        }
    }
    Ok(())
}

fn audit_extracted_symlinks(root_real: &Path, dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("auditing {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("reading metadata for {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .with_context(|| format!("reading symlink {}", path.display()))?;
            let rel = path.strip_prefix(root_real).unwrap_or(&path);
            validate_relative_symlink_lexical(rel, &target)?;
            let resolved = fs::canonicalize(&path).with_context(|| {
                format!(
                    "dangling or unresolvable symlink in archive: {} -> {}",
                    path.display(),
                    target.display()
                )
            })?;
            ensure!(
                resolved == root_real || resolved.starts_with(root_real),
                "symlink resolves outside archive root: {} -> {}",
                path.display(),
                resolved.display()
            );
        } else if ft.is_dir() {
            audit_extracted_symlinks(root_real, &path)?;
        }
    }
    Ok(())
}

/// Safely extracts a `.tar.gz` archive into `dest_dir`.
///
/// Rejects absolute paths, `..` traversal, duplicate file destinations,
/// escaping or dangling symlinks, escaping hardlinks, writes through symlinked
/// directories, device/FIFO special nodes, group/world-writable or special mode
/// bits, and archives exceeding [`MAX_EXTRACTED_BYTES`] or [`MAX_EXTRACTED_ENTRIES`].
pub fn extract_tar_gz_safe(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    extract_tar_gz_safe_with_limits(
        archive_path,
        dest_dir,
        MAX_EXTRACTED_BYTES,
        MAX_EXTRACTED_ENTRIES,
    )
}

fn extract_tar_gz_safe_with_limits(
    archive_path: &Path,
    dest_dir: &Path,
    max_decoded_bytes: u64,
    max_entries: usize,
) -> Result<()> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("creating extraction directory {}", dest_dir.display()))?;
    let dest_real = fs::canonicalize(dest_dir)
        .with_context(|| format!("canonicalizing {}", dest_dir.display()))?;

    let file = File::open(archive_path)
        .with_context(|| format!("opening archive {}", archive_path.display()))?;
    let gz = GzDecoder::new(file);
    let bounded = BoundedReader::new(gz, max_decoded_bytes);
    let mut archive = tar::Archive::new(bounded);
    let mut entry_count = 0usize;

    {
        let entries = archive
            .entries()
            .with_context(|| format!("reading tar entries from {}", archive_path.display()))?;

        for entry in entries {
            entry_count += 1;
            ensure!(
                entry_count <= max_entries,
                "archive exceeded entry limit of {max_entries} entries"
            );
            let mut entry =
                entry.with_context(|| format!("decoding tar entry in {}", archive_path.display()))?;
            let raw_path = entry
                .path()
                .with_context(|| format!("reading tar entry path in {}", archive_path.display()))?
                .into_owned();
            let clean_rel = clean_relative_path(&raw_path)?;
            let entry_type = entry.header().entry_type();
            let mode = entry.header().mode().unwrap_or(0o644);

            if clean_rel.as_os_str().is_empty() {
                ensure!(
                    entry_type.is_dir(),
                    "non-directory tar entry has empty path: {}",
                    raw_path.display()
                );
                continue;
            }

            ensure_no_symlink_ancestors(&dest_real, &clean_rel)?;
            let dest = dest_real.join(&clean_rel);

            if entry_type.is_dir() {
                if let Ok(meta) = fs::symlink_metadata(&dest) {
                    ensure!(
                        !meta.file_type().is_symlink() && meta.is_dir(),
                        "archive directory entry collides with non-directory {}",
                        clean_rel.display()
                    );
                } else {
                    fs::create_dir_all(&dest)
                        .with_context(|| format!("creating directory {}", dest.display()))?;
                }
                set_safe_dir_mode(&dest, mode)?;
            } else if entry_type.is_file() {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating parent directory {}", parent.display()))?;
                }
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)
                    .with_context(|| {
                        format!(
                            "creating extracted file {} (duplicate or colliding archive entry)",
                            clean_rel.display()
                        )
                    })?;
                io::copy(&mut entry, &mut out)
                    .with_context(|| format!("extracting {}", clean_rel.display()))?;
                out.flush()
                    .with_context(|| format!("flushing {}", dest.display()))?;
                set_safe_file_mode(&dest, mode)?;
            } else if entry_type.is_symlink() {
                let link_target = entry
                    .link_name()
                    .with_context(|| format!("reading symlink target for {}", clean_rel.display()))?
                    .with_context(|| format!("missing symlink target for {}", clean_rel.display()))?
                    .into_owned();
                validate_relative_symlink_lexical(&clean_rel, &link_target)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating parent directory {}", parent.display()))?;
                }
                if fs::symlink_metadata(&dest).is_ok() {
                    bail!(
                        "archive symlink entry collides with existing path {}",
                        clean_rel.display()
                    );
                }
                create_symlink(&link_target, &dest)?;
            } else if entry_type.is_hard_link() {
                let link_target = entry
                    .link_name()
                    .with_context(|| format!("reading hardlink target for {}", clean_rel.display()))?
                    .with_context(|| format!("missing hardlink target for {}", clean_rel.display()))?
                    .into_owned();
                let clean_target = clean_relative_path(&link_target)?;
                ensure!(
                    !clean_target.as_os_str().is_empty(),
                    "empty hardlink target for {}",
                    clean_rel.display()
                );
                ensure_no_symlink_ancestors(&dest_real, &clean_target)?;
                let target_abs = dest_real.join(&clean_target);
                let target_meta = fs::symlink_metadata(&target_abs).with_context(|| {
                    format!(
                        "hardlink target {} for {} does not exist inside archive",
                        clean_target.display(),
                        clean_rel.display()
                    )
                })?;
                ensure!(
                    target_meta.is_file() && !target_meta.file_type().is_symlink(),
                    "hardlink target {} is not a regular file",
                    clean_target.display()
                );
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating parent directory {}", parent.display()))?;
                }
                if fs::symlink_metadata(&dest).is_ok() {
                    bail!(
                        "archive hardlink entry collides with existing path {}",
                        clean_rel.display()
                    );
                }
                fs::hard_link(&target_abs, &dest).with_context(|| {
                    format!(
                        "creating hardlink {} -> {}",
                        dest.display(),
                        target_abs.display()
                    )
                })?;
            } else {
                bail!(
                    "unsupported tar entry type {:?} for {}",
                    entry_type,
                    clean_rel.display()
                );
            }
        }
    }

    // Drain any remaining decoded stream bytes so GzDecoder verifies the gzip
    // CRC32/ISIZE footer and BoundedReader enforces the budget through EOF.
    let mut bounded = archive.into_inner();
    io::copy(&mut bounded, &mut io::sink())
        .with_context(|| format!("verifying gzip stream trailer of {}", archive_path.display()))?;

    audit_extracted_symlinks(&dest_real, &dest_real)?;
    Ok(())
}

#[cfg(unix)]
fn create_private_stage_dir(parent: &Path, prefix: &str) -> Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .with_context(|| format!("creating private staging directory in {}", parent.display()))
}

#[cfg(not(unix))]
fn create_private_stage_dir(parent: &Path, prefix: &str) -> Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(parent)
        .with_context(|| format!("creating staging directory in {}", parent.display()))
}

#[cfg(unix)]
fn set_safe_dir_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Strip special bits (setuid/setgid/sticky) and group/other write bits
    // while keeping directories owner-accessible.
    let safe = (mode & 0o755) | 0o700;
    fs::set_permissions(path, fs::Permissions::from_mode(safe))
        .with_context(|| format!("setting directory permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_safe_dir_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_safe_file_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Strip special bits and group/other write bits without broadening
    // execute permissions across classes.
    let safe = (mode & 0o755) | 0o600;
    fs::set_permissions(path, fs::Permissions::from_mode(safe))
        .with_context(|| format!("setting file permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_safe_file_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting executable mode on {}", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn ensure_owner_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let current = fs::metadata(path)
        .with_context(|| format!("reading permissions on {}", path.display()))?
        .permissions()
        .mode();
    let safe = (current & 0o755) | 0o700;
    fs::set_permissions(path, fs::Permissions::from_mode(safe))
        .with_context(|| format!("setting owner-executable mode on {}", path.display()))
}

#[cfg(not(unix))]
fn ensure_owner_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn is_owner_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_owner_executable(_meta: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn create_symlink(target: &Path, dest: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, dest)
        .with_context(|| format!("creating symlink {} -> {}", dest.display(), target.display()))
}

#[cfg(not(unix))]
fn create_symlink(_target: &Path, dest: &Path) -> Result<()> {
    bail!("symlinks are unsupported on this platform: {}", dest.display())
}

struct LockGuard(File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_dir_lock(parent: &Path, name: &str) -> Result<LockGuard> {
    fs::create_dir_all(parent)
        .with_context(|| format!("creating cache parent {}", parent.display()))?;
    let lock_path = parent.join(format!(".{name}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening lock file {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("acquiring exclusive lock {}", lock_path.display()))?;
    Ok(LockGuard(file))
}

struct ResolvedRemoteManifests {
    outer_raw: Vec<u8>,
    outer: ReleaseManifest,
    binary_raw: Option<Vec<u8>>,
    binary: Option<ReleaseManifest>,
    sums_raw: Vec<u8>,
    sums: BTreeMap<String, String>,
}

impl ResolvedRemoteManifests {
    fn effective_manifest(&self) -> &ReleaseManifest {
        self.binary.as_ref().unwrap_or(&self.outer)
    }

    fn binary_tag(&self) -> &str {
        &self.effective_manifest().tag
    }
}

fn complete_release_manifests(
    agent: &ureq::Agent,
    tag: &str,
    outer_raw: Vec<u8>,
    outer: ReleaseManifest,
    required_assets: &[&str],
    config: &FetchConfig,
) -> Result<ResolvedRemoteManifests> {
    let (binary_raw, binary) = if outer.reused_binaries {
        let target_tag = outer
            .binary_release_tag
            .as_deref()
            .context("reused_binaries missing binary_release_tag")?;
        let bin_url = format!("{}/{target_tag}/{MANIFEST_FILE}", config.base_url);
        let bin_raw = fetch_bytes_bounded(agent, &bin_url, MAX_META_BYTES, config)?;
        let bin_manifest = parse_and_validate_manifest(&bin_raw, target_tag)?;
        cross_check_reused_manifest(&outer, &bin_manifest)?;
        (Some(bin_raw), Some(bin_manifest))
    } else {
        (None, None)
    };

    let effective_tag = binary.as_ref().map_or(tag, |m| m.tag.as_str());
    let sums_url = format!("{}/{effective_tag}/{SHA256SUMS_FILE}", config.base_url);
    let sums_raw = fetch_bytes_bounded(agent, &sums_url, MAX_META_BYTES, config)?;
    let sums = parse_sha256sums(&sums_raw, required_assets)?;
    let effective = binary.as_ref().unwrap_or(&outer);
    validate_required_assets_in_manifest(effective, &sums, required_assets)?;

    Ok(ResolvedRemoteManifests {
        outer_raw,
        outer,
        binary_raw,
        binary,
        sums_raw,
        sums,
    })
}

fn fetch_release_manifests(
    agent: &ureq::Agent,
    tag: &str,
    required_assets: &[&str],
    config: &FetchConfig,
) -> Result<ResolvedRemoteManifests> {
    validate_tag(tag)?;
    let outer_url = format!("{}/{tag}/{MANIFEST_FILE}", config.base_url);
    let outer_raw = fetch_bytes_bounded(agent, &outer_url, MAX_META_BYTES, config)?;
    let outer = parse_and_validate_manifest(&outer_raw, tag)?;
    complete_release_manifests(agent, tag, outer_raw, outer, required_assets, config)
}

fn load_and_verify_cached_manifests(
    dir: &Path,
    expected_tag: &str,
    required_assets: &[&str],
) -> Result<(ReleaseManifest, Option<ReleaseManifest>, BTreeMap<String, String>)> {
    let manifest_path = dir.join(MANIFEST_FILE);
    let outer_raw = fs::read(&manifest_path)
        .with_context(|| format!("reading cached {}", manifest_path.display()))?;
    let outer = parse_and_validate_manifest(&outer_raw, expected_tag)?;

    let binary = if outer.reused_binaries {
        let target_tag = outer
            .binary_release_tag
            .as_deref()
            .context("cached manifest sets reused_binaries without binary_release_tag")?;
        let bin_path = dir.join(BINARY_MANIFEST_FILE);
        let bin_raw = fs::read(&bin_path)
            .with_context(|| format!("reading cached {}", bin_path.display()))?;
        let bin_manifest = parse_and_validate_manifest(&bin_raw, target_tag)?;
        cross_check_reused_manifest(&outer, &bin_manifest)?;
        Some(bin_manifest)
    } else {
        None
    };

    let sums_path = dir.join(SHA256SUMS_FILE);
    let sums_raw = fs::read(&sums_path)
        .with_context(|| format!("reading cached {}", sums_path.display()))?;
    let sums = parse_sha256sums(&sums_raw, required_assets)?;
    let effective = binary.as_ref().unwrap_or(&outer);
    validate_required_assets_in_manifest(effective, &sums, required_assets)?;
    Ok((outer, binary, sums))
}

fn write_manifest_files(stage_dir: &Path, fetched: &ResolvedRemoteManifests) -> Result<()> {
    fs::write(stage_dir.join(MANIFEST_FILE), &fetched.outer_raw)
        .with_context(|| format!("writing {}", stage_dir.join(MANIFEST_FILE).display()))?;
    if let Some(ref bin_raw) = fetched.binary_raw {
        fs::write(stage_dir.join(BINARY_MANIFEST_FILE), bin_raw).with_context(|| {
            format!(
                "writing {}",
                stage_dir.join(BINARY_MANIFEST_FILE).display()
            )
        })?;
    }
    fs::write(stage_dir.join(SHA256SUMS_FILE), &fetched.sums_raw)
        .with_context(|| format!("writing {}", stage_dir.join(SHA256SUMS_FILE).display()))?;
    Ok(())
}

fn path_to_posix_key(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .with_context(|| format!("non-UTF-8 path in extracted bundle: {}", rel.display()))?;
                parts.push(s);
            }
            _ => bail!("unexpected path component in extracted bundle: {}", rel.display()),
        }
    }
    Ok(parts.join("/"))
}

fn walk_extracted_entries(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, RecordedEntry>,
) -> Result<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("listing extracted directory {}", dir.display()))?
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    children.sort();

    for path in children {
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let key = path_to_posix_key(rel)?;
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting extracted entry {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .with_context(|| format!("reading symlink {}", path.display()))?;
            let target_str = target
                .to_str()
                .with_context(|| format!("non-UTF-8 symlink target at {}", path.display()))?
                .to_owned();
            out.insert(key, RecordedEntry::Symlink { target: target_str });
        } else if ft.is_dir() {
            out.insert(key, RecordedEntry::Dir);
            walk_extracted_entries(root, &path, out)?;
        } else if ft.is_file() {
            let (sha256, size) = sha256_and_size_file(&path)?;
            let executable = is_owner_executable(&meta);
            out.insert(
                key,
                RecordedEntry::File {
                    sha256,
                    size,
                    executable,
                },
            );
        } else {
            bail!(
                "unsupported file type in extracted bundle at {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn collect_extracted_entries(root: &Path) -> Result<BTreeMap<String, RecordedEntry>> {
    let mut entries = BTreeMap::new();
    walk_extracted_entries(root, root, &mut entries)?;
    Ok(entries)
}

fn build_extracted_record(
    stage_dir: &Path,
    asset: &str,
    archive_sha256: &str,
    archive_size: u64,
    root_rel: &str,
) -> Result<ExtractedRecord> {
    let root = stage_dir.join(root_rel);
    let entries = collect_extracted_entries(&root)?;
    Ok(ExtractedRecord {
        schema_version: SCHEMA_VERSION,
        asset: asset.to_owned(),
        archive_sha256: archive_sha256.to_owned(),
        archive_size,
        root_rel: root_rel.to_owned(),
        entries,
    })
}

fn verify_extracted_record(
    dir: &Path,
    effective: &ReleaseManifest,
    sums: &BTreeMap<String, String>,
    expected_asset: &str,
    required_executables: &[&str],
    required_files: &[&str],
    required_dirs: &[&str],
) -> Result<PathBuf> {
    let record_path = dir.join(EXTRACTED_FILE);
    let raw = fs::read(&record_path)
        .with_context(|| format!("reading cached {}", record_path.display()))?;
    let record: ExtractedRecord = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing cached {}", record_path.display()))?;
    ensure!(
        record.schema_version == SCHEMA_VERSION,
        "unsupported {} schema_version {}",
        record_path.display(),
        record.schema_version
    );
    ensure!(
        record.asset == expected_asset,
        "cached {} asset mismatch: got {:?}, expected {expected_asset:?}",
        record_path.display(),
        record.asset
    );
    let manifest_entry = effective
        .assets
        .get(expected_asset)
        .with_context(|| format!("manifest missing {expected_asset:?}"))?;
    let expected_size = manifest_entry
        .size
        .with_context(|| format!("manifest missing size for {expected_asset:?}"))?;
    let sum_sha = sums
        .get(expected_asset)
        .with_context(|| format!("SHA256SUMS missing {expected_asset:?}"))?;
    ensure!(
        record.archive_sha256 == manifest_entry.sha256 && record.archive_sha256 == *sum_sha,
        "cached archive sha256 mismatch for {expected_asset:?}"
    );
    ensure!(
        record.archive_size == expected_size,
        "cached archive size mismatch for {expected_asset:?}"
    );
    let clean_root = clean_relative_path(Path::new(&record.root_rel))?;
    ensure!(
        !clean_root.as_os_str().is_empty(),
        "cached extracted root_rel must not be empty"
    );
    ensure_no_symlink_ancestors(dir, &clean_root)?;
    let root = dir.join(&clean_root);
    let root_meta = fs::symlink_metadata(&root)
        .with_context(|| format!("cached extracted directory missing: {}", root.display()))?;
    ensure!(
        root_meta.is_dir() && !root_meta.file_type().is_symlink(),
        "cached extracted root is not a real directory: {}",
        root.display()
    );
    let root_real =
        fs::canonicalize(&root).with_context(|| format!("canonicalizing {}", root.display()))?;

    for &req in required_executables {
        ensure!(
            matches!(
                record.entries.get(req),
                Some(RecordedEntry::File {
                    executable: true,
                    ..
                })
            ),
            "cached {} is missing required executable entry {req:?}",
            record_path.display()
        );
    }
    for &req in required_files {
        ensure!(
            matches!(record.entries.get(req), Some(RecordedEntry::File { .. })),
            "cached {} is missing required file entry {req:?}",
            record_path.display()
        );
    }
    for &req in required_dirs {
        ensure!(
            matches!(record.entries.get(req), Some(RecordedEntry::Dir)),
            "cached {} is missing required directory entry {req:?}",
            record_path.display()
        );
    }

    let actual_entries = collect_extracted_entries(&root_real)?;
    if actual_entries != record.entries {
        for (path, expected) in &record.entries {
            match actual_entries.get(path) {
                None => bail!("cached extracted entry missing: {path}"),
                Some(actual) if actual != expected => {
                    bail!("cached extracted entry integrity mismatch for {path}")
                }
                Some(_) => {}
            }
        }
        for path in actual_entries.keys() {
            if !record.entries.contains_key(path) {
                bail!("unexpected extra entry in cached extracted bundle: {path}");
            }
        }
        bail!("cached extracted bundle inventory mismatch");
    }

    audit_extracted_symlinks(&root_real, &root_real)?;
    Ok(root)
}

fn find_extracted_subdir(parent: &Path, expected_name: &str, marker_rel: &str) -> Result<String> {
    if parent.join(marker_rel).is_file() {
        return Ok(String::new());
    }
    let direct = parent.join(expected_name);
    if direct.join(marker_rel).is_file() {
        return Ok(expected_name.to_owned());
    }
    let mut dirs = Vec::new();
    for entry in fs::read_dir(parent).with_context(|| format!("listing {}", parent.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.file_name());
        }
    }
    if dirs.len() == 1 {
        let name = dirs[0].to_string_lossy().into_owned();
        if parent.join(&name).join(marker_rel).is_file() {
            return Ok(name);
        }
    }
    bail!(
        "extracted archive in {} did not contain {marker_rel}",
        parent.display()
    );
}

fn promote_stage_dir(stage_dir: tempfile::TempDir, final_dir: &Path) -> Result<()> {
    match fs::rename(stage_dir.path(), final_dir) {
        Ok(()) => {
            let _ = stage_dir.keep();
            Ok(())
        }
        Err(err) => {
            if final_dir.is_dir() {
                // Another process won the race; drop cleans up stage_dir.
                return Ok(());
            }
            Err(err).with_context(|| {
                format!(
                    "promoting staged release {} -> {}",
                    stage_dir.path().display(),
                    final_dir.display()
                )
            })
        }
    }
}

fn verify_engine_cache_dir(
    dir: &Path,
    tag: &str,
    platform: HostPlatform,
    cache_hit: bool,
) -> Result<EngineRelease> {
    if let Some((bin_name, kernel_name, initrd_name)) = platform.linux_engine_assets() {
        let required = [bin_name, kernel_name, initrd_name];
        let (outer, binary, sums) = load_and_verify_cached_manifests(dir, tag, &required)?;
        let effective = binary.as_ref().unwrap_or(&outer);
        for (name, expected_sha, expected_size) in
            validate_required_assets_in_manifest(effective, &sums, &required)?
        {
            let path = dir.join(name);
            let meta = fs::metadata(&path)
                .with_context(|| format!("cached release asset missing: {}", path.display()))?;
            ensure!(meta.is_file(), "cached release asset is not a file: {}", path.display());
            if name == bin_name {
                ensure!(
                    is_owner_executable(&meta),
                    "cached falsim binary {} is not executable",
                    path.display()
                );
            }
            let (actual_sha, actual_size) = sha256_and_size_file(&path)?;
            ensure!(
                actual_size == expected_size,
                "cached asset size mismatch for {}: got {actual_size}, expected {expected_size}",
                path.display()
            );
            ensure!(
                actual_sha == expected_sha,
                "cached asset SHA-256 mismatch for {}: got {actual_sha}, expected {expected_sha}",
                path.display()
            );
        }
        return Ok(EngineRelease {
            dir: dir.to_path_buf(),
            bin: dir.join(bin_name),
            kernel: dir.join(kernel_name),
            initrd: dir.join(initrd_name),
            tag: outer.tag.clone(),
            binary_tag: effective.tag.clone(),
            commit: outer.commit,
            cache_hit,
        });
    }

    // macOS aarch64 tarball bundle.
    const DARWIN_ARCHIVE: &str = "falsim-aarch64-darwin.tar.gz";
    let required = [DARWIN_ARCHIVE];
    let (outer, binary, sums) = load_and_verify_cached_manifests(dir, tag, &required)?;
    let effective = binary.as_ref().unwrap_or(&outer);
    let root = verify_extracted_record(
        dir,
        effective,
        &sums,
        DARWIN_ARCHIVE,
        &["bin/falsim", "libexec/falsim"],
        &["share/falsim/Image", "share/falsim/initrd"],
        &[],
    )?;
    Ok(EngineRelease {
        dir: dir.to_path_buf(),
        bin: root.join("bin/falsim"),
        kernel: root.join("share/falsim/Image"),
        initrd: root.join("share/falsim/initrd"),
        tag: outer.tag.clone(),
        binary_tag: effective.tag.clone(),
        commit: outer.commit,
        cache_hit,
    })
}

/// Ensures the matching prebuilt Falsim engine binary and guest images for
/// `v<version>` are present and SHA-256-verified in
/// `<cache_dir>/releases/v<version>/<platform_key>/`.
pub fn ensure_engine_release(
    version: &str,
    platform: HostPlatform,
    config: &FetchConfig,
) -> Result<EngineRelease> {
    let tag = format!("v{}", version.trim());
    validate_tag(&tag)?;
    let platform_key = platform.engine_cache_key();
    let tag_dir = config.cache_dir.join("releases").join(&tag);
    let final_dir = tag_dir.join(platform_key);

    // Lock-free fast path on warm cache hit.
    if final_dir.exists() {
        return verify_engine_cache_dir(&final_dir, &tag, platform, true).with_context(|| {
            format!(
                "cached Falsim release {} failed integrity verification; delete {} to re-fetch",
                final_dir.display(),
                final_dir.display()
            )
        });
    }

    let _lock = acquire_dir_lock(&tag_dir, platform_key)?;
    if final_dir.exists() {
        return verify_engine_cache_dir(&final_dir, &tag, platform, true).with_context(|| {
            format!(
                "cached Falsim release {} failed integrity verification; delete {} to re-fetch",
                final_dir.display(),
                final_dir.display()
            )
        });
    }

    if config.offline {
        bail!(
            "Falsim release {tag} ({platform_key}) is not cached at {} and {ENV_OFFLINE} is set; \
             set FALSIM_BIN (and FALSIM_KERNEL/FALSIM_INITRD if not bundled), \
             pre-populate {}, or unset {ENV_OFFLINE}",
            final_dir.display(),
            final_dir.display()
        );
    }

    let stage_dir = create_private_stage_dir(&tag_dir, &format!(".{platform_key}.staging-"))?;
    let agent = build_http_agent(config.https_only());

    if let Some((bin_name, kernel_name, initrd_name)) = platform.linux_engine_assets() {
        let required = [bin_name, kernel_name, initrd_name];
        let fetched = fetch_release_manifests(&agent, &tag, &required, config)?;
        let effective_tag = fetched.binary_tag().to_owned();
        let assets = validate_required_assets_in_manifest(
            fetched.effective_manifest(),
            &fetched.sums,
            &required,
        )?;
        for (name, sha, size) in assets {
            let url = format!("{}/{effective_tag}/{name}", config.base_url);
            download_verified_asset(&agent, &url, &stage_dir.path().join(name), sha, size, config)?;
        }
        set_executable(&stage_dir.path().join(bin_name))?;
        write_manifest_files(stage_dir.path(), &fetched)?;
    } else {
        const DARWIN_ARCHIVE: &str = "falsim-aarch64-darwin.tar.gz";
        let required = [DARWIN_ARCHIVE];
        let fetched = fetch_release_manifests(&agent, &tag, &required, config)?;
        let effective_tag = fetched.binary_tag().to_owned();
        let (_, sha, size) = validate_required_assets_in_manifest(
            fetched.effective_manifest(),
            &fetched.sums,
            &required,
        )?[0];
        let archive_path = stage_dir.path().join(DARWIN_ARCHIVE);
        let url = format!("{}/{effective_tag}/{DARWIN_ARCHIVE}", config.base_url);
        download_verified_asset(&agent, &url, &archive_path, sha, size, config)?;

        let bundle_parent = stage_dir.path().join("bundle");
        extract_tar_gz_safe(&archive_path, &bundle_parent)?;
        fs::remove_file(&archive_path)
            .with_context(|| format!("removing staged archive {}", archive_path.display()))?;

        let sub = find_extracted_subdir(&bundle_parent, "falsim-aarch64-darwin", "bin/falsim")?;
        let root_rel = if sub.is_empty() {
            "bundle".to_owned()
        } else {
            format!("bundle/{sub}")
        };
        let root = stage_dir.path().join(&root_rel);
        ensure_owner_executable(&root.join("bin/falsim"))?;
        ensure_owner_executable(&root.join("libexec/falsim"))?;
        let tools_dir = root.join("libexec/falsim-tools");
        if tools_dir.is_dir() {
            for entry in fs::read_dir(&tools_dir)
                .with_context(|| format!("listing {}", tools_dir.display()))?
            {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    ensure_owner_executable(&entry.path())?;
                }
            }
        }

        let record = build_extracted_record(stage_dir.path(), DARWIN_ARCHIVE, sha, size, &root_rel)?;
        fs::write(
            stage_dir.path().join(EXTRACTED_FILE),
            serde_json::to_vec_pretty(&record)?,
        )?;
        write_manifest_files(stage_dir.path(), &fetched)?;
    }

    // Verify staged directory through the exact same verifier before promoting.
    verify_engine_cache_dir(stage_dir.path(), &tag, platform, false)?;
    promote_stage_dir(stage_dir, &final_dir)?;
    verify_engine_cache_dir(&final_dir, &tag, platform, false)
}

fn verify_bpf_toolchain_cache_dir(
    dir: &Path,
    tag: &str,
    asset: &str,
    cache_hit: bool,
) -> Result<BpfToolchainRelease> {
    let required = [asset];
    let (outer, binary, sums) = load_and_verify_cached_manifests(dir, tag, &required)?;
    let effective = binary.as_ref().unwrap_or(&outer);
    let root = verify_extracted_record(
        dir,
        effective,
        &sums,
        asset,
        &["bin/cargo", "bin/rustc", "bin/bpf-linker"],
        &[BPF_BUNDLE_MARKER],
        &["vendor"],
    )?;
    Ok(BpfToolchainRelease {
        dir: dir.to_path_buf(),
        toolchain_root: root,
        tag: outer.tag.clone(),
        binary_tag: effective.tag.clone(),
        commit: outer.commit,
        cache_hit,
    })
}

fn stage_and_promote_bpf_toolchain(
    agent: &ureq::Agent,
    parent_dir: &Path,
    tag: &str,
    platform_key: &str,
    asset: &str,
    fetched: ResolvedRemoteManifests,
    config: &FetchConfig,
) -> Result<BpfToolchainRelease> {
    let tag_dir = parent_dir.join(tag);
    let final_dir = tag_dir.join(platform_key);
    if final_dir.exists() {
        return verify_bpf_toolchain_cache_dir(&final_dir, tag, asset, true);
    }

    fs::create_dir_all(&tag_dir)
        .with_context(|| format!("creating BPF toolchain directory {}", tag_dir.display()))?;
    let stage_dir = create_private_stage_dir(&tag_dir, &format!(".{platform_key}.staging-"))?;

    let effective_tag = fetched.binary_tag().to_owned();
    let (_, sha, size) = validate_required_assets_in_manifest(
        fetched.effective_manifest(),
        &fetched.sums,
        &[asset],
    )?[0];
    let archive_path = stage_dir.path().join(asset);
    let url = format!("{}/{effective_tag}/{asset}", config.base_url);
    download_verified_asset(agent, &url, &archive_path, sha, size, config)?;

    let extract_parent = stage_dir.path().join("toolchain");
    extract_tar_gz_safe(&archive_path, &extract_parent)?;
    fs::remove_file(&archive_path)
        .with_context(|| format!("removing staged archive {}", archive_path.display()))?;

    let sub = find_extracted_subdir(&extract_parent, "falsim-bpf-toolchain", "bin/rustc")?;
    let root_rel = if sub.is_empty() {
        "toolchain".to_owned()
    } else {
        format!("toolchain/{sub}")
    };
    let root = stage_dir.path().join(&root_rel);
    ensure!(
        root.join("vendor").is_dir(),
        "extracted BPF toolchain {} is missing vendor/",
        root.display()
    );
    for bin in ["bin/cargo", "bin/rustc", "bin/bpf-linker"] {
        ensure_owner_executable(&root.join(bin))?;
    }

    let record = build_extracted_record(stage_dir.path(), asset, sha, size, &root_rel)?;
    fs::write(
        stage_dir.path().join(EXTRACTED_FILE),
        serde_json::to_vec_pretty(&record)?,
    )?;
    write_manifest_files(stage_dir.path(), &fetched)?;

    verify_bpf_toolchain_cache_dir(stage_dir.path(), tag, asset, false)?;
    promote_stage_dir(stage_dir, &final_dir)?;
    verify_bpf_toolchain_cache_dir(&final_dir, tag, asset, false)
}

fn check_cached_bpf_toolchain(
    parent_dir: &Path,
    version_tag: &str,
    commit_tag: Option<&str>,
    short_commit: Option<&str>,
    platform_key: &str,
    asset: &str,
) -> Result<Option<BpfToolchainRelease>> {
    let version_dir = parent_dir.join(version_tag).join(platform_key);
    if version_dir.exists() {
        let verified = verify_bpf_toolchain_cache_dir(&version_dir, version_tag, asset, true)
            .with_context(|| {
                format!(
                    "cached BPF toolchain {} failed integrity verification; delete {} to re-fetch",
                    version_dir.display(),
                    version_dir.display()
                )
            })?;
        let commit_matches = short_commit.is_none_or(|c| verified.commit.starts_with(c));
        if commit_matches {
            return Ok(Some(verified));
        }
    }
    if let Some(ctag) = commit_tag {
        let commit_dir = parent_dir.join(ctag).join(platform_key);
        if commit_dir.exists() {
            let verified = verify_bpf_toolchain_cache_dir(&commit_dir, ctag, asset, true)
                .with_context(|| {
                    format!(
                        "cached BPF toolchain {} failed integrity verification; delete {} to re-fetch",
                        commit_dir.display(),
                        commit_dir.display()
                    )
                })?;
            return Ok(Some(verified));
        }
    }
    Ok(None)
}

/// Ensures the relocatable offline BPF toolchain for this Falsim build is
/// present and SHA-256-verified under `<cache_dir>/bpf-toolchain/<tag>/<arch>/`.
///
/// Checks `v<version>` first (matching tagged releases and crates.io builds),
/// falling back to `sha-<short12>` when the build's commit is newer than
/// `v<version>` or when `v<version>` has not been published yet. Once a
/// `sha-<short12>` manifest exists, missing verification metadata fails closed.
pub fn ensure_bpf_toolchain(
    version: &str,
    short_commit: Option<&str>,
    platform: HostPlatform,
    config: &FetchConfig,
) -> Result<BpfToolchainRelease> {
    let (Some(asset), Some(platform_key)) =
        (platform.bpf_toolchain_asset(), platform.bpf_cache_key())
    else {
        bail!(
            "prebuilt relocatable BPF toolchain archives are only published for Linux x86_64 and aarch64"
        );
    };
    let version_tag = format!("v{}", version.trim());
    validate_tag(&version_tag)?;
    let clean_commit = short_commit
        .map(str::trim)
        .filter(|c| is_lower_hex(c, 12));
    let commit_tag = clean_commit.map(|c| format!("sha-{c}"));
    let parent_dir = config.cache_dir.join("bpf-toolchain");

    // Lock-free fast path on warm cache hit.
    if let Some(hit) = check_cached_bpf_toolchain(
        &parent_dir,
        &version_tag,
        commit_tag.as_deref(),
        clean_commit,
        platform_key,
        asset,
    )? {
        return Ok(hit);
    }

    let _lock = acquire_dir_lock(&parent_dir, &format!("{version_tag}-{platform_key}"))?;
    if let Some(hit) = check_cached_bpf_toolchain(
        &parent_dir,
        &version_tag,
        commit_tag.as_deref(),
        clean_commit,
        platform_key,
        asset,
    )? {
        return Ok(hit);
    }

    if config.offline {
        let target_hint = match &commit_tag {
            Some(ctag) => format!(
                "{} or {}",
                parent_dir.join(&version_tag).join(platform_key).display(),
                parent_dir.join(ctag).join(platform_key).display()
            ),
            None => parent_dir
                .join(&version_tag)
                .join(platform_key)
                .display()
                .to_string(),
        };
        bail!(
            "BPF toolchain is not cached at {target_hint} and {ENV_OFFLINE} is set; \
             set FALSIM_BPF_TOOLCHAIN_DIR, install rustup + bpf-linker locally, \
             use --backend hotbed, or unset {ENV_OFFLINE}"
        );
    }

    let agent = build_http_agent(config.https_only());
    let version_url = format!("{}/{version_tag}/{MANIFEST_FILE}", config.base_url);
    match fetch_bytes_bounded(&agent, &version_url, MAX_META_BYTES, config) {
        Ok(ver_outer_raw) => {
            let ver_outer = parse_and_validate_manifest(&ver_outer_raw, &version_tag)?;
            let exact_commit =
                clean_commit.is_none_or(|c| ver_outer.commit.starts_with(c));
            if !exact_commit
                && let Some(ctag) = commit_tag.as_deref()
            {
                let sha_manifest_url = format!("{}/{ctag}/{MANIFEST_FILE}", config.base_url);
                match fetch_bytes_bounded(&agent, &sha_manifest_url, MAX_META_BYTES, config) {
                    Ok(sha_outer_raw) => {
                        // Snapshot manifest exists: complete verification strictly
                        // without falling back to an older release on missing SHA256SUMS.
                        let sha_outer = parse_and_validate_manifest(&sha_outer_raw, ctag)?;
                        let sha_fetched = complete_release_manifests(
                            &agent,
                            ctag,
                            sha_outer_raw,
                            sha_outer,
                            &[asset],
                            config,
                        )?;
                        return stage_and_promote_bpf_toolchain(
                            &agent,
                            &parent_dir,
                            ctag,
                            platform_key,
                            asset,
                            sha_fetched,
                            config,
                        );
                    }
                    Err(err) if err.downcast_ref::<HttpNotFound>().is_some() => {
                        // Unpublished local/branch commit: fall back to v<version>.
                    }
                    Err(err) => return Err(err),
                }
            }
            let ver_fetched = complete_release_manifests(
                &agent,
                &version_tag,
                ver_outer_raw,
                ver_outer,
                &[asset],
                config,
            )?;
            stage_and_promote_bpf_toolchain(
                &agent,
                &parent_dir,
                &version_tag,
                platform_key,
                asset,
                ver_fetched,
                config,
            )
        }
        Err(err) if err.downcast_ref::<HttpNotFound>().is_some() => {
            if let Some(ctag) = commit_tag.as_deref() {
                let sha_fetched = fetch_release_manifests(&agent, ctag, &[asset], config)?;
                return stage_and_promote_bpf_toolchain(
                    &agent,
                    &parent_dir,
                    ctag,
                    platform_key,
                    asset,
                    sha_fetched,
                    config,
                );
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// Extracts a 12-character lowercase hex commit prefix from `falsim --version`
/// or `falsim_core::VERSION` strings such as `"0.11.2 (daa108c35724)"`.
pub fn parse_short_commit(version_str: &str) -> Option<&str> {
    let (_, rest) = version_str.split_once('(')?;
    let inner = rest.strip_suffix(')')?.trim();
    is_lower_hex(inner, 12).then_some(inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use flate2::Compression;
    use flate2::write::GzEncoder;

    struct MockHttpServer {
        base_url: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockHttpServer {
        fn start(routes: BTreeMap<String, (u16, Vec<u8>)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let routes = Arc::new(routes);
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));

            let r_clone = Arc::clone(&routes);
            let req_clone = Arc::clone(&requests);
            let stop_clone = Arc::clone(&stop);

            let handle = thread::spawn(move || {
                while !stop_clone.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut req_line = String::new();
                            if reader.read_line(&mut req_line).is_err() {
                                continue;
                            }
                            loop {
                                let mut hdr = String::new();
                                match reader.read_line(&mut hdr) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                                    Ok(_) => {}
                                }
                            }
                            let path = req_line
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("/")
                                .to_owned();
                            req_clone.lock().unwrap().push(path.clone());
                            let (status, body) = r_clone
                                .get(&path)
                                .cloned()
                                .unwrap_or_else(|| (404, b"not found".to_vec()));
                            let reason = match status {
                                200 => "OK",
                                404 => "Not Found",
                                500 => "Internal Server Error",
                                _ => "Status",
                            };
                            let header = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&body);
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                base_url: format!("http://{addr}"),
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn request_count_for(&self, path: &str) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|p| p.as_str() == path)
                .count()
        }
    }

    impl Drop for MockHttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn sha256_bytes(data: &[u8]) -> String {
        hex_lower(&Sha256::digest(data))
    }

    type TarEntrySpec<'a> = (&'a str, tar::EntryType, u32, &'a [u8], Option<&'a str>);

    fn make_tar_gz(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            for (path, entry_type, mode, data, link_name) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(*entry_type);
                hdr.set_mode(*mode);
                hdr.set_size(if entry_type.is_file() {
                    data.len() as u64
                } else {
                    0
                });
                hdr.set_cksum();
                if let Some(link) = link_name {
                    builder
                        .append_link(&mut hdr, Path::new(path), Path::new(link))
                        .unwrap();
                } else if entry_type.is_file() {
                    builder.append_data(&mut hdr, Path::new(path), *data).unwrap();
                } else {
                    builder
                        .append_data(&mut hdr, Path::new(path), io::empty())
                        .unwrap();
                }
            }
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    fn make_raw_tar_gz_with_unsafe_header(
        path_bytes: &[u8],
        entry_type: tar::EntryType,
        link_bytes: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut block = [0u8; 512];
        block[..path_bytes.len()].copy_from_slice(path_bytes);
        block[100..108].copy_from_slice(b"0000755\0");
        block[108..116].copy_from_slice(b"0000000\0");
        block[116..124].copy_from_slice(b"0000000\0");
        block[124..136].copy_from_slice(b"00000000000\0");
        block[136..148].copy_from_slice(b"00000000001\0");
        block[148..156].copy_from_slice(b"        ");
        block[156] = entry_type.as_byte();
        if let Some(link) = link_bytes {
            block[157..157 + link.len()].copy_from_slice(link);
        }
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        let cksum: u32 = block.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        block[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut raw_tar = Vec::with_capacity(512 * 3);
        raw_tar.extend_from_slice(&block);
        raw_tar.extend_from_slice(&[0u8; 1024]);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&raw_tar).unwrap();
        gz.finish().unwrap()
    }

    fn add_full_release_routes(
        routes: &mut BTreeMap<String, (u16, Vec<u8>)>,
        tag: &str,
        commit: &str,
        assets: &[(&str, Vec<u8>)],
    ) {
        let mut manifest_assets = serde_json::Map::new();
        let mut sums = String::new();
        for (name, bytes) in assets {
            let sha = sha256_bytes(bytes);
            manifest_assets.insert(
                (*name).to_owned(),
                serde_json::json!({
                    "sha256": sha,
                    "size": bytes.len(),
                }),
            );
            sums.push_str(&format!("{sha}  {name}\n"));
            routes.insert(format!("/{tag}/{name}"), (200, bytes.clone()));
        }
        let manifest = serde_json::json!({
            "schema_version": 1,
            "mode": if tag.starts_with("sha-") { "snapshot" } else { "release" },
            "tag": tag,
            "version": tag.trim_start_matches('v'),
            "commit": commit,
            "short_commit": &commit[..12],
            "assets": manifest_assets,
        });
        routes.insert(
            format!("/{tag}/{MANIFEST_FILE}"),
            (200, serde_json::to_vec(&manifest).unwrap()),
        );
        routes.insert(
            format!("/{tag}/{SHA256SUMS_FILE}"),
            (200, sums.into_bytes()),
        );
    }

    fn sample_bpf_tarball() -> Vec<u8> {
        make_tar_gz(&[
            ("falsim-bpf-toolchain", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-bpf-toolchain/.falsim-bpf-toolchain",
                tar::EntryType::Regular,
                0o644,
                b"toolchain=nightly-2026-10-12\n",
                None,
            ),
            ("falsim-bpf-toolchain/bin", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-bpf-toolchain/bin/cargo",
                tar::EntryType::Regular,
                0o755,
                b"cargo-bin",
                None,
            ),
            (
                "falsim-bpf-toolchain/bin/rustc",
                tar::EntryType::Regular,
                0o755,
                b"rustc-bin",
                None,
            ),
            (
                "falsim-bpf-toolchain/bin/bpf-linker",
                tar::EntryType::Regular,
                0o755,
                b"linker-bin",
                None,
            ),
            ("falsim-bpf-toolchain/lib", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-bpf-toolchain/lib/libLLVM.so.20",
                tar::EntryType::Regular,
                0o644,
                b"elf-lib",
                None,
            ),
            (
                "falsim-bpf-toolchain/lib/libLLVM.so",
                tar::EntryType::Symlink,
                0o777,
                b"",
                Some("libLLVM.so.20"),
            ),
            ("falsim-bpf-toolchain/vendor", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-bpf-toolchain/vendor/aya-ebpf.rs",
                tar::EntryType::Regular,
                0o644,
                b"pub fn ok() {}",
                None,
            ),
        ])
    }

    fn sample_darwin_tarball() -> Vec<u8> {
        make_tar_gz(&[
            ("falsim-aarch64-darwin", tar::EntryType::Directory, 0o755, b"", None),
            ("falsim-aarch64-darwin/bin", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-aarch64-darwin/bin/falsim",
                tar::EntryType::Regular,
                0o755,
                b"launcher",
                None,
            ),
            ("falsim-aarch64-darwin/libexec", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-aarch64-darwin/libexec/falsim",
                tar::EntryType::Regular,
                0o755,
                b"mach-o-bin",
                None,
            ),
            (
                "falsim-aarch64-darwin/libexec/falsim-tools",
                tar::EntryType::Directory,
                0o755,
                b"",
                None,
            ),
            (
                "falsim-aarch64-darwin/libexec/falsim-tools/mkfs.erofs",
                tar::EntryType::Regular,
                0o755,
                b"mkfs-erofs",
                None,
            ),
            ("falsim-aarch64-darwin/share/falsim", tar::EntryType::Directory, 0o755, b"", None),
            (
                "falsim-aarch64-darwin/share/falsim/Image",
                tar::EntryType::Regular,
                0o644,
                b"arm64-image",
                None,
            ),
            (
                "falsim-aarch64-darwin/share/falsim/initrd",
                tar::EntryType::Regular,
                0o644,
                b"arm64-initrd",
                None,
            ),
        ])
    }

    const COMMIT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const COMMIT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn linux_engine_fresh_download_then_warm_hit_with_zero_requests() {
        let mut routes = BTreeMap::new();
        add_full_release_routes(
            &mut routes,
            "v0.11.2",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"fake-falsim-bin".to_vec()),
                ("vmlinux-linux-amd64", b"fake-vmlinux".to_vec()),
                ("initrd-linux-amd64", b"fake-initrd".to_vec()),
                ("falsim-linux-arm64", b"fake-arm64-bin".to_vec()),
                ("Image-linux-arm64", b"fake-arm64-image".to_vec()),
                ("initrd-linux-arm64", b"fake-arm64-initrd".to_vec()),
            ],
        );
        let server = MockHttpServer::start(routes);
        let tmp = tempfile::tempdir().unwrap();
        // Pre-populate an npm sibling install under releases/v0.11.2/linux-arm64 to
        // prove Rust's per-platform subdir does not collide with npm or other arches.
        fs::create_dir_all(tmp.path().join("releases/v0.11.2/linux-arm64/bin")).unwrap();
        fs::write(
            tmp.path().join("releases/v0.11.2/linux-arm64/bin/falsim"),
            b"npm-bin",
        )
        .unwrap();

        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap();

        let amd64 = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap();
        assert!(!amd64.cache_hit);
        assert_eq!(amd64.tag, "v0.11.2");
        assert_eq!(amd64.binary_tag, "v0.11.2");
        assert_eq!(amd64.commit, COMMIT_A);
        assert!(amd64.dir.ends_with("releases/v0.11.2/rust-linux-amd64"));
        assert_eq!(fs::read(&amd64.bin).unwrap(), b"fake-falsim-bin");
        assert_eq!(fs::read(&amd64.kernel).unwrap(), b"fake-vmlinux");
        assert_eq!(fs::read(&amd64.initrd).unwrap(), b"fake-initrd");

        // Second architecture in the same cache directory succeeds independently.
        let arm64 = ensure_engine_release("0.11.2", HostPlatform::LinuxAarch64, &cfg).unwrap();
        assert!(!arm64.cache_hit);
        assert!(arm64.dir.ends_with("releases/v0.11.2/rust-linux-arm64"));
        assert_eq!(fs::read(&arm64.bin).unwrap(), b"fake-arm64-bin");
        let after_first = server.request_count();

        // Warm cache hits make zero HTTP requests, even in offline mode.
        let offline_cfg =
            FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, true).unwrap();
        let second =
            ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &offline_cfg).unwrap();
        assert!(second.cache_hit);
        assert_eq!(second.bin, amd64.bin);
        assert_eq!(server.request_count(), after_first);

        // Losing execute permission on a cached binary fails warm verification.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&amd64.bin, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &offline_cfg).is_err()
            );
            fs::set_permissions(&amd64.bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn darwin_engine_tarball_download_extract_full_inventory_and_warm_hit() {
        let mut routes = BTreeMap::new();
        add_full_release_routes(
            &mut routes,
            "v0.11.2",
            COMMIT_A,
            &[("falsim-aarch64-darwin.tar.gz", sample_darwin_tarball())],
        );
        let server = MockHttpServer::start(routes);
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap();

        let first = ensure_engine_release("0.11.2", HostPlatform::DarwinAarch64, &cfg).unwrap();
        assert!(!first.cache_hit);
        assert!(first.bin.is_file());
        assert_eq!(fs::read(&first.kernel).unwrap(), b"arm64-image");
        assert_eq!(fs::read(&first.initrd).unwrap(), b"arm64-initrd");
        let after_first = server.request_count();
        assert_eq!(after_first, 3);

        let second = ensure_engine_release("0.11.2", HostPlatform::DarwinAarch64, &cfg).unwrap();
        assert!(second.cache_hit);
        assert_eq!(server.request_count(), after_first);

        // Tampering with a helper tool in libexec/falsim-tools/ must fail warm verification.
        let helper = first
            .bin
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("libexec/falsim-tools/mkfs.erofs");
        fs::write(&helper, b"tampered-helper").unwrap();
        assert!(ensure_engine_release("0.11.2", HostPlatform::DarwinAarch64, &cfg).is_err());
    }

    #[test]
    fn concurrent_cold_cache_downloads_once_and_all_threads_succeed() {
        let mut routes = BTreeMap::new();
        add_full_release_routes(
            &mut routes,
            "v0.11.2",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"concurrent-bin".to_vec()),
                ("vmlinux-linux-amd64", b"concurrent-kernel".to_vec()),
                ("initrd-linux-amd64", b"concurrent-initrd".to_vec()),
                ("falsim-bpf-toolchain-linux-amd64.tar.gz", sample_bpf_tarball()),
            ],
        );
        let server = MockHttpServer::start(routes);
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Arc::new(
            FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap(),
        );

        let results: Vec<EngineRelease> = thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let cfg = Arc::clone(&cfg);
                    s.spawn(move || {
                        ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(results.iter().all(|r| r.bin == results[0].bin));
        assert_eq!(server.request_count_for("/v0.11.2/falsim-linux-amd64"), 1);

        let tc_results: Vec<BpfToolchainRelease> = thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let cfg = Arc::clone(&cfg);
                    s.spawn(move || {
                        ensure_bpf_toolchain(
                            "0.11.2",
                            Some(&COMMIT_A[..12]),
                            HostPlatform::LinuxX86_64,
                            &cfg,
                        )
                        .unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(tc_results.iter().all(|r| r.toolchain_root == tc_results[0].toolchain_root));
        assert_eq!(
            server.request_count_for("/v0.11.2/falsim-bpf-toolchain-linux-amd64.tar.gz"),
            1
        );
    }

    #[test]
    fn reused_binaries_follows_binary_release_tag_for_engine_and_bpf_toolchain() {
        let mut routes = BTreeMap::new();
        let darwin_tar = sample_darwin_tarball();
        let bpf_tar = sample_bpf_tarball();
        add_full_release_routes(
            &mut routes,
            "v0.11.1",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"reused-bin".to_vec()),
                ("vmlinux-linux-amd64", b"reused-kernel".to_vec()),
                ("initrd-linux-amd64", b"reused-initrd".to_vec()),
                ("falsim-aarch64-darwin.tar.gz", darwin_tar.clone()),
                ("falsim-bpf-toolchain-linux-amd64.tar.gz", bpf_tar),
            ],
        );
        let reused_manifest = serde_json::json!({
            "schema_version": 1,
            "mode": "release",
            "tag": "v0.11.2",
            "version": "0.11.2",
            "npm_version": "0.11.2",
            "binary_release_tag": "v0.11.1",
            "reused_binaries": true,
            "commit": COMMIT_B,
            "short_commit": &COMMIT_B[..12],
            "assets": {
                "falsim-aarch64-darwin.tar.gz": { "sha256": sha256_bytes(&darwin_tar) },
            }
        });
        routes.insert(
            format!("/v0.11.2/{MANIFEST_FILE}"),
            (200, serde_json::to_vec(&reused_manifest).unwrap()),
        );

        let server = MockHttpServer::start(routes);
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap();

        let eng = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap();
        assert_eq!(eng.tag, "v0.11.2");
        assert_eq!(eng.binary_tag, "v0.11.1");
        assert_eq!(fs::read(&eng.bin).unwrap(), b"reused-bin");
        let after_eng = server.request_count();
        let eng_hit = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap();
        assert!(eng_hit.cache_hit);
        assert_eq!(server.request_count(), after_eng);

        let tc = ensure_bpf_toolchain(
            "0.11.2",
            Some(&COMMIT_B[..12]),
            HostPlatform::LinuxX86_64,
            &cfg,
        )
        .unwrap();
        assert_eq!(tc.tag, "v0.11.2");
        assert_eq!(tc.binary_tag, "v0.11.1");
        assert!(tc.toolchain_root.join("bin/bpf-linker").is_file());
        let after_tc = server.request_count();
        let tc_hit = ensure_bpf_toolchain(
            "0.11.2",
            Some(&COMMIT_B[..12]),
            HostPlatform::LinuxX86_64,
            &cfg,
        )
        .unwrap();
        assert!(tc_hit.cache_hit);
        assert_eq!(server.request_count(), after_tc);

        // Tampering with a vendored source or lib file inside cached BPF toolchain fails closed.
        fs::write(tc.toolchain_root.join("lib/libLLVM.so.20"), b"corrupt").unwrap();
        assert!(
            ensure_bpf_toolchain(
                "0.11.2",
                Some(&COMMIT_B[..12]),
                HostPlatform::LinuxX86_64,
                &cfg,
            )
            .is_err()
        );
    }

    #[test]
    fn bpf_toolchain_resolves_sha_snapshot_and_fails_closed_when_snapshot_sums_missing() {
        let mut routes = BTreeMap::new();
        add_full_release_routes(
            &mut routes,
            "v0.11.1",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"old".to_vec()),
                ("falsim-bpf-toolchain-linux-amd64.tar.gz", sample_bpf_tarball()),
                ("falsim-bpf-toolchain-linux-arm64.tar.gz", sample_bpf_tarball()),
            ],
        );
        let sha_tag = format!("sha-{}", &COMMIT_B[..12]);
        add_full_release_routes(
            &mut routes,
            &sha_tag,
            COMMIT_B,
            &[
                ("falsim-bpf-toolchain-linux-amd64.tar.gz", sample_bpf_tarball()),
                ("falsim-bpf-toolchain-linux-arm64.tar.gz", sample_bpf_tarball()),
            ],
        );

        // Case 1: Both amd64 and arm64 coexist in bpf-toolchain/sha-.../<arch>/.
        let server = MockHttpServer::start(routes.clone());
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap();

        let tc_arm64 = ensure_bpf_toolchain(
            "0.11.1",
            Some(&COMMIT_B[..12]),
            HostPlatform::LinuxAarch64,
            &cfg,
        )
        .unwrap();
        assert_eq!(tc_arm64.tag, sha_tag);
        assert!(tc_arm64.dir.ends_with(format!("bpf-toolchain/{sha_tag}/linux-arm64")));
        let tc_amd64 = ensure_bpf_toolchain(
            "0.11.1",
            Some(&COMMIT_B[..12]),
            HostPlatform::LinuxX86_64,
            &cfg,
        )
        .unwrap();
        assert_eq!(tc_amd64.tag, sha_tag);
        assert!(tc_amd64.dir.ends_with(format!("bpf-toolchain/{sha_tag}/linux-amd64")));
        let after_both = server.request_count();
        assert!(
            ensure_bpf_toolchain(
                "0.11.1",
                Some(&COMMIT_B[..12]),
                HostPlatform::LinuxAarch64,
                &cfg,
            )
            .unwrap()
            .cache_hit
        );
        assert_eq!(server.request_count(), after_both);

        // Case 2: Once sha-<12>/manifest.json returns 200, a missing SHA256SUMS
        // (404) must fail closed rather than silently falling back to v0.11.1.
        let mut incomplete_routes = routes.clone();
        incomplete_routes.remove(&format!("/{sha_tag}/{SHA256SUMS_FILE}"));
        let server2 = MockHttpServer::start(incomplete_routes);
        let tmp2 = tempfile::tempdir().unwrap();
        let cfg2 =
            FetchConfig::for_test(tmp2.path().to_path_buf(), &server2.base_url, false).unwrap();
        assert!(
            ensure_bpf_toolchain(
                "0.11.1",
                Some(&COMMIT_B[..12]),
                HostPlatform::LinuxX86_64,
                &cfg2,
            )
            .is_err()
        );
        assert!(!tmp2.path().join("bpf-toolchain/v0.11.1/linux-amd64").exists());

        // Case 3: Offline mode must not accept a cached v0.11.1 toolchain built
        // from COMMIT_A when asked for COMMIT_B without an exact-commit cache entry.
        let server3 = MockHttpServer::start(routes);
        let tmp3 = tempfile::tempdir().unwrap();
        let cfg3_online =
            FetchConfig::for_test(tmp3.path().to_path_buf(), &server3.base_url, false).unwrap();
        ensure_bpf_toolchain(
            "0.11.1",
            Some(&COMMIT_A[..12]),
            HostPlatform::LinuxX86_64,
            &cfg3_online,
        )
        .unwrap();
        let cfg3_offline =
            FetchConfig::for_test(tmp3.path().to_path_buf(), &server3.base_url, true).unwrap();
        let err = ensure_bpf_toolchain(
            "0.11.1",
            Some(&COMMIT_B[..12]),
            HostPlatform::LinuxX86_64,
            &cfg3_offline,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("FALSIM_OFFLINE"));
    }

    #[test]
    fn offline_mode_fails_without_any_network_requests() {
        let server = MockHttpServer::start(BTreeMap::new());
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, true).unwrap();

        let err = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap_err();
        assert!(format!("{err:#}").contains("FALSIM_OFFLINE"));
        let err = ensure_bpf_toolchain(
            "0.11.2",
            Some(&COMMIT_A[..12]),
            HostPlatform::LinuxX86_64,
            &cfg,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("FALSIM_OFFLINE"));
        assert_eq!(server.request_count(), 0);
    }

    #[test]
    fn rejects_tampered_binary_and_tampered_tarball_and_tampered_cache() {
        let mut routes = BTreeMap::new();
        add_full_release_routes(
            &mut routes,
            "v0.11.2",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"fake-falsim-bin".to_vec()),
                ("vmlinux-linux-amd64", b"fake-vmlinux".to_vec()),
                ("initrd-linux-amd64", b"fake-initrd".to_vec()),
            ],
        );
        routes.insert(
            "/v0.11.2/falsim-linux-amd64".to_owned(),
            (200, b"FAKE-falsim-bin".to_vec()),
        );
        let server = MockHttpServer::start(routes);
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap();
        let err = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap_err();
        assert!(format!("{err:#}").contains("SHA-256 mismatch"));
        assert!(!tmp.path().join("releases/v0.11.2/rust-linux-amd64").exists());

        let mut routes2 = BTreeMap::new();
        let mut tampered_tar = sample_bpf_tarball();
        add_full_release_routes(
            &mut routes2,
            "v0.11.2",
            COMMIT_A,
            &[("falsim-bpf-toolchain-linux-amd64.tar.gz", tampered_tar.clone())],
        );
        tampered_tar[0] ^= 0xff;
        routes2.insert(
            "/v0.11.2/falsim-bpf-toolchain-linux-amd64.tar.gz".to_owned(),
            (200, tampered_tar),
        );
        let server2 = MockHttpServer::start(routes2);
        let cfg2 =
            FetchConfig::for_test(tmp.path().to_path_buf(), &server2.base_url, false).unwrap();
        let err = ensure_bpf_toolchain(
            "0.11.2",
            Some(&COMMIT_A[..12]),
            HostPlatform::LinuxX86_64,
            &cfg2,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("SHA-256 mismatch"));
        assert!(!tmp.path().join("bpf-toolchain/v0.11.2/linux-amd64").exists());

        let mut routes3 = BTreeMap::new();
        add_full_release_routes(
            &mut routes3,
            "v0.11.2",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"clean-bin".to_vec()),
                ("vmlinux-linux-amd64", b"clean-kernel".to_vec()),
                ("initrd-linux-amd64", b"clean-initrd".to_vec()),
            ],
        );
        let server3 = MockHttpServer::start(routes3);
        let cfg3 =
            FetchConfig::for_test(tmp.path().to_path_buf(), &server3.base_url, false).unwrap();
        let eng = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg3).unwrap();
        fs::write(&eng.bin, b"evil!-bin").unwrap();
        let err = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg3).unwrap_err();
        assert!(format!("{err:#}").contains("SHA-256 mismatch"));
    }

    #[test]
    fn rejects_manifest_contract_violations_sha256sums_errors_and_bad_urls() {
        let mut routes = BTreeMap::new();
        add_full_release_routes(
            &mut routes,
            "v0.11.2",
            COMMIT_A,
            &[
                ("falsim-linux-amd64", b"bin".to_vec()),
                ("vmlinux-linux-amd64", b"kern".to_vec()),
                ("initrd-linux-amd64", b"initrd".to_vec()),
            ],
        );
        let bad_sums = format!(
            "{}  falsim-linux-amd64\n{}  vmlinux-linux-amd64\n{}  initrd-linux-amd64\n",
            "0".repeat(64),
            sha256_bytes(b"kern"),
            sha256_bytes(b"initrd"),
        );
        routes.insert(format!("/v0.11.2/{SHA256SUMS_FILE}"), (200, bad_sums.into_bytes()));
        let server = MockHttpServer::start(routes);
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::for_test(tmp.path().to_path_buf(), &server.base_url, false).unwrap();
        let err = ensure_engine_release("0.11.2", HostPlatform::LinuxX86_64, &cfg).unwrap_err();
        assert!(format!("{err:#}").contains("checksum mismatch"));

        // Tag mismatch, mode mismatch, and snapshot reused_binaries are all rejected.
        let bad_tag = serde_json::json!({
            "schema_version": 1,
            "mode": "release",
            "tag": "v0.11.1",
            "commit": COMMIT_A,
            "assets": {},
        });
        assert!(
            parse_and_validate_manifest(&serde_json::to_vec(&bad_tag).unwrap(), "v0.11.2").is_err()
        );

        let wrong_mode = serde_json::json!({
            "schema_version": 1,
            "mode": "snapshot",
            "tag": "v0.11.2",
            "commit": COMMIT_A,
            "assets": {},
        });
        assert!(
            parse_and_validate_manifest(&serde_json::to_vec(&wrong_mode).unwrap(), "v0.11.2")
                .is_err()
        );

        let sha_tag = format!("sha-{}", &COMMIT_A[..12]);
        let snapshot_reuse = serde_json::json!({
            "schema_version": 1,
            "mode": "snapshot",
            "tag": sha_tag,
            "commit": COMMIT_A,
            "reused_binaries": true,
            "binary_release_tag": "v0.11.1",
            "assets": {},
        });
        assert!(
            parse_and_validate_manifest(&serde_json::to_vec(&snapshot_reuse).unwrap(), &sha_tag)
                .is_err()
        );

        let hex = "a".repeat(64);
        assert!(parse_sha256sums(format!("{hex}  ../evil\n").as_bytes(), &[]).is_err());
        assert!(parse_sha256sums(format!("{hex}  sub/file\n").as_bytes(), &[]).is_err());
        assert!(parse_sha256sums(format!("{hex}  ..\n").as_bytes(), &[]).is_err());
        assert!(parse_sha256sums(format!("{hex}  a\n{hex}  a\n").as_bytes(), &["a"]).is_err());
        assert!(parse_sha256sums(b"not-a-valid-line\n", &[]).is_err());

        for bad_url in [
            "file:///etc/passwd",
            "https://",
            "https://user:pass@example.com/releases",
            "https://example.com/releases?x=1",
            "https://example.com/releases#frag",
        ] {
            assert!(
                validate_release_base_url(bad_url).is_err(),
                "expected URL validation error for {bad_url:?}"
            );
        }

        // Mixed-case HTTPS scheme normalizes to lowercase and keeps https_only enabled.
        let mixed = validate_release_base_url("HTTPS://Example.COM/releases/").unwrap();
        assert_eq!(mixed, "https://Example.COM/releases");
        let https_cfg =
            FetchConfig::for_test(tmp.path().to_path_buf(), "HTTPS://example.com/releases", false)
                .unwrap();
        assert!(https_cfg.https_only());

        // HTTPS-only agent refuses plain HTTP URLs (including downgrades across redirects).
        let https_agent = build_http_agent(true);
        let http_err = https_agent
            .get(&format!("{}/v0.11.2/{MANIFEST_FILE}", server.base_url))
            .call();
        assert!(http_err.is_err(), "https_only agent must reject http:// URL");
    }

    #[test]
    fn extract_tar_gz_safe_rejects_traversal_duplicates_dangling_links_limits_and_bad_modes() {
        let tmp = tempfile::tempdir().unwrap();

        let cases: &[(&str, Vec<u8>)] = &[
            (
                "dotdot-path",
                make_raw_tar_gz_with_unsafe_header(b"../escape.txt", tar::EntryType::Regular, None),
            ),
            (
                "abs-path",
                make_raw_tar_gz_with_unsafe_header(b"/etc/passwd", tar::EntryType::Regular, None),
            ),
            (
                "abs-symlink",
                make_raw_tar_gz_with_unsafe_header(
                    b"a/link",
                    tar::EntryType::Symlink,
                    Some(b"/etc/passwd"),
                ),
            ),
            (
                "escaping-rel-symlink",
                make_raw_tar_gz_with_unsafe_header(
                    b"a/link",
                    tar::EntryType::Symlink,
                    Some(b"../../escape"),
                ),
            ),
            (
                "dangling-symlink",
                make_tar_gz(&[("a/link", tar::EntryType::Symlink, 0o777, b"", Some("missing"))]),
            ),
            (
                "cyclic-symlink",
                make_tar_gz(&[
                    ("a/one", tar::EntryType::Symlink, 0o777, b"", Some("two")),
                    ("a/two", tar::EntryType::Symlink, 0o777, b"", Some("one")),
                ]),
            ),
            (
                "escaping-hardlink",
                make_raw_tar_gz_with_unsafe_header(
                    b"a/hard",
                    tar::EntryType::Link,
                    Some(b"../escape"),
                ),
            ),
            (
                "duplicate-file",
                make_tar_gz(&[
                    ("a/file.txt", tar::EntryType::Regular, 0o644, b"first", None),
                    ("a/file.txt", tar::EntryType::Regular, 0o644, b"second", None),
                ]),
            ),
            (
                "fifo-node",
                make_raw_tar_gz_with_unsafe_header(b"a/pipe", tar::EntryType::Fifo, None),
            ),
            (
                "write-through-symlink",
                make_tar_gz(&[
                    ("sub", tar::EntryType::Directory, 0o755, b"", None),
                    ("link", tar::EntryType::Symlink, 0o777, b"", Some("sub")),
                    ("link/file.txt", tar::EntryType::Regular, 0o644, b"hi", None),
                ]),
            ),
        ];

        for (label, bytes) in cases {
            let archive = tmp.path().join(format!("{label}.tar.gz"));
            let dest = tmp.path().join(format!("out-{label}"));
            fs::write(&archive, bytes).unwrap();
            assert!(
                extract_tar_gz_safe(&archive, &dest).is_err(),
                "expected safe extractor to reject case {label}"
            );
        }

        // Decoded stream byte budget rejects metadata-heavy empty-file archives too.
        let many_empty = make_tar_gz(&[
            ("d/1", tar::EntryType::Regular, 0o644, b"", None),
            ("d/2", tar::EntryType::Regular, 0o644, b"", None),
            ("d/3", tar::EntryType::Regular, 0o644, b"", None),
        ]);
        let empty_archive = tmp.path().join("many-empty.tar.gz");
        fs::write(&empty_archive, &many_empty).unwrap();
        assert!(
            extract_tar_gz_safe_with_limits(&empty_archive, &tmp.path().join("lim-bytes"), 1024, 100)
                .is_err()
        );
        assert!(
            extract_tar_gz_safe_with_limits(
                &empty_archive,
                &tmp.path().join("lim-entries"),
                1024 * 1024,
                2
            )
            .is_err()
        );

        // File and directory modes strip group/other write and special bits without broadening exec.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm_archive = tmp.path().join("perms.tar.gz");
            let perm_bytes = make_tar_gz(&[
                ("dir777", tar::EntryType::Directory, 0o1777, b"", None),
                ("dir777/world_write", tar::EntryType::Regular, 0o4777, b"a", None),
                ("dir777/owner_exec", tar::EntryType::Regular, 0o700, b"b", None),
                ("dir777/group_exec", tar::EntryType::Regular, 0o4750, b"c", None),
            ]);
            fs::write(&perm_archive, perm_bytes).unwrap();
            let perm_dest = tmp.path().join("out-perms");
            extract_tar_gz_safe(&perm_archive, &perm_dest).unwrap();

            let dir_mode = fs::metadata(perm_dest.join("dir777"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(dir_mode, 0o755);
            let f1_mode = fs::metadata(perm_dest.join("dir777/world_write"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(f1_mode, 0o755);
            let f2_mode = fs::metadata(perm_dest.join("dir777/owner_exec"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(f2_mode, 0o700);
            let f3_mode = fs::metadata(perm_dest.join("dir777/group_exec"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(f3_mode, 0o750);

            let stage = create_private_stage_dir(tmp.path(), ".priv-").unwrap();
            let stage_mode = fs::metadata(stage.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(stage_mode, 0o700);

            // ensure_owner_executable preserves owner-only permissions without broadening to 0755.
            let owner_only = perm_dest.join("dir777/owner_exec");
            fs::set_permissions(&owner_only, fs::Permissions::from_mode(0o600)).unwrap();
            ensure_owner_executable(&owner_only).unwrap();
            let after_exec = fs::metadata(&owner_only).unwrap().permissions().mode() & 0o777;
            assert_eq!(after_exec, 0o700);
        }

        // Corrupted gzip CRC32 trailer after tar EOF blocks must be rejected.
        let mut bad_crc = make_tar_gz(&[("ok.txt", tar::EntryType::Regular, 0o644, b"hello", None)]);
        let len = bad_crc.len();
        bad_crc[len - 6] ^= 0xff;
        let bad_crc_archive = tmp.path().join("bad-crc.tar.gz");
        fs::write(&bad_crc_archive, &bad_crc).unwrap();
        assert!(extract_tar_gz_safe(&bad_crc_archive, &tmp.path().join("out-bad-crc")).is_err());
    }
}
