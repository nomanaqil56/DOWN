//! Service manifest discovery, parsing, and security validation (`service-manifest.md`).

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use down_runtime::config::{ConfigOptions, KeyValueConfig};
use down_runtime::error::{DownError, Result};
use down_runtime::ipc::MAX_UNIX_PATH_LEN;

pub const DEFAULT_SERVICES_DIR: &str = "/etc/down/services";
pub const DEFAULT_PASSWD_PATH: &str = "/etc/passwd";
pub const DEFAULT_GROUP_PATH: &str = "/etc/group";
pub const RUN_DOWN_DIR: &str = "/run/down";

pub const MAX_MANIFEST_BYTES: usize = 8 * 1024;
pub const MAX_KEY_LEN: usize = 32;
pub const MAX_VALUE_LEN: usize = 512;
pub const MAX_SERVICE_ID_LEN: usize = 32;
pub const MAX_EXEC_PATH_LEN: usize = 256;
pub const MAX_ARGS: usize = 16;
pub const MAX_ARGS_BYTES: usize = 512;
pub const MAX_DEPS: usize = 16;
pub const MAX_MANAGED_SOCKETS: usize = 16;
pub const MAX_SUPPLEMENTARY_GROUPS: usize = 64;

pub const MIN_START_TIMEOUT_MS: u64 = 100;
pub const MAX_START_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_START_TIMEOUT_MS: u64 = 5_000;

pub const MIN_STOP_TIMEOUT_MS: u64 = 100;
pub const MAX_STOP_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_STOP_TIMEOUT_MS: u64 = 2_000;

pub const MAX_RESTART_LIMIT: u32 = 20;
pub const DEFAULT_RESTART_LIMIT: u32 = 5;

pub const MIN_RESTART_WINDOW_S: u64 = 1;
pub const MAX_RESTART_WINDOW_S: u64 = 3_600;
pub const DEFAULT_RESTART_WINDOW_S: u64 = 30;

pub const MIN_RESTART_DELAY_MS: u64 = 50;
pub const MAX_RESTART_DELAY_MS: u64 = 10_000;
pub const DEFAULT_RESTART_DELAY_MS: u64 = 250;

const O_NOBLOCK_BITS: i32 = 2048;
const O_CLOEXEC_BITS: i32 = 524_288;
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW_BITS: i32 = 0o400_000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW_BITS: i32 = 0o100_000;
#[cfg(target_arch = "x86_64")]
const O_DIRECTORY_BITS: i32 = 0o200_000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY_BITS: i32 = 0o40_000;

const ALLOWED_KEYS: &[&str] = &[
    "SERVICE_ID",
    "EXEC",
    "ARGUMENTS",
    "READINESS_MODE",
    "DEPENDS_ON",
    "WANTS",
    "REQUIRED",
    "START_TIMEOUT",
    "STOP_TIMEOUT",
    "RESTART_POLICY",
    "RESTART_LIMIT",
    "RESTART_WINDOW",
    "RESTART_DELAY",
    "USER",
    "GROUP",
    "MANAGED_SOCKET",
];

const RESERVED_RUN_DOWN_NAMES: &[&str] = &["svcmgr.sock", "notify.sock", "svcmgr.lock", "state"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessMode {
    Notify,
    None,
}

impl ReadinessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    Never,
    OnFailure,
    Always,
}

impl RestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnFailure => "on-failure",
            Self::Always => "always",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestPolicy {
    pub trusted_dir_uid: Option<u32>,
    pub trusted_dir_gid: Option<u32>,
    pub trusted_file_uid: Option<u32>,
    pub trusted_file_gid: Option<u32>,
    pub trusted_exec_uid: Option<u32>,
    pub validate_exec_on_load: bool,
    pub passwd_path: PathBuf,
    pub group_path: PathBuf,
}

impl ManifestPolicy {
    pub fn production() -> Self {
        Self {
            trusted_dir_uid: Some(0),
            trusted_dir_gid: Some(0),
            trusted_file_uid: Some(0),
            trusted_file_gid: Some(0),
            trusted_exec_uid: Some(0),
            validate_exec_on_load: true,
            passwd_path: PathBuf::from(DEFAULT_PASSWD_PATH),
            group_path: PathBuf::from(DEFAULT_GROUP_PATH),
        }
    }

    pub fn for_tests(passwd_path: impl Into<PathBuf>, group_path: impl Into<PathBuf>) -> Self {
        Self {
            trusted_dir_uid: None,
            trusted_dir_gid: None,
            trusted_file_uid: None,
            trusted_file_gid: None,
            trusted_exec_uid: None,
            validate_exec_on_load: true,
            passwd_path: passwd_path.into(),
            group_path: group_path.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceManifest {
    pub service_id: String,
    pub exec: String,
    pub arguments: Vec<String>,
    pub readiness_mode: ReadinessMode,
    pub depends_on: Vec<String>,
    pub wants: Vec<String>,
    pub required: bool,
    pub start_timeout_ms: u64,
    pub stop_timeout_ms: u64,
    pub restart_policy: RestartPolicy,
    pub restart_limit: u32,
    pub restart_window_secs: u64,
    pub restart_delay_ms: u64,
    pub user: String,
    pub group: String,
    pub uid: u32,
    pub gid: u32,
    pub supplementary_gids: Vec<u32>,
    pub managed_sockets: Vec<String>,
}

impl ServiceManifest {
    pub fn managed_socket_filenames(&self) -> impl Iterator<Item = &str> {
        self.managed_sockets
            .iter()
            .filter_map(|p| p.strip_prefix("/run/down/"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidManifest {
    pub unit_id: Option<String>,
    pub path: PathBuf,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveryReport {
    pub valid: Vec<ServiceManifest>,
    pub invalid: Vec<InvalidManifest>,
    pub ignored_entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PasswdEntry {
    name: String,
    uid: u32,
    primary_gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

/// Validates a `SERVICE_ID` according to `service-manifest.md`.
pub fn validate_service_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_SERVICE_ID_LEN {
        return Err(DownError::InvalidInput(
            "SERVICE_ID must be 1..=32 ASCII bytes",
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DownError::InvalidInput(
            "SERVICE_ID contains disallowed characters",
        ));
    }
    if matches!(id, "." | "..") {
        return Err(DownError::InvalidInput("SERVICE_ID cannot be '.' or '..'"));
    }
    Ok(())
}

/// Validates that a `MANAGED_SOCKET` value is a direct child path under `/run/down/`.
pub fn validate_managed_socket(path: &str) -> Result<String> {
    if path.len() > MAX_UNIX_PATH_LEN {
        return Err(DownError::LimitExceeded {
            what: "MANAGED_SOCKET path",
            actual: path.len(),
            limit: MAX_UNIX_PATH_LEN,
        });
    }
    let Some(name) = path.strip_prefix("/run/down/") else {
        return Err(DownError::Config {
            line: 0,
            message: format!("MANAGED_SOCKET '{path}' must start with '/run/down/'"),
        });
    };
    if name.is_empty()
        || name.contains('/')
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DownError::Config {
            line: 0,
            message: format!("MANAGED_SOCKET '{path}' has invalid filename component"),
        });
    }
    if RESERVED_RUN_DOWN_NAMES.contains(&name) {
        return Err(DownError::Config {
            line: 0,
            message: format!("MANAGED_SOCKET '{path}' collides with reserved manager path"),
        });
    }
    Ok(path.to_string())
}

/// Verifies an executable path statically and via `stat` (before launch or on load).
pub fn verify_exec_file(path: &str, trusted_exec_uid: Option<u32>, do_stat: bool) -> Result<()> {
    if path.is_empty() || path.len() > MAX_EXEC_PATH_LEN {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC path must be 1..={MAX_EXEC_PATH_LEN} bytes"),
        });
    }
    if !path.starts_with('/') {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC '{path}' must be an absolute path"),
        });
    }
    if path
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC '{path}' cannot contain whitespace or control bytes"),
        });
    }
    if path.ends_with('/') {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC '{path}' cannot end with '/'"),
        });
    }
    for comp in Path::new(path).components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(DownError::Config {
                line: 0,
                message: format!("EXEC '{path}' cannot contain '.' or '..' components"),
            });
        }
    }
    if !do_stat {
        return Ok(());
    }

    let meta = fs::symlink_metadata(path).map_err(|err| DownError::Config {
        line: 0,
        message: format!("cannot stat EXEC '{path}': {err}"),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC '{path}' must be a regular non-symlink file"),
        });
    }
    let mode = meta.mode();
    if mode & 0o111 == 0 {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC '{path}' is not executable"),
        });
    }
    if mode & 0o022 != 0 {
        return Err(DownError::Config {
            line: 0,
            message: format!("EXEC '{path}' must not be group/world-writable"),
        });
    }
    if let Some(uid) = trusted_exec_uid
        && meta.uid() != uid
    {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "EXEC '{path}' must be owned by uid={uid} (found {})",
                meta.uid()
            ),
        });
    }
    Ok(())
}

/// Discovers and validates all `.service` manifests under `services_dir` safely.
pub fn discover_services(services_dir: &Path, policy: &ManifestPolicy) -> Result<DiscoveryReport> {
    verify_services_dir(services_dir, policy)?;

    let passwd = load_passwd(&policy.passwd_path)?;
    let groups = load_group(&policy.group_path)?;

    let mut entries = Vec::new();
    for entry_res in fs::read_dir(services_dir)? {
        let entry = entry_res?;
        let file_name = entry.file_name();
        let name_lossy = file_name.to_string_lossy().into_owned();
        entries.push((name_lossy, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut report = DiscoveryReport::default();
    for (file_name, path) in entries {
        if !file_name.ends_with(".service") {
            report.ignored_entries.push(file_name);
            continue;
        }
        let stem = &file_name[..file_name.len() - ".service".len()];
        let valid_stem = validate_service_id(stem).ok().map(|_| stem.to_string());

        match parse_service_manifest_with_db(&path, stem, policy, &passwd, &groups) {
            Ok(manifest) => report.valid.push(manifest),
            Err(err) => report.invalid.push(InvalidManifest {
                unit_id: valid_stem,
                path,
                error: err.to_string(),
            }),
        }
    }
    Ok(report)
}

/// Parses and validates a single manifest file directly (resolving users from `policy`).
pub fn parse_service_manifest(path: &Path, policy: &ManifestPolicy) -> Result<ServiceManifest> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(DownError::InvalidInput(
            "manifest path has invalid filename",
        ))?;
    let stem = file_name
        .strip_suffix(".service")
        .ok_or_else(|| DownError::Config {
            line: 0,
            message: format!("manifest '{file_name}' must end with '.service'"),
        })?;
    let passwd = load_passwd(&policy.passwd_path)?;
    let groups = load_group(&policy.group_path)?;
    parse_service_manifest_with_db(path, stem, policy, &passwd, &groups)
}

fn verify_services_dir(services_dir: &Path, policy: &ManifestPolicy) -> Result<()> {
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_BITS | O_DIRECTORY_BITS | O_CLOEXEC_BITS)
        .open(services_dir)?;
    let meta = dir_file.metadata()?;
    if !meta.is_dir() {
        return Err(DownError::InvalidInput("services path is not a directory"));
    }
    let mode = meta.mode();
    if mode & 0o022 != 0 {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "services directory '{}' must not be group/world-writable",
                services_dir.display()
            ),
        });
    }
    if let Some(uid) = policy.trusted_dir_uid
        && meta.uid() != uid
    {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "services directory '{}' must be owned by uid={uid} (found {})",
                services_dir.display(),
                meta.uid()
            ),
        });
    }
    if let Some(gid) = policy.trusted_dir_gid
        && meta.gid() != gid
    {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "services directory '{}' must be owned by gid={gid} (found {})",
                services_dir.display(),
                meta.gid()
            ),
        });
    }
    Ok(())
}

fn read_regular_nofollow_checked(
    path: &Path,
    max_bytes: usize,
    trusted_uid: Option<u32>,
    trusted_gid: Option<u32>,
    max_perm_mask: Option<u32>,
    what: &'static str,
) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_BITS | O_CLOEXEC_BITS | O_NOBLOCK_BITS)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DownError::InvalidInput(
            "manifest target is not a regular file",
        ));
    }
    let mode = meta.mode();
    if let Some(allowed) = max_perm_mask
        && ((mode & 0o7777) & !allowed) != 0
    {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "{what} '{}' permissions {:04o} exceed allowed mask {:04o}",
                path.display(),
                mode & 0o7777,
                allowed
            ),
        });
    }
    if let Some(uid) = trusted_uid
        && meta.uid() != uid
    {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "{what} '{}' must be owned by uid={uid} (found {})",
                path.display(),
                meta.uid()
            ),
        });
    }
    if let Some(gid) = trusted_gid
        && meta.gid() != gid
    {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "{what} '{}' must be owned by gid={gid} (found {})",
                path.display(),
                meta.gid()
            ),
        });
    }
    if meta.len() > max_bytes as u64 {
        return Err(DownError::LimitExceeded {
            what,
            actual: meta.len().min(usize::MAX as u64) as usize,
            limit: max_bytes,
        });
    }
    let limit_plus_one = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    file.take(limit_plus_one).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(DownError::LimitExceeded {
            what,
            actual: buf.len(),
            limit: max_bytes,
        });
    }
    String::from_utf8(buf).map_err(|err| DownError::Config {
        line: 1,
        message: format!("invalid UTF-8 in {what}: {err}"),
    })
}

fn parse_service_manifest_with_db(
    path: &Path,
    expected_stem: &str,
    policy: &ManifestPolicy,
    passwd: &[PasswdEntry],
    groups: &[GroupEntry],
) -> Result<ServiceManifest> {
    let raw = read_regular_nofollow_checked(
        path,
        MAX_MANIFEST_BYTES,
        policy.trusted_file_uid,
        policy.trusted_file_gid,
        Some(0o644),
        "service manifest",
    )?;
    parse_service_manifest_str(&raw, Some(expected_stem), policy, passwd, groups)
}

fn parse_service_manifest_str(
    raw: &str,
    expected_stem: Option<&str>,
    policy: &ManifestPolicy,
    passwd: &[PasswdEntry],
    groups: &[GroupEntry],
) -> Result<ServiceManifest> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(DownError::LimitExceeded {
            what: "service manifest",
            actual: raw.len(),
            limit: MAX_MANIFEST_BYTES,
        });
    }
    let cfg = KeyValueConfig::parse_str_with_options(
        raw,
        ConfigOptions {
            allow_duplicates: false,
            max_bytes: MAX_MANIFEST_BYTES,
        },
    )?;

    for (key, val) in cfg.iter() {
        if key.len() > MAX_KEY_LEN {
            return Err(DownError::LimitExceeded {
                what: "manifest key",
                actual: key.len(),
                limit: MAX_KEY_LEN,
            });
        }
        if !key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(DownError::Config {
                line: 0,
                message: format!("manifest key '{key}' must be UPPER_SNAKE_CASE"),
            });
        }
        if !ALLOWED_KEYS.contains(&key) {
            return Err(DownError::Config {
                line: 0,
                message: format!("unknown manifest key '{key}'"),
            });
        }
        if val.len() > MAX_VALUE_LEN {
            return Err(DownError::LimitExceeded {
                what: "manifest value",
                actual: val.len(),
                limit: MAX_VALUE_LEN,
            });
        }
        if val.bytes().any(|b| b.is_ascii_control()) {
            return Err(DownError::Config {
                line: 0,
                message: format!("manifest key '{key}' contains control character"),
            });
        }
    }

    let service_id = cfg
        .get("SERVICE_ID")
        .ok_or(DownError::Config {
            line: 0,
            message: "missing required SERVICE_ID".to_string(),
        })?
        .to_string();
    validate_service_id(&service_id)?;
    if let Some(stem) = expected_stem
        && service_id != stem
    {
        return Err(DownError::Config {
            line: 0,
            message: format!("SERVICE_ID '{service_id}' does not match filename stem '{stem}'"),
        });
    }

    let exec = cfg
        .get("EXEC")
        .ok_or(DownError::Config {
            line: 0,
            message: "missing required EXEC".to_string(),
        })?
        .to_string();
    verify_exec_file(&exec, policy.trusted_exec_uid, policy.validate_exec_on_load)?;

    let arguments = match cfg.get("ARGUMENTS") {
        Some(raw_args) => parse_arguments(raw_args)?,
        None => Vec::new(),
    };

    let readiness_mode = match cfg.get("READINESS_MODE") {
        None | Some("notify") => ReadinessMode::Notify,
        Some("none") => ReadinessMode::None,
        Some(other) => {
            return Err(DownError::Config {
                line: 0,
                message: format!("invalid READINESS_MODE '{other}'"),
            });
        }
    };

    let depends_on = match cfg.get("DEPENDS_ON") {
        Some(raw_deps) => parse_dep_list(raw_deps, "DEPENDS_ON")?,
        None => Vec::new(),
    };
    let wants = match cfg.get("WANTS") {
        Some(raw_wants) => parse_dep_list(raw_wants, "WANTS")?,
        None => Vec::new(),
    };

    let required = match cfg.get("REQUIRED") {
        None | Some("false") => false,
        Some("true") => true,
        Some(other) => {
            return Err(DownError::Config {
                line: 0,
                message: format!("REQUIRED must be 'true' or 'false' (found '{other}')"),
            });
        }
    };

    let start_timeout_ms = parse_bounded_u64(
        &cfg,
        "START_TIMEOUT",
        DEFAULT_START_TIMEOUT_MS,
        MIN_START_TIMEOUT_MS,
        MAX_START_TIMEOUT_MS,
    )?;
    let stop_timeout_ms = parse_bounded_u64(
        &cfg,
        "STOP_TIMEOUT",
        DEFAULT_STOP_TIMEOUT_MS,
        MIN_STOP_TIMEOUT_MS,
        MAX_STOP_TIMEOUT_MS,
    )?;

    let restart_policy = match cfg.get("RESTART_POLICY") {
        None | Some("on-failure") => RestartPolicy::OnFailure,
        Some("never") => RestartPolicy::Never,
        Some("always") => RestartPolicy::Always,
        Some(other) => {
            return Err(DownError::Config {
                line: 0,
                message: format!("invalid RESTART_POLICY '{other}'"),
            });
        }
    };

    let restart_limit = match cfg.get_u64("RESTART_LIMIT")? {
        None => DEFAULT_RESTART_LIMIT,
        Some(val) if val <= MAX_RESTART_LIMIT as u64 => val as u32,
        Some(val) => {
            return Err(DownError::Config {
                line: 0,
                message: format!("RESTART_LIMIT {val} exceeds maximum {MAX_RESTART_LIMIT}"),
            });
        }
    };
    let restart_window_secs = parse_bounded_u64(
        &cfg,
        "RESTART_WINDOW",
        DEFAULT_RESTART_WINDOW_S,
        MIN_RESTART_WINDOW_S,
        MAX_RESTART_WINDOW_S,
    )?;
    let restart_delay_ms = parse_bounded_u64(
        &cfg,
        "RESTART_DELAY",
        DEFAULT_RESTART_DELAY_MS,
        MIN_RESTART_DELAY_MS,
        MAX_RESTART_DELAY_MS,
    )?;
    if restart_window_secs.saturating_mul(1000) <= restart_delay_ms {
        return Err(DownError::Config {
            line: 0,
            message: format!(
                "RESTART_WINDOW ({restart_window_secs}s) must exceed RESTART_DELAY ({restart_delay_ms}ms)"
            ),
        });
    }

    let user_raw = cfg.get("USER").unwrap_or("root");
    validate_account_token(user_raw, "USER")?;
    let user_entry = resolve_user(user_raw, passwd)?;

    let (group_name, gid) = match cfg.get("GROUP") {
        None => (
            find_group_name_by_gid(user_entry.primary_gid, groups)
                .unwrap_or_else(|| user_entry.primary_gid.to_string()),
            user_entry.primary_gid,
        ),
        Some(raw_group) => {
            validate_account_token(raw_group, "GROUP")?;
            let ge = resolve_group(raw_group, groups)?;
            (ge.name.clone(), ge.gid)
        }
    };

    let managed_sockets = match cfg.get("MANAGED_SOCKET") {
        None => Vec::new(),
        Some(raw_sockets) => parse_managed_sockets(raw_sockets)?,
    };

    let supplementary_gids = resolve_supplementary_gids(&user_entry.name, gid, groups)?;

    Ok(ServiceManifest {
        service_id,
        exec,
        arguments,
        readiness_mode,
        depends_on,
        wants,
        required,
        start_timeout_ms,
        stop_timeout_ms,
        restart_policy,
        restart_limit,
        restart_window_secs,
        restart_delay_ms,
        user: user_entry.name.clone(),
        group: group_name,
        uid: user_entry.uid,
        gid,
        supplementary_gids,
        managed_sockets,
    })
}

fn parse_bounded_u64(
    cfg: &KeyValueConfig,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64> {
    match cfg.get_u64(key)? {
        None => Ok(default),
        Some(val) if (min..=max).contains(&val) => Ok(val),
        Some(val) => Err(DownError::Config {
            line: 0,
            message: format!("{key} value {val} out of bounds [{min}, {max}]"),
        }),
    }
}

fn parse_arguments(raw: &str) -> Result<Vec<String>> {
    if raw.len() > MAX_ARGS_BYTES {
        return Err(DownError::LimitExceeded {
            what: "ARGUMENTS",
            actual: raw.len(),
            limit: MAX_ARGS_BYTES,
        });
    }
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars();

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if q == '"' && ch == '\\' {
                let Some(esc) = chars.next() else {
                    return Err(DownError::Config {
                        line: 0,
                        message: "trailing escape in ARGUMENTS".to_string(),
                    });
                };
                current.push(esc);
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                in_token = true;
                quote = Some(ch);
            }
            c if c.is_ascii_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                current.push(ch);
            }
        }
    }

    if quote.is_some() {
        return Err(DownError::Config {
            line: 0,
            message: "unclosed quote in ARGUMENTS".to_string(),
        });
    }
    if in_token {
        args.push(current);
    }
    if args.len() > MAX_ARGS {
        return Err(DownError::LimitExceeded {
            what: "ARGUMENTS token count",
            actual: args.len(),
            limit: MAX_ARGS,
        });
    }
    Ok(args)
}

fn parse_dep_list(raw: &str, key: &str) -> Result<Vec<String>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(DownError::Config {
                line: 0,
                message: format!("{key} contains an empty dependency item"),
            });
        }
        validate_service_id(trimmed)?;
        if !seen.insert(trimmed.to_string()) {
            return Err(DownError::Config {
                line: 0,
                message: format!("{key} contains duplicate dependency '{trimmed}'"),
            });
        }
        deps.push(trimmed.to_string());
        if deps.len() > MAX_DEPS {
            return Err(DownError::LimitExceeded {
                what: "dependency list",
                actual: deps.len(),
                limit: MAX_DEPS,
            });
        }
    }
    Ok(deps)
}

fn parse_managed_sockets(raw: &str) -> Result<Vec<String>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut sockets = Vec::new();
    let mut seen = HashSet::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(DownError::Config {
                line: 0,
                message: "MANAGED_SOCKET contains empty path item".to_string(),
            });
        }
        let validated = validate_managed_socket(trimmed)?;
        if !seen.insert(validated.clone()) {
            return Err(DownError::Config {
                line: 0,
                message: format!("duplicate MANAGED_SOCKET '{validated}'"),
            });
        }
        sockets.push(validated);
        if sockets.len() > MAX_MANAGED_SOCKETS {
            return Err(DownError::LimitExceeded {
                what: "MANAGED_SOCKET list",
                actual: sockets.len(),
                limit: MAX_MANAGED_SOCKETS,
            });
        }
    }
    Ok(sockets)
}

fn validate_account_token(raw: &str, key: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > MAX_SERVICE_ID_LEN {
        return Err(DownError::Config {
            line: 0,
            message: format!("{key} must be 1..={MAX_SERVICE_ID_LEN} ASCII bytes"),
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DownError::Config {
            line: 0,
            message: format!("{key} '{raw}' contains invalid characters"),
        });
    }
    Ok(())
}

fn load_passwd(path: &Path) -> Result<Vec<PasswdEntry>> {
    let raw = read_regular_nofollow_checked(path, 65_536, None, None, None, "passwd database")?;
    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 4 || parts[0].is_empty() {
            return Err(DownError::Config {
                line: idx + 1,
                message: "malformed passwd entry".to_string(),
            });
        }
        let uid = parts[2].parse::<u32>().map_err(|_| DownError::Config {
            line: idx + 1,
            message: format!("invalid uid in passwd database for '{}'", parts[0]),
        })?;
        let primary_gid = parts[3].parse::<u32>().map_err(|_| DownError::Config {
            line: idx + 1,
            message: format!("invalid gid in passwd database for '{}'", parts[0]),
        })?;
        entries.push(PasswdEntry {
            name: parts[0].to_string(),
            uid,
            primary_gid,
        });
    }
    Ok(entries)
}

fn load_group(path: &Path) -> Result<Vec<GroupEntry>> {
    let raw = read_regular_nofollow_checked(path, 65_536, None, None, None, "group database")?;
    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 4 || parts[0].is_empty() {
            return Err(DownError::Config {
                line: idx + 1,
                message: "malformed group entry".to_string(),
            });
        }
        let gid = parts[2].parse::<u32>().map_err(|_| DownError::Config {
            line: idx + 1,
            message: format!("invalid gid in group database for '{}'", parts[0]),
        })?;
        let mut members = Vec::new();
        if !parts[3].is_empty() {
            for member in parts[3].split(',') {
                let m = member.trim();
                if m.is_empty() {
                    return Err(DownError::Config {
                        line: idx + 1,
                        message: format!("empty member entry in group '{}'", parts[0]),
                    });
                }
                members.push(m.to_string());
            }
        }
        entries.push(GroupEntry {
            name: parts[0].to_string(),
            gid,
            members,
        });
    }
    Ok(entries)
}

fn resolve_supplementary_gids(
    username: &str,
    primary_gid: u32,
    groups: &[GroupEntry],
) -> Result<Vec<u32>> {
    let mut gids = Vec::new();
    gids.push(primary_gid);
    for entry in groups {
        if entry.members.iter().any(|m| m == username) && !gids.contains(&entry.gid) {
            gids.push(entry.gid);
        }
    }
    gids.sort_unstable();
    if gids.len() > MAX_SUPPLEMENTARY_GROUPS {
        return Err(DownError::LimitExceeded {
            what: "supplementary groups",
            actual: gids.len(),
            limit: MAX_SUPPLEMENTARY_GROUPS,
        });
    }
    Ok(gids)
}

fn resolve_user<'a>(raw: &str, passwd: &'a [PasswdEntry]) -> Result<&'a PasswdEntry> {
    if let Some(found) = passwd.iter().find(|e| e.name == raw) {
        return Ok(found);
    }
    if raw.bytes().all(|b| b.is_ascii_digit())
        && let Ok(uid) = raw.parse::<u32>()
        && let Some(found) = passwd.iter().find(|e| e.uid == uid)
    {
        return Ok(found);
    }
    Err(DownError::Config {
        line: 0,
        message: format!("unknown USER '{raw}' in passwd database"),
    })
}

fn resolve_group<'a>(raw: &str, groups: &'a [GroupEntry]) -> Result<&'a GroupEntry> {
    if let Some(found) = groups.iter().find(|e| e.name == raw) {
        return Ok(found);
    }
    if raw.bytes().all(|b| b.is_ascii_digit())
        && let Ok(gid) = raw.parse::<u32>()
        && let Some(found) = groups.iter().find(|e| e.gid == gid)
    {
        return Ok(found);
    }
    Err(DownError::Config {
        line: 0,
        message: format!("unknown GROUP '{raw}' in group database"),
    })
}

fn find_group_name_by_gid(gid: u32, groups: &[GroupEntry]) -> Option<String> {
    groups.iter().find(|e| e.gid == gid).map(|e| e.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestFixture {
        root: PathBuf,
        services_dir: PathBuf,
        passwd_path: PathBuf,
        group_path: PathBuf,
        exec_path: PathBuf,
    }

    impl TestFixture {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "down-svcmgr-manifest-{name}-{}-{nanos}",
                std::process::id()
            ));
            let services_dir = root.join("services");
            fs::create_dir_all(&services_dir).unwrap();
            fs::set_permissions(&services_dir, fs::Permissions::from_mode(0o755)).unwrap();

            let passwd_path = root.join("passwd");
            fs::write(
                &passwd_path,
                "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
            )
            .unwrap();
            let group_path = root.join("group");
            fs::write(
                &group_path,
                "root:x:0:\nvideo:x:28:\naudio:x:29:\nnetdev:x:82:\nnobody:x:65534:\n",
            )
            .unwrap();

            let exec_path = root.join("dummy-bin");
            fs::write(&exec_path, b"#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755)).unwrap();

            Self {
                root,
                services_dir,
                passwd_path,
                group_path,
                exec_path,
            }
        }

        fn policy(&self) -> ManifestPolicy {
            ManifestPolicy::for_tests(&self.passwd_path, &self.group_path)
        }

        fn write_service(&self, file_stem: &str, body: &str) -> PathBuf {
            let path = self.services_dir.join(format!("{file_stem}.service"));
            fs::write(&path, body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            path
        }
    }

    impl Drop for TestFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn parses_complete_valid_manifest_with_defaults_and_user_group() {
        let fx = TestFixture::new("valid");
        let path = fx.write_service(
            "down-logd",
            &format!(
                "SERVICE_ID=down-logd\nEXEC={}\nARGUMENTS=--config '/etc/down/logd.conf' --verbose\nUSER=nobody\nGROUP=netdev\nREADINESS_MODE=notify\nREQUIRED=true\nSTART_TIMEOUT=3000\nSTOP_TIMEOUT=2000\nRESTART_POLICY=always\nRESTART_LIMIT=5\nRESTART_WINDOW=30\nRESTART_DELAY=200\nMANAGED_SOCKET=/run/down/log.sock\n",
                fx.exec_path.display()
            ),
        );

        let m = parse_service_manifest(&path, &fx.policy()).unwrap();
        assert_eq!(m.service_id, "down-logd");
        assert_eq!(
            m.arguments,
            vec!["--config", "/etc/down/logd.conf", "--verbose"]
        );
        assert_eq!(m.readiness_mode, ReadinessMode::Notify);
        assert!(m.required);
        assert_eq!(m.uid, 65534);
        assert_eq!(m.gid, 82);
        assert_eq!(m.restart_policy, RestartPolicy::Always);
        assert_eq!(m.managed_sockets, vec!["/run/down/log.sock"]);
        assert_eq!(
            m.managed_socket_filenames().collect::<Vec<_>>(),
            vec!["log.sock"]
        );
    }

    #[test]
    fn rejects_unknown_duplicate_deferred_and_mismatched_keys() {
        let fx = TestFixture::new("rejects");

        let unknown = fx.write_service(
            "svc-a",
            &format!(
                "SERVICE_ID=svc-a\nEXEC={}\nFOO=bar\n",
                fx.exec_path.display()
            ),
        );
        assert!(parse_service_manifest(&unknown, &fx.policy()).is_err());

        let deferred_env = fx.write_service(
            "svc-b",
            &format!(
                "SERVICE_ID=svc-b\nEXEC={}\nENVIRONMENT=LD_PRELOAD=/tmp/bad.so\n",
                fx.exec_path.display()
            ),
        );
        assert!(parse_service_manifest(&deferred_env, &fx.policy()).is_err());

        let duplicate = fx.write_service(
            "svc-c",
            &format!(
                "SERVICE_ID=svc-c\nEXEC={}\nREQUIRED=true\nREQUIRED=false\n",
                fx.exec_path.display()
            ),
        );
        assert!(parse_service_manifest(&duplicate, &fx.policy()).is_err());

        let mismatch = fx.write_service(
            "svc-d",
            &format!("SERVICE_ID=other\nEXEC={}\n", fx.exec_path.display()),
        );
        assert!(parse_service_manifest(&mismatch, &fx.policy()).is_err());

        let bad_req = fx.write_service(
            "svc-e",
            &format!(
                "SERVICE_ID=svc-e\nEXEC={}\nREQUIRED=yes\n",
                fx.exec_path.display()
            ),
        );
        assert!(parse_service_manifest(&bad_req, &fx.policy()).is_err());
    }

    #[test]
    fn rejects_oversized_symlink_writable_and_bad_exec_and_sockets() {
        let fx = TestFixture::new("security");

        // > 8 KiB manifest
        let big = fx.write_service(
            "big",
            &format!(
                "SERVICE_ID=big\nEXEC={}\n# {}\n",
                fx.exec_path.display(),
                "x".repeat(MAX_MANIFEST_BYTES)
            ),
        );
        assert!(matches!(
            parse_service_manifest(&big, &fx.policy()),
            Err(DownError::LimitExceeded {
                limit: MAX_MANIFEST_BYTES,
                ..
            })
        ));

        // Symlinked manifest rejected via O_NOFOLLOW
        let target = fx.write_service(
            "real-svc",
            &format!("SERVICE_ID=real-svc\nEXEC={}\n", fx.exec_path.display()),
        );
        let link = fx.services_dir.join("sym-svc.service");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(parse_service_manifest(&link, &fx.policy()).is_err());

        // Group-writable manifest rejected
        let gw = fx.write_service(
            "gw-svc",
            &format!("SERVICE_ID=gw-svc\nEXEC={}\n", fx.exec_path.display()),
        );
        fs::set_permissions(&gw, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(parse_service_manifest(&gw, &fx.policy()).is_err());

        // Executable with .. component or non-exec permission rejected
        let bad_exec = fx.write_service("dotdot", "SERVICE_ID=dotdot\nEXEC=/usr/../bin/true\n");
        assert!(parse_service_manifest(&bad_exec, &fx.policy()).is_err());

        let sym_exec = fx.root.join("sym-exec");
        std::os::unix::fs::symlink(&fx.exec_path, &sym_exec).unwrap();
        let se = fx.write_service(
            "symexec",
            &format!("SERVICE_ID=symexec\nEXEC={}\n", sym_exec.display()),
        );
        assert!(parse_service_manifest(&se, &fx.policy()).is_err());

        let nonexec = fx.root.join("nonexec-bin");
        fs::write(&nonexec, b"data").unwrap();
        fs::set_permissions(&nonexec, fs::Permissions::from_mode(0o644)).unwrap();
        let nx = fx.write_service(
            "nx",
            &format!("SERVICE_ID=nx\nEXEC={}\n", nonexec.display()),
        );
        assert!(parse_service_manifest(&nx, &fx.policy()).is_err());

        // Bad user, bad MANAGED_SOCKET traversal and reserved socket names
        let bad_user = fx.write_service(
            "nouser",
            &format!(
                "SERVICE_ID=nouser\nEXEC={}\nUSER=nonexistent\n",
                fx.exec_path.display()
            ),
        );
        assert!(parse_service_manifest(&bad_user, &fx.policy()).is_err());

        for bad_sock in &[
            "/tmp/test.sock",
            "/run/down/sub/test.sock",
            "/run/down/svcmgr.sock",
            "/run/down/notify.sock",
            "/run/down/../evil.sock",
        ] {
            let ms = fx.write_service(
                "sock-test",
                &format!(
                    "SERVICE_ID=sock-test\nEXEC={}\nMANAGED_SOCKET={bad_sock}\n",
                    fx.exec_path.display()
                ),
            );
            assert!(
                parse_service_manifest(&ms, &fx.policy()).is_err(),
                "expected socket '{bad_sock}' to be rejected"
            );
        }
    }

    #[test]
    fn discovery_isolates_invalid_manifests_while_preserving_valid_ones() {
        let fx = TestFixture::new("discover");
        fx.write_service(
            "alpha",
            &format!("SERVICE_ID=alpha\nEXEC={}\n", fx.exec_path.display()),
        );
        fx.write_service("broken", "SERVICE_ID=broken\nEXEC=relative/path\n");
        fx.write_service(
            "gamma",
            &format!(
                "SERVICE_ID=gamma\nEXEC={}\nDEPENDS_ON=alpha\n",
                fx.exec_path.display()
            ),
        );
        fs::write(fx.services_dir.join("README.txt"), b"ignored").unwrap();

        let report = discover_services(&fx.services_dir, &fx.policy()).unwrap();
        assert_eq!(report.valid.len(), 2);
        assert_eq!(report.valid[0].service_id, "alpha");
        assert_eq!(report.valid[1].service_id, "gamma");
        assert_eq!(report.invalid.len(), 1);
        assert_eq!(report.invalid[0].unit_id.as_deref(), Some("broken"));
        assert_eq!(report.ignored_entries, vec!["README.txt"]);
    }

    #[test]
    fn enforces_uid_and_permission_checks_on_dir_and_exec() {
        let fx = TestFixture::new("uidcheck");
        fx.write_service(
            "alpha",
            &format!("SERVICE_ID=alpha\nEXEC={}\n", fx.exec_path.display()),
        );
        // Require a uid different from current test uid -> fail closed cleanly
        let bad_uid = std::process::id().wrapping_add(12345) | 1;
        let mut pol = fx.policy();
        pol.trusted_dir_uid = Some(bad_uid);
        assert!(discover_services(&fx.services_dir, &pol).is_err());

        pol.trusted_dir_uid = None;
        pol.trusted_exec_uid = Some(bad_uid);
        let rep = discover_services(&fx.services_dir, &pol).unwrap();
        assert!(rep.valid.is_empty());
        assert_eq!(rep.invalid.len(), 1);
    }

    #[test]
    fn resolves_supplementary_groups_without_root_leak_and_rejects_bad_group_db() {
        let fx = TestFixture::new("supgroups");
        fs::write(
            &fx.passwd_path,
            "root:x:0:0:root:/root:/bin/sh\nmedia:x:1001:1001:media:/:/bin/false\n",
        )
        .unwrap();
        fs::write(
            &fx.group_path,
            "root:x:0:\nwheel:x:10:root\nvideo:x:28:media\naudio:x:29:media\nnetdev:x:82:\nusers:x:100:media\nmedia:x:1001:\n",
        )
        .unwrap();

        let svc1 = fx.write_service(
            "media-svc",
            &format!(
                "SERVICE_ID=media-svc\nEXEC={}\nUSER=media\n",
                fx.exec_path.display()
            ),
        );
        let m1 = parse_service_manifest(&svc1, &fx.policy()).unwrap();
        assert_eq!(m1.uid, 1001);
        assert_eq!(m1.gid, 1001);
        assert_eq!(m1.supplementary_gids, vec![28, 29, 100, 1001]);
        assert!(!m1.supplementary_gids.contains(&0));
        assert!(!m1.supplementary_gids.contains(&10));

        // Explicit GROUP=netdev includes selected primary GID + user supplementary memberships.
        let svc2 = fx.write_service(
            "media-net",
            &format!(
                "SERVICE_ID=media-net\nEXEC={}\nUSER=media\nGROUP=netdev\n",
                fx.exec_path.display()
            ),
        );
        let m2 = parse_service_manifest(&svc2, &fx.policy()).unwrap();
        assert_eq!(m2.uid, 1001);
        assert_eq!(m2.gid, 82);
        assert_eq!(m2.supplementary_gids, vec![28, 29, 82, 100]);

        // Root service resolves root + wheel explicitly.
        let svc_root = fx.write_service(
            "root-svc",
            &format!(
                "SERVICE_ID=root-svc\nEXEC={}\nUSER=root\n",
                fx.exec_path.display()
            ),
        );
        let mroot = parse_service_manifest(&svc_root, &fx.policy()).unwrap();
        assert_eq!(mroot.supplementary_gids, vec![0, 10]);

        // Corrupt group database entry MUST reject manifest load explicitly.
        fs::write(&fx.group_path, "media:x:1001:\nbroken:x:NOT_A_GID:media\n").unwrap();
        assert!(parse_service_manifest(&svc1, &fx.policy()).is_err());

        // Exceeding MAX_SUPPLEMENTARY_GROUPS fails explicitly.
        let mut many_groups = String::from("media:x:1001:\n");
        for g in 2000..(2000 + MAX_SUPPLEMENTARY_GROUPS + 2) {
            many_groups.push_str(&format!("g{g}:x:{g}:media\n"));
        }
        fs::write(&fx.group_path, &many_groups).unwrap();
        assert!(matches!(
            parse_service_manifest(&svc1, &fx.policy()),
            Err(DownError::LimitExceeded {
                what: "supplementary groups",
                ..
            })
        ));
    }
}
