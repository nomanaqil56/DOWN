//! Fixed-capacity unit state table, two-phase `/run/down/state/<id>.meta` persistence,
//! fail-closed Phase 1 recovery, and strict 10-state transition model.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use down_runtime::config::{ConfigOptions, KeyValueConfig};
use down_runtime::error::{DownError, Result};
use down_runtime::sysinfo::read_proc_starttime;

use crate::cgroup::{CgroupRoot, ServiceCgroup};
use crate::manifest::{MAX_SERVICE_ID_LEN, ServiceManifest, SocketBindMode, validate_service_id};
use crate::process::LaunchOptions;
use crate::sys::{
    self, ExitDisposition, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK, O_PATH,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
};

pub const MAX_FAILURE_RING: usize = 20;
pub const STREAM_LINE_BUF_BYTES: usize = 512;
pub const META_SCHEMA_V1: u32 = 1;
pub const META_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaSocketBindMode {
    None,
    Manager,
    SelfBind,
}

impl MetaSocketBindMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Manager => "manager",
            Self::SelfBind => "self",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "none" => Some(Self::None),
            "manager" => Some(Self::Manager),
            "self" => Some(Self::SelfBind),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    pub run_dir: PathBuf,
    pub state_dir: PathBuf,
    pub lock_path: PathBuf,
    pub svcmgr_sock: PathBuf,
    pub notify_sock: PathBuf,
    pub log_sock: PathBuf,
    pub require_root_owned: bool,
    #[doc(hidden)]
    pub test_manager_uid: Option<u32>,
}

impl RuntimePaths {
    pub fn production() -> Self {
        Self {
            run_dir: PathBuf::from("/run/down"),
            state_dir: PathBuf::from("/run/down/state"),
            lock_path: PathBuf::from("/run/down/svcmgr.lock"),
            svcmgr_sock: PathBuf::from("/run/down/svcmgr.sock"),
            notify_sock: PathBuf::from("/run/down/notify.sock"),
            log_sock: PathBuf::from("/run/down/log.sock"),
            require_root_owned: true,
            test_manager_uid: None,
        }
    }

    pub fn in_dir(base: &Path) -> Self {
        Self {
            run_dir: base.to_path_buf(),
            state_dir: base.join("state"),
            lock_path: base.join("svcmgr.lock"),
            svcmgr_sock: base.join("svcmgr.sock"),
            notify_sock: base.join("notify.sock"),
            log_sock: base.join("log.sock"),
            require_root_owned: false,
            test_manager_uid: None,
        }
    }

    #[doc(hidden)]
    pub fn in_dir_with_test_manager_uid(base: &Path, manager_uid: u32) -> Self {
        Self {
            test_manager_uid: Some(manager_uid),
            ..Self::in_dir(base)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Inactive,
    Queued,
    Starting,
    Running,
    Ready,
    Stopping,
    Stopped,
    Failed,
    Restarting,
    Quarantined,
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "Inactive",
            Self::Queued => "Queued",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Ready => "Ready",
            Self::Stopping => "Stopping",
            Self::Stopped => "Stopped",
            Self::Failed => "Failed",
            Self::Restarting => "Restarting",
            Self::Quarantined => "Quarantined",
        }
    }

    pub fn is_settled_for_wants(self) -> bool {
        matches!(
            self,
            Self::Inactive | Self::Ready | Self::Stopped | Self::Failed | Self::Quarantined
        )
    }

    pub fn is_active_process_state(self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Running | Self::Ready | Self::Stopping
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaPhase {
    Launching,
    Forked,
    Running,
}

impl MetaPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Launching => "launching",
            Self::Forked => "forked",
            Self::Running => "running",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "launching" => Some(Self::Launching),
            "forked" => Some(Self::Forked),
            "running" => Some(Self::Running),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementClass {
    VerifiedConfined,
    CooperativeRoot,
    UnverifiedNonRoot,
    #[default]
    Uncontained,
}

impl ConfinementClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedConfined => "verified_confined",
            Self::CooperativeRoot => "cooperative_root",
            Self::UnverifiedNonRoot => "unverified_nonroot",
            Self::Uncontained => "uncontained",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "verified_confined" => Some(Self::VerifiedConfined),
            "cooperative_root" => Some(Self::CooperativeRoot),
            "unverified_nonroot" => Some(Self::UnverifiedNonRoot),
            "uncontained" => Some(Self::Uncontained),
            _ => None,
        }
    }

    pub fn anti_escape_verified(self) -> bool {
        matches!(self, Self::VerifiedConfined)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMetaAudit {
    VerifiedConfined,
    CooperativeRoot,
    UnverifiedNonRoot,
    Uncontained,
    MissingClassification(&'static str),
    CorruptContradiction(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMetaRecord {
    pub service_id: String,
    pub meta_schema_version: u32,
    pub phase: MetaPhase,
    pub generation: u64,
    pub parent_mgr_pid: i32,
    pub parent_mgr_starttime: u64,
    pub exec_path: String,
    pub managed_sockets: Vec<String>,
    pub socket_bind_mode: Option<MetaSocketBindMode>,
    pub socket_owner_uid: Option<u32>,
    pub started_monotonic_ns: u64,
    pub pid: Option<i32>,
    pub pgid: Option<i32>,
    pub starttime: Option<u64>,
    pub cgroup_path: Option<String>,
    pub contained: bool,
    pub confinement_class: Option<ConfinementClass>,
    pub effective_uid: Option<u32>,
    pub effective_gid: Option<u32>,
    pub no_new_privs: Option<bool>,
    pub caps_cleared: Option<bool>,
    pub exec_fcaps_absent: Option<bool>,
}

impl StateMetaRecord {
    pub fn socket_meta_for_manifest(
        manifest: &ServiceManifest,
    ) -> (u32, Option<MetaSocketBindMode>, Option<u32>) {
        match manifest.socket_bind_mode() {
            None => (META_SCHEMA_VERSION, Some(MetaSocketBindMode::None), None),
            Some(SocketBindMode::Manager) => (
                META_SCHEMA_VERSION,
                Some(MetaSocketBindMode::Manager),
                Some(0),
            ),
            Some(SocketBindMode::SelfBind) => (
                META_SCHEMA_VERSION,
                Some(MetaSocketBindMode::SelfBind),
                Some(manifest.uid),
            ),
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = format!("SERVICE_ID={}\n", self.service_id);
        if self.meta_schema_version >= META_SCHEMA_VERSION {
            out.push_str(&format!(
                "META_SCHEMA_VERSION={}\n",
                self.meta_schema_version
            ));
        } else if self.meta_schema_version == 0 {
            out.push_str("META_SCHEMA_VERSION=0\n");
        }
        out.push_str(&format!(
            "PHASE={}\nGENERATION={}\nPARENT_MGR_PID={}\nPARENT_MGR_STARTTIME={}\nEXEC_PATH={}\nMANAGED_SOCKET={}\n",
            self.phase.as_str(),
            self.generation,
            self.parent_mgr_pid,
            self.parent_mgr_starttime,
            self.exec_path,
            self.managed_sockets.join(","),
        ));
        if let Some(bind_mode) = self.socket_bind_mode {
            out.push_str(&format!("SOCKET_BIND_MODE={}\n", bind_mode.as_str()));
        }
        if let Some(owner_uid) = self.socket_owner_uid {
            out.push_str(&format!("SOCKET_OWNER_UID={owner_uid}\n"));
        }
        out.push_str(&format!(
            "STARTED_MONOTONIC_NS={}\nCONTAINED={}\n",
            self.started_monotonic_ns,
            u8::from(self.contained),
        ));
        if let Some(ref cg_path) = self.cgroup_path {
            out.push_str(&format!("CGROUP_PATH={cg_path}\n"));
        }
        if let Some(class) = self.confinement_class {
            out.push_str(&format!("CONFINEMENT_CLASS={}\n", class.as_str()));
        }
        if let Some(uid) = self.effective_uid {
            out.push_str(&format!("EFFECTIVE_UID={uid}\n"));
        }
        if let Some(gid) = self.effective_gid {
            out.push_str(&format!("EFFECTIVE_GID={gid}\n"));
        }
        if let Some(nnp) = self.no_new_privs {
            out.push_str(&format!("NO_NEW_PRIVS={}\n", u8::from(nnp)));
        }
        if let Some(caps) = self.caps_cleared {
            out.push_str(&format!("CAPS_CLEARED={}\n", u8::from(caps)));
        }
        if let Some(fcaps) = self.exec_fcaps_absent {
            out.push_str(&format!("EXEC_FCAPS_ABSENT={}\n", u8::from(fcaps)));
        }
        if let (Some(pid), Some(pgid), Some(st)) = (self.pid, self.pgid, self.starttime) {
            out.push_str(&format!("PID={pid}\nPGID={pgid}\nSTARTTIME={st}\n"));
        }
        out
    }

    pub fn parse(raw: &str, expected_service_id: &str) -> Result<Self> {
        let cfg = KeyValueConfig::parse_str_with_options(
            raw,
            ConfigOptions {
                allow_duplicates: false,
                max_bytes: 8 * 1024,
            },
        )?;
        let sid = cfg.get("SERVICE_ID").ok_or(DownError::Config {
            line: 0,
            message: "missing SERVICE_ID in .meta".to_string(),
        })?;
        if sid != expected_service_id {
            return Err(DownError::Config {
                line: 0,
                message: format!(".meta SERVICE_ID '{sid}' mismatches '{expected_service_id}'"),
            });
        }
        let meta_schema_version = match cfg.get_u64("META_SCHEMA_VERSION")? {
            None => META_SCHEMA_V1,
            Some(v) if v == u64::from(META_SCHEMA_V1) => META_SCHEMA_V1,
            Some(v) if v == u64::from(META_SCHEMA_VERSION) => META_SCHEMA_VERSION,
            Some(other) => {
                return Err(DownError::Config {
                    line: 0,
                    message: format!("unsupported META_SCHEMA_VERSION '{other}' (supported: 1, 2)"),
                });
            }
        };
        let phase_raw = cfg.get("PHASE").ok_or(DownError::Config {
            line: 0,
            message: "missing PHASE in .meta".to_string(),
        })?;
        let phase = MetaPhase::parse(phase_raw).ok_or_else(|| DownError::Config {
            line: 0,
            message: format!("invalid PHASE '{phase_raw}'"),
        })?;
        let generation = cfg.get_u64("GENERATION")?.ok_or(DownError::Config {
            line: 0,
            message: "missing GENERATION".to_string(),
        })?;
        let parent_mgr_pid_u64 = cfg.get_u64("PARENT_MGR_PID")?.ok_or(DownError::Config {
            line: 0,
            message: "missing PARENT_MGR_PID".to_string(),
        })?;
        let parent_mgr_pid = i32::try_from(parent_mgr_pid_u64).map_err(|_| DownError::Config {
            line: 0,
            message: "PARENT_MGR_PID overflow".to_string(),
        })?;
        let parent_mgr_starttime =
            cfg.get_u64("PARENT_MGR_STARTTIME")?
                .ok_or(DownError::Config {
                    line: 0,
                    message: "missing PARENT_MGR_STARTTIME".to_string(),
                })?;
        let exec_path = cfg
            .get("EXEC_PATH")
            .ok_or(DownError::Config {
                line: 0,
                message: "missing EXEC_PATH".to_string(),
            })?
            .to_string();
        let managed_sockets = cfg
            .get("MANAGED_SOCKET")
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let started_monotonic_ns =
            cfg.get_u64("STARTED_MONOTONIC_NS")?
                .ok_or(DownError::Config {
                    line: 0,
                    message: "missing STARTED_MONOTONIC_NS".to_string(),
                })?;

        let (pid, pgid, starttime) = match (
            cfg.get_u64("PID")?,
            cfg.get_u64("PGID")?,
            cfg.get_u64("STARTTIME")?,
        ) {
            (Some(p), Some(pg), Some(st)) => {
                let p_i32 = i32::try_from(p).map_err(|_| DownError::Config {
                    line: 0,
                    message: "PID overflow".to_string(),
                })?;
                let pg_i32 = i32::try_from(pg).map_err(|_| DownError::Config {
                    line: 0,
                    message: "PGID overflow".to_string(),
                })?;
                if p_i32 <= 0 || pg_i32 <= 0 || st == 0 {
                    return Err(DownError::Config {
                        line: 0,
                        message: "PID/PGID/STARTTIME must be positive".to_string(),
                    });
                }
                (Some(p_i32), Some(pg_i32), Some(st))
            }
            (None, None, None) => {
                if matches!(phase, MetaPhase::Forked | MetaPhase::Running) {
                    return Err(DownError::Config {
                        line: 0,
                        message: format!(
                            "PHASE={} requires PID, PGID, and STARTTIME",
                            phase.as_str()
                        ),
                    });
                }
                (None, None, None)
            }
            _ => {
                return Err(DownError::Config {
                    line: 0,
                    message: "incomplete PID/PGID/STARTTIME tuple in .meta".to_string(),
                });
            }
        };

        let contained = parse_optional_meta_bool(&cfg, "CONTAINED")?.unwrap_or(false);
        let cgroup_path = cfg.get("CGROUP_PATH").map(ToString::to_string);
        let confinement_class = match cfg.get("CONFINEMENT_CLASS") {
            None => None,
            Some(raw_class) => {
                let parsed =
                    ConfinementClass::parse(raw_class).ok_or_else(|| DownError::Config {
                        line: 0,
                        message: format!("invalid CONFINEMENT_CLASS '{raw_class}'"),
                    })?;
                Some(parsed)
            }
        };
        let effective_uid = match cfg.get_u64("EFFECTIVE_UID")? {
            None => None,
            Some(v) => Some(u32::try_from(v).map_err(|_| DownError::Config {
                line: 0,
                message: "EFFECTIVE_UID overflow".to_string(),
            })?),
        };
        let effective_gid = match cfg.get_u64("EFFECTIVE_GID")? {
            None => None,
            Some(v) => Some(u32::try_from(v).map_err(|_| DownError::Config {
                line: 0,
                message: "EFFECTIVE_GID overflow".to_string(),
            })?),
        };
        let no_new_privs = parse_optional_meta_bool(&cfg, "NO_NEW_PRIVS")?;
        let caps_cleared = parse_optional_meta_bool(&cfg, "CAPS_CLEARED")?;
        let exec_fcaps_absent = parse_optional_meta_bool(&cfg, "EXEC_FCAPS_ABSENT")?;
        let socket_bind_mode = match cfg.get("SOCKET_BIND_MODE") {
            None => None,
            Some(raw_bm) => {
                let parsed =
                    MetaSocketBindMode::parse(raw_bm).ok_or_else(|| DownError::Config {
                        line: 0,
                        message: format!("invalid SOCKET_BIND_MODE '{raw_bm}'"),
                    })?;
                Some(parsed)
            }
        };
        let socket_owner_uid = match cfg.get_u64("SOCKET_OWNER_UID")? {
            None => None,
            Some(v) => Some(u32::try_from(v).map_err(|_| DownError::Config {
                line: 0,
                message: "SOCKET_OWNER_UID overflow".to_string(),
            })?),
        };

        Ok(Self {
            service_id: sid.to_string(),
            meta_schema_version,
            phase,
            generation,
            parent_mgr_pid,
            parent_mgr_starttime,
            exec_path,
            managed_sockets,
            socket_bind_mode,
            socket_owner_uid,
            started_monotonic_ns,
            pid,
            pgid,
            starttime,
            cgroup_path,
            contained,
            confinement_class,
            effective_uid,
            effective_gid,
            no_new_privs,
            caps_cleared,
            exec_fcaps_absent,
        })
    }

    fn audit_base_confinement(&self) -> SecurityMetaAudit {
        let Some(class) = self.confinement_class else {
            return SecurityMetaAudit::MissingClassification("missing CONFINEMENT_CLASS");
        };
        match class {
            ConfinementClass::Uncontained => {
                if self.contained {
                    SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=uncontained contradicts CONTAINED=1",
                    )
                } else {
                    SecurityMetaAudit::Uncontained
                }
            }
            ConfinementClass::CooperativeRoot => {
                if !self.contained {
                    SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=cooperative_root contradicts CONTAINED=0",
                    )
                } else {
                    SecurityMetaAudit::CooperativeRoot
                }
            }
            ConfinementClass::UnverifiedNonRoot => {
                if !self.contained {
                    SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=unverified_nonroot contradicts CONTAINED=0",
                    )
                } else {
                    SecurityMetaAudit::UnverifiedNonRoot
                }
            }
            ConfinementClass::VerifiedConfined => {
                if !self.contained {
                    return SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=verified_confined contradicts CONTAINED=0",
                    );
                }
                let Some(uid) = self.effective_uid else {
                    return SecurityMetaAudit::MissingClassification("missing EFFECTIVE_UID");
                };
                let Some(gid) = self.effective_gid else {
                    return SecurityMetaAudit::MissingClassification("missing EFFECTIVE_GID");
                };
                if uid == 0 || gid == 0 {
                    return SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=verified_confined contradicts root UID/GID",
                    );
                }
                let Some(nnp) = self.no_new_privs else {
                    return SecurityMetaAudit::MissingClassification("missing NO_NEW_PRIVS");
                };
                if !nnp {
                    return SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=verified_confined contradicts NO_NEW_PRIVS=0",
                    );
                }
                let Some(caps) = self.caps_cleared else {
                    return SecurityMetaAudit::MissingClassification("missing CAPS_CLEARED");
                };
                if !caps {
                    return SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=verified_confined contradicts CAPS_CLEARED=0",
                    );
                }
                let Some(fcaps) = self.exec_fcaps_absent else {
                    return SecurityMetaAudit::MissingClassification("missing EXEC_FCAPS_ABSENT");
                };
                if !fcaps {
                    return SecurityMetaAudit::CorruptContradiction(
                        "CONFINEMENT_CLASS=verified_confined contradicts EXEC_FCAPS_ABSENT=0",
                    );
                }
                SecurityMetaAudit::VerifiedConfined
            }
        }
    }

    /// Evaluates persisted security classification fail-closed without inferring `VerifiedConfined` from UID alone,
    /// and enforces v1/v2 socket security classification rules.
    pub fn audit_security_recovery(&self) -> SecurityMetaAudit {
        match self.meta_schema_version {
            META_SCHEMA_V1 => {
                if self.socket_bind_mode.is_some() || self.socket_owner_uid.is_some() {
                    return SecurityMetaAudit::CorruptContradiction(
                        "v1 metadata illegally declares SOCKET_BIND_MODE/SOCKET_OWNER_UID without META_SCHEMA_VERSION=2",
                    );
                }
                let base = self.audit_base_confinement();
                if base == SecurityMetaAudit::VerifiedConfined && !self.managed_sockets.is_empty() {
                    return SecurityMetaAudit::MissingClassification(
                        "legacy v1 VerifiedConfined meta with MANAGED_SOCKET lacks SOCKET_BIND_MODE and SOCKET_OWNER_UID",
                    );
                }
                base
            }
            META_SCHEMA_VERSION => {
                let base = self.audit_base_confinement();
                if matches!(base, SecurityMetaAudit::CorruptContradiction(_)) {
                    return base;
                }
                match (self.socket_bind_mode, self.socket_owner_uid) {
                    (None, Some(_)) => SecurityMetaAudit::CorruptContradiction(
                        "SOCKET_OWNER_UID present without SOCKET_BIND_MODE",
                    ),
                    (None, None) => SecurityMetaAudit::MissingClassification(
                        "v2 metadata missing SOCKET_BIND_MODE",
                    ),
                    (Some(MetaSocketBindMode::None), Some(_)) => {
                        SecurityMetaAudit::CorruptContradiction(
                            "SOCKET_BIND_MODE=none contradicts present SOCKET_OWNER_UID",
                        )
                    }
                    (Some(MetaSocketBindMode::None), None) => {
                        if !self.managed_sockets.is_empty() {
                            SecurityMetaAudit::CorruptContradiction(
                                "SOCKET_BIND_MODE=none contradicts non-empty MANAGED_SOCKET",
                            )
                        } else {
                            base
                        }
                    }
                    (Some(MetaSocketBindMode::Manager), owner_opt) => {
                        if self.managed_sockets.is_empty() {
                            return SecurityMetaAudit::CorruptContradiction(
                                "SOCKET_BIND_MODE=manager contradicts empty MANAGED_SOCKET",
                            );
                        }
                        let Some(owner) = owner_opt else {
                            return SecurityMetaAudit::MissingClassification(
                                "SOCKET_BIND_MODE=manager missing SOCKET_OWNER_UID",
                            );
                        };
                        if owner != 0 {
                            return SecurityMetaAudit::CorruptContradiction(
                                "SOCKET_BIND_MODE=manager requires SOCKET_OWNER_UID=0",
                            );
                        }
                        base
                    }
                    (Some(MetaSocketBindMode::SelfBind), owner_opt) => {
                        if self.managed_sockets.is_empty() {
                            return SecurityMetaAudit::CorruptContradiction(
                                "SOCKET_BIND_MODE=self contradicts empty MANAGED_SOCKET",
                            );
                        }
                        let Some(owner) = owner_opt else {
                            return SecurityMetaAudit::MissingClassification(
                                "SOCKET_BIND_MODE=self missing SOCKET_OWNER_UID",
                            );
                        };
                        let Some(euid) = self.effective_uid else {
                            return SecurityMetaAudit::MissingClassification(
                                "SOCKET_BIND_MODE=self missing EFFECTIVE_UID",
                            );
                        };
                        if owner != euid {
                            return SecurityMetaAudit::CorruptContradiction(
                                "SOCKET_BIND_MODE=self requires SOCKET_OWNER_UID == EFFECTIVE_UID",
                            );
                        }
                        if self.confinement_class == Some(ConfinementClass::VerifiedConfined) {
                            return SecurityMetaAudit::CorruptContradiction(
                                "CONFINEMENT_CLASS=verified_confined with MANAGED_SOCKET contradicts SOCKET_BIND_MODE=self",
                            );
                        }
                        base
                    }
                }
            }
            _ => SecurityMetaAudit::CorruptContradiction("unsupported META_SCHEMA_VERSION"),
        }
    }

    /// Verifies that persisted v2 socket bind mode metadata does not contradict the loaded manifest.
    pub fn audit_against_manifest(&self, manifest: &ServiceManifest) -> Option<&'static str> {
        if self.meta_schema_version < META_SCHEMA_VERSION {
            return None;
        }
        match (self.socket_bind_mode, manifest.socket_bind_mode()) {
            (Some(MetaSocketBindMode::Manager), Some(SocketBindMode::SelfBind)) => {
                Some("metadata SOCKET_BIND_MODE=manager contradicts manifest bind=self")
            }
            (Some(MetaSocketBindMode::SelfBind), Some(SocketBindMode::Manager)) => {
                Some("metadata SOCKET_BIND_MODE=self contradicts manifest bind=manager")
            }
            _ => None,
        }
    }
}

fn parse_optional_meta_bool(cfg: &KeyValueConfig, key: &str) -> Result<Option<bool>> {
    match cfg.get(key) {
        None => Ok(None),
        Some("0") => Ok(Some(false)),
        Some("1") => Ok(Some(true)),
        Some(other) => Err(DownError::Config {
            line: 0,
            message: format!("invalid boolean {key}='{other}' (expected 0 or 1)"),
        }),
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    #[default]
    None,
    PreExecRestartLimit,
    ProcessTreeUnverifiedPhase1,
    AmbiguousExecConfirmation,
    PidRecycledSocketUncertain,
    PidRecycledTreeUnverified,
    StaleSocketOwnershipUncertain,
    UnownedManagedSocket,
    CorruptStateMeta,
    MetaUpdateFailed,
    CgroupOccupied,
    CgroupNotEmpty,
    OrphanedCgroupWithoutMeta,
    MissingCgroupForContainedMeta,
    RootContainmentUnsandboxed,
    UnverifiedNonRootSecurity,
    CapabilityVerificationFailed,
    MissingSecurityClassification,
    CorruptSecurityMetadata,
}

impl QuarantineReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::PreExecRestartLimit => "PRE_EXEC_RESTART_LIMIT",
            Self::ProcessTreeUnverifiedPhase1 => "PROCESS_TREE_UNVERIFIED_PHASE1",
            Self::AmbiguousExecConfirmation => "AMBIGUOUS_EXEC_CONFIRMATION",
            Self::PidRecycledSocketUncertain => "PID_RECYCLED_SOCKET_UNCERTAIN",
            Self::PidRecycledTreeUnverified => "PID_RECYCLED_TREE_UNVERIFIED",
            Self::StaleSocketOwnershipUncertain => "STALE_SOCKET_OWNERSHIP_UNCERTAIN",
            Self::UnownedManagedSocket => "UNOWNED_MANAGED_SOCKET",
            Self::CorruptStateMeta => "CORRUPT_STATE_META",
            Self::MetaUpdateFailed => "META_UPDATE_FAILED",
            Self::CgroupOccupied => "CGROUP_OCCUPIED",
            Self::CgroupNotEmpty => "CGROUP_NOT_EMPTY",
            Self::OrphanedCgroupWithoutMeta => "ORPHANED_CGROUP_WITHOUT_META",
            Self::MissingCgroupForContainedMeta => "MISSING_CGROUP_FOR_CONTAINED_META",
            Self::RootContainmentUnsandboxed => "ROOT_CONTAINMENT_UNSANDBOXED",
            Self::UnverifiedNonRootSecurity => "UNVERIFIED_NONROOT_SECURITY",
            Self::CapabilityVerificationFailed => "CAPABILITY_VERIFICATION_FAILED",
            Self::MissingSecurityClassification => "MISSING_SECURITY_CLASSIFICATION",
            Self::CorruptSecurityMetadata => "CORRUPT_SECURITY_METADATA",
        }
    }

    pub fn requires_unverified_tree_ack(self) -> bool {
        matches!(
            self,
            Self::ProcessTreeUnverifiedPhase1
                | Self::AmbiguousExecConfirmation
                | Self::PidRecycledSocketUncertain
                | Self::PidRecycledTreeUnverified
                | Self::StaleSocketOwnershipUncertain
                | Self::CorruptStateMeta
                | Self::MetaUpdateFailed
                | Self::CgroupOccupied
                | Self::CgroupNotEmpty
                | Self::OrphanedCgroupWithoutMeta
                | Self::MissingCgroupForContainedMeta
                | Self::RootContainmentUnsandboxed
                | Self::UnverifiedNonRootSecurity
                | Self::MissingSecurityClassification
                | Self::CorruptSecurityMetadata
        )
    }
}

#[derive(Debug, Clone)]
pub struct LineBuffer {
    buf: [u8; STREAM_LINE_BUF_BYTES],
    len: usize,
}

impl Default for LineBuffer {
    fn default() -> Self {
        Self {
            buf: [0u8; STREAM_LINE_BUF_BYTES],
            len: 0,
        }
    }
}

impl LineBuffer {
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends raw pipe bytes into the fixed `512`-byte buffer and calls `on_line`
    /// for each complete `\n`-delimited or `512`-byte full line.
    pub fn push_bytes(&mut self, data: &[u8], mut on_line: impl FnMut(&str)) {
        for &b in data {
            if b == b'\n' {
                if self.len > 0 {
                    let s = String::from_utf8_lossy(&self.buf[..self.len]);
                    on_line(s.trim_end_matches('\r'));
                    self.len = 0;
                }
                continue;
            }
            if b == 0 {
                continue;
            }
            self.buf[self.len] = b;
            self.len += 1;
            if self.len == STREAM_LINE_BUF_BYTES {
                let s = String::from_utf8_lossy(&self.buf[..self.len]);
                on_line(s.trim_end_matches('\r'));
                self.len = 0;
            }
        }
    }

    pub fn flush(&mut self, mut on_line: impl FnMut(&str)) {
        if self.len > 0 {
            let s = String::from_utf8_lossy(&self.buf[..self.len]);
            on_line(s.trim_end_matches('\r'));
            self.len = 0;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedManifest {
    /// Valid replacement manifest staged until the active/retained unit finishes teardown/reset.
    Update(Box<ServiceManifest>),
    /// Manifest became invalid, conflicting, or absent on disk while unit remained active/retained.
    RemovedOrRejected(Option<crate::graph::NodeIssue>),
}

#[derive(Debug)]
pub struct UnitSlot {
    pub manifest: ServiceManifest,
    pub staged_manifest: Option<StagedManifest>,
    pub pending_retirement: bool,
    pub state: ServiceState,
    pub pid: Option<i32>,
    pub pgid: Option<i32>,
    pub starttime: Option<u64>,
    pub pidfd: Option<OwnedFd>,
    pub generation: u64,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub failure_ring_ms: VecDeque<u64>,
    pub last_exit: Option<ExitDisposition>,
    pub quarantine_reason: QuarantineReason,
    pub meta_retained: bool,
    pub ready_since_ms: Option<u64>,
    pub health_reset_armed: bool,
    pub execution_may_have_occurred: bool,
    pub exec_eof_observed: bool,
    pub exec_timeout_triggered: bool,
    pub pre_gate_abort_pending: bool,
    pub stop_sigkill_sent: bool,
    pub pending_launch_options: LaunchOptions,
    pub exec_errno_buf: [u8; 4],
    pub exec_errno_len: usize,
    pub exec_rd: Option<OwnedFd>,
    pub ack_rd: Option<OwnedFd>,
    pub gate_wr: Option<OwnedFd>,
    pub pre_gate_ack_received: bool,
    pub cgroup: Option<ServiceCgroup>,
    pub cgroup_rel_path: Option<String>,
    pub contained: bool,
    pub confinement_class: ConfinementClass,
    pub security_no_new_privs: bool,
    pub security_caps_cleared: bool,
    pub security_exec_fcaps_absent: bool,
    pub awaiting_cgroup_drain: bool,
    pub post_exec_quarantine_reason: Option<QuarantineReason>,
    pub stdout_rd: Option<OwnedFd>,
    pub stderr_rd: Option<OwnedFd>,
    pub stdout_buf: LineBuffer,
    pub stderr_buf: LineBuffer,
    pub dropped_log_lines: u64,
    pub dropped_log_bytes: u64,
    pub drop_notice_pending: bool,
}

impl UnitSlot {
    pub fn new(manifest: ServiceManifest) -> Self {
        Self {
            manifest,
            staged_manifest: None,
            pending_retirement: false,
            state: ServiceState::Inactive,
            pid: None,
            pgid: None,
            starttime: None,
            pidfd: None,
            generation: 0,
            restarts: 0,
            consecutive_failures: 0,
            failure_ring_ms: VecDeque::with_capacity(MAX_FAILURE_RING),
            last_exit: None,
            quarantine_reason: QuarantineReason::None,
            meta_retained: false,
            ready_since_ms: None,
            health_reset_armed: false,
            execution_may_have_occurred: false,
            exec_eof_observed: false,
            exec_timeout_triggered: false,
            pre_gate_abort_pending: false,
            stop_sigkill_sent: false,
            pending_launch_options: LaunchOptions::default(),
            exec_errno_buf: [0; 4],
            exec_errno_len: 0,
            exec_rd: None,
            ack_rd: None,
            gate_wr: None,
            pre_gate_ack_received: false,
            cgroup: None,
            cgroup_rel_path: None,
            contained: false,
            confinement_class: ConfinementClass::Uncontained,
            security_no_new_privs: false,
            security_caps_cleared: false,
            security_exec_fcaps_absent: false,
            awaiting_cgroup_drain: false,
            post_exec_quarantine_reason: None,
            stdout_rd: None,
            stderr_rd: None,
            stdout_buf: LineBuffer::default(),
            stderr_buf: LineBuffer::default(),
            dropped_log_lines: 0,
            dropped_log_bytes: 0,
            drop_notice_pending: false,
        }
    }

    pub fn is_verified_confined(&self) -> bool {
        self.contained
            && self.confinement_class == ConfinementClass::VerifiedConfined
            && self.security_no_new_privs
            && self.security_caps_cleared
            && self.security_exec_fcaps_absent
            && self.manifest.uid != 0
            && self.manifest.gid != 0
    }

    /// Returns `true` only when no live process, retained metadata, cgroup, or open supervision
    /// file descriptor binds `self.manifest` to an in-flight or uncleaned execution instance.
    pub fn is_clean_for_manifest_swap(&self) -> bool {
        matches!(
            self.state,
            ServiceState::Inactive | ServiceState::Stopped | ServiceState::Failed
        ) && self.pid.is_none()
            && self.pidfd.is_none()
            && !self.execution_may_have_occurred
            && !self.meta_retained
            && self.has_no_cgroup_membership()
            && !self.awaiting_cgroup_drain
            && self.exec_rd.is_none()
            && self.ack_rd.is_none()
            && self.gate_wr.is_none()
    }

    /// Returns `true` strictly when no cgroup handle, relative path, or containment
    /// flag remains associated with this unit slot.
    pub fn has_no_cgroup_membership(&self) -> bool {
        self.cgroup.is_none() && self.cgroup_rel_path.is_none() && !self.contained
    }

    /// Clears the three mutually dependent cgroup membership fields together
    /// strictly after the cgroup directory has been safely removed or confirmed absent.
    pub fn clear_cgroup_membership(&mut self) {
        self.cgroup = None;
        self.cgroup_rel_path = None;
        self.contained = false;
    }

    pub fn clear_process_handles(&mut self) {
        self.exec_rd = None;
        self.ack_rd = None;
        self.gate_wr = None;
        self.stdout_rd = None;
        self.stderr_rd = None;
        self.pidfd = None;
        self.pid = None;
        self.pgid = None;
        self.starttime = None;
        self.exec_eof_observed = false;
        self.pre_gate_abort_pending = false;
        self.pre_gate_ack_received = false;
        self.exec_errno_len = 0;
        self.exec_errno_buf = [0; 4];
        self.ready_since_ms = None;
        self.health_reset_armed = false;
    }

    pub fn clear_cgroup_and_security_state(&mut self) {
        self.clear_cgroup_membership();
        self.confinement_class = ConfinementClass::Uncontained;
        self.security_no_new_privs = false;
        self.security_caps_cleared = false;
        self.security_exec_fcaps_absent = false;
        self.awaiting_cgroup_drain = false;
        self.post_exec_quarantine_reason = None;
    }

    pub fn record_failure_timestamp(&mut self, now_ms: u64) -> bool {
        let window_ms = self.manifest.restart_window_secs.saturating_mul(1000);
        while let Some(&front) = self.failure_ring_ms.front() {
            if now_ms.saturating_sub(front) > window_ms {
                self.failure_ring_ms.pop_front();
            } else {
                break;
            }
        }
        if self.failure_ring_ms.len() >= MAX_FAILURE_RING {
            self.failure_ring_ms.pop_front();
        }
        self.failure_ring_ms.push_back(now_ms);
        (self.failure_ring_ms.len() as u32) > self.manifest.restart_limit
    }

    pub fn next_backoff_ms(&self) -> u64 {
        let shift = self.consecutive_failures.saturating_sub(1).min(10);
        let scaled = self.manifest.restart_delay_ms.saturating_mul(1u64 << shift);
        let cap = self.manifest.restart_delay_ms.max(5_000);
        scaled.min(cap)
    }
}

/// Manages `/run/down/`, `svcmgr.lock`, `state/*.meta`, and `MANAGED_SOCKET` presence checks.
pub struct RuntimeStore {
    pub paths: RuntimePaths,
    run_dirfd: OwnedFd,
    state_dirfd: OwnedFd,
    _lock_fd: OwnedFd,
    pub mgr_pid: i32,
    pub mgr_starttime: u64,
}

#[derive(Debug)]
pub enum RecoveryDirective {
    /// Clean pre-fork/pre-exec slot ready for normal launch (`Inactive`).
    CleanReady,
    /// Verified live process surviving across manager crash in Phase 1 (uncontained);
    /// parent must signal & stop before quarantine.
    LiveSurvivorToStopAndQuarantine {
        pid: i32,
        pgid: i32,
        starttime: u64,
        reason: QuarantineReason,
        detail: String,
    },
    /// Cgroup-backed recovery: manager must kill the cgroup subtree (if populated),
    /// drain asynchronously via `EPOLLPRI` + 5 termination gates (`TreeTerminatedVerified`),
    /// and ONLY reclaim sockets / delete `.meta` / advance if `verified_confined_meta == true`!
    CgroupRecovery {
        cgroup: ServiceCgroup,
        retain_meta: bool,
        verified_confined_meta: bool,
        can_advance_to_clean_ready: bool,
        confinement_class: ConfinementClass,
        reason: QuarantineReason,
        detail: String,
        recorded_pid: Option<i32>,
        recorded_pgid: Option<i32>,
        recorded_starttime: Option<u64>,
        recorded_managed_sockets: Vec<String>,
        recorded_socket_bind_mode: Option<MetaSocketBindMode>,
        recorded_socket_owner_uid: Option<u32>,
        recorded_effective_uid: Option<u32>,
    },
    /// Unit must immediately enter `Quarantined` without executing or unlinking sockets/meta.
    Quarantine {
        reason: QuarantineReason,
        confinement_class: ConfinementClass,
        retain_meta: bool,
        detail: String,
    },
}

impl RuntimeStore {
    pub fn open_and_lock(paths: RuntimePaths) -> Result<Self> {
        ensure_dir_secure(&paths.run_dir, 0o755, paths.require_root_owned)?;
        let run_dirfd = open_dir_nofollow(&paths.run_dir, paths.require_root_owned, 0o022)?;

        let lock_fd = open_lock_nofollow(&run_dirfd, "svcmgr.lock", paths.require_root_owned)?;
        sys::flock_nonblocking(&lock_fd).map_err(|err| {
            DownError::Io(std::io::Error::new(
                err.kind(),
                format!("cannot lock '{}': {err}", paths.lock_path.display()),
            ))
        })?;

        ensure_dir_secure(&paths.state_dir, 0o700, paths.require_root_owned)?;
        let state_dirfd = open_dir_nofollow(&paths.state_dir, paths.require_root_owned, 0o077)?;

        let mgr_pid = std::process::id() as i32;
        let mgr_starttime = read_proc_starttime(mgr_pid)?;

        Ok(Self {
            paths,
            run_dirfd,
            state_dirfd,
            _lock_fd: lock_fd,
            mgr_pid,
            mgr_starttime,
        })
    }

    pub fn unlink_manager_socket(&self, name: &str) {
        if matches!(name, "svcmgr.sock" | "notify.sock") {
            let _ = sys::unlinkat_checked(self.run_dirfd.as_raw_fd(), name);
        }
    }

    pub fn check_managed_sockets_absent(&self, manifest: &ServiceManifest) -> Option<String> {
        self.check_socket_paths_absent(&manifest.managed_sockets)
    }

    pub fn check_socket_paths_absent(&self, declared_sockets: &[String]) -> Option<String> {
        for raw in declared_sockets {
            let Some(filename) = raw.strip_prefix("/run/down/") else {
                return Some(raw.clone());
            };
            match sys::path_exists_nofollow(self.run_dirfd.as_raw_fd(), filename) {
                Ok(false) => {}
                Ok(true) | Err(_) => return Some(format!("/run/down/{filename}")),
            }
        }
        None
    }

    /// Resolves expected filesystem owner UID for reclaiming managed sockets.
    /// Production mode (`require_root_owned == true`) strictly enforces `uid = 0` for manager-bound sockets.
    pub fn resolve_socket_owner_uid(
        &self,
        bind_mode: MetaSocketBindMode,
        recorded_owner_uid: Option<u32>,
    ) -> Result<u32> {
        match bind_mode {
            MetaSocketBindMode::None => Err(DownError::InvalidInput(
                "cannot resolve socket owner UID for SOCKET_BIND_MODE=none",
            )),
            MetaSocketBindMode::Manager => {
                if recorded_owner_uid != Some(0) {
                    return Err(DownError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "manager-bound socket metadata requires SOCKET_OWNER_UID=0",
                    )));
                }
                if self.paths.require_root_owned {
                    Ok(0)
                } else {
                    Ok(self.paths.test_manager_uid.unwrap_or(0))
                }
            }
            MetaSocketBindMode::SelfBind => recorded_owner_uid.ok_or_else(|| {
                DownError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "self-bound socket missing recorded owner UID",
                ))
            }),
        }
    }

    /// Reclaims declared `MANAGED_SOCKET` paths under `/run/down/` strictly AFTER
    /// `TreeTerminatedVerified` AND `VerifiedConfined` (`anti_escape == true`) have been verified.
    pub fn reclaim_managed_sockets(&self, manifest: &ServiceManifest) -> Result<()> {
        let Some(bind_mode) = manifest.socket_bind_mode() else {
            return Ok(());
        };
        match bind_mode {
            SocketBindMode::Manager => {
                let uid = self.resolve_socket_owner_uid(MetaSocketBindMode::Manager, Some(0))?;
                self.reclaim_managed_sockets_checked(&manifest.managed_sockets, Some(uid))
            }
            SocketBindMode::SelfBind => {
                self.reclaim_managed_sockets_checked(&manifest.managed_sockets, Some(manifest.uid))
            }
        }
    }

    /// Reclaims sockets after full containment, process-tree termination, bind-mode, and owner checks.
    pub fn reclaim_managed_sockets_with_security(
        &self,
        declared_sockets: &[String],
        bind_mode: Option<MetaSocketBindMode>,
        recorded_owner_uid: Option<u32>,
        confinement_class: ConfinementClass,
        tree_terminated_verified: bool,
    ) -> Result<()> {
        if !tree_terminated_verified {
            return Err(DownError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing socket reclamation while process tree termination is unverified",
            )));
        }
        if !confinement_class.anti_escape_verified() {
            return Err(DownError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing socket reclamation under confinement class '{}'",
                    confinement_class.as_str()
                ),
            )));
        }
        if declared_sockets.is_empty() {
            return Ok(());
        }
        let Some(mode) = bind_mode else {
            return Err(DownError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing socket reclamation: missing SOCKET_BIND_MODE classification",
            )));
        };
        let expected_uid = self.resolve_socket_owner_uid(mode, recorded_owner_uid)?;
        self.reclaim_managed_sockets_checked(declared_sockets, Some(expected_uid))
    }

    /// Reclaims sockets described in `record` strictly after `audit_security_recovery() == VerifiedConfined`
    /// and verified cgroup process-tree termination.
    pub fn reclaim_managed_sockets_for_record(
        &self,
        record: &StateMetaRecord,
        tree_terminated_verified: bool,
    ) -> Result<()> {
        if !matches!(
            record.audit_security_recovery(),
            SecurityMetaAudit::VerifiedConfined
        ) {
            return Err(DownError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing socket reclamation for non-VerifiedConfined or corrupt metadata record",
            )));
        }
        self.reclaim_managed_sockets_with_security(
            &record.managed_sockets,
            record.socket_bind_mode,
            record.socket_owner_uid,
            record
                .confinement_class
                .unwrap_or(ConfinementClass::Uncontained),
            tree_terminated_verified,
        )
    }

    /// Reclaims explicit `declared_sockets` strictly owned by `expected_uid`.
    /// Refuses reclamation when `expected_uid` is unknown (`None`), outside `/run/down/`, non-socket,
    /// symlink, or owned by any user other than `expected_uid`.
    pub fn reclaim_managed_sockets_checked(
        &self,
        declared_sockets: &[String],
        expected_uid: Option<u32>,
    ) -> Result<()> {
        if declared_sockets.is_empty() {
            return Ok(());
        }
        let Some(owner_uid) = expected_uid else {
            return Err(DownError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "cannot reclaim managed sockets without verified effective UID",
            )));
        };
        for raw in declared_sockets {
            let Some(filename) = raw.strip_prefix("/run/down/") else {
                return Err(DownError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("managed socket '{raw}' outside /run/down/"),
                )));
            };
            if filename.is_empty() || filename.contains('/') || filename == "." || filename == ".."
            {
                return Err(DownError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid managed socket path '{raw}'"),
                )));
            }
            let probe = match sys::openat_checked(
                self.run_dirfd.as_raw_fd(),
                filename,
                O_PATH | O_NOFOLLOW | O_CLOEXEC,
                0,
            ) {
                Ok(fd) => fd,
                Err(err) if err.raw_os_error() == Some(sys::ENOENT) => continue,
                Err(err) => return Err(DownError::Io(err)),
            };
            let meta = sys::metadata_from_raw_fd(probe.as_raw_fd()).map_err(DownError::Io)?;
            drop(probe);
            if !meta.file_type().is_socket() {
                return Err(DownError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("/run/down/{filename} is not a Unix domain socket"),
                )));
            }
            if meta.uid() != owner_uid {
                return Err(DownError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "/run/down/{filename} owned by uid={} instead of expected owner uid={owner_uid}",
                        meta.uid()
                    ),
                )));
            }
            match sys::unlinkat_checked(self.run_dirfd.as_raw_fd(), filename) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(sys::ENOENT) => {}
                Err(err) => return Err(DownError::Io(err)),
            }
        }
        Ok(())
    }

    pub fn write_meta_atomic(&self, record: &StateMetaRecord) -> Result<()> {
        validate_service_id(&record.service_id)?;
        let final_name = format!("{}.meta", record.service_id);
        let tmp_name = format!("{}.meta.tmp", record.service_id);
        let content = record.serialize();

        let fd = sys::openat_checked(
            self.state_dirfd.as_raw_fd(),
            &tmp_name,
            O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
            0o600,
        )?;
        sys::write_all_raw(fd.as_raw_fd(), content.as_bytes())?;
        sys::fsync_fd(&fd)?;
        drop(fd);

        sys::renameat_checked(
            self.state_dirfd.as_raw_fd(),
            &tmp_name,
            self.state_dirfd.as_raw_fd(),
            &final_name,
        )?;
        Ok(())
    }

    /// Removes `.meta` ONLY when allowed by the Metadata Deletion Gate:
    /// execution never occurred OR operator explicitly confirmed `RESET` override.
    pub fn remove_meta_if_present(&self, service_id: &str) -> Result<()> {
        validate_service_id(service_id)?;
        let name = format!("{service_id}.meta");
        match sys::unlinkat_checked(self.state_dirfd.as_raw_fd(), &name) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(2 /* ENOENT */) => Ok(()),
            Err(err) => Err(DownError::Io(err)),
        }
    }

    pub fn clean_stale_tmp_files(&self) -> Vec<String> {
        let mut cleaned = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.paths.state_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.ends_with(".meta.tmp")
                    && sys::unlinkat_checked(self.state_dirfd.as_raw_fd(), &name).is_ok()
                {
                    cleaned.push(name);
                }
            }
        }
        cleaned
    }

    pub fn meta_status(&self, service_id: &str) -> MetaStatus {
        let name = format!("{service_id}.meta");
        let fd = match sys::openat_checked(
            self.state_dirfd.as_raw_fd(),
            &name,
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            0,
        ) {
            Ok(fd) => fd,
            Err(err) if err.raw_os_error() == Some(2 /* ENOENT */) => return MetaStatus::Absent,
            Err(err) => return MetaStatus::Corrupt(format!("cannot open {name}: {err}")),
        };
        // SAFETY: `fd` is owned and wrapped cleanly in `File`.
        let mut file = unsafe { fs::File::from_raw_fd(fd.as_raw_fd()) };
        let res = (|| -> Result<StateMetaRecord> {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(DownError::InvalidInput("state .meta is not a regular file"));
            }
            if self.paths.require_root_owned && meta.uid() != 0 {
                return Err(DownError::InvalidInput("state .meta not owned by root"));
            }
            if meta.len() > 8192 {
                return Err(DownError::LimitExceeded {
                    what: "state .meta",
                    actual: meta.len() as usize,
                    limit: 8192,
                });
            }
            let mut buf = Vec::with_capacity(meta.len() as usize);
            file.by_ref().take(8193).read_to_end(&mut buf)?;
            let raw = String::from_utf8(buf).map_err(|_| DownError::InvalidInput("bad utf8"))?;
            StateMetaRecord::parse(&raw, service_id)
        })();
        // Prevent `File` from double-closing `fd` by forgetting the temporary handle while `OwnedFd` closes it.
        std::mem::forget(file);
        match res {
            Ok(rec) => MetaStatus::Valid(rec),
            Err(err) => MetaStatus::Corrupt(err.to_string()),
        }
    }

    /// Evaluates startup recovery rules (Phase 1 Cases A–H + cgroup v2 Recovery Cases 1–7) strictly fail-closed.
    pub fn evaluate_startup_recovery(&self, manifest: &ServiceManifest) -> RecoveryDirective {
        self.evaluate_startup_recovery_with_cgroup(manifest, None)
    }

    pub fn evaluate_startup_recovery_with_cgroup(
        &self,
        manifest: &ServiceManifest,
        cg_root: Option<&CgroupRoot>,
    ) -> RecoveryDirective {
        let occupied_sock = self.check_managed_sockets_absent(manifest);
        let active_cg_root = cg_root.filter(|r| r.is_active());
        let existing_cg = active_cg_root
            .and_then(|root| root.open_existing_service_cgroup(&manifest.service_id).ok())
            .flatten();

        match self.meta_status(&manifest.service_id) {
            MetaStatus::Absent => {
                if let (Some(root), Some(cg)) = (active_cg_root, existing_cg) {
                    let pop = cg.is_populated(&root.config.faults).unwrap_or(true);
                    let procs_nonempty =
                        cg.read_procs_pids().map(|v| !v.is_empty()).unwrap_or(true);
                    if pop || procs_nonempty {
                        return RecoveryDirective::CgroupRecovery {
                            cgroup: cg,
                            retain_meta: false,
                            verified_confined_meta: false,
                            can_advance_to_clean_ready: false,
                            confinement_class: ConfinementClass::Uncontained,
                            reason: QuarantineReason::OrphanedCgroupWithoutMeta,
                            detail: format!(
                                "[ORPHANED_CGROUP_WITHOUT_META] populated cgroup /down/services/{} exists without .meta",
                                manifest.service_id
                            ),
                            recorded_pid: None,
                            recorded_pgid: None,
                            recorded_starttime: None,
                            recorded_managed_sockets: Vec::new(),
                            recorded_socket_bind_mode: None,
                            recorded_socket_owner_uid: None,
                            recorded_effective_uid: None,
                        };
                    }
                    drop(cg);
                    let _ = root.remove_empty_cgroup_by_id(&manifest.service_id);
                }
                // Case H: MANAGED_SOCKET present with no valid .meta.
                if let Some(sock) = occupied_sock {
                    RecoveryDirective::Quarantine {
                        reason: QuarantineReason::UnownedManagedSocket,
                        confinement_class: ConfinementClass::Uncontained,
                        retain_meta: false,
                        detail: format!(
                            "[UNOWNED_MANAGED_SOCKET] socket '{sock}' exists without state metadata"
                        ),
                    }
                } else {
                    RecoveryDirective::CleanReady
                }
            }
            MetaStatus::Corrupt(err) => {
                // Case F / AC: Corrupt or incomplete .meta -> kill cgroup if populated, ALWAYS retain corrupt .meta & sockets!
                let reason = if err.contains("CONFINEMENT_CLASS")
                    || err.contains("NO_NEW_PRIVS")
                    || err.contains("CAPS_CLEARED")
                    || err.contains("EXEC_FCAPS_ABSENT")
                    || err.contains("META_SCHEMA_VERSION")
                    || err.contains("SOCKET_BIND_MODE")
                    || err.contains("SOCKET_OWNER_UID")
                {
                    QuarantineReason::CorruptSecurityMetadata
                } else {
                    QuarantineReason::CorruptStateMeta
                };
                if let Some(cg) = existing_cg {
                    return RecoveryDirective::CgroupRecovery {
                        cgroup: cg,
                        retain_meta: true,
                        verified_confined_meta: false,
                        can_advance_to_clean_ready: false,
                        confinement_class: ConfinementClass::Uncontained,
                        reason,
                        detail: format!("[{}] {err}", reason.code()),
                        recorded_pid: None,
                        recorded_pgid: None,
                        recorded_starttime: None,
                        recorded_managed_sockets: Vec::new(),
                        recorded_socket_bind_mode: None,
                        recorded_socket_owner_uid: None,
                        recorded_effective_uid: None,
                    };
                }
                RecoveryDirective::Quarantine {
                    reason,
                    confinement_class: ConfinementClass::Uncontained,
                    retain_meta: true,
                    detail: format!("[{}] {err}", reason.code()),
                }
            }
            MetaStatus::Valid(rec) => match rec.phase {
                MetaPhase::Launching => {
                    let launch_contradiction = match rec.audit_security_recovery() {
                        SecurityMetaAudit::CorruptContradiction(w) => Some(w),
                        _ => rec.audit_against_manifest(manifest),
                    };
                    if let Some(why) = launch_contradiction {
                        if let Some(cg) = existing_cg {
                            return RecoveryDirective::CgroupRecovery {
                                cgroup: cg,
                                retain_meta: true,
                                verified_confined_meta: false,
                                can_advance_to_clean_ready: false,
                                confinement_class: ConfinementClass::Uncontained,
                                reason: QuarantineReason::CorruptSecurityMetadata,
                                detail: format!("[CORRUPT_SECURITY_METADATA] {why}"),
                                recorded_pid: None,
                                recorded_pgid: None,
                                recorded_starttime: None,
                                recorded_managed_sockets: rec.managed_sockets.clone(),
                                recorded_socket_bind_mode: rec.socket_bind_mode,
                                recorded_socket_owner_uid: rec.socket_owner_uid,
                                recorded_effective_uid: rec.effective_uid,
                            };
                        }
                        return RecoveryDirective::Quarantine {
                            reason: QuarantineReason::CorruptSecurityMetadata,
                            confinement_class: ConfinementClass::Uncontained,
                            retain_meta: true,
                            detail: format!("[CORRUPT_SECURITY_METADATA] {why}"),
                        };
                    }
                    let combined_occupied = occupied_sock
                        .clone()
                        .or_else(|| self.check_socket_paths_absent(&rec.managed_sockets));
                    // Case A/B: crashed before 'G' released execve/execveat.
                    if let Some(cg) = existing_cg {
                        let can_clean = combined_occupied.is_none();
                        let reason = if can_clean {
                            QuarantineReason::None
                        } else {
                            QuarantineReason::UnownedManagedSocket
                        };
                        return RecoveryDirective::CgroupRecovery {
                            cgroup: cg,
                            retain_meta: !can_clean,
                            verified_confined_meta: false,
                            can_advance_to_clean_ready: can_clean,
                            confinement_class: rec
                                .confinement_class
                                .unwrap_or(ConfinementClass::Uncontained),
                            reason,
                            detail: format!(
                                "pre-'G' crash recovery for PHASE=launching '{}'",
                                manifest.service_id
                            ),
                            recorded_pid: None,
                            recorded_pgid: None,
                            recorded_starttime: None,
                            recorded_managed_sockets: rec.managed_sockets.clone(),
                            recorded_socket_bind_mode: rec.socket_bind_mode,
                            recorded_socket_owner_uid: rec.socket_owner_uid,
                            recorded_effective_uid: rec.effective_uid,
                        };
                    }
                    if let Some(sock) = combined_occupied {
                        RecoveryDirective::Quarantine {
                            reason: QuarantineReason::UnownedManagedSocket,
                            confinement_class: ConfinementClass::Uncontained,
                            retain_meta: true,
                            detail: format!(
                                "[UNOWNED_MANAGED_SOCKET] PHASE=launching found existing socket '{sock}'"
                            ),
                        }
                    } else {
                        let _ = self.remove_meta_if_present(&manifest.service_id);
                        RecoveryDirective::CleanReady
                    }
                }
                MetaPhase::Forked | MetaPhase::Running => {
                    let pre_audit = rec.audit_security_recovery();
                    let manifest_contradiction = rec.audit_against_manifest(manifest);
                    if let Some(why) = match pre_audit {
                        SecurityMetaAudit::CorruptContradiction(w) => Some(w),
                        _ => manifest_contradiction,
                    } {
                        if let Some(cg) = existing_cg {
                            return RecoveryDirective::CgroupRecovery {
                                cgroup: cg,
                                retain_meta: true,
                                verified_confined_meta: false,
                                can_advance_to_clean_ready: false,
                                confinement_class: ConfinementClass::Uncontained,
                                reason: QuarantineReason::CorruptSecurityMetadata,
                                detail: format!("[CORRUPT_SECURITY_METADATA] {why}"),
                                recorded_pid: rec.pid,
                                recorded_pgid: rec.pgid,
                                recorded_starttime: rec.starttime,
                                recorded_managed_sockets: rec.managed_sockets.clone(),
                                recorded_socket_bind_mode: rec.socket_bind_mode,
                                recorded_socket_owner_uid: rec.socket_owner_uid,
                                recorded_effective_uid: rec.effective_uid,
                            };
                        }
                        return RecoveryDirective::Quarantine {
                            reason: QuarantineReason::CorruptSecurityMetadata,
                            confinement_class: ConfinementClass::Uncontained,
                            retain_meta: true,
                            detail: format!("[CORRUPT_SECURITY_METADATA] {why}"),
                        };
                    }

                    if rec.contained
                        && active_cg_root.is_none()
                        && let SecurityMetaAudit::MissingClassification(why) = pre_audit
                    {
                        return RecoveryDirective::Quarantine {
                            reason: QuarantineReason::MissingSecurityClassification,
                            confinement_class: rec
                                .confinement_class
                                .unwrap_or(ConfinementClass::UnverifiedNonRoot),
                            retain_meta: true,
                            detail: format!(
                                "[MISSING_SECURITY_CLASSIFICATION] {why}; retaining meta and sockets"
                            ),
                        };
                    }

                    if rec.contained && active_cg_root.is_some() {
                        if let Some(cg) = existing_cg {
                            // Evaluate persisted security classification strictly fail-closed (NEVER infer from UID!).
                            let audit = rec.audit_security_recovery();
                            let (mut verified, mut class, mut reason, mut detail) = match audit {
                                SecurityMetaAudit::VerifiedConfined => (
                                    true,
                                    ConfinementClass::VerifiedConfined,
                                    QuarantineReason::None,
                                    format!(
                                        "recovering VerifiedConfined cgroup /down/services/{}",
                                        manifest.service_id
                                    ),
                                ),
                                SecurityMetaAudit::CooperativeRoot => (
                                    false,
                                    ConfinementClass::CooperativeRoot,
                                    QuarantineReason::RootContainmentUnsandboxed,
                                    "[ROOT_CONTAINMENT_UNSANDBOXED] recovered CooperativeRoot service cannot reclaim sockets automatically".to_string(),
                                ),
                                SecurityMetaAudit::UnverifiedNonRoot => (
                                    false,
                                    ConfinementClass::UnverifiedNonRoot,
                                    QuarantineReason::UnverifiedNonRootSecurity,
                                    "[UNVERIFIED_NONROOT_SECURITY] recovered UnverifiedNonRoot service follows fail-closed quarantine".to_string(),
                                ),
                                SecurityMetaAudit::Uncontained => (
                                    false,
                                    ConfinementClass::Uncontained,
                                    QuarantineReason::ProcessTreeUnverifiedPhase1,
                                    "[PROCESS_TREE_UNVERIFIED_PHASE1] uncontained recovery record".to_string(),
                                ),
                                SecurityMetaAudit::MissingClassification(why) => (
                                    false,
                                    ConfinementClass::UnverifiedNonRoot,
                                    QuarantineReason::MissingSecurityClassification,
                                    format!(
                                        "[MISSING_SECURITY_CLASSIFICATION] {why}; refusing UID inference"
                                    ),
                                ),
                                SecurityMetaAudit::CorruptContradiction(why) => (
                                    false,
                                    ConfinementClass::Uncontained,
                                    QuarantineReason::CorruptSecurityMetadata,
                                    format!("[CORRUPT_SECURITY_METADATA] {why}"),
                                ),
                            };

                            // Additional live verification when verified_confined claims a still-living main PID:
                            if verified
                                && let (Some(pid), Some(st), Some(euid), Some(egid)) =
                                    (rec.pid, rec.starttime, rec.effective_uid, rec.effective_gid)
                                && matches!(read_proc_starttime(pid), Ok(actual) if actual == st)
                            {
                                match sys::read_proc_status_security(pid) {
                                    Ok(status) => {
                                        if let Err(why) =
                                            status.verify_verified_confined(euid, egid)
                                        {
                                            verified = false;
                                            class = ConfinementClass::UnverifiedNonRoot;
                                            reason = QuarantineReason::UnverifiedNonRootSecurity;
                                            detail = format!(
                                                "[UNVERIFIED_NONROOT_SECURITY] live survivor PID={pid} failed status verification: {why}"
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        verified = false;
                                        class = ConfinementClass::UnverifiedNonRoot;
                                        reason = QuarantineReason::UnverifiedNonRootSecurity;
                                        detail = format!(
                                            "[UNVERIFIED_NONROOT_SECURITY] cannot verify live survivor PID={pid} /proc status: {err}"
                                        );
                                    }
                                }
                            }

                            return RecoveryDirective::CgroupRecovery {
                                cgroup: cg,
                                retain_meta: !verified,
                                verified_confined_meta: verified,
                                can_advance_to_clean_ready: verified,
                                confinement_class: class,
                                reason,
                                detail,
                                recorded_pid: rec.pid,
                                recorded_pgid: rec.pgid,
                                recorded_starttime: rec.starttime,
                                recorded_managed_sockets: rec.managed_sockets.clone(),
                                recorded_socket_bind_mode: rec.socket_bind_mode,
                                recorded_socket_owner_uid: rec.socket_owner_uid,
                                recorded_effective_uid: rec.effective_uid,
                            };
                        }

                        // Case 3: CONTAINED=1 .meta exists while cgroup directory vanished! Fail closed to Phase 1.
                        let pid = rec.pid.unwrap_or(0);
                        let pgid = rec.pgid.unwrap_or(pid);
                        let expected_st = rec.starttime.unwrap_or(0);
                        if matches!(read_proc_starttime(pid), Ok(actual_st) if actual_st == expected_st)
                        {
                            return RecoveryDirective::LiveSurvivorToStopAndQuarantine {
                                pid,
                                pgid,
                                starttime: expected_st,
                                reason: QuarantineReason::MissingCgroupForContainedMeta,
                                detail: format!(
                                    "[MISSING_CGROUP_FOR_CONTAINED_META] cgroup missing for live CONTAINED=1 PID={pid}"
                                ),
                            };
                        }
                        return RecoveryDirective::Quarantine {
                            reason: QuarantineReason::MissingCgroupForContainedMeta,
                            confinement_class: ConfinementClass::Uncontained,
                            retain_meta: true,
                            detail: format!(
                                "[MISSING_CGROUP_FOR_CONTAINED_META] cgroup missing for '{}' across restart",
                                manifest.service_id
                            ),
                        };
                    }

                    // Strict Phase 1 fail-closed recovery (CONTAINED=0 or DisabledFallbackPhase1):
                    let pid = rec.pid.unwrap_or(0);
                    let pgid = rec.pgid.unwrap_or(pid);
                    let expected_st = rec.starttime.unwrap_or(0);
                    match read_proc_starttime(pid) {
                        Ok(actual_st) if actual_st == expected_st => {
                            let reason = if occupied_sock.is_some() {
                                QuarantineReason::StaleSocketOwnershipUncertain
                            } else {
                                QuarantineReason::ProcessTreeUnverifiedPhase1
                            };
                            RecoveryDirective::LiveSurvivorToStopAndQuarantine {
                                pid,
                                pgid,
                                starttime: expected_st,
                                reason,
                                detail: format!(
                                    "verified surviving {} PID={pid} STARTTIME={expected_st}; stopping survivor and quarantining",
                                    rec.phase.as_str()
                                ),
                            }
                        }
                        Ok(actual_st) => {
                            let (reason, tag) = if occupied_sock.is_some() {
                                (
                                    QuarantineReason::PidRecycledSocketUncertain,
                                    "[PID_RECYCLED_SOCKET_UNCERTAIN]",
                                )
                            } else {
                                (
                                    QuarantineReason::PidRecycledTreeUnverified,
                                    "[PID_RECYCLED_TREE_UNVERIFIED]",
                                )
                            };
                            RecoveryDirective::Quarantine {
                                reason,
                                confinement_class: ConfinementClass::Uncontained,
                                retain_meta: true,
                                detail: format!(
                                    "{tag} recorded PID={pid} expected_starttime={expected_st} actual={actual_st}"
                                ),
                            }
                        }
                        Err(_) => {
                            let (reason, tag) = if let Some(sock) = occupied_sock {
                                (
                                    QuarantineReason::StaleSocketOwnershipUncertain,
                                    format!("[STALE_SOCKET_OWNERSHIP_UNCERTAIN] socket '{sock}'"),
                                )
                            } else {
                                (
                                    QuarantineReason::ProcessTreeUnverifiedPhase1,
                                    "[PROCESS_TREE_UNVERIFIED_PHASE1]".to_string(),
                                )
                            };
                            RecoveryDirective::Quarantine {
                                reason,
                                confinement_class: ConfinementClass::Uncontained,
                                retain_meta: true,
                                detail: format!(
                                    "{tag} main PID={pid} vanished across manager restart"
                                ),
                            }
                        }
                    }
                }
            },
        }
    }

    /// Evaluates orphaned `.meta` files in `/run/down/state/` whose manifests were removed.
    pub fn list_meta_service_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.paths.state_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if let Some(stem) = name.strip_suffix(".meta")
                    && stem.len() <= MAX_SERVICE_ID_LEN
                    && validate_service_id(stem).is_ok()
                {
                    ids.push(stem.to_string());
                }
            }
        }
        ids.sort();
        ids
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaStatus {
    Absent,
    Valid(StateMetaRecord),
    Corrupt(String),
}

fn ensure_dir_secure(path: &Path, mode: u32, require_root: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(DownError::InvalidInput(
                    "runtime path exists and is not a directory",
                ));
            }
            if require_root && meta.uid() != 0 {
                return Err(DownError::InvalidInput(
                    "runtime directory must be owned by root",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            let meta = fs::symlink_metadata(path)?;
            if require_root && meta.uid() != 0 {
                return Err(DownError::InvalidInput(
                    "created runtime directory not owned by root",
                ));
            }
            Ok(())
        }
        Err(err) => Err(DownError::Io(err)),
    }
}

fn open_dir_nofollow(path: &Path, require_root: bool, forbid_mode_bits: u32) -> Result<OwnedFd> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        .open(path)?;
    let meta = dir.metadata()?;
    if !meta.is_dir() {
        return Err(DownError::InvalidInput("expected directory"));
    }
    if require_root && meta.uid() != 0 {
        return Err(DownError::InvalidInput("directory not owned by root"));
    }
    if (meta.mode() & forbid_mode_bits) != 0 {
        return Err(DownError::InvalidInput(
            "directory permissions too permissive",
        ));
    }
    Ok(OwnedFd::from(dir))
}

fn open_lock_nofollow(run_dirfd: &OwnedFd, name: &str, require_root: bool) -> Result<OwnedFd> {
    let fd = sys::openat_checked(
        run_dirfd.as_raw_fd(),
        name,
        O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
        0o600,
    )?;
    let file = unsafe { fs::File::from_raw_fd(fd.as_raw_fd()) };
    let res = (|| -> Result<()> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(DownError::InvalidInput("lockfile is not regular file"));
        }
        if require_root && meta.uid() != 0 {
            return Err(DownError::InvalidInput("lockfile not owned by root"));
        }
        Ok(())
    })();
    std::mem::forget(file);
    res?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ReadinessMode, RestartPolicy};
    use std::os::unix::net::UnixDatagram;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempRun {
        root: PathBuf,
        paths: RuntimePaths,
    }

    impl TempRun {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "down-svcmgr-state-{name}-{}-{nanos}",
                std::process::id()
            ));
            let paths = RuntimePaths::in_dir(&root);
            Self { root, paths }
        }
    }

    impl Drop for TempRun {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn test_manifest(id: &str, sockets: &[&str]) -> ServiceManifest {
        ServiceManifest {
            service_id: id.to_string(),
            exec: "/bin/true".to_string(),
            arguments: Vec::new(),
            readiness_mode: ReadinessMode::Notify,
            depends_on: Vec::new(),
            wants: Vec::new(),
            required: false,
            start_timeout_ms: 5000,
            stop_timeout_ms: 2000,
            restart_policy: RestartPolicy::OnFailure,
            restart_limit: 5,
            restart_window_secs: 30,
            restart_delay_ms: 250,
            user: "root".to_string(),
            group: "root".to_string(),
            uid: 0,
            gid: 0,
            supplementary_gids: vec![0],
            managed_sockets: sockets.iter().map(|s| s.to_string()).collect(),
            managed_socket_specs: sockets
                .iter()
                .filter_map(|s| crate::manifest::ManagedSocket::legacy_self_bound(*s).ok())
                .collect(),
        }
    }

    #[test]
    fn atomic_two_phase_meta_round_trip_and_lock_exclusivity() {
        let tr = TempRun::new("meta-lock");
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        // Second manager opening same runtime dir must fail on flock(LOCK_EX|LOCK_NB).
        assert!(RuntimeStore::open_and_lock(tr.paths.clone()).is_err());

        let m = test_manifest("svc-a", &["/run/down/svc-a.sock"]);
        let rec1 = StateMetaRecord {
            service_id: "svc-a".into(),
            meta_schema_version: META_SCHEMA_VERSION,
            phase: MetaPhase::Launching,
            generation: 1,
            parent_mgr_pid: store.mgr_pid,
            parent_mgr_starttime: store.mgr_starttime,
            exec_path: m.exec.clone(),
            managed_sockets: m.managed_sockets.clone(),
            socket_bind_mode: Some(MetaSocketBindMode::SelfBind),
            socket_owner_uid: Some(0),
            started_monotonic_ns: 100,
            pid: None,
            pgid: None,
            starttime: None,
            cgroup_path: None,
            contained: false,
            confinement_class: Some(ConfinementClass::Uncontained),
            effective_uid: Some(0),
            effective_gid: Some(0),
            no_new_privs: Some(false),
            caps_cleared: Some(false),
            exec_fcaps_absent: Some(true),
        };
        store.write_meta_atomic(&rec1).unwrap();
        let rec2 = StateMetaRecord {
            phase: MetaPhase::Running,
            pid: Some(std::process::id() as i32),
            pgid: Some(std::process::id() as i32),
            starttime: Some(read_proc_starttime(std::process::id() as i32).unwrap()),
            ..rec1
        };
        store.write_meta_atomic(&rec2).unwrap();

        match store.meta_status("svc-a") {
            MetaStatus::Valid(loaded) => {
                assert_eq!(loaded.phase, MetaPhase::Running);
                assert_eq!(loaded.pid, Some(std::process::id() as i32));
            }
            other => panic!("unexpected meta status: {other:?}"),
        }
    }

    #[test]
    fn recovery_cases_a_through_h_enforce_fail_closed_phase1_policy() {
        let tr = TempRun::new("cases");
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        // Case A/B: launching + ENOENT socket cleans .meta -> CleanReady
        let ma = test_manifest("case-a", &["/run/down/case-a.sock"]);
        store
            .write_meta_atomic(&StateMetaRecord {
                service_id: "case-a".into(),
                meta_schema_version: META_SCHEMA_VERSION,
                phase: MetaPhase::Launching,
                generation: 1,
                parent_mgr_pid: store.mgr_pid,
                parent_mgr_starttime: store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec!["/run/down/case-a.sock".into()],
                socket_bind_mode: Some(MetaSocketBindMode::SelfBind),
                socket_owner_uid: Some(0),
                started_monotonic_ns: 1,
                pid: None,
                pgid: None,
                starttime: None,
                cgroup_path: None,
                contained: false,
                confinement_class: Some(ConfinementClass::Uncontained),
                effective_uid: Some(0),
                effective_gid: Some(0),
                no_new_privs: Some(false),
                caps_cleared: Some(false),
                exec_fcaps_absent: Some(true),
            })
            .unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&ma),
            RecoveryDirective::CleanReady
        ));
        assert_eq!(store.meta_status("case-a"), MetaStatus::Absent);

        // Case C/D/E with vanished PID & ABSENT socket MUST still retain .meta & Quarantine!
        let mc = test_manifest("case-c", &["/run/down/case-c.sock"]);
        store
            .write_meta_atomic(&StateMetaRecord {
                service_id: "case-c".into(),
                meta_schema_version: META_SCHEMA_VERSION,
                phase: MetaPhase::Forked,
                generation: 1,
                parent_mgr_pid: store.mgr_pid,
                parent_mgr_starttime: store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec!["/run/down/case-c.sock".into()],
                socket_bind_mode: Some(MetaSocketBindMode::SelfBind),
                socket_owner_uid: Some(0),
                started_monotonic_ns: 1,
                pid: Some(999_999_999),
                pgid: Some(999_999_999),
                starttime: Some(123),
                cgroup_path: None,
                contained: false,
                confinement_class: Some(ConfinementClass::Uncontained),
                effective_uid: Some(0),
                effective_gid: Some(0),
                no_new_privs: Some(false),
                caps_cleared: Some(false),
                exec_fcaps_absent: Some(true),
            })
            .unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mc),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::ProcessTreeUnverifiedPhase1,
                retain_meta: true,
                ..
            }
        ));
        assert!(matches!(store.meta_status("case-c"), MetaStatus::Valid(_)));

        // Case G: PID exists (our own PID), wrong starttime, ABSENT socket -> PidRecycledTreeUnverified + retain .meta
        let mg = test_manifest("case-g", &["/run/down/case-g.sock"]);
        let self_pid = std::process::id() as i32;
        store
            .write_meta_atomic(&StateMetaRecord {
                service_id: "case-g".into(),
                meta_schema_version: META_SCHEMA_VERSION,
                phase: MetaPhase::Running,
                generation: 1,
                parent_mgr_pid: store.mgr_pid,
                parent_mgr_starttime: store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec!["/run/down/case-g.sock".into()],
                socket_bind_mode: Some(MetaSocketBindMode::SelfBind),
                socket_owner_uid: Some(0),
                started_monotonic_ns: 1,
                pid: Some(self_pid),
                pgid: Some(self_pid),
                starttime: Some(store.mgr_starttime.wrapping_add(99)),
                cgroup_path: None,
                contained: false,
                confinement_class: Some(ConfinementClass::Uncontained),
                effective_uid: Some(0),
                effective_gid: Some(0),
                no_new_privs: Some(false),
                caps_cleared: Some(false),
                exec_fcaps_absent: Some(true),
            })
            .unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mg),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::PidRecycledTreeUnverified,
                retain_meta: true,
                ..
            }
        ));
        assert!(matches!(store.meta_status("case-g"), MetaStatus::Valid(_)));

        // Case H: unowned live MANAGED_SOCKET present without .meta -> Quarantine, NEVER unlink!
        let mh = test_manifest("case-h", &["/run/down/case-h.sock"]);
        let sock_path = tr.paths.run_dir.join("case-h.sock");
        let _dgram = UnixDatagram::bind(&sock_path).unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mh),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::UnownedManagedSocket,
                ..
            }
        ));
        assert!(sock_path.exists());

        // Case F: Corrupt .meta retained & Quarantine
        let mf = test_manifest("case-f", &[]);
        fs::write(tr.paths.state_dir.join("case-f.meta"), b"CORRUPT_LINE\n").unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mf),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::CorruptStateMeta,
                retain_meta: true,
                ..
            }
        ));
        assert!(tr.paths.state_dir.join("case-f.meta").exists());

        // Stale .meta.tmp cleaned cleanly without affecting .meta
        fs::write(tr.paths.state_dir.join("case-f.meta.tmp"), b"PARTIAL").unwrap();
        let cleaned = store.clean_stale_tmp_files();
        assert_eq!(cleaned, vec!["case-f.meta.tmp"]);
        assert!(tr.paths.state_dir.join("case-f.meta").exists());
    }

    #[test]
    fn line_buffer_splits_lines_and_chunks_at_512_bytes() {
        let mut lb = LineBuffer::default();
        let mut lines = Vec::new();
        lb.push_bytes(b"hello\r\nworld", |s| lines.push(s.to_string()));
        assert_eq!(lines, vec!["hello"]);
        let big = vec![b'A'; STREAM_LINE_BUF_BYTES + 10];
        lb.push_bytes(&big, |s| lines.push(s.to_string()));
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].len(), STREAM_LINE_BUF_BYTES);
        lb.flush(|s| lines.push(s.to_string()));
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2].len(), 15);
    }

    #[test]
    fn persisted_security_recovery_cases_ab_ac_ad_and_o_fail_closed() {
        let tr = TempRun::new("cg-sec-recovery");
        let cg_dir = tr.paths.run_dir.join("cgfs");
        fs::create_dir_all(&cg_dir).unwrap();
        fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
        let cg_root = CgroupRoot::init(
            crate::cgroup::CgroupConfig::in_test_dir(&cg_dir),
            std::process::id() as i32,
        );
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        let mk_nonroot_manifest = |id: &str, sock: &str| ServiceManifest {
            service_id: id.into(),
            exec: "/bin/true".into(),
            arguments: Vec::new(),
            readiness_mode: ReadinessMode::Notify,
            depends_on: Vec::new(),
            wants: Vec::new(),
            required: false,
            start_timeout_ms: 1000,
            stop_timeout_ms: 1000,
            restart_policy: RestartPolicy::OnFailure,
            restart_limit: 2,
            restart_window_secs: 30,
            restart_delay_ms: 250,
            user: "nobody".into(),
            group: "nogroup".into(),
            uid: 65534,
            gid: 65534,
            supplementary_gids: vec![65534],
            managed_sockets: vec![format!("/run/down/{sock}")],
            managed_socket_specs: vec![crate::manifest::ManagedSocket {
                path: format!("/run/down/{sock}"),
                filename: sock.to_string(),
                socket_type: Some(crate::manifest::ManagedSocketType::Dgram),
                bind_mode: SocketBindMode::Manager,
                mode: crate::manifest::SocketMode::Mode0600,
                group: None,
                gid: None,
                backlog: None,
                passcred: Some(true),
            }],
        };

        // Case M: Valid VerifiedConfined v2 metadata recovers and authorizes manager-owned socket reclamation once empty.
        let mut vc = StateMetaRecord {
            service_id: "vc-ok".into(),
            meta_schema_version: META_SCHEMA_VERSION,
            phase: MetaPhase::Running,
            generation: 1,
            parent_mgr_pid: store.mgr_pid,
            parent_mgr_starttime: store.mgr_starttime,
            exec_path: "/bin/true".into(),
            managed_sockets: vec!["/run/down/vc.sock".into()],
            socket_bind_mode: Some(MetaSocketBindMode::Manager),
            socket_owner_uid: Some(0),
            started_monotonic_ns: 1,
            pid: Some(424242),
            pgid: Some(424242),
            starttime: Some(999_999),
            cgroup_path: Some("/down/services/vc-ok".into()),
            contained: true,
            confinement_class: Some(ConfinementClass::VerifiedConfined),
            effective_uid: Some(65534),
            effective_gid: Some(65534),
            no_new_privs: Some(true),
            caps_cleared: Some(true),
            exec_fcaps_absent: Some(true),
        };
        assert_eq!(
            vc.audit_security_recovery(),
            SecurityMetaAudit::VerifiedConfined
        );
        let parsed_vc = StateMetaRecord::parse(&vc.serialize(), "vc-ok").unwrap();
        assert_eq!(
            parsed_vc.audit_security_recovery(),
            SecurityMetaAudit::VerifiedConfined
        );

        // Case AB: CONTAINED=1 + EFFECTIVE_UID != 0 + missing security classification/booleans MUST NOT infer VerifiedConfined!
        for (idx, mutator) in [
            Box::new(|r: &mut StateMetaRecord| r.confinement_class = None)
                as Box<dyn FnOnce(&mut StateMetaRecord)>,
            Box::new(|r: &mut StateMetaRecord| r.no_new_privs = None),
            Box::new(|r: &mut StateMetaRecord| r.caps_cleared = None),
            Box::new(|r: &mut StateMetaRecord| r.exec_fcaps_absent = None),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("ab-{idx}");
            let sock = format!("ab-{idx}.sock");
            let mut rec = vc.clone();
            rec.service_id = id.clone();
            rec.cgroup_path = Some(format!("/down/services/{id}"));
            rec.managed_sockets = vec![format!("/run/down/{sock}")];
            mutator(&mut rec);
            assert!(matches!(
                rec.audit_security_recovery(),
                SecurityMetaAudit::MissingClassification(_)
            ));
            store.write_meta_atomic(&rec).unwrap();
            crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, &id, false, &[]).unwrap();
            let sock_path = tr.paths.run_dir.join(&sock);
            fs::write(&sock_path, b"sock").unwrap();
            let m = mk_nonroot_manifest(&id, &sock);
            assert!(matches!(
                store.evaluate_startup_recovery_with_cgroup(&m, Some(&cg_root)),
                RecoveryDirective::CgroupRecovery {
                    verified_confined_meta: false,
                    can_advance_to_clean_ready: false,
                    reason: QuarantineReason::MissingSecurityClassification,
                    retain_meta: true,
                    ..
                }
            ));
            assert!(sock_path.exists(), "Case AB must retain MANAGED_SOCKET");
            assert!(tr.paths.state_dir.join(format!("{id}.meta")).exists());
        }

        // Case AC: Contradictory VerifiedConfined security fields -> CorruptSecurityMetadata!
        for mutator in [
            Box::new(|r: &mut StateMetaRecord| r.caps_cleared = Some(false))
                as Box<dyn FnOnce(&mut StateMetaRecord)>,
            Box::new(|r: &mut StateMetaRecord| r.no_new_privs = Some(false)),
            Box::new(|r: &mut StateMetaRecord| r.exec_fcaps_absent = Some(false)),
            Box::new(|r: &mut StateMetaRecord| r.effective_uid = Some(0)),
            Box::new(|r: &mut StateMetaRecord| r.effective_gid = Some(0)),
            Box::new(|r: &mut StateMetaRecord| r.contained = false),
        ] {
            let mut bad = vc.clone();
            mutator(&mut bad);
            assert!(matches!(
                bad.audit_security_recovery(),
                SecurityMetaAudit::CorruptContradiction(_)
            ));
        }
        // Unknown CONFINEMENT_CLASS token fails parse!
        let bad_tok = vc.serialize().replace(
            "CONFINEMENT_CLASS=verified_confined",
            "CONFINEMENT_CLASS=magic_sandbox",
        );
        assert!(StateMetaRecord::parse(&bad_tok, "vc-ok").is_err());

        // Case O: Orphaned populated cgroup with Absent .meta -> OrphanedCgroupWithoutMeta + CgroupRecovery!
        crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, "case-o-orphan", true, &[77777])
            .unwrap();
        let m_o = mk_nonroot_manifest("case-o-orphan", "orphan.sock");
        assert!(matches!(
            store.evaluate_startup_recovery_with_cgroup(&m_o, Some(&cg_root)),
            RecoveryDirective::CgroupRecovery {
                verified_confined_meta: false,
                can_advance_to_clean_ready: false,
                reason: QuarantineReason::OrphanedCgroupWithoutMeta,
                ..
            }
        ));

        // Case O: CONTAINED=1 .meta with missing cgroup dir -> MissingCgroupForContainedMeta!
        vc.service_id = "case-o-missing-cg".into();
        vc.managed_sockets = vec!["mcg.sock".into()];
        store.write_meta_atomic(&vc).unwrap();
        let m_mcg = mk_nonroot_manifest("case-o-missing-cg", "mcg.sock");
        assert!(matches!(
            store.evaluate_startup_recovery_with_cgroup(&m_mcg, Some(&cg_root)),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::MissingCgroupForContainedMeta,
                retain_meta: true,
                ..
            }
        ));

        // Case AD: UnverifiedNonRoot & CooperativeRoot retain socket & .meta even if empty cgroup exists!
        for (id, class, expected_reason) in [
            (
                "ad-unv",
                ConfinementClass::UnverifiedNonRoot,
                QuarantineReason::UnverifiedNonRootSecurity,
            ),
            (
                "ad-root",
                ConfinementClass::CooperativeRoot,
                QuarantineReason::RootContainmentUnsandboxed,
            ),
        ] {
            let sock = format!("{id}.sock");
            let mut rec = vc.clone();
            rec.service_id = id.into();
            rec.cgroup_path = Some(format!("/down/services/{id}"));
            rec.managed_sockets = vec![format!("/run/down/{sock}")];
            rec.confinement_class = Some(class);
            store.write_meta_atomic(&rec).unwrap();
            crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, id, false, &[]).unwrap();
            let sp = tr.paths.run_dir.join(&sock);
            fs::write(&sp, b"1").unwrap();
            let m = mk_nonroot_manifest(id, &sock);
            assert!(matches!(
                store.evaluate_startup_recovery_with_cgroup(&m, Some(&cg_root)),
                RecoveryDirective::CgroupRecovery {
                    reason,
                    retain_meta: true,
                    verified_confined_meta: false,
                    can_advance_to_clean_ready: false,
                    ..
                } if reason == expected_reason
            ));
            assert!(sp.exists(), "Case AD must preserve MANAGED_SOCKET for {id}");
            assert!(tr.paths.state_dir.join(format!("{id}.meta")).exists());
        }
    }

    #[test]
    fn reclaim_managed_sockets_enforces_owner_uid_and_recovery_uses_recorded_meta() {
        let tr = TempRun::new("reclaim-uid");
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();
        let cg_dir = tr.root.join("cg");
        fs::create_dir_all(&cg_dir).unwrap();
        fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
        let cg_root = CgroupRoot::init(
            crate::cgroup::CgroupConfig::in_test_dir(&cg_dir),
            std::process::id() as i32,
        );

        let sock_path = tr.paths.run_dir.join("svc.sock");
        drop(UnixDatagram::bind(&sock_path).unwrap());
        let my_uid = sys::current_uid();

        // Missing expected UID fails closed without removing socket.
        assert!(
            store
                .reclaim_managed_sockets_checked(&["/run/down/svc.sock".into()], None)
                .is_err()
        );
        assert!(sock_path.exists());

        // Mismatched UID fails closed with PermissionDenied without removing socket.
        let wrong_uid = my_uid.wrapping_add(100);
        let mismatch =
            store.reclaim_managed_sockets_checked(&["/run/down/svc.sock".into()], Some(wrong_uid));
        assert!(mismatch.is_err());
        assert!(sock_path.exists());

        // Regular file / path traversal / outside /run/down/ rejected safely.
        let reg_path = tr.paths.run_dir.join("regular.sock");
        fs::write(&reg_path, b"keep").unwrap();
        assert!(
            store
                .reclaim_managed_sockets_checked(&["/run/down/regular.sock".into()], Some(my_uid))
                .is_err()
        );
        assert!(reg_path.exists());
        assert!(
            store
                .reclaim_managed_sockets_checked(&["/tmp/evil.sock".into()], Some(my_uid))
                .is_err()
        );

        // Matching owner UID + Unix socket succeeds and unlinks cleanly.
        store
            .reclaim_managed_sockets_checked(&["/run/down/svc.sock".into()], Some(my_uid))
            .unwrap();
        assert!(!sock_path.exists());

        // Recovery directive captures .meta recorded_managed_sockets, socket ownership & effective_uid rather than disk manifest changes!
        let rec = StateMetaRecord {
            service_id: "rec-meta-sock".into(),
            meta_schema_version: META_SCHEMA_VERSION,
            phase: MetaPhase::Running,
            generation: 1,
            parent_mgr_pid: store.mgr_pid,
            parent_mgr_starttime: store.mgr_starttime,
            exec_path: "/bin/old".into(),
            managed_sockets: vec!["/run/down/orig-crash.sock".into()],
            socket_bind_mode: Some(MetaSocketBindMode::Manager),
            socket_owner_uid: Some(0),
            started_monotonic_ns: 1,
            pid: Some(777777),
            pgid: Some(777777),
            starttime: Some(11),
            cgroup_path: Some("/down/services/rec-meta-sock".into()),
            contained: true,
            confinement_class: Some(ConfinementClass::VerifiedConfined),
            effective_uid: Some(65534),
            effective_gid: Some(65534),
            no_new_privs: Some(true),
            caps_cleared: Some(true),
            exec_fcaps_absent: Some(true),
        };
        store.write_meta_atomic(&rec).unwrap();
        crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, "rec-meta-sock", false, &[])
            .unwrap();
        let disk_changed_manifest = ServiceManifest {
            service_id: "rec-meta-sock".into(),
            exec: "/bin/new".into(),
            arguments: Vec::new(),
            readiness_mode: ReadinessMode::Notify,
            depends_on: Vec::new(),
            wants: Vec::new(),
            required: false,
            start_timeout_ms: 1000,
            stop_timeout_ms: 1000,
            restart_policy: RestartPolicy::Never,
            restart_limit: 1,
            restart_window_secs: 30,
            restart_delay_ms: 100,
            user: "other".into(),
            group: "other".into(),
            uid: 12345,
            gid: 12345,
            supplementary_gids: vec![12345],
            managed_sockets: vec!["/run/down/other-victim.sock".into()],
            managed_socket_specs: vec![crate::manifest::ManagedSocket {
                path: "/run/down/other-victim.sock".into(),
                filename: "other-victim.sock".into(),
                socket_type: Some(crate::manifest::ManagedSocketType::Dgram),
                bind_mode: SocketBindMode::Manager,
                mode: crate::manifest::SocketMode::Mode0600,
                group: None,
                gid: None,
                backlog: None,
                passcred: Some(true),
            }],
        };
        match store.evaluate_startup_recovery_with_cgroup(&disk_changed_manifest, Some(&cg_root)) {
            RecoveryDirective::CgroupRecovery {
                verified_confined_meta,
                recorded_managed_sockets,
                recorded_socket_bind_mode,
                recorded_socket_owner_uid,
                recorded_effective_uid,
                ..
            } => {
                assert!(verified_confined_meta);
                assert_eq!(
                    recorded_managed_sockets,
                    vec!["/run/down/orig-crash.sock".to_string()]
                );
                assert_eq!(recorded_socket_bind_mode, Some(MetaSocketBindMode::Manager));
                assert_eq!(recorded_socket_owner_uid, Some(0));
                assert_eq!(recorded_effective_uid, Some(65534));
            }
            other => panic!("expected CgroupRecovery, got {other:?}"),
        }
    }

    #[test]
    fn v2_metadata_round_trip_v1_quarantine_contradictions_and_manifest_checks() {
        let tr = TempRun::new("v2-v1-meta");
        let cg_dir = tr.root.join("cg");
        fs::create_dir_all(&cg_dir).unwrap();
        fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
        let cg_root = CgroupRoot::init(
            crate::cgroup::CgroupConfig::in_test_dir(&cg_dir),
            std::process::id() as i32,
        );
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        let mk_mgr_manifest = |id: &str, sock: &str| {
            let mut m = test_manifest(id, &[sock]);
            m.user = "nobody".into();
            m.group = "nobody".into();
            m.uid = 65534;
            m.gid = 65534;
            m.supplementary_gids = vec![65534];
            m.managed_socket_specs = vec![crate::manifest::ManagedSocket {
                path: sock.into(),
                filename: sock.strip_prefix("/run/down/").unwrap().into(),
                socket_type: Some(crate::manifest::ManagedSocketType::Dgram),
                bind_mode: SocketBindMode::Manager,
                mode: crate::manifest::SocketMode::Mode0600,
                group: None,
                gid: None,
                backlog: None,
                passcred: Some(true),
            }];
            m
        };

        // 1) v2 metadata round-trip for Manager (owner=0), SelfBind (owner=uid), and None (owner=None).
        let m_mgr = mk_mgr_manifest("v2-mgr", "/run/down/v2-mgr.sock");
        let (v_mgr, bm_mgr, own_mgr) = StateMetaRecord::socket_meta_for_manifest(&m_mgr);
        assert_eq!(
            (v_mgr, bm_mgr, own_mgr),
            (2, Some(MetaSocketBindMode::Manager), Some(0))
        );
        let rec_mgr = StateMetaRecord {
            service_id: "v2-mgr".into(),
            meta_schema_version: v_mgr,
            phase: MetaPhase::Running,
            generation: 1,
            parent_mgr_pid: store.mgr_pid,
            parent_mgr_starttime: store.mgr_starttime,
            exec_path: "/bin/true".into(),
            managed_sockets: m_mgr.managed_sockets.clone(),
            socket_bind_mode: bm_mgr,
            socket_owner_uid: own_mgr,
            started_monotonic_ns: 1,
            pid: Some(555001),
            pgid: Some(555001),
            starttime: Some(99),
            cgroup_path: Some("/down/services/v2-mgr".into()),
            contained: true,
            confinement_class: Some(ConfinementClass::VerifiedConfined),
            effective_uid: Some(65534),
            effective_gid: Some(65534),
            no_new_privs: Some(true),
            caps_cleared: Some(true),
            exec_fcaps_absent: Some(true),
        };
        store.write_meta_atomic(&rec_mgr).unwrap();
        let parsed_mgr = match store.meta_status("v2-mgr") {
            MetaStatus::Valid(r) => r,
            other => panic!("expected Valid, got {other:?}"),
        };
        assert_eq!(parsed_mgr, rec_mgr);
        assert_eq!(
            parsed_mgr.audit_security_recovery(),
            SecurityMetaAudit::VerifiedConfined
        );
        assert_eq!(parsed_mgr.audit_against_manifest(&m_mgr), None);

        let m_self = test_manifest("v2-self", &["/run/down/v2-self.sock"]);
        let (v_self, bm_self, own_self) = StateMetaRecord::socket_meta_for_manifest(&m_self);
        assert_eq!(
            (v_self, bm_self, own_self),
            (2, Some(MetaSocketBindMode::SelfBind), Some(0))
        );
        let m_none = test_manifest("v2-none", &[]);
        let (v_none, bm_none, own_none) = StateMetaRecord::socket_meta_for_manifest(&m_none);
        assert_eq!(
            (v_none, bm_none, own_none),
            (2, Some(MetaSocketBindMode::None), None)
        );

        // 2) Legacy v1 record (META_SCHEMA_VERSION absent) with VerifiedConfined + MANAGED_SOCKET:
        //    parses cleanly, MUST NEVER upgrade to manager-owned, MUST classify MissingSecurityClassification,
        //    and MUST retain .meta & socket (both with cgroup and without cgroup).
        let v1_raw = "SERVICE_ID=v1-vc\nPHASE=running\nGENERATION=1\nPARENT_MGR_PID=1\nPARENT_MGR_STARTTIME=1\n\
             EXEC_PATH=/bin/true\nMANAGED_SOCKET=/run/down/v1-vc.sock\nSTARTED_MONOTONIC_NS=1\n\
             CONTAINED=1\nCGROUP_PATH=/down/services/v1-vc\nCONFINEMENT_CLASS=verified_confined\n\
             EFFECTIVE_UID=65534\nEFFECTIVE_GID=65534\nNO_NEW_PRIVS=1\nCAPS_CLEARED=1\n\
             EXEC_FCAPS_ABSENT=1\nPID=555002\nPGID=555002\nSTARTTIME=77\n";
        let parsed_v1 = StateMetaRecord::parse(v1_raw, "v1-vc").unwrap();
        assert_eq!(parsed_v1.meta_schema_version, META_SCHEMA_V1);
        assert_eq!(parsed_v1.socket_bind_mode, None);
        assert_eq!(parsed_v1.socket_owner_uid, None);
        assert!(matches!(
            parsed_v1.audit_security_recovery(),
            SecurityMetaAudit::MissingClassification(_)
        ));
        store.write_meta_atomic(&parsed_v1).unwrap();
        crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, "v1-vc", false, &[]).unwrap();
        let v1_sock = tr.paths.run_dir.join("v1-vc.sock");
        drop(UnixDatagram::bind(&v1_sock).unwrap());
        let m_v1 = mk_mgr_manifest("v1-vc", "/run/down/v1-vc.sock");
        assert!(matches!(
            store.evaluate_startup_recovery_with_cgroup(&m_v1, Some(&cg_root)),
            RecoveryDirective::CgroupRecovery {
                reason: QuarantineReason::MissingSecurityClassification,
                verified_confined_meta: false,
                can_advance_to_clean_ready: false,
                retain_meta: true,
                recorded_socket_bind_mode: None,
                recorded_socket_owner_uid: None,
                ..
            }
        ));
        assert!(
            v1_sock.exists(),
            "legacy v1 recovery must never unlink socket"
        );
        assert!(tr.paths.state_dir.join("v1-vc.meta").exists());

        // Legacy v1 without cgroup root also fails closed as MissingSecurityClassification!
        assert!(matches!(
            store.evaluate_startup_recovery(&m_v1),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::MissingSecurityClassification,
                retain_meta: true,
                ..
            }
        ));

        // 3) Unsupported schema versions, corrupt tokens, missing required keys, and duplicate keys -> CorruptSecurityMetadata!
        for bad_ver in ["0", "3", "99", "two"] {
            let mut raw = rec_mgr.serialize().replace(
                "META_SCHEMA_VERSION=2",
                &format!("META_SCHEMA_VERSION={bad_ver}"),
            );
            if !raw.contains("META_SCHEMA_VERSION") {
                raw.push_str(&format!("META_SCHEMA_VERSION={bad_ver}\n"));
            }
            assert!(StateMetaRecord::parse(&raw, "v2-mgr").is_err());
            fs::write(tr.paths.state_dir.join("v2-mgr.meta"), &raw).unwrap();
            assert!(matches!(
                store.evaluate_startup_recovery_with_cgroup(&m_mgr, Some(&cg_root)),
                RecoveryDirective::Quarantine {
                    reason: QuarantineReason::CorruptSecurityMetadata,
                    retain_meta: true,
                    ..
                }
            ));
        }

        let dup_raw = format!("{}SOCKET_BIND_MODE=manager\n", rec_mgr.serialize());
        assert!(StateMetaRecord::parse(&dup_raw, "v2-mgr").is_err());

        for missing_key in ["SERVICE_ID=", "PHASE=", "EXEC_PATH="] {
            let filtered: String = rec_mgr
                .serialize()
                .lines()
                .filter(|l| !l.starts_with(missing_key))
                .map(|l| format!("{l}\n"))
                .collect();
            assert!(StateMetaRecord::parse(&filtered, "v2-mgr").is_err());
        }

        // 4) Explicit contradiction checks & missing v2 socket security fields:
        for mutator in [
            Box::new(|r: &mut StateMetaRecord| r.socket_owner_uid = Some(65534))
                as Box<dyn FnOnce(&mut StateMetaRecord)>,
            Box::new(|r: &mut StateMetaRecord| r.managed_sockets.clear()),
            Box::new(|r: &mut StateMetaRecord| {
                r.socket_bind_mode = Some(MetaSocketBindMode::SelfBind);
                r.socket_owner_uid = Some(65534);
            }),
            Box::new(|r: &mut StateMetaRecord| {
                r.socket_bind_mode = Some(MetaSocketBindMode::SelfBind);
                r.socket_owner_uid = Some(0);
                r.confinement_class = Some(ConfinementClass::UnverifiedNonRoot);
            }),
            Box::new(|r: &mut StateMetaRecord| {
                r.socket_bind_mode = Some(MetaSocketBindMode::None);
            }),
            Box::new(|r: &mut StateMetaRecord| {
                r.socket_bind_mode = Some(MetaSocketBindMode::None);
                r.managed_sockets.clear();
                r.socket_owner_uid = Some(0);
            }),
            Box::new(|r: &mut StateMetaRecord| {
                r.socket_bind_mode = None;
                r.socket_owner_uid = Some(0);
            }),
            Box::new(|r: &mut StateMetaRecord| {
                r.meta_schema_version = META_SCHEMA_V1;
                r.socket_bind_mode = Some(MetaSocketBindMode::Manager);
                r.socket_owner_uid = Some(0);
            }),
        ] {
            let mut bad = rec_mgr.clone();
            mutator(&mut bad);
            assert!(
                matches!(
                    bad.audit_security_recovery(),
                    SecurityMetaAudit::CorruptContradiction(_)
                ),
                "expected CorruptContradiction for {bad:?}"
            );
        }

        // Missing SOCKET_BIND_MODE or SOCKET_OWNER_UID in v2 -> MissingClassification
        let mut miss_bm = rec_mgr.clone();
        miss_bm.socket_bind_mode = None;
        miss_bm.socket_owner_uid = None;
        assert!(matches!(
            miss_bm.audit_security_recovery(),
            SecurityMetaAudit::MissingClassification(_)
        ));
        let mut miss_uid = rec_mgr.clone();
        miss_uid.socket_owner_uid = None;
        assert!(matches!(
            miss_uid.audit_security_recovery(),
            SecurityMetaAudit::MissingClassification(_)
        ));

        // Manifest bind=self vs metadata SOCKET_BIND_MODE=manager (and reverse) -> CorruptSecurityMetadata!
        let m_self_contradict = test_manifest("v2-mgr", &["/run/down/v2-mgr.sock"]);
        assert!(rec_mgr.audit_against_manifest(&m_self_contradict).is_some());
        store.write_meta_atomic(&rec_mgr).unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&m_self_contradict),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::CorruptSecurityMetadata,
                retain_meta: true,
                ..
            }
        ));
    }

    #[test]
    fn reclaim_managed_sockets_enforces_security_gates_and_bind_modes() {
        let tr = TempRun::new("reclaim-gates");
        let my_uid = sys::current_uid();
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        let sock_path = tr.paths.run_dir.join("mgr.sock");
        drop(UnixDatagram::bind(&sock_path).unwrap());

        // 1) Strict default paths (`test_manager_uid: None`) expecting UID 0 MUST reject non-root socket (`uid=my_uid`) when my_uid != 0!
        if my_uid != 0 {
            assert!(
                store
                    .reclaim_managed_sockets_with_security(
                        &["/run/down/mgr.sock".into()],
                        Some(MetaSocketBindMode::Manager),
                        Some(0),
                        ConfinementClass::VerifiedConfined,
                        true,
                    )
                    .is_err()
            );
            assert!(sock_path.exists());
        }

        // Drop strict lock and re-open with `test_manager_uid = Some(my_uid)` simulating manager ownership in unprivileged test dir.
        drop(store);
        let store_mgr = RuntimeStore::open_and_lock(RuntimePaths::in_dir_with_test_manager_uid(
            &tr.paths.run_dir,
            my_uid,
        ))
        .unwrap();

        // 2) Blocked while tree termination is unverified!
        assert!(
            store_mgr
                .reclaim_managed_sockets_with_security(
                    &["/run/down/mgr.sock".into()],
                    Some(MetaSocketBindMode::Manager),
                    Some(0),
                    ConfinementClass::VerifiedConfined,
                    false,
                )
                .is_err()
        );
        assert!(sock_path.exists());

        // 3) Blocked for non-VerifiedConfined classes even when tree terminated!
        for cls in [
            ConfinementClass::CooperativeRoot,
            ConfinementClass::UnverifiedNonRoot,
            ConfinementClass::Uncontained,
        ] {
            assert!(
                store_mgr
                    .reclaim_managed_sockets_with_security(
                        &["/run/down/mgr.sock".into()],
                        Some(MetaSocketBindMode::Manager),
                        Some(0),
                        cls,
                        true,
                    )
                    .is_err()
            );
            assert!(sock_path.exists());
        }

        // 4) Blocked for ambiguous legacy metadata (None bind mode or v1 VerifiedConfined record)!
        assert!(
            store_mgr
                .reclaim_managed_sockets_with_security(
                    &["/run/down/mgr.sock".into()],
                    None,
                    Some(0),
                    ConfinementClass::VerifiedConfined,
                    true,
                )
                .is_err()
        );
        let v1_rec = StateMetaRecord {
            service_id: "v1".into(),
            meta_schema_version: META_SCHEMA_V1,
            phase: MetaPhase::Running,
            generation: 1,
            parent_mgr_pid: store_mgr.mgr_pid,
            parent_mgr_starttime: store_mgr.mgr_starttime,
            exec_path: "/bin/true".into(),
            managed_sockets: vec!["/run/down/mgr.sock".into()],
            socket_bind_mode: None,
            socket_owner_uid: None,
            started_monotonic_ns: 1,
            pid: Some(12345),
            pgid: Some(12345),
            starttime: Some(1),
            cgroup_path: Some("/down/services/v1".into()),
            contained: true,
            confinement_class: Some(ConfinementClass::VerifiedConfined),
            effective_uid: Some(65534),
            effective_gid: Some(65534),
            no_new_privs: Some(true),
            caps_cleared: Some(true),
            exec_fcaps_absent: Some(true),
        };
        assert!(
            store_mgr
                .reclaim_managed_sockets_for_record(&v1_rec, true)
                .is_err()
        );
        assert!(sock_path.exists());

        // 5) Blocked for foreign owner, non-socket regular file, and symlink!
        let reg_path = tr.paths.run_dir.join("reg.sock");
        fs::write(&reg_path, b"not-a-sock").unwrap();
        assert!(
            store_mgr
                .reclaim_managed_sockets_with_security(
                    &["/run/down/reg.sock".into()],
                    Some(MetaSocketBindMode::Manager),
                    Some(0),
                    ConfinementClass::VerifiedConfined,
                    true,
                )
                .is_err()
        );
        assert!(reg_path.exists());

        let sym_path = tr.paths.run_dir.join("sym.sock");
        std::os::unix::fs::symlink(&sock_path, &sym_path).unwrap();
        assert!(
            store_mgr
                .reclaim_managed_sockets_with_security(
                    &["/run/down/sym.sock".into()],
                    Some(MetaSocketBindMode::Manager),
                    Some(0),
                    ConfinementClass::VerifiedConfined,
                    true,
                )
                .is_err()
        );
        assert!(sym_path.symlink_metadata().is_ok());

        // 6) Valid manager-owned socket reclamation after VerifiedConfined + TreeTerminatedVerified succeeds!
        let v2_rec = StateMetaRecord {
            meta_schema_version: META_SCHEMA_VERSION,
            socket_bind_mode: Some(MetaSocketBindMode::Manager),
            socket_owner_uid: Some(0),
            ..v1_rec
        };
        store_mgr
            .reclaim_managed_sockets_for_record(&v2_rec, true)
            .unwrap();
        assert!(!sock_path.exists());

        // SelfBind owner mismatch vs match check.
        let self_sock = tr.paths.run_dir.join("self.sock");
        drop(UnixDatagram::bind(&self_sock).unwrap());
        assert!(
            store_mgr
                .reclaim_managed_sockets_with_security(
                    &["/run/down/self.sock".into()],
                    Some(MetaSocketBindMode::SelfBind),
                    Some(my_uid.wrapping_add(500)),
                    ConfinementClass::VerifiedConfined,
                    true,
                )
                .is_err()
        );
        assert!(self_sock.exists());
        store_mgr
            .reclaim_managed_sockets_with_security(
                &["/run/down/self.sock".into()],
                Some(MetaSocketBindMode::SelfBind),
                Some(my_uid),
                ConfinementClass::VerifiedConfined,
                true,
            )
            .unwrap();
        assert!(!self_sock.exists());
    }
}
