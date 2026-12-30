//! Nonblocking `AF_UNIX` `SOCK_SEQPACKET` probe client for `down-svcmgr` (`PING`, `LIST`, `STATUS`).

use std::os::fd::BorrowedFd;
use std::path::Path;

use down_runtime::error::DownError;
use down_runtime::event::{Epoll, EventMask};
use down_runtime::ipc::{ConnectionState, DEFAULT_MAX_MSG_BYTES, UnixSeqpacketStream};

pub const TOKEN_SVCMGR_PROBE: u64 = 3;

const DS_MAGIC: [u8; 2] = *b"DS";
const DS_VERSION: u8 = 0x01;
const DS_HEADER_BYTES: usize = 8;
const FLAG_TRUNCATED: u16 = 0x0001;
const FLAG_ERROR: u16 = 0x0002;
const OP_PING: u8 = 0x01;
const OP_LIST: u8 = 0x02;
const OP_STATUS: u8 = 0x03;

const MAX_SERVICE_ID_LEN: usize = 32;
/// `down-svcmgr` enforces `DependencyGraph::MAX_UNITS = 64` valid units (`graph.rs`).
const SVCMGR_MAX_VALID_UNITS: usize = 64;
/// Maximum represented units in one health probe: covers all `64` valid supervisor units plus
/// `MAX_MONITORED_SERVICES` (`16`) additional slots for rejected/truncated monitored units.
const MAX_LIST_UNITS: usize = SVCMGR_MAX_VALID_UNITS + crate::config::MAX_MONITORED_SERVICES;
const MAX_PING_LINES: usize = 16;
const MAX_STATUS_LINES: usize = 24;

const ALLOWED_SERVICE_STATES: &[&str] = &[
    "Inactive",
    "Queued",
    "Starting",
    "Running",
    "Ready",
    "Stopping",
    "Stopped",
    "Failed",
    "Restarting",
    "Quarantined",
    "Rejected",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcmgrUnitInfo {
    pub service_id: String,
    pub state: String,
    pub pid: Option<u32>,
    pub restarts: u64,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvcmgrProbeResult {
    Available {
        manager_pid: Option<u32>,
        uptime_ms: Option<u64>,
        units: Vec<SvcmgrUnitInfo>,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeStage {
    Connecting,
    WaitPing,
    WaitList,
    WaitStatus(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatusTarget {
    service_id: String,
    missing_optional: bool,
}

pub struct SvcmgrProbe {
    stream: UnixSeqpacketStream,
    stage: ProbeStage,
    deadline_ms: u64,
    manager_pid: Option<u32>,
    uptime_ms: Option<u64>,
    units: Vec<SvcmgrUnitInfo>,
    status_targets: Vec<StatusTarget>,
    registered_in_epoll: bool,
}

pub enum ProbeStart {
    Completed(SvcmgrProbeResult),
    Pending(SvcmgrProbe),
}

pub enum ProbeStep {
    Pending,
    Completed(SvcmgrProbeResult),
}

impl SvcmgrProbe {
    pub fn start(
        sock_path: &Path,
        monitored_services: &[String],
        now_ms: u64,
        timeout_ms: u64,
        epoll: &Epoll,
    ) -> ProbeStart {
        let stream = match UnixSeqpacketStream::connect(sock_path) {
            Ok(s) => s,
            Err(err) => {
                return ProbeStart::Completed(SvcmgrProbeResult::Unavailable {
                    reason: classify_io_reason(&err),
                });
            }
        };

        let mut probe = Self {
            stream,
            stage: ProbeStage::Connecting,
            deadline_ms: now_ms.saturating_add(timeout_ms),
            manager_pid: None,
            uptime_ms: None,
            units: Vec::new(),
            status_targets: monitored_services
                .iter()
                .map(|s| StatusTarget {
                    service_id: s.clone(),
                    missing_optional: false,
                })
                .collect(),
            registered_in_epoll: false,
        };

        let initial_interests = match probe.stream.connection_state() {
            ConnectionState::Connected => {
                if let Err(reason) = probe.send_query(OP_PING, "") {
                    return ProbeStart::Completed(SvcmgrProbeResult::Unavailable { reason });
                }
                probe.stage = ProbeStage::WaitPing;
                EventMask::IN | EventMask::HUP | EventMask::ERR
            }
            ConnectionState::InProgress | ConnectionState::PendingRetry => {
                probe.stage = ProbeStage::Connecting;
                EventMask::OUT | EventMask::IN | EventMask::HUP | EventMask::ERR
            }
            ConnectionState::Failed => {
                return ProbeStart::Completed(SvcmgrProbeResult::Unavailable {
                    reason: "connect_failed".to_string(),
                });
            }
        };

        if let Err(err) = epoll.add(probe.stream.as_fd(), TOKEN_SVCMGR_PROBE, initial_interests) {
            return ProbeStart::Completed(SvcmgrProbeResult::Unavailable {
                reason: format!("epoll_add_failed:{err}"),
            });
        }
        probe.registered_in_epoll = true;
        ProbeStart::Pending(probe)
    }

    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    pub fn unregister(&mut self, epoll: &Epoll) {
        if self.registered_in_epoll {
            let _ = epoll.delete(self.stream.as_fd());
            self.registered_in_epoll = false;
        }
    }

    pub fn on_event(&mut self, mask: EventMask, epoll: &Epoll) -> ProbeStep {
        if self.stage == ProbeStage::Connecting {
            match self.stream.finish_connect() {
                Ok(false) => {
                    if mask.intersects(EventMask::ERR | EventMask::HUP) {
                        return self.fail("connect_hup_or_err", epoll);
                    }
                    return ProbeStep::Pending;
                }
                Ok(true) => {
                    if let Err(reason) = self.send_query(OP_PING, "") {
                        return self.fail(&reason, epoll);
                    }
                    self.stage = ProbeStage::WaitPing;
                    let _ = epoll.modify(
                        self.stream.as_fd(),
                        TOKEN_SVCMGR_PROBE,
                        EventMask::IN | EventMask::HUP | EventMask::ERR,
                    );
                    return ProbeStep::Pending;
                }
                Err(err) => return self.fail(&classify_io_reason(&err), epoll),
            }
        }

        let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES + 1];
        match self.stream.recv(&mut buf) {
            Ok(None) => {
                if mask.contains(EventMask::HUP) || mask.contains(EventMask::ERR) {
                    self.fail("peer_closed", epoll)
                } else {
                    ProbeStep::Pending
                }
            }
            Ok(Some(0)) => self.fail("peer_eof", epoll),
            Ok(Some(n)) => match self.handle_reply(&buf[..n]) {
                Ok(None) => ProbeStep::Pending,
                Ok(Some(done)) => {
                    self.unregister(epoll);
                    ProbeStep::Completed(done)
                }
                Err(reason) => self.fail(&reason, epoll),
            },
            Err(err) => self.fail(&classify_io_reason(&err), epoll),
        }
    }

    pub fn into_timeout_result(mut self, epoll: &Epoll) -> SvcmgrProbeResult {
        self.unregister(epoll);
        self.units.clear();
        for target in &mut self.status_targets {
            target.missing_optional = false;
        }
        SvcmgrProbeResult::Unavailable {
            reason: "ipc_timeout".to_string(),
        }
    }

    fn fail(&mut self, reason: &str, epoll: &Epoll) -> ProbeStep {
        self.unregister(epoll);
        self.units.clear();
        for target in &mut self.status_targets {
            target.missing_optional = false;
        }
        ProbeStep::Completed(SvcmgrProbeResult::Unavailable {
            reason: reason.to_string(),
        })
    }

    fn send_query(&self, op: u8, payload: &str) -> Result<(), String> {
        let bytes = payload.as_bytes();
        let mut frame = [0u8; DS_HEADER_BYTES + 128];
        if bytes.len() > 128 {
            return Err("payload_too_large".to_string());
        }
        frame[0..2].copy_from_slice(&DS_MAGIC);
        frame[2] = DS_VERSION;
        frame[3] = op;
        frame[4..6].copy_from_slice(&0u16.to_le_bytes());
        frame[6..8].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        frame[DS_HEADER_BYTES..DS_HEADER_BYTES + bytes.len()].copy_from_slice(bytes);
        self.stream
            .send_bounded(
                &frame[..DS_HEADER_BYTES + bytes.len()],
                DEFAULT_MAX_MSG_BYTES,
            )
            .map(|_| ())
            .map_err(|e| classify_io_reason(&e))
    }

    fn handle_reply(&mut self, raw: &[u8]) -> Result<Option<SvcmgrProbeResult>, String> {
        let (op, flags, payload) = decode_ds_reply(raw)?;
        let expected_op = match self.stage {
            ProbeStage::WaitPing => OP_PING,
            ProbeStage::WaitList => OP_LIST,
            ProbeStage::WaitStatus(_) => OP_STATUS,
            ProbeStage::Connecting => return Err("unexpected_svcmgr_opcode".to_string()),
        };

        if op != expected_op {
            return Err("unexpected_svcmgr_opcode".to_string());
        }

        if (flags & FLAG_ERROR) != 0 {
            if (flags & !FLAG_ERROR) != 0 {
                return Err("invalid_reply_flags".to_string());
            }
            // An explicit `unknown_service` STATUS error for a missing optional unit preserves svcmgr availability.
            if let ProbeStage::WaitStatus(idx) = self.stage
                && is_missing_unit_error_payload(payload)
            {
                if let Some(target) = self.status_targets.get_mut(idx) {
                    let target_id = target.service_id.clone();
                    target.missing_optional = true;
                    self.units.retain(|u| u.service_id != target_id);
                }
                return self.advance_status_or_finish(idx + 1);
            }
            return Err("svcmgr_rpc_error".to_string());
        }

        let allowed_flags = if expected_op == OP_LIST {
            FLAG_TRUNCATED
        } else {
            0
        };
        if (flags & !allowed_flags) != 0 {
            return Err("invalid_reply_flags".to_string());
        }

        match self.stage {
            ProbeStage::WaitPing => {
                let (manager_pid, uptime_ms) = parse_ping_payload(payload)?;
                self.manager_pid = Some(manager_pid);
                self.uptime_ms = Some(uptime_ms);
                self.send_query(OP_LIST, "")?;
                self.stage = ProbeStage::WaitList;
                Ok(None)
            }
            ProbeStage::WaitList => {
                parse_list_units(payload, &mut self.units)?;
                self.advance_status_or_finish(0)
            }
            ProbeStage::WaitStatus(idx) => {
                let expected_service = self
                    .status_targets
                    .get(idx)
                    .map(|t| t.service_id.as_str())
                    .ok_or_else(|| "missing_status_target".to_string())?
                    .to_string();
                apply_status_payload(payload, &expected_service, &mut self.units)?;
                if let Some(target) = self.status_targets.get_mut(idx) {
                    target.missing_optional = false;
                }
                self.advance_status_or_finish(idx + 1)
            }
            ProbeStage::Connecting => Err("unexpected_svcmgr_opcode".to_string()),
        }
    }

    fn advance_status_or_finish(
        &mut self,
        next_idx: usize,
    ) -> Result<Option<SvcmgrProbeResult>, String> {
        if let Some(target) = self.status_targets.get(next_idx) {
            let mut body = String::with_capacity(64);
            body.push_str("SERVICE=");
            body.push_str(&target.service_id);
            body.push('\n');
            self.send_query(OP_STATUS, &body)?;
            self.stage = ProbeStage::WaitStatus(next_idx);
            Ok(None)
        } else {
            for target in &self.status_targets {
                let represented = self.units.iter().any(|u| u.service_id == target.service_id);
                if !represented && !target.missing_optional {
                    return Err("omitted_monitored_service".to_string());
                }
            }
            Ok(Some(SvcmgrProbeResult::Available {
                manager_pid: self.manager_pid,
                uptime_ms: self.uptime_ms,
                units: core::mem::take(&mut self.units),
            }))
        }
    }
}

fn decode_ds_reply(raw: &[u8]) -> Result<(u8, u16, &str), String> {
    if raw.len() < DS_HEADER_BYTES || raw.len() > DEFAULT_MAX_MSG_BYTES {
        return Err("invalid_reply_size".to_string());
    }
    if raw[0..2] != DS_MAGIC || raw[2] != DS_VERSION {
        return Err("invalid_reply_header".to_string());
    }
    let op = raw[3];
    let flags = u16::from_le_bytes([raw[4], raw[5]]);
    let len = u16::from_le_bytes([raw[6], raw[7]]) as usize;
    if DS_HEADER_BYTES + len != raw.len() {
        return Err("mismatched_reply_len".to_string());
    }
    let text =
        core::str::from_utf8(&raw[DS_HEADER_BYTES..]).map_err(|_| "non_utf8_reply".to_string())?;
    Ok((op, flags, text))
}

fn validate_service_id(id: &str) -> Result<(), &'static str> {
    if id.is_empty() || id.len() > MAX_SERVICE_ID_LEN || matches!(id, "." | "..") {
        return Err("invalid_service_id");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid_service_id");
    }
    Ok(())
}

fn validate_service_state(state: &str) -> Result<(), &'static str> {
    if ALLOWED_SERVICE_STATES.contains(&state) {
        Ok(())
    } else {
        Err("invalid_service_state")
    }
}

fn parse_strict_u64(raw: &str) -> Result<u64, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_numeric_field");
    }
    raw.parse::<u64>().map_err(|_| "invalid_numeric_field")
}

fn parse_strict_pid(raw: &str, allow_zero: bool) -> Result<Option<u32>, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_pid_field");
    }
    let pid = raw.parse::<u32>().map_err(|_| "pid_out_of_range")?;
    if pid > i32::MAX as u32 {
        return Err("pid_out_of_range");
    }
    if pid == 0 {
        if allow_zero {
            Ok(None)
        } else {
            Err("invalid_manager_pid")
        }
    } else {
        Ok(Some(pid))
    }
}

fn parse_strict_bool(raw: &str) -> Result<bool, &'static str> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("invalid_required_flag"),
    }
}

fn validate_exit_field(raw: &str) -> Result<(), &'static str> {
    if raw == "none" {
        return Ok(());
    }
    let num = raw
        .strip_prefix("exit:")
        .or_else(|| raw.strip_prefix("sig:"))
        .or_else(|| raw.strip_prefix("raw:"))
        .ok_or("invalid_exit_field")?;
    let digits = num.strip_prefix('-').unwrap_or(num);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_exit_field");
    }
    num.parse::<i32>()
        .map(|_| ())
        .map_err(|_| "invalid_exit_field")
}

fn validate_quarantine_reason(raw: &str) -> Result<(), &'static str> {
    if !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Ok(())
    } else {
        Err("invalid_quarantine_reason")
    }
}

fn validate_rejected_error(raw: &str) -> Result<(), &'static str> {
    if !raw.is_empty() && raw.len() <= 512 && !raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        Ok(())
    } else {
        Err("invalid_status_error_field")
    }
}

fn set_once<T>(slot: &mut Option<T>, val: T, dup_err: &'static str) -> Result<(), &'static str> {
    if slot.is_some() {
        Err(dup_err)
    } else {
        *slot = Some(val);
        Ok(())
    }
}

fn is_missing_unit_error_payload(payload: &str) -> bool {
    if payload.contains('\r') {
        return false;
    }
    let mut lines = payload.lines();
    matches!(
        (lines.next(), lines.next(), lines.next()),
        (Some("OK=0"), Some("ERROR=unknown_service"), None)
    )
}

fn parse_ping_payload(payload: &str) -> Result<(u32, u64), &'static str> {
    if payload.contains('\r') {
        return Err("invalid_reply_line_ending");
    }
    let mut saw_ok = false;
    let mut manager_pid: Option<u32> = None;
    let mut uptime_ms: Option<u64> = None;

    for (idx, line) in payload.lines().enumerate() {
        if idx >= MAX_PING_LINES {
            return Err("too_many_ping_lines");
        }
        if line.is_empty() {
            return Err("empty_ping_line");
        }
        if idx == 0 {
            if line != "OK=1" {
                return Err("ping_missing_ok");
            }
            saw_ok = true;
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("malformed_ping_line")?;
        match k {
            "OK" => return Err("duplicate_ping_field"),
            "MANAGER_PID" => {
                let parsed = parse_strict_pid(v, false)?.ok_or("invalid_manager_pid")?;
                set_once(&mut manager_pid, parsed, "duplicate_ping_field")?;
            }
            "UPTIME_MS" => {
                set_once(&mut uptime_ms, parse_strict_u64(v)?, "duplicate_ping_field")?;
            }
            _ => return Err("unexpected_ping_field"),
        }
    }

    if !saw_ok {
        return Err("ping_missing_ok");
    }
    match (manager_pid, uptime_ms) {
        (Some(pid), Some(up)) => Ok((pid, up)),
        _ => Err("missing_ping_field"),
    }
}

fn parse_list_units(payload: &str, out: &mut Vec<SvcmgrUnitInfo>) -> Result<(), &'static str> {
    if payload.contains('\r') {
        return Err("invalid_reply_line_ending");
    }
    let mut parsed_units = Vec::new();
    let mut saw_ok = false;

    for (line_idx, line) in payload.lines().enumerate() {
        if line.is_empty() {
            return Err("empty_list_line");
        }
        if line_idx == 0 {
            if line != "OK=1" {
                return Err("list_missing_ok");
            }
            saw_ok = true;
            continue;
        }
        if parsed_units.len() >= MAX_LIST_UNITS {
            return Err("too_many_list_units");
        }

        let mut id: Option<&str> = None;
        let mut state: Option<&str> = None;
        let mut pid: Option<Option<u32>> = None;
        let mut restarts: Option<u64> = None;

        for tok in line.split_ascii_whitespace() {
            let (k, v) = tok.split_once('=').ok_or("malformed_list_token")?;
            match k {
                "UNIT" => {
                    validate_service_id(v)?;
                    set_once(&mut id, v, "duplicate_list_field")?;
                }
                "STATE" => {
                    validate_service_state(v)?;
                    set_once(&mut state, v, "duplicate_list_field")?;
                }
                "PID" => {
                    set_once(&mut pid, parse_strict_pid(v, true)?, "duplicate_list_field")?;
                }
                "RESTARTS" => {
                    set_once(&mut restarts, parse_strict_u64(v)?, "duplicate_list_field")?;
                }
                _ => return Err("unexpected_list_field"),
            }
        }

        let (Some(service_id), Some(st), Some(pid_val), Some(restarts_val)) =
            (id, state, pid, restarts)
        else {
            return Err("missing_list_field");
        };

        if parsed_units
            .iter()
            .any(|u: &SvcmgrUnitInfo| u.service_id == service_id)
        {
            return Err("duplicate_list_unit");
        }

        parsed_units.push(SvcmgrUnitInfo {
            service_id: service_id.to_string(),
            state: st.to_string(),
            pid: pid_val,
            restarts: restarts_val,
            required: false,
        });
    }

    if !saw_ok {
        return Err("list_missing_ok");
    }
    *out = parsed_units;
    Ok(())
}

fn parse_status_payload(
    payload: &str,
    expected_service: &str,
) -> Result<SvcmgrUnitInfo, &'static str> {
    if payload.contains('\r') {
        return Err("invalid_reply_line_ending");
    }
    let mut saw_ok = false;
    let mut service_id: Option<&str> = None;
    let mut state: Option<&str> = None;
    let mut pid: Option<Option<u32>> = None;
    let mut pgid: Option<Option<u32>> = None;
    let mut restarts: Option<u64> = None;
    let mut exit_seen = false;
    let mut required: Option<bool> = None;
    let mut quarantine_reason_seen = false;
    let mut dropped_lines_seen = false;
    let mut dropped_bytes_seen = false;
    let mut error_seen = false;

    for (line_idx, line) in payload.lines().enumerate() {
        if line_idx >= MAX_STATUS_LINES {
            return Err("too_many_status_lines");
        }
        if line.is_empty() {
            return Err("empty_status_line");
        }
        if line_idx == 0 {
            if line != "OK=1" {
                return Err("status_missing_ok");
            }
            saw_ok = true;
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("malformed_status_line")?;
        match k {
            "OK" => return Err("duplicate_status_field"),
            "SERVICE" => {
                validate_service_id(v)?;
                set_once(&mut service_id, v, "duplicate_status_field")?;
                if v != expected_service {
                    return Err("status_service_mismatch");
                }
            }
            "STATE" => {
                validate_service_state(v)?;
                set_once(&mut state, v, "duplicate_status_field")?;
            }
            "PID" => {
                set_once(
                    &mut pid,
                    parse_strict_pid(v, true)?,
                    "duplicate_status_field",
                )?;
            }
            "PGID" => {
                set_once(
                    &mut pgid,
                    parse_strict_pid(v, true)?,
                    "duplicate_status_field",
                )?;
            }
            "RESTARTS" => {
                set_once(
                    &mut restarts,
                    parse_strict_u64(v)?,
                    "duplicate_status_field",
                )?;
            }
            "EXIT" => {
                if exit_seen {
                    return Err("duplicate_status_field");
                }
                validate_exit_field(v)?;
                exit_seen = true;
            }
            "REQUIRED" => {
                set_once(
                    &mut required,
                    parse_strict_bool(v)?,
                    "duplicate_status_field",
                )?;
            }
            "QUARANTINE_REASON" => {
                if quarantine_reason_seen {
                    return Err("duplicate_status_field");
                }
                validate_quarantine_reason(v)?;
                quarantine_reason_seen = true;
            }
            "DROPPED_LOG_LINES" => {
                if dropped_lines_seen {
                    return Err("duplicate_status_field");
                }
                parse_strict_u64(v)?;
                dropped_lines_seen = true;
            }
            "DROPPED_LOG_BYTES" => {
                if dropped_bytes_seen {
                    return Err("duplicate_status_field");
                }
                parse_strict_u64(v)?;
                dropped_bytes_seen = true;
            }
            "ERROR" => {
                if error_seen {
                    return Err("duplicate_status_field");
                }
                validate_rejected_error(v)?;
                error_seen = true;
            }
            _ => return Err("unexpected_status_field"),
        }
    }

    if !saw_ok {
        return Err("status_missing_ok");
    }
    let (
        Some(id),
        Some(st),
        Some(pid_val),
        Some(_pgid_val),
        Some(restarts_val),
        true,
        Some(required_val),
    ) = (service_id, state, pid, pgid, restarts, exit_seen, required)
    else {
        return Err("missing_status_field");
    };

    if st == "Rejected" {
        if !error_seen || quarantine_reason_seen || dropped_lines_seen || dropped_bytes_seen {
            return Err("inconsistent_rejected_status");
        }
    } else if error_seen {
        return Err("unexpected_status_field");
    } else if !quarantine_reason_seen || !dropped_lines_seen || !dropped_bytes_seen {
        return Err("missing_status_field");
    }

    Ok(SvcmgrUnitInfo {
        service_id: id.to_string(),
        state: st.to_string(),
        pid: pid_val,
        restarts: restarts_val,
        required: required_val,
    })
}

fn apply_status_payload(
    payload: &str,
    expected_service: &str,
    units: &mut Vec<SvcmgrUnitInfo>,
) -> Result<(), &'static str> {
    let parsed = parse_status_payload(payload, expected_service)?;
    if let Some(existing) = units.iter_mut().find(|u| u.service_id == parsed.service_id) {
        *existing = parsed;
        return Ok(());
    }
    if units.len() >= MAX_LIST_UNITS {
        return Err("svcmgr_unit_capacity_exhausted");
    }
    units.push(parsed);
    Ok(())
}

fn classify_io_reason(err: &DownError) -> String {
    match err {
        DownError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound => "socket_not_found".to_string(),
            std::io::ErrorKind::ConnectionRefused => "connection_refused".to_string(),
            std::io::ErrorKind::PermissionDenied => "permission_denied".to_string(),
            std::io::ErrorKind::TimedOut => "timed_out".to_string(),
            std::io::ErrorKind::WouldBlock => "would_block".to_string(),
            _ => format!("io_error_{}", io_err.raw_os_error().unwrap_or(-1)),
        },
        other => format!("error:{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HealthdConfig;
    use crate::eval::{EvalSample, HealthEvaluator, HealthState, ServiceEvalInput};
    use crate::telemetry::{CpuMetrics, CpuSampleStatus, MemoryMetrics, UptimeMetrics};
    use down_runtime::event::EpollEvent;
    use down_runtime::ipc::UnixSeqpacketListener;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sock(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-healthd-probe-{label}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    fn send_ds_frame(stream: &UnixSeqpacketStream, op: u8, flags: u16, payload: &str) {
        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.extend_from_slice(&DS_MAGIC);
        frame.push(DS_VERSION);
        frame.push(op);
        frame.extend_from_slice(&flags.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        frame.extend_from_slice(payload.as_bytes());
        stream.send_bounded(&frame, DEFAULT_MAX_MSG_BYTES).unwrap();
    }

    fn send_ds_reply(stream: &UnixSeqpacketStream, op: u8, payload: &str) {
        send_ds_frame(stream, op, 0, payload);
    }

    fn drive_probe_exchange<F>(
        sock_label: &str,
        monitored: &[&str],
        responder: F,
    ) -> SvcmgrProbeResult
    where
        F: FnOnce(&UnixSeqpacketStream, &Epoll, &mut SvcmgrProbe) -> SvcmgrProbeResult,
    {
        let sock = temp_sock(sock_label);
        let epoll = Epoll::new().unwrap();
        let listener = UnixSeqpacketListener::bind(&sock).unwrap();
        let targets: Vec<String> = monitored.iter().map(|s| (*s).to_string()).collect();
        let mut probe = match SvcmgrProbe::start(&sock, &targets, 100, 500, &epoll) {
            ProbeStart::Pending(p) => p,
            ProbeStart::Completed(res) => {
                drop(listener);
                let _ = fs::remove_file(&sock);
                return res;
            }
        };
        let srv = listener.accept().unwrap().unwrap();
        let result = responder(&srv, &epoll, &mut probe);
        drop(srv);
        drop(listener);
        fs::remove_file(&sock).unwrap();
        result
    }

    fn wait_and_step(epoll: &Epoll, probe: &mut SvcmgrProbe) -> ProbeStep {
        let mut events = [EpollEvent::default(); 4];
        let cnt = epoll.wait(&mut events, 500).unwrap();
        assert!(cnt >= 1);
        probe.on_event(events[0].mask, epoll)
    }

    fn run_status_after_ping_list(
        sock_label: &str,
        monitored: &[&str],
        list_payload: &str,
        status_op: u8,
        status_flags: u16,
        status_payload: &str,
    ) -> SvcmgrProbeResult {
        drive_probe_exchange(sock_label, monitored, |srv, epoll, probe| {
            let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
            assert_eq!(buf.get(3).copied(), Some(0));
            let n1 = srv.recv(&mut buf).unwrap().unwrap();
            assert_eq!(buf[3], OP_PING);
            assert!(n1 >= 8);
            send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
            assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

            let n2 = srv.recv(&mut buf).unwrap().unwrap();
            assert!(n2 >= 8 && buf[3] == OP_LIST);
            send_ds_reply(srv, OP_LIST, list_payload);
            assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

            let n3 = srv.recv(&mut buf).unwrap().unwrap();
            assert!(n3 >= 8 && buf[3] == OP_STATUS);
            send_ds_frame(srv, status_op, status_flags, status_payload);
            match wait_and_step(epoll, probe) {
                ProbeStep::Completed(res) => res,
                ProbeStep::Pending => panic!("expected terminal result after status reply"),
            }
        })
    }

    #[test]
    fn validates_valid_list_responses_including_all_states_and_empty_list() {
        let mut units = Vec::new();
        parse_list_units("OK=1\n", &mut units).unwrap();
        assert!(units.is_empty());

        let all_states = "\
OK=1
UNIT=svc-a STATE=Inactive PID=0 RESTARTS=0
UNIT=svc-b STATE=Queued PID=0 RESTARTS=1
UNIT=svc-c STATE=Starting PID=101 RESTARTS=0
UNIT=svc-d STATE=Running PID=102 RESTARTS=2
UNIT=svc-e STATE=Ready PID=103 RESTARTS=0
UNIT=svc-f STATE=Stopping PID=104 RESTARTS=1
UNIT=svc-g STATE=Stopped PID=0 RESTARTS=3
UNIT=svc-h STATE=Failed PID=0 RESTARTS=5
UNIT=svc-i STATE=Restarting PID=0 RESTARTS=4
UNIT=svc-j STATE=Quarantined PID=0 RESTARTS=5
UNIT=svc-k STATE=Rejected PID=0 RESTARTS=0
";
        parse_list_units(all_states, &mut units).unwrap();
        assert_eq!(units.len(), 11);
        assert_eq!(units[0].pid, None);
        assert_eq!(units[4].state, "Ready");
        assert_eq!(units[4].pid, Some(103));
        assert_eq!(units[10].state, "Rejected");
    }

    #[test]
    fn validates_valid_loaded_and_rejected_status_responses() {
        let mut units = vec![SvcmgrUnitInfo {
            service_id: "down-logd".to_string(),
            state: "Starting".to_string(),
            pid: Some(10),
            restarts: 7,
            required: false,
        }];
        let loaded = "\
OK=1
SERVICE=down-logd
STATE=Ready
PID=4243
PGID=4243
RESTARTS=2
EXIT=exit:0
REQUIRED=true
QUARANTINE_REASON=NONE
DROPPED_LOG_LINES=4
DROPPED_LOG_BYTES=128
";
        apply_status_payload(loaded, "down-logd", &mut units).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].state, "Ready");
        assert_eq!(units[0].pid, Some(4243));
        assert_eq!(units[0].restarts, 2);
        assert!(units[0].required);

        let rejected = "\
OK=1
SERVICE=bad-unit
STATE=Rejected
PID=0
PGID=0
RESTARTS=0
EXIT=none
REQUIRED=false
ERROR=\"missing EXEC\"
";
        apply_status_payload(rejected, "bad-unit", &mut units).unwrap();
        assert_eq!(units.len(), 2);
        assert_eq!(units[1].state, "Rejected");
        assert_eq!(units[1].pid, None);
        assert!(!units[1].required);
    }

    #[test]
    fn rejects_missing_required_fields_across_ping_list_and_status() {
        assert!(parse_ping_payload("").is_err());
        assert!(parse_ping_payload("MANAGER_PID=10\nUPTIME_MS=1\n").is_err());
        assert!(parse_ping_payload("OK=1\nMANAGER_PID=10\n").is_err());
        assert!(parse_ping_payload("OK=1\nUPTIME_MS=1\n").is_err());

        let mut units = Vec::new();
        assert!(parse_list_units("", &mut units).is_err());
        assert!(
            parse_list_units("UNIT=down-logd STATE=Ready PID=1 RESTARTS=0\n", &mut units).is_err()
        );
        assert!(parse_list_units("OK=1\nUNIT=down-logd STATE=Ready PID=1\n", &mut units).is_err());
        assert!(parse_list_units("OK=1\nUNIT=down-logd PID=1 RESTARTS=0\n", &mut units).is_err());
        assert!(
            parse_list_units("OK=1\nUNIT=down-logd STATE=Ready RESTARTS=0\n", &mut units).is_err()
        );
        assert!(parse_list_units("OK=1\nSTATE=Ready PID=1 RESTARTS=0\n", &mut units).is_err());

        // Partial STATUS missing REQUIRED / PGID / RESTARTS / QUARANTINE_REASON / DROPPED_LOG_*
        assert!(
            parse_status_payload("OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=1\n", "down-logd")
                .is_err()
        );
        assert!(
            parse_status_payload(
                "OK=1\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=bad\nSTATE=Rejected\nPID=0\nPGID=0\nRESTARTS=0\nEXIT=none\nREQUIRED=false\n",
                "bad"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_numeric_fields_and_out_of_range_values() {
        assert!(parse_ping_payload("OK=1\nMANAGER_PID=0\nUPTIME_MS=10\n").is_err());
        assert!(parse_ping_payload("OK=1\nMANAGER_PID=+42\nUPTIME_MS=10\n").is_err());
        assert!(parse_ping_payload("OK=1\nMANAGER_PID=3000000000\nUPTIME_MS=10\n").is_err());
        assert!(parse_ping_payload("OK=1\nMANAGER_PID=42\nUPTIME_MS=abc\n").is_err());

        let mut units = Vec::new();
        assert!(
            parse_list_units(
                "OK=1\nUNIT=down-logd STATE=Ready PID=1 RESTARTS=nope\n",
                &mut units
            )
            .is_err()
        );
        assert!(
            parse_list_units(
                "OK=1\nUNIT=down-logd STATE=Ready PID=-1 RESTARTS=0\n",
                &mut units
            )
            .is_err()
        );
        assert!(
            parse_list_units(
                "OK=1\nUNIT=down-logd STATE=Ready PID=2147483648 RESTARTS=0\n",
                &mut units
            )
            .is_err()
        );

        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=bad\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=bogus\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=1\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_duplicate_required_fields() {
        assert!(
            parse_ping_payload("OK=1\nMANAGER_PID=10\nMANAGER_PID=11\nUPTIME_MS=10\n").is_err()
        );

        let mut units = Vec::new();
        assert!(
            parse_list_units(
                "OK=1\nUNIT=down-logd UNIT=down-logd STATE=Ready PID=1 RESTARTS=0\n",
                &mut units
            )
            .is_err()
        );
        assert!(
            parse_list_units(
                "OK=1\nUNIT=down-logd STATE=Ready PID=1 RESTARTS=0\nUNIT=down-logd STATE=Failed PID=0 RESTARTS=1\n",
                &mut units
            )
            .is_err()
        );

        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=down-logd\nSERVICE=down-logd\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=down-logd\nSTATE=Ready\nSTATE=Failed\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_service_state_and_malformed_service_identifiers() {
        let mut units = Vec::new();
        for bad_state in ["Unknown", "Healthy", "broken", ""] {
            assert!(
                parse_list_units(
                    &format!("OK=1\nUNIT=down-logd STATE={bad_state} PID=1 RESTARTS=0\n"),
                    &mut units
                )
                .is_err()
            );
            assert!(
                parse_status_payload(
                    &format!(
                        "OK=1\nSERVICE=down-logd\nSTATE={bad_state}\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n"
                    ),
                    "down-logd"
                )
                .is_err()
            );
        }

        let too_long = "a".repeat(MAX_SERVICE_ID_LEN + 1);
        for bad_id in [
            "",
            ".",
            "..",
            "bad/svc",
            "svc with space",
            too_long.as_str(),
        ] {
            assert!(
                parse_list_units(
                    &format!("OK=1\nUNIT={bad_id} STATE=Ready PID=1 RESTARTS=0\n"),
                    &mut units
                )
                .is_err()
            );
            assert!(
                parse_status_payload(
                    &format!(
                        "OK=1\nSERVICE={bad_id}\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n"
                    ),
                    bad_id
                )
                .is_err()
            );
        }

        // STATUS naming a different service than requested is rejected.
        assert!(
            parse_status_payload(
                "OK=1\nSERVICE=other-svc\nSTATE=Ready\nPID=1\nPGID=1\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "down-logd"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_unexpected_response_opcode() {
        let wrong_after_ping =
            drive_probe_exchange("bad-op-ping", &["down-logd"], |srv, epoll, probe| {
                let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(
                    srv,
                    OP_LIST,
                    "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
                );
                match wait_and_step(epoll, probe) {
                    ProbeStep::Completed(res) => res,
                    ProbeStep::Pending => panic!("wrong opcode must terminate probe"),
                }
            });
        assert_eq!(
            wrong_after_ping,
            SvcmgrProbeResult::Unavailable {
                reason: "unexpected_svcmgr_opcode".to_string()
            }
        );

        let wrong_err_op_in_status = run_status_after_ping_list(
            "bad-op-err-status",
            &["down-logd"],
            "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
            OP_LIST,
            FLAG_ERROR,
            "OK=0\nERROR=unknown_service\n",
        );
        assert_eq!(
            wrong_err_op_in_status,
            SvcmgrProbeResult::Unavailable {
                reason: "unexpected_svcmgr_opcode".to_string()
            }
        );
    }

    #[test]
    fn incomplete_status_after_list_cannot_preserve_list_or_previous_healthy_state() {
        // Configure strict failure threshold = 1 so any invalid STATUS marks svcmgr unavailable -> Degraded.
        let cfg = HealthdConfig {
            ipc_failure_degraded_samples: 1,
            ipc_failure_critical_samples: 3,
            recovery_samples: 2,
            svcmgr_required: true,
            logd_required: true,
            ..HealthdConfig::default()
        };
        let cpu = CpuMetrics {
            status: CpuSampleStatus::Valid,
            interval_ms: Some(1000),
            total_pct_x10: Some(100),
            ..CpuMetrics::default()
        };
        let mem = MemoryMetrics {
            valid: true,
            total_kb: Some(100_000),
            available_kb: Some(80_000),
            used_kb: Some(20_000),
            used_pct_x10: Some(200),
            ..MemoryMetrics::default()
        };
        let uptime = UptimeMetrics {
            valid: true,
            system_uptime_ms: Some(10_000),
            monitoring_uptime_ms: 1_000,
            ..UptimeMetrics::default()
        };

        let mut evaluator = HealthEvaluator::new();

        // Sample 1: full valid flow leaves system HEALTHY.
        let good_res = run_status_after_ping_list(
            "good-before-bad",
            &["down-logd"],
            "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
            OP_STATUS,
            0,
            "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=4243\nPGID=4243\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
        );
        let SvcmgrProbeResult::Available {
            units: good_units, ..
        } = good_res
        else {
            panic!("sample 1 must be Available");
        };
        let monitored_good = [ServiceEvalInput {
            service_id: &good_units[0].service_id,
            state: &good_units[0].state,
            required: good_units[0].required,
            process_exists: Some(true),
        }];
        let out1 = evaluator.evaluate(
            &cfg,
            EvalSample {
                cpu: &cpu,
                mem: &mem,
                uptime: &uptime,
                logd_available: true,
                svcmgr_available: true,
                monitored: &monitored_good,
            },
        );
        assert_eq!(out1.state, HealthState::Healthy);

        // Sample 2: valid LIST claims Ready, then STATUS omits SERVICE / REQUIRED / RESTARTS -> fails closed.
        for (idx, bad_status) in [
            "OK=1\nSTATE=Ready\nPID=4243\nPGID=4243\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
            "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=4243\n",
        ]
        .iter()
        .enumerate()
        {
            let bad_res = run_status_after_ping_list(
                &format!("bad-status-{idx}"),
                &["down-logd"],
                "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
                OP_STATUS,
                0,
                bad_status,
            );
            assert!(
                matches!(bad_res, SvcmgrProbeResult::Unavailable { .. }),
                "incomplete STATUS must fail probe rather than preserving LIST unit: {bad_res:?}"
            );
        }

        // Feeding Unavailable result after a previously Healthy sample degrades health rather than keeping Healthy.
        let out2 = evaluator.evaluate(
            &cfg,
            EvalSample {
                cpu: &cpu,
                mem: &mem,
                uptime: &uptime,
                logd_available: true,
                svcmgr_available: false,
                monitored: &[],
            },
        );
        assert_ne!(out2.state, HealthState::Healthy);
        assert_eq!(out2.state, HealthState::Degraded);
    }

    #[test]
    fn preserves_missing_optional_service_while_clearing_stale_list_and_rejecting_other_errors() {
        // Optional monitored unit missing (`unknown_service`) keeps svcmgr Available and drops any stale LIST entry.
        let opt_missing = drive_probe_exchange(
            "opt-missing",
            &["down-logd", "down-opt"],
            |srv, epoll, probe| {
                let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(
                    srv,
                    OP_LIST,
                    "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\nUNIT=down-opt STATE=Ready PID=5000 RESTARTS=0\n",
                );
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(
                    srv,
                    OP_STATUS,
                    "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=4243\nPGID=4243\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                );
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_frame(srv, OP_STATUS, FLAG_ERROR, "OK=0\nERROR=unknown_service\n");
                match wait_and_step(epoll, probe) {
                    ProbeStep::Completed(res) => res,
                    ProbeStep::Pending => panic!("expected completion after 2nd status"),
                }
            },
        );
        let SvcmgrProbeResult::Available { units, .. } = opt_missing else {
            panic!("expected Available when optional unit reports unknown_service");
        };
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].service_id, "down-logd");

        // Non-unknown_service RPC error on STATUS must still fail the probe.
        let rpc_err = run_status_after_ping_list(
            "opt-other-err",
            &["down-logd"],
            "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
            OP_STATUS,
            FLAG_ERROR,
            "OK=0\nERROR=invalid_payload\n",
        );
        assert_eq!(
            rpc_err,
            SvcmgrProbeResult::Unavailable {
                reason: "svcmgr_rpc_error".to_string()
            }
        );
    }

    #[test]
    fn nonblocking_probe_queries_ping_list_status_and_handles_missing_socket() {
        let missing = temp_sock("missing");
        let epoll = Epoll::new().unwrap();
        let monitored = vec!["down-logd".to_string()];

        match SvcmgrProbe::start(&missing, &monitored, 100, 500, &epoll) {
            ProbeStart::Completed(SvcmgrProbeResult::Unavailable { reason }) => {
                assert_eq!(reason, "socket_not_found");
            }
            _ => panic!("expected immediate unavailable on missing socket"),
        }

        let sock = temp_sock("ok");
        let listener = UnixSeqpacketListener::bind(&sock).unwrap();
        let mut probe = match SvcmgrProbe::start(&sock, &monitored, 100, 500, &epoll) {
            ProbeStart::Pending(p) => p,
            ProbeStart::Completed(_) => panic!("expected live probe"),
        };

        let srv = listener.accept().unwrap().unwrap();
        let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];

        // PING -> LIST -> STATUS
        let n = srv.recv(&mut buf).unwrap().unwrap();
        assert_eq!(buf[3], OP_PING);
        send_ds_reply(&srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
        assert!(matches!(
            wait_and_step(&epoll, &mut probe),
            ProbeStep::Pending
        ));

        let n2 = srv.recv(&mut buf).unwrap().unwrap();
        assert!(n2 >= 8 && buf[3] == OP_LIST);
        send_ds_reply(
            &srv,
            OP_LIST,
            "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
        );
        assert!(matches!(
            wait_and_step(&epoll, &mut probe),
            ProbeStep::Pending
        ));

        let n3 = srv.recv(&mut buf).unwrap().unwrap();
        assert!(n3 >= 8 && buf[3] == OP_STATUS);
        assert!(
            std::str::from_utf8(&buf[8..n3])
                .unwrap()
                .contains("SERVICE=down-logd")
        );
        send_ds_reply(
            &srv,
            OP_STATUS,
            "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=4243\nPGID=4243\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
        );

        let ProbeStep::Completed(res) = wait_and_step(&epoll, &mut probe) else {
            panic!("expected completion after STATUS reply");
        };
        let SvcmgrProbeResult::Available {
            manager_pid,
            uptime_ms,
            units,
        } = res
        else {
            panic!("expected Available result");
        };
        assert_eq!(manager_pid, Some(4242));
        assert_eq!(uptime_ms, Some(900));
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].service_id, "down-logd");
        assert!(units[0].required);
        assert!(n >= 8);

        drop(srv);
        drop(listener);
        fs::remove_file(&sock).unwrap();
    }

    fn build_list_payload(prefix: &str, count: usize, state: &str, pid: u32) -> String {
        use std::fmt::Write as _;
        let mut out = String::from("OK=1\n");
        for i in 0..count {
            let _ = writeln!(
                out,
                "UNIT={prefix}-{i:02} STATE={state} PID={pid} RESTARTS=0"
            );
        }
        out
    }

    #[test]
    fn handles_truncated_list_and_recovers_missing_monitored_service_via_status() {
        // 59 units with 30-char IDs (69 B/line) lands at 4,076 bytes <= 4,088; a 60th line would
        // exceed DS MAX_PAYLOAD_BYTES and sets FLAG_TRUNCATED in down-svcmgr's RpcOp::List.
        let mut truncated_list = String::from("OK=1\n");
        for i in 0..59 {
            use std::fmt::Write as _;
            let _ = writeln!(
                truncated_list,
                "UNIT=svc-{i:02}-long-unit-identifier-xx STATE=Running PID=100 RESTARTS=0"
            );
        }
        assert!(truncated_list.len() <= 4088);
        assert!(truncated_list.len() + 69 > 4088);

        let res = drive_probe_exchange(
            "trunc-recover",
            &[
                "svc-00-long-unit-identifier-xx",
                "svc-tail-quarantined-unit-xx",
            ],
            |srv, epoll, probe| {
                let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let n_list = srv.recv(&mut buf).unwrap().unwrap();
                assert!(n_list >= 8 && buf[3] == OP_LIST);
                send_ds_frame(srv, OP_LIST, FLAG_TRUNCATED, &truncated_list);
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                // Target 0: present in truncated LIST, upgraded by STATUS.
                let n_s0 = srv.recv(&mut buf).unwrap().unwrap();
                assert!(
                    std::str::from_utf8(&buf[8..n_s0])
                        .unwrap()
                        .contains("SERVICE=svc-00-long-unit-identifier-xx")
                );
                send_ds_reply(
                    srv,
                    OP_STATUS,
                    "OK=1\nSERVICE=svc-00-long-unit-identifier-xx\nSTATE=Ready\nPID=100\nPGID=100\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                );
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                // Target 1: omitted from truncated LIST, recovered via STATUS.
                let n_s1 = srv.recv(&mut buf).unwrap().unwrap();
                assert!(
                    std::str::from_utf8(&buf[8..n_s1])
                        .unwrap()
                        .contains("SERVICE=svc-tail-quarantined-unit-xx")
                );
                send_ds_reply(
                    srv,
                    OP_STATUS,
                    "OK=1\nSERVICE=svc-tail-quarantined-unit-xx\nSTATE=Quarantined\nPID=0\nPGID=0\nRESTARTS=3\nEXIT=sig:15\nREQUIRED=true\nQUARANTINE_REASON=PROCESS_TREE_UNVERIFIED_PHASE1\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                );
                match wait_and_step(epoll, probe) {
                    ProbeStep::Completed(done) => done,
                    ProbeStep::Pending => panic!("expected completion after 2nd STATUS"),
                }
            },
        );

        let SvcmgrProbeResult::Available { units, .. } = res else {
            panic!("expected Available after recovering absent monitored unit from truncated LIST");
        };
        assert_eq!(units.len(), 60);
        let first = units
            .iter()
            .find(|u| u.service_id == "svc-00-long-unit-identifier-xx")
            .unwrap();
        assert_eq!(first.state, "Ready");
        assert!(first.required);
        let recovered = units
            .iter()
            .find(|u| u.service_id == "svc-tail-quarantined-unit-xx")
            .unwrap();
        assert_eq!(recovered.state, "Quarantined");
        assert_eq!(recovered.pid, None);
        assert_eq!(recovered.restarts, 3);
        assert!(recovered.required);

        // Even an empty FLAG_TRUNCATED LIST payload must recover monitored targets via STATUS.
        let empty_trunc = drive_probe_exchange(
            "trunc-empty",
            &["svc-tail-only"],
            |srv, epoll, probe| {
                let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_frame(srv, OP_LIST, FLAG_TRUNCATED, "OK=1\n");
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(
                    srv,
                    OP_STATUS,
                    "OK=1\nSERVICE=svc-tail-only\nSTATE=Ready\nPID=777\nPGID=777\nRESTARTS=0\nEXIT=none\nREQUIRED=false\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                );
                match wait_and_step(epoll, probe) {
                    ProbeStep::Completed(done) => done,
                    ProbeStep::Pending => panic!("expected completion"),
                }
            },
        );
        assert!(matches!(
            empty_trunc,
            SvcmgrProbeResult::Available { ref units, .. }
                if units.len() == 1 && units[0].service_id == "svc-tail-only"
        ));

        // Corrupt mid-line cut with FLAG_TRUNCATED must still fail strictly.
        let mid_cut = drive_probe_exchange("trunc-midcut", &["down-logd"], |srv, epoll, probe| {
            let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
            let _ = srv.recv(&mut buf).unwrap().unwrap();
            send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
            assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

            let _ = srv.recv(&mut buf).unwrap().unwrap();
            send_ds_frame(srv, OP_LIST, FLAG_TRUNCATED, "OK=1\nUNIT=broken");
            match wait_and_step(epoll, probe) {
                ProbeStep::Completed(done) => done,
                ProbeStep::Pending => panic!("expected rejection on malformed truncated line"),
            }
        });
        assert!(matches!(mid_cut, SvcmgrProbeResult::Unavailable { .. }));
    }

    #[test]
    fn fails_closed_when_monitored_service_absent_from_truncated_list_cannot_be_recovered() {
        let trunc_list = build_list_payload("svc", 40, "Ready", 100);

        for (case_idx, mode) in ["rpc_err", "malformed"].iter().enumerate() {
            let res = drive_probe_exchange(
                &format!("trunc-unrec-{case_idx}"),
                &["svc-tail"],
                |srv, epoll, probe| {
                    let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                    let _ = srv.recv(&mut buf).unwrap().unwrap();
                    send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
                    assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                    let _ = srv.recv(&mut buf).unwrap().unwrap();
                    send_ds_frame(srv, OP_LIST, FLAG_TRUNCATED, &trunc_list);
                    assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                    let _ = srv.recv(&mut buf).unwrap().unwrap();
                    match *mode {
                        "rpc_err" => {
                            send_ds_frame(
                                srv,
                                OP_STATUS,
                                FLAG_ERROR,
                                "OK=0\nERROR=internal_failure\n",
                            );
                        }
                        "malformed" => {
                            send_ds_reply(
                                srv,
                                OP_STATUS,
                                "OK=1\nSERVICE=svc-tail\nSTATE=Ready\nPID=10\n",
                            );
                        }
                        _ => unreachable!(),
                    }
                    match wait_and_step(epoll, probe) {
                        ProbeStep::Completed(done) => done,
                        ProbeStep::Pending => panic!("expected terminal failure"),
                    }
                },
            );
            assert!(
                matches!(res, SvcmgrProbeResult::Unavailable { .. }),
                "unrecoverable STATUS ({mode}) must fail closed rather than returning Available: {res:?}"
            );
        }

        // Peer close (EOF/HUP) while awaiting STATUS for service absent from truncated LIST.
        let sock = temp_sock("trunc-unrec-eof");
        let epoll = Epoll::new().unwrap();
        let listener = UnixSeqpacketListener::bind(&sock).unwrap();
        let targets = vec!["svc-tail".to_string()];
        let ProbeStart::Pending(mut probe) = SvcmgrProbe::start(&sock, &targets, 100, 500, &epoll)
        else {
            panic!("expected pending probe");
        };
        let srv = listener.accept().unwrap().unwrap();
        let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
        let _ = srv.recv(&mut buf).unwrap().unwrap();
        send_ds_reply(&srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
        assert!(matches!(
            wait_and_step(&epoll, &mut probe),
            ProbeStep::Pending
        ));

        let _ = srv.recv(&mut buf).unwrap().unwrap();
        send_ds_frame(&srv, OP_LIST, FLAG_TRUNCATED, &trunc_list);
        assert!(matches!(
            wait_and_step(&epoll, &mut probe),
            ProbeStep::Pending
        ));

        let _ = srv.recv(&mut buf).unwrap().unwrap();
        drop(srv);
        let eof_res = match wait_and_step(&epoll, &mut probe) {
            ProbeStep::Completed(done) => done,
            ProbeStep::Pending => panic!("peer close must fail probe"),
        };
        assert!(matches!(eof_res, SvcmgrProbeResult::Unavailable { .. }));

        drop(listener);
        fs::remove_file(&sock).unwrap();
    }

    #[test]
    fn rejects_capacity_exhaustion_without_silently_omitting_services() {
        // 1) Over-IPC capacity exhaustion: truncated LIST already fills MAX_LIST_UNITS (80)
        // unmonitored entries, then STATUS returns valid data for an 81st monitored unit.
        let full_list = build_list_payload("u", MAX_LIST_UNITS, "Ready", 200);
        assert!(full_list.len() <= 4088);

        let cap_exhausted = drive_probe_exchange(
            "cap-exhaust",
            &["svc-overflow"],
            |srv, epoll, probe| {
                let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_frame(srv, OP_LIST, FLAG_TRUNCATED, &full_list);
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(
                    srv,
                    OP_STATUS,
                    "OK=1\nSERVICE=svc-overflow\nSTATE=Quarantined\nPID=0\nPGID=0\nRESTARTS=1\nEXIT=exit:1\nREQUIRED=true\nQUARANTINE_REASON=PROCESS_TREE_UNVERIFIED_PHASE1\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                );
                match wait_and_step(epoll, probe) {
                    ProbeStep::Completed(done) => done,
                    ProbeStep::Pending => {
                        panic!("expected terminal Unavailable on capacity exhaustion")
                    }
                }
            },
        );
        assert_eq!(
            cap_exhausted,
            SvcmgrProbeResult::Unavailable {
                reason: "svcmgr_unit_capacity_exhausted".to_string()
            }
        );

        // 2) LIST payload containing > MAX_LIST_UNITS entries also fails explicitly.
        let too_many_list = build_list_payload("u", MAX_LIST_UNITS + 1, "Ready", 200);
        assert!(too_many_list.len() <= 4088);
        let over_list = drive_probe_exchange("cap-over-list", &["u-00"], |srv, epoll, probe| {
            let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
            let _ = srv.recv(&mut buf).unwrap().unwrap();
            send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
            assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

            let _ = srv.recv(&mut buf).unwrap().unwrap();
            send_ds_frame(srv, OP_LIST, 0, &too_many_list);
            match wait_and_step(epoll, probe) {
                ProbeStep::Completed(done) => done,
                ProbeStep::Pending => panic!("expected LIST cap failure"),
            }
        });
        assert_eq!(
            over_list,
            SvcmgrProbeResult::Unavailable {
                reason: "too_many_list_units".to_string()
            }
        );

        // 3) Direct apply_status_payload at capacity: existing unit updates cleanly; unrepresented
        // unit returns Err rather than silently dropping the record.
        let mut units = Vec::new();
        parse_list_units(&full_list, &mut units).unwrap();
        assert_eq!(units.len(), MAX_LIST_UNITS);
        apply_status_payload(
            "OK=1\nSERVICE=u-00\nSTATE=Quarantined\nPID=0\nPGID=0\nRESTARTS=5\nEXIT=exit:1\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
            "u-00",
            &mut units,
        )
        .unwrap();
        assert_eq!(units[0].state, "Quarantined");
        assert!(units[0].required);
        assert_eq!(
            apply_status_payload(
                "OK=1\nSERVICE=svc-extra\nSTATE=Ready\nPID=123\nPGID=123\nRESTARTS=0\nEXIT=none\nREQUIRED=false\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                "svc-extra",
                &mut units,
            ),
            Err("svcmgr_unit_capacity_exhausted")
        );
        assert_eq!(units.len(), MAX_LIST_UNITS);

        // 4) Optional missing service (ERROR=unknown_service) stays valid even when LIST is full.
        let opt_at_cap = drive_probe_exchange(
            "cap-opt-missing",
            &["u-00", "opt-absent"],
            |srv, epoll, probe| {
                let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(srv, OP_PING, "OK=1\nMANAGER_PID=4242\nUPTIME_MS=900\n");
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_frame(srv, OP_LIST, FLAG_TRUNCATED, &full_list);
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_reply(
                    srv,
                    OP_STATUS,
                    "OK=1\nSERVICE=u-00\nSTATE=Ready\nPID=200\nPGID=200\nRESTARTS=0\nEXIT=none\nREQUIRED=true\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                );
                assert!(matches!(wait_and_step(epoll, probe), ProbeStep::Pending));

                let _ = srv.recv(&mut buf).unwrap().unwrap();
                send_ds_frame(srv, OP_STATUS, FLAG_ERROR, "OK=0\nERROR=unknown_service\n");
                match wait_and_step(epoll, probe) {
                    ProbeStep::Completed(done) => done,
                    ProbeStep::Pending => panic!("expected completion"),
                }
            },
        );
        assert!(matches!(
            opt_at_cap,
            SvcmgrProbeResult::Available { ref units, .. }
                if units.len() == MAX_LIST_UNITS && !units.iter().any(|u| u.service_id == "opt-absent")
        ));
    }

    #[test]
    fn no_false_available_when_monitored_service_is_omitted() {
        let sock = temp_sock("omit-guard");
        let epoll = Epoll::new().unwrap();
        let listener = UnixSeqpacketListener::bind(&sock).unwrap();
        let targets = vec!["svc-omitted".to_string()];
        let mut probe = match SvcmgrProbe::start(&sock, &targets, 100, 500, &epoll) {
            ProbeStart::Pending(p) => p,
            ProbeStart::Completed(_) => panic!("expected pending probe"),
        };
        let _srv = listener.accept().unwrap().unwrap();

        // Simulate completing status iterations without svc-omitted present in either `units`
        // or marked missing_optional -> post-condition invariant MUST refuse Available.
        probe.manager_pid = Some(4242);
        probe.uptime_ms = Some(900);
        probe.units.clear();
        probe.status_targets[0].missing_optional = false;
        let check = probe.advance_status_or_finish(targets.len());
        assert_eq!(check, Err("omitted_monitored_service".to_string()));

        // Marking svc-omitted as missing_optional permits Available (legitimate unknown_service).
        probe.status_targets[0].missing_optional = true;
        let ok = probe.advance_status_or_finish(targets.len());
        assert!(matches!(ok, Ok(Some(SvcmgrProbeResult::Available { .. }))));

        drop(probe);
        drop(listener);
        fs::remove_file(&sock).unwrap();
    }
}
