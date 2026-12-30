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
const FLAG_ERROR: u16 = 0x0002;
const OP_PING: u8 = 0x01;
const OP_LIST: u8 = 0x02;
const OP_STATUS: u8 = 0x03;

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

pub struct SvcmgrProbe {
    stream: UnixSeqpacketStream,
    stage: ProbeStage,
    deadline_ms: u64,
    manager_pid: Option<u32>,
    uptime_ms: Option<u64>,
    units: Vec<SvcmgrUnitInfo>,
    status_targets: Vec<String>,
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
            status_targets: monitored_services.to_vec(),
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
        loop {
            match self.stream.recv(&mut buf) {
                Ok(None) => {
                    if mask.contains(EventMask::HUP) || mask.contains(EventMask::ERR) {
                        return self.fail("peer_closed", epoll);
                    }
                    return ProbeStep::Pending;
                }
                Ok(Some(0)) => return self.fail("peer_eof", epoll),
                Ok(Some(n)) => match self.handle_reply(&buf[..n]) {
                    Ok(None) => return ProbeStep::Pending,
                    Ok(Some(done)) => {
                        self.unregister(epoll);
                        return ProbeStep::Completed(done);
                    }
                    Err(reason) => return self.fail(&reason, epoll),
                },
                Err(err) => return self.fail(&classify_io_reason(&err), epoll),
            }
        }
    }

    pub fn into_timeout_result(mut self, epoll: &Epoll) -> SvcmgrProbeResult {
        self.unregister(epoll);
        SvcmgrProbeResult::Unavailable {
            reason: "ipc_timeout".to_string(),
        }
    }

    fn fail(&mut self, reason: &str, epoll: &Epoll) -> ProbeStep {
        self.unregister(epoll);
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
        if (flags & FLAG_ERROR) != 0 {
            // An explicit STATUS error for a missing optional monitored unit should not mark svcmgr down.
            if op == OP_STATUS
                && let ProbeStage::WaitStatus(idx) = self.stage
            {
                return self.advance_status_or_finish(idx + 1);
            }
            return Err("svcmgr_rpc_error".to_string());
        }

        match self.stage {
            ProbeStage::WaitPing if op == OP_PING => {
                for line in payload.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        match k {
                            "MANAGER_PID" => {
                                self.manager_pid = v.parse::<u32>().ok().filter(|&p| p > 0)
                            }
                            "UPTIME_MS" => self.uptime_ms = v.parse::<u64>().ok(),
                            _ => {}
                        }
                    }
                }
                self.send_query(OP_LIST, "")?;
                self.stage = ProbeStage::WaitList;
                Ok(None)
            }
            ProbeStage::WaitList if op == OP_LIST => {
                parse_list_units(payload, &mut self.units);
                self.advance_status_or_finish(0)
            }
            ProbeStage::WaitStatus(idx) if op == OP_STATUS => {
                apply_status_payload(payload, &mut self.units);
                self.advance_status_or_finish(idx + 1)
            }
            _ => Err("unexpected_svcmgr_opcode".to_string()),
        }
    }

    fn advance_status_or_finish(
        &mut self,
        next_idx: usize,
    ) -> Result<Option<SvcmgrProbeResult>, String> {
        if let Some(svc_id) = self.status_targets.get(next_idx) {
            let mut body = String::with_capacity(64);
            body.push_str("SERVICE=");
            body.push_str(svc_id);
            body.push('\n');
            self.send_query(OP_STATUS, &body)?;
            self.stage = ProbeStage::WaitStatus(next_idx);
            Ok(None)
        } else {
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

fn parse_list_units(payload: &str, out: &mut Vec<SvcmgrUnitInfo>) {
    for line in payload.lines() {
        if !line.starts_with("UNIT=") {
            continue;
        }
        let mut id = None;
        let mut state = "Unknown".to_string();
        let mut pid = None;
        let mut restarts = 0u64;

        for tok in line.split_ascii_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "UNIT" => id = Some(v.to_string()),
                    "STATE" => state = v.to_string(),
                    "PID" => pid = v.parse::<u32>().ok().filter(|&p| p > 0),
                    "RESTARTS" => restarts = v.parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
        }
        if let Some(service_id) = id {
            out.push(SvcmgrUnitInfo {
                service_id,
                state,
                pid,
                restarts,
                required: false,
            });
        }
    }
}

fn apply_status_payload(payload: &str, units: &mut Vec<SvcmgrUnitInfo>) {
    let mut service_id = None;
    let mut state = None;
    let mut pid = None;
    let mut restarts = None;
    let mut required = None;

    for line in payload.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "SERVICE" => service_id = Some(v.to_string()),
                "STATE" => state = Some(v.to_string()),
                "PID" => pid = Some(v.parse::<u32>().ok().filter(|&p| p > 0)),
                "RESTARTS" => restarts = v.parse::<u64>().ok(),
                "REQUIRED" => required = Some(v == "true" || v == "1"),
                _ => {}
            }
        }
    }

    let Some(id) = service_id else {
        return;
    };
    if let Some(existing) = units.iter_mut().find(|u| u.service_id == id) {
        if let Some(s) = state {
            existing.state = s;
        }
        if let Some(p) = pid {
            existing.pid = p;
        }
        if let Some(r) = restarts {
            existing.restarts = r;
        }
        if let Some(req) = required {
            existing.required = req;
        }
    } else {
        units.push(SvcmgrUnitInfo {
            service_id: id,
            state: state.unwrap_or_else(|| "Unknown".to_string()),
            pid: pid.flatten(),
            restarts: restarts.unwrap_or(0),
            required: required.unwrap_or(false),
        });
    }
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

    fn send_ds_reply(stream: &UnixSeqpacketStream, op: u8, payload: &str) {
        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.extend_from_slice(&DS_MAGIC);
        frame.push(DS_VERSION);
        frame.push(op);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        frame.extend_from_slice(payload.as_bytes());
        stream.send_bounded(&frame, DEFAULT_MAX_MSG_BYTES).unwrap();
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

        let mut events = [EpollEvent::default(); 4];
        let cnt = epoll.wait(&mut events, 500).unwrap();
        assert_eq!(cnt, 1);
        assert!(matches!(
            probe.on_event(events[0].mask, &epoll),
            ProbeStep::Pending
        ));

        let n2 = srv.recv(&mut buf).unwrap().unwrap();
        assert!(n2 >= 8 && buf[3] == OP_LIST);
        send_ds_reply(
            &srv,
            OP_LIST,
            "OK=1\nUNIT=down-logd STATE=Ready PID=4243 RESTARTS=0\n",
        );

        let cnt = epoll.wait(&mut events, 500).unwrap();
        assert_eq!(cnt, 1);
        assert!(matches!(
            probe.on_event(events[0].mask, &epoll),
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
            "OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=4243\nREQUIRED=true\n",
        );

        let cnt = epoll.wait(&mut events, 500).unwrap();
        assert_eq!(cnt, 1);
        let ProbeStep::Completed(res) = probe.on_event(events[0].mask, &epoll) else {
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
}
