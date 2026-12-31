//! Control socket (`/run/down/svcmgr.sock`, `SOCK_SEQPACKET` + `SO_PEERCRED`) and framing.

use std::path::Path;

use down_runtime::error::{DownError, Result};
use down_runtime::ipc::{
    DEFAULT_MAX_MSG_BYTES, PeerCredentials, UnixSeqpacketListener, UnixSeqpacketStream,
};

pub const PROTOCOL_MAGIC: [u8; 2] = *b"DS";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const HEADER_BYTES: usize = 8;
pub const MAX_PAYLOAD_BYTES: usize = DEFAULT_MAX_MSG_BYTES - HEADER_BYTES;
pub const MAX_IPC_CLIENTS: usize = 16;
pub const CLIENT_IDLE_TIMEOUT_MS: u64 = 5_000;

pub const FLAG_TRUNCATED: u16 = 0x0001;
pub const FLAG_ERROR: u16 = 0x0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RpcOp {
    Ping = 0x01,
    List = 0x02,
    Status = 0x03,
    Start = 0x04,
    Stop = 0x05,
    Restart = 0x06,
    Reset = 0x07,
    Shutdown = 0x08,
    Reload = 0x09,
}

impl RpcOp {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Ping),
            0x02 => Some(Self::List),
            0x03 => Some(Self::Status),
            0x04 => Some(Self::Start),
            0x05 => Some(Self::Stop),
            0x06 => Some(Self::Restart),
            0x07 => Some(Self::Reset),
            0x08 => Some(Self::Shutdown),
            0x09 => Some(Self::Reload),
            _ => None,
        }
    }

    pub fn requires_root(self) -> bool {
        matches!(
            self,
            Self::Start | Self::Stop | Self::Restart | Self::Reset | Self::Shutdown | Self::Reload
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub op: RpcOp,
    pub flags: u16,
    pub payload: String,
}

pub fn encode_frame(op: RpcOp, flags: u16, payload: &str) -> Result<Vec<u8>> {
    let bytes = payload.as_bytes();
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(DownError::LimitExceeded {
            what: "svcmgr IPC payload",
            actual: bytes.len(),
            limit: MAX_PAYLOAD_BYTES,
        });
    }
    let mut out = Vec::with_capacity(HEADER_BYTES + bytes.len());
    out.extend_from_slice(&PROTOCOL_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(op as u8);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}

pub fn decode_frame(raw: &[u8]) -> Result<DecodedFrame> {
    if raw.len() < HEADER_BYTES {
        return Err(DownError::InvalidInput(
            "IPC frame shorter than 8-byte header",
        ));
    }
    if raw.len() > DEFAULT_MAX_MSG_BYTES {
        return Err(DownError::LimitExceeded {
            what: "svcmgr IPC frame",
            actual: raw.len(),
            limit: DEFAULT_MAX_MSG_BYTES,
        });
    }
    if raw[0..2] != PROTOCOL_MAGIC {
        return Err(DownError::InvalidInput("invalid IPC magic"));
    }
    if raw[2] != PROTOCOL_VERSION {
        return Err(DownError::InvalidInput("unsupported IPC version"));
    }
    let op = RpcOp::from_u8(raw[3]).ok_or(DownError::InvalidInput("unknown IPC opcode"))?;
    let flags = u16::from_le_bytes([raw[4], raw[5]]);
    let payload_len = u16::from_le_bytes([raw[6], raw[7]]) as usize;
    if payload_len > MAX_PAYLOAD_BYTES || HEADER_BYTES + payload_len != raw.len() {
        return Err(DownError::InvalidInput("mismatched IPC payload_len"));
    }
    let payload = std::str::from_utf8(&raw[HEADER_BYTES..])
        .map_err(|_| DownError::InvalidInput("non-UTF-8 IPC payload"))?
        .to_string();
    Ok(DecodedFrame { op, flags, payload })
}

pub struct IpcClient {
    pub id: u64,
    pub stream: UnixSeqpacketStream,
    pub creds: PeerCredentials,
    pub last_activity_ms: u64,
}

pub struct ControlServer {
    listener: UnixSeqpacketListener,
    clients: Vec<IpcClient>,
    next_id: u64,
    require_uid: Option<u32>,
}

impl ControlServer {
    /// Binds `/run/down/svcmgr.sock` safely with `0600` permissions without mutating `umask`.
    pub fn bind(path: &Path, require_uid: Option<u32>) -> Result<Self> {
        let listener = UnixSeqpacketListener::bind_with_mode(path, 16, 0o600)?;
        Ok(Self {
            listener,
            clients: Vec::with_capacity(MAX_IPC_CLIENTS),
            next_id: 1,
            require_uid,
        })
    }

    pub fn listener_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.listener.as_fd()
    }

    /// Accepts nonblocking connections while capping concurrent clients cleanly at `16`,
    /// returning accepted client IDs.
    pub fn accept_pending(&mut self, now_ms: u64) -> Vec<u64> {
        let mut added_ids = Vec::new();
        loop {
            match self.listener.accept() {
                Ok(None) => break,
                Ok(Some(stream)) => {
                    if self.clients.len() >= MAX_IPC_CLIENTS {
                        // Drop excess connection immediately to enforce 16-client bound without stalling accept loop.
                        drop(stream);
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        drop(stream);
                        continue;
                    }
                    let Ok(creds) = stream.peer_credentials() else {
                        drop(stream);
                        continue;
                    };
                    let id = self.next_id;
                    self.next_id = self.next_id.wrapping_add(1).max(1);
                    self.clients.push(IpcClient {
                        id,
                        stream,
                        creds,
                        last_activity_ms: now_ms,
                    });
                    added_ids.push(id);
                }
                Err(_) => break,
            }
        }
        added_ids
    }

    pub fn client_fd(&self, client_id: u64) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.clients
            .iter()
            .find(|c| c.id == client_id)
            .map(|c| c.stream.as_fd())
    }

    pub fn clients(&self) -> &[IpcClient] {
        &self.clients
    }

    pub fn take_idle_clients(&mut self, now_ms: u64) -> Vec<IpcClient> {
        let mut dropped = Vec::new();
        let mut i = 0;
        while i < self.clients.len() {
            if now_ms.saturating_sub(self.clients[i].last_activity_ms) >= CLIENT_IDLE_TIMEOUT_MS {
                dropped.push(self.clients.swap_remove(i));
            } else {
                i += 1;
            }
        }
        dropped
    }

    pub fn remove_client(&mut self, client_id: u64) -> Option<IpcClient> {
        self.clients
            .iter()
            .position(|c| c.id == client_id)
            .map(|idx| self.clients.swap_remove(idx))
    }

    pub fn check_authorized(&self, client_id: u64, op: RpcOp) -> bool {
        if !op.requires_root() {
            return true;
        }
        let Some(client) = self.clients.iter().find(|c| c.id == client_id) else {
            return false;
        };
        match self.require_uid {
            Some(uid) => client.creds.uid == uid,
            None => true,
        }
    }

    pub fn read_client_request(&mut self, client_id: u64, now_ms: u64) -> ClientRead {
        let Some(client) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return ClientRead::ClosedOrInvalid;
        };
        let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES + 1];
        match client.stream.recv(&mut buf) {
            Ok(None) => ClientRead::Pending,
            Ok(Some(0)) => ClientRead::ClosedOrInvalid,
            Ok(Some(n)) => {
                client.last_activity_ms = now_ms;
                match decode_frame(&buf[..n]) {
                    Ok(frame) => ClientRead::Frame(frame),
                    Err(_) => ClientRead::ClosedOrInvalid,
                }
            }
            Err(_) => ClientRead::ClosedOrInvalid,
        }
    }
}

pub enum ClientRead {
    Pending,
    Frame(DecodedFrame),
    ClosedOrInvalid,
}

impl ControlServer {
    pub fn send_client_response(
        &mut self,
        client_id: u64,
        op: RpcOp,
        flags: u16,
        payload: &str,
    ) -> bool {
        let Some(client) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return false;
        };
        let Ok(frame) = encode_frame(op, flags, payload) else {
            return false;
        };
        client
            .stream
            .send_bounded(&frame, DEFAULT_MAX_MSG_BYTES)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sock(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-svcmgr-ipc-{name}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn encodes_and_decodes_frames_and_rejects_corrupt_headers() {
        let raw = encode_frame(RpcOp::Status, FLAG_ERROR, "OK=0\nERROR=bad\n").unwrap();
        let dec = decode_frame(&raw).unwrap();
        assert_eq!(dec.op, RpcOp::Status);
        assert_eq!(dec.flags, FLAG_ERROR);
        assert_eq!(dec.payload, "OK=0\nERROR=bad\n");

        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(decode_frame(&bad_magic).is_err());

        let mut bad_len = raw;
        bad_len[6] = 250;
        assert!(decode_frame(&bad_len).is_err());
    }

    #[test]
    fn enforces_0600_mode_peercred_auth_and_16_client_limit() {
        let path = temp_sock("limit");
        let uid = sys::current_euid();
        let mut srv = ControlServer::bind(&path, Some(uid)).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut conns = Vec::new();
        for _ in 0..(MAX_IPC_CLIENTS + 2) {
            let s = UnixSeqpacketStream::connect(&path).unwrap();
            conns.push(s);
        }
        let added = srv.accept_pending(100);
        assert_eq!(added.len(), MAX_IPC_CLIENTS);
        assert_eq!(srv.clients().len(), MAX_IPC_CLIENTS);

        let first_id = srv.clients()[0].id;
        assert!(srv.check_authorized(first_id, RpcOp::Start));

        // Require unreachable uid -> rejects mutating op while keeping Ping readable!
        srv.require_uid = Some(uid.wrapping_add(500) | 1);
        assert!(srv.check_authorized(first_id, RpcOp::Ping));
        assert!(!srv.check_authorized(first_id, RpcOp::Start));
        assert!(!srv.check_authorized(first_id, RpcOp::Reset));

        // Idle expiry after 5000ms drops stale clients.
        assert_eq!(srv.take_idle_clients(5099).len(), 0);
        assert_eq!(srv.take_idle_clients(5100).len(), MAX_IPC_CLIENTS);

        let _ = fs::remove_file(&path);
    }
}
