//! Bounded `DH` v1 `AF_UNIX` `SOCK_SEQPACKET` health report server (`/run/down/healthd.sock`).

use std::os::fd::BorrowedFd;
use std::path::Path;

use down_runtime::error::{DownError, Result};
use down_runtime::ipc::{
    DEFAULT_MAX_MSG_BYTES, PeerCredentials, UnixSeqpacketListener, UnixSeqpacketStream,
};

use crate::sys;

pub const PROTOCOL_MAGIC: [u8; 2] = *b"DH";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const HEADER_BYTES: usize = 8;
pub const MAX_PAYLOAD_BYTES: usize = DEFAULT_MAX_MSG_BYTES - HEADER_BYTES;
pub const MAX_IPC_CLIENTS: usize = 16;
pub const CLIENT_IDLE_TIMEOUT_MS: u64 = 5_000;

pub const FLAG_TRUNCATED: u16 = 0x0001;
pub const FLAG_ERROR: u16 = 0x0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HealthOp {
    Ping = 0x01,
    Summary = 0x02,
    Metrics = 0x03,
    Procs = 0x04,
}

impl HealthOp {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Ping),
            0x02 => Some(Self::Summary),
            0x03 => Some(Self::Metrics),
            0x04 => Some(Self::Procs),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub op: HealthOp,
    pub flags: u16,
    pub payload: String,
}

pub fn encode_frame(op: HealthOp, flags: u16, payload: &str) -> Result<Vec<u8>> {
    let bytes = payload.as_bytes();
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(DownError::LimitExceeded {
            what: "healthd IPC payload",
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
            "healthd IPC frame shorter than 8-byte header",
        ));
    }
    if raw.len() > DEFAULT_MAX_MSG_BYTES {
        return Err(DownError::LimitExceeded {
            what: "healthd IPC frame",
            actual: raw.len(),
            limit: DEFAULT_MAX_MSG_BYTES,
        });
    }
    if raw[0..2] != PROTOCOL_MAGIC {
        return Err(DownError::InvalidInput("invalid healthd IPC magic"));
    }
    if raw[2] != PROTOCOL_VERSION {
        return Err(DownError::InvalidInput("unsupported healthd IPC version"));
    }
    let op = HealthOp::from_u8(raw[3]).ok_or(DownError::InvalidInput("unknown healthd IPC op"))?;
    let flags = u16::from_le_bytes([raw[4], raw[5]]);
    let payload_len = u16::from_le_bytes([raw[6], raw[7]]) as usize;
    if payload_len > MAX_PAYLOAD_BYTES || HEADER_BYTES + payload_len != raw.len() {
        return Err(DownError::InvalidInput(
            "mismatched healthd IPC payload_len",
        ));
    }
    let payload = std::str::from_utf8(&raw[HEADER_BYTES..])
        .map_err(|_| DownError::InvalidInput("non-UTF-8 healthd IPC payload"))?
        .to_string();
    Ok(DecodedFrame { op, flags, payload })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRead {
    Pending,
    Frame(DecodedFrame),
    Disconnect,
}

pub struct IpcClient {
    pub id: u64,
    pub stream: UnixSeqpacketStream,
    pub creds: PeerCredentials,
    pub last_activity_ms: u64,
}

pub struct HealthControlServer {
    listener: UnixSeqpacketListener,
    clients: Vec<IpcClient>,
    next_id: u64,
    tx_scratch: [u8; DEFAULT_MAX_MSG_BYTES],
}

impl HealthControlServer {
    /// Binds the health socket atomically under `socket_mode` without unlinking existing paths.
    pub fn bind(path: &Path, socket_mode: u32) -> Result<Self> {
        let mask = (!socket_mode) & 0o777;
        let listener = sys::with_umask(mask, || UnixSeqpacketListener::bind(path))?;
        Ok(Self {
            listener,
            clients: Vec::with_capacity(MAX_IPC_CLIENTS),
            next_id: 1,
            tx_scratch: [0u8; DEFAULT_MAX_MSG_BYTES],
        })
    }

    pub fn listener_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }

    pub fn clients(&self) -> &[IpcClient] {
        &self.clients
    }

    pub fn client_fd(&self, client_id: u64) -> Option<BorrowedFd<'_>> {
        self.clients
            .iter()
            .find(|c| c.id == client_id)
            .map(|c| c.stream.as_fd())
    }

    pub fn accept_pending(&mut self, now_ms: u64) -> Vec<u64> {
        let mut accepted = Vec::new();
        loop {
            match self.listener.accept() {
                Ok(None) => break,
                Ok(Some(stream)) => {
                    if self.clients.len() >= MAX_IPC_CLIENTS {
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
                    accepted.push(id);
                }
                Err(_) => break,
            }
        }
        accepted
    }

    pub fn read_client_request(&mut self, client_id: u64, now_ms: u64) -> ClientRead {
        let Some(client) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return ClientRead::Disconnect;
        };
        let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES + 1];
        match client.stream.recv(&mut buf) {
            Ok(None) => ClientRead::Pending,
            Ok(Some(0)) => ClientRead::Disconnect,
            Ok(Some(n)) => {
                client.last_activity_ms = now_ms;
                match decode_frame(&buf[..n]) {
                    Ok(frame) => ClientRead::Frame(frame),
                    Err(_) => ClientRead::Disconnect,
                }
            }
            Err(_) => ClientRead::Disconnect,
        }
    }

    pub fn send_client_response(
        &mut self,
        client_id: u64,
        op: HealthOp,
        flags: u16,
        payload: &str,
    ) -> bool {
        let Some(client) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return false;
        };
        let bytes = payload.as_bytes();
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return false;
        }
        self.tx_scratch[0..2].copy_from_slice(&PROTOCOL_MAGIC);
        self.tx_scratch[2] = PROTOCOL_VERSION;
        self.tx_scratch[3] = op as u8;
        self.tx_scratch[4..6].copy_from_slice(&flags.to_le_bytes());
        self.tx_scratch[6..8].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        self.tx_scratch[HEADER_BYTES..HEADER_BYTES + bytes.len()].copy_from_slice(bytes);
        client
            .stream
            .send_bounded(
                &self.tx_scratch[..HEADER_BYTES + bytes.len()],
                DEFAULT_MAX_MSG_BYTES,
            )
            .is_ok()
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

    pub fn earliest_idle_deadline_ms(&self) -> Option<u64> {
        self.clients
            .iter()
            .map(|c| c.last_activity_ms.saturating_add(CLIENT_IDLE_TIMEOUT_MS))
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            "down-healthd-ipc-{name}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn encodes_decodes_dh_frames_and_enforces_mode_and_client_cap() {
        let raw = encode_frame(HealthOp::Summary, FLAG_TRUNCATED, "OK=1\nSTATE=HEALTHY\n").unwrap();
        let dec = decode_frame(&raw).unwrap();
        assert_eq!(dec.op, HealthOp::Summary);
        assert_eq!(dec.flags, FLAG_TRUNCATED);

        let mut bad = raw.clone();
        bad[0] = b'X';
        assert!(decode_frame(&bad).is_err());

        let path = temp_sock("cap");
        let mut srv = HealthControlServer::bind(&path, 0o600).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut clients = Vec::new();
        for _ in 0..MAX_IPC_CLIENTS {
            clients.push(UnixSeqpacketStream::connect(&path).unwrap());
        }
        let ids = srv.accept_pending(1000);
        assert_eq!(ids.len(), MAX_IPC_CLIENTS);

        let extra = UnixSeqpacketStream::connect(&path).unwrap();
        assert!(srv.accept_pending(1000).is_empty());
        assert_eq!(srv.clients().len(), MAX_IPC_CLIENTS);

        drop(extra);
        drop(clients);
        drop(srv);
        assert!(fs::symlink_metadata(&path).is_ok());
        fs::remove_file(&path).unwrap();
    }
}
