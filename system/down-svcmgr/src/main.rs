//! Binary entry point for `down-svcmgr` and compact IPC client mode (`down-svcmgr ctl`).

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use down_runtime::event::{Epoll, EpollEvent, EventMask};
use down_runtime::ipc::{DEFAULT_MAX_MSG_BYTES, UnixSeqpacketStream};
use down_svcmgr::ipc::{FLAG_ERROR, RpcOp, decode_frame, encode_frame};
use down_svcmgr::manager::{DownSvcmgr, ManagerConfig};
use down_svcmgr::state::RuntimePaths;

fn print_usage() {
    println!(
        "\
down-svcmgr {}
Usage:
  down-svcmgr [--services-dir <DIR>] [--help] [--version]
  down-svcmgr ctl [--socket <PATH>] <ping|list|shutdown|reload>
  down-svcmgr ctl [--socket <PATH>] <status|start|stop|restart> <SERVICE>
  down-svcmgr ctl [--socket <PATH>] reset <SERVICE> [--ack-unverified-tree]",
        env!("CARGO_PKG_VERSION")
    );
}

enum CliMode {
    HelpOrVersion,
    Daemon {
        services_dir: Option<PathBuf>,
    },
    Ctl {
        socket: PathBuf,
        op: RpcOp,
        payload: String,
    },
}

fn parse_args() -> Result<CliMode, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ctl") {
        return parse_ctl_args(&args[1..]);
    }

    let mut i = 0usize;
    let mut services_dir: Option<PathBuf> = None;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                return Ok(CliMode::HelpOrVersion);
            }
            "--version" | "-V" => {
                println!("down-svcmgr {}", env!("CARGO_PKG_VERSION"));
                return Ok(CliMode::HelpOrVersion);
            }
            "--services-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--services-dir requires a path argument".to_string())?;
                services_dir = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(CliMode::Daemon { services_dir })
}

fn parse_ctl_args(args: &[String]) -> Result<CliMode, String> {
    let mut socket = RuntimePaths::production().svcmgr_sock;
    let mut pos = 0usize;
    while pos < args.len() && args[pos].starts_with("--") {
        match args[pos].as_str() {
            "--socket" => {
                let val = args
                    .get(pos + 1)
                    .ok_or_else(|| "--socket requires a path".to_string())?;
                socket = PathBuf::from(val);
                pos += 2;
            }
            "--help" | "-h" => {
                print_usage();
                return Ok(CliMode::HelpOrVersion);
            }
            other => return Err(format!("unknown ctl flag '{other}'")),
        }
    }
    let Some(cmd) = args.get(pos).map(String::as_str) else {
        return Err("ctl requires a subcommand".to_string());
    };
    let rest = &args[pos + 1..];
    match cmd {
        "ping" => Ok(CliMode::Ctl {
            socket,
            op: RpcOp::Ping,
            payload: String::new(),
        }),
        "list" => Ok(CliMode::Ctl {
            socket,
            op: RpcOp::List,
            payload: String::new(),
        }),
        "shutdown" => Ok(CliMode::Ctl {
            socket,
            op: RpcOp::Shutdown,
            payload: String::new(),
        }),
        "reload" => Ok(CliMode::Ctl {
            socket,
            op: RpcOp::Reload,
            payload: String::new(),
        }),
        "status" | "start" | "stop" | "restart" => {
            let svc = rest
                .first()
                .ok_or_else(|| format!("'{cmd}' requires <SERVICE>"))?;
            if rest.len() > 1 {
                return Err(format!("unexpected extra arguments to '{cmd}'"));
            }
            let op = match cmd {
                "status" => RpcOp::Status,
                "start" => RpcOp::Start,
                "stop" => RpcOp::Stop,
                "restart" => RpcOp::Restart,
                _ => unreachable!(),
            };
            Ok(CliMode::Ctl {
                socket,
                op,
                payload: format!("SERVICE={svc}\n"),
            })
        }
        "reset" => {
            let svc = rest
                .first()
                .ok_or_else(|| "'reset' requires <SERVICE>".to_string())?;
            let ack = match rest.get(1).map(String::as_str) {
                None => false,
                Some("--ack-unverified-tree") if rest.len() == 2 => true,
                Some(other) => return Err(format!("unexpected argument '{other}' to reset")),
            };
            let mut payload = format!("SERVICE={svc}\n");
            if ack {
                payload.push_str("ACK_UNVERIFIED_TREE=1\n");
            }
            Ok(CliMode::Ctl {
                socket,
                op: RpcOp::Reset,
                payload,
            })
        }
        other => Err(format!("unknown ctl subcommand '{other}'")),
    }
}

fn run_ctl(socket: &Path, op: RpcOp, payload: &str) -> Result<bool, String> {
    let stream = UnixSeqpacketStream::connect(socket)
        .map_err(|e| format!("connect '{}' failed: {e}", socket.display()))?;
    let epoll = Epoll::new().map_err(|e| e.to_string())?;
    epoll
        .add(
            stream.as_fd(),
            1,
            EventMask::IN | EventMask::HUP | EventMask::ERR,
        )
        .map_err(|e| e.to_string())?;
    let req = encode_frame(op, 0, payload).map_err(|e| e.to_string())?;
    stream
        .send_bounded(&req, DEFAULT_MAX_MSG_BYTES)
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
    let mut events = [EpollEvent::default(); 4];
    loop {
        let count = epoll.wait(&mut events, 5_000).map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("timed out waiting for response from down-svcmgr".to_string());
        }
        if let Some(n) = stream.recv(&mut buf).map_err(|e| e.to_string())? {
            if n == 0 {
                return Err("connection closed by manager before response".to_string());
            }
            let resp = decode_frame(&buf[..n]).map_err(|e| e.to_string())?;
            print!("{}", resp.payload);
            return Ok((resp.flags & FLAG_ERROR) == 0);
        }
    }
}

fn main() -> ExitCode {
    match parse_args() {
        Ok(CliMode::HelpOrVersion) => ExitCode::SUCCESS,
        Ok(CliMode::Ctl {
            socket,
            op,
            payload,
        }) => match run_ctl(&socket, op, &payload) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(err) => {
                eprintln!("down-svcmgr ctl error: {err}");
                ExitCode::FAILURE
            }
        },
        Ok(CliMode::Daemon { services_dir }) => {
            let mut cfg = ManagerConfig::production();
            if let Some(dir) = services_dir {
                cfg.services_dir = dir;
            }
            match DownSvcmgr::start(cfg) {
                Ok(mut mgr) => match mgr.run() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("down-svcmgr fatal error: {err}");
                        mgr.cleanup_on_exit();
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    eprintln!("down-svcmgr startup error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(msg) => {
            eprintln!("down-svcmgr: {msg}");
            ExitCode::from(2)
        }
    }
}
