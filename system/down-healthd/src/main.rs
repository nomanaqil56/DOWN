//! Binary entry point for `down-healthd` and built-in query client (`down-healthd ctl`).

use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use down_healthd::config::DEFAULT_SOCKET_PATH;
use down_healthd::ipc::{FLAG_ERROR, HealthOp, decode_frame, encode_frame};
use down_healthd::{DownHealthd, HealthdConfig};
use down_runtime::event::{Epoll, EpollEvent, EventMask};
use down_runtime::ipc::{DEFAULT_MAX_MSG_BYTES, UnixSeqpacketStream};
use down_runtime::notify::NOTIFY_ENV_VAR;

fn resolve_notify_socket(raw: Option<&OsStr>) -> Option<PathBuf> {
    raw.filter(|val| !val.is_empty()).map(PathBuf::from)
}

fn print_usage() {
    println!(
        "\
down-healthd {}
Usage:
  down-healthd [--config <PATH>] [--help] [--version]
  down-healthd ctl [--socket <PATH>] <ping|summary|metrics|procs>",
        env!("CARGO_PKG_VERSION")
    );
}

enum CliMode {
    HelpOrVersion,
    Daemon { config_path: Option<PathBuf> },
    Ctl { socket: PathBuf, op: HealthOp },
}

fn parse_args() -> Result<CliMode, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ctl") {
        return parse_ctl_args(&args[1..]);
    }

    let mut i = 0usize;
    let mut config_path = None;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                return Ok(CliMode::HelpOrVersion);
            }
            "--version" | "-V" => {
                println!("down-healthd {}", env!("CARGO_PKG_VERSION"));
                return Ok(CliMode::HelpOrVersion);
            }
            "--config" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--config requires a path argument".to_string())?;
                config_path = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    Ok(CliMode::Daemon { config_path })
}

fn parse_ctl_args(args: &[String]) -> Result<CliMode, String> {
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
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
    if args.len() > pos + 1 {
        return Err(format!("unexpected extra arguments to '{cmd}'"));
    }
    let op = match cmd {
        "ping" => HealthOp::Ping,
        "summary" => HealthOp::Summary,
        "metrics" => HealthOp::Metrics,
        "procs" => HealthOp::Procs,
        other => return Err(format!("unknown ctl subcommand '{other}'")),
    };
    Ok(CliMode::Ctl { socket, op })
}

fn run_ctl(socket: &Path, op: HealthOp) -> Result<bool, String> {
    let mut stream = UnixSeqpacketStream::connect(socket)
        .map_err(|e| format!("connect '{}' failed: {e}", socket.display()))?;
    let epoll = Epoll::new().map_err(|e| e.to_string())?;
    let mask = if stream.is_connected() {
        EventMask::IN | EventMask::HUP | EventMask::ERR
    } else {
        EventMask::OUT | EventMask::IN | EventMask::HUP | EventMask::ERR
    };
    epoll
        .add(stream.as_fd(), 1, mask)
        .map_err(|e| e.to_string())?;

    let mut events = [EpollEvent::default(); 4];
    while !stream.is_connected() {
        let count = epoll.wait(&mut events, 2_000).map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("timed out completing connection to down-healthd".to_string());
        }
        if stream.finish_connect().map_err(|e| e.to_string())? {
            epoll
                .modify(
                    stream.as_fd(),
                    1,
                    EventMask::IN | EventMask::HUP | EventMask::ERR,
                )
                .map_err(|e| e.to_string())?;
            break;
        }
    }

    let req = encode_frame(op, 0, "").map_err(|e| e.to_string())?;
    stream
        .send_bounded(&req, DEFAULT_MAX_MSG_BYTES)
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
    loop {
        let count = epoll.wait(&mut events, 5_000).map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("timed out waiting for response from down-healthd".to_string());
        }
        if let Some(n) = stream.recv(&mut buf).map_err(|e| e.to_string())? {
            if n == 0 {
                return Err("connection closed by down-healthd before response".to_string());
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
        Ok(CliMode::Ctl { socket, op }) => match run_ctl(&socket, op) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(err) => {
                eprintln!("down-healthd ctl error: {err}");
                ExitCode::FAILURE
            }
        },
        Ok(CliMode::Daemon { config_path }) => {
            let config = match HealthdConfig::load(config_path.as_deref()) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("down-healthd: failed to load configuration: {err}");
                    return ExitCode::FAILURE;
                }
            };

            let notify_env = env::var_os(NOTIFY_ENV_VAR);
            let notify_socket = resolve_notify_socket(notify_env.as_deref());

            let daemon = match DownHealthd::bind(&config, notify_socket.as_deref()) {
                Ok(d) => d,
                Err(err) => {
                    eprintln!(
                        "down-healthd: startup failed on {}: {err}",
                        config.socket_path.display()
                    );
                    return ExitCode::FAILURE;
                }
            };

            match daemon.run() {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("down-healthd: runtime error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(msg) => {
            eprintln!("down-healthd: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_notify_socket_and_ctl_modes() {
        assert_eq!(resolve_notify_socket(None), None);
        assert_eq!(resolve_notify_socket(Some(OsStr::new(""))), None);
        assert_eq!(
            resolve_notify_socket(Some(OsStr::new("/run/down/notify.sock"))).as_deref(),
            Some(Path::new("/run/down/notify.sock"))
        );

        assert!(matches!(
            parse_ctl_args(&["summary".to_string()]),
            Ok(CliMode::Ctl {
                op: HealthOp::Summary,
                ..
            })
        ));
        assert!(parse_ctl_args(&["unknown".to_string()]).is_err());
    }
}
