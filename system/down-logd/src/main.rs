//! Binary entry point for `down-logd`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use down_logd::{DownLogd, LogdConfig};

fn print_usage() {
    println!(
        "\
down-logd {}
Usage: down-logd [--config <PATH>] [--help] [--version]",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_args() -> Result<Option<Option<PathBuf>>, String> {
    let mut args = env::args_os().skip(1);
    let mut config_path = None;

    while let Some(arg) = args.next() {
        let Some(text) = arg.to_str() else {
            return Err("non-UTF-8 command-line argument".to_string());
        };
        match text {
            "--help" | "-h" => {
                print_usage();
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("down-logd {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--config" => {
                let Some(val) = args.next() else {
                    return Err("--config requires a path argument".to_string());
                };
                config_path = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
    }

    Ok(Some(config_path))
}

fn main() -> ExitCode {
    let config_override = match parse_args() {
        Ok(Some(path)) => path,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("down-logd: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let config = match LogdConfig::load(config_override.as_deref()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("down-logd: failed to load configuration: {err}");
            return ExitCode::FAILURE;
        }
    };

    let daemon = match DownLogd::bind(&config, None) {
        Ok(d) => d,
        Err(err) => {
            eprintln!(
                "down-logd: startup failed on {} / {}: {err}",
                config.socket_path.display(),
                config.log_file.display()
            );
            return ExitCode::FAILURE;
        }
    };

    match daemon.run() {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("down-logd: runtime error: {err}");
            ExitCode::FAILURE
        }
    }
}
