use std::fs;
use std::path::Path;

const UNAVAILABLE: &str = "Unavailable";

#[derive(Debug, PartialEq, Eq)]
struct OsReleaseInfo {
    name: Option<String>,
    version: Option<String>,
    pretty_name: Option<String>,
    id: Option<String>,
    id_like: Option<String>,
    version_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct MemoryInfo {
    total_kb: Option<u64>,
    available_kb: Option<u64>,
}

fn read_trimmed(path: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_nul_strings(path: &str) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let parts: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn read_hostname() -> String {
    read_trimmed("/proc/sys/kernel/hostname")
        .or_else(|| read_trimmed("/etc/hostname"))
        .unwrap_or_else(|| UNAVAILABLE.to_string())
}

fn read_kernel_version() -> String {
    let release = read_trimmed("/proc/sys/kernel/osrelease");
    let ostype = read_trimmed("/proc/sys/kernel/ostype");
    match (ostype, release) {
        (Some(t), Some(r)) => format!("{t} {r}"),
        (None, Some(r)) => r,
        (Some(t), None) => t,
        (None, None) => UNAVAILABLE.to_string(),
    }
}

fn parse_os_release(content: &str) -> OsReleaseInfo {
    let mut name = None;
    let mut version = None;
    let mut pretty_name = None;
    let mut id = None;
    let mut id_like = None;
    let mut version_id = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let val = unquote(raw_val.trim());
        if val.is_empty() {
            continue;
        }
        match key.trim() {
            "NAME" => name = Some(val),
            "VERSION" => version = Some(val),
            "PRETTY_NAME" => pretty_name = Some(val),
            "ID" => id = Some(val),
            "ID_LIKE" => id_like = Some(val),
            "VERSION_ID" => version_id = Some(val),
            _ => {}
        }
    }

    if pretty_name.is_none() {
        pretty_name = match (&name, &version) {
            (Some(n), Some(v)) => Some(format!("{n} {v}")),
            (Some(n), None) => Some(n.clone()),
            (None, Some(v)) => Some(v.clone()),
            (None, None) => None,
        };
    }

    OsReleaseInfo {
        name,
        version,
        pretty_name,
        id,
        id_like,
        version_id,
    }
}

fn unquote(val: &str) -> String {
    let inner = if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    };

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(escaped) = chars.next() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn read_os_release() -> Option<OsReleaseInfo> {
    let content = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .ok()?;
    let parsed = parse_os_release(&content);
    if parsed.name.is_none()
        && parsed.pretty_name.is_none()
        && parsed.id.is_none()
        && parsed.version_id.is_none()
    {
        None
    } else {
        Some(parsed)
    }
}

fn format_os_identity(os_release: Option<&OsReleaseInfo>) -> String {
    os_release
        .and_then(|rel| rel.name.as_ref().or(rel.pretty_name.as_ref()))
        .cloned()
        .unwrap_or_else(|| UNAVAILABLE.to_string())
}

fn format_os_release(os_release: Option<&OsReleaseInfo>) -> String {
    let Some(rel) = os_release else {
        return UNAVAILABLE.to_string();
    };
    let primary = rel
        .pretty_name
        .as_deref()
        .or(rel.name.as_deref())
        .unwrap_or(UNAVAILABLE);

    let mut meta = Vec::new();
    if let Some(id) = rel.id.as_deref() {
        meta.push(format!("id={id}"));
    }
    if let Some(ver) = rel.version_id.as_deref().or(rel.version.as_deref()) {
        meta.push(format!("version={ver}"));
    }
    if let Some(like) = rel.id_like.as_deref() {
        meta.push(format!("id_like={like}"));
    }

    if meta.is_empty() {
        primary.to_string()
    } else {
        format!("{primary} ({})", meta.join(", "))
    }
}

fn parse_meminfo(content: &str) -> MemoryInfo {
    let mut total_kb = None;
    let mut available_kb = None;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value_kb = rest
            .split_whitespace()
            .next()
            .and_then(|num| num.parse::<u64>().ok());
        match key.trim() {
            "MemTotal" => total_kb = value_kb,
            "MemAvailable" => available_kb = value_kb,
            _ => {}
        }
    }

    MemoryInfo {
        total_kb,
        available_kb,
    }
}

fn format_memory_kb(kb_opt: Option<u64>) -> String {
    let Some(kb) = kb_opt else {
        return UNAVAILABLE.to_string();
    };
    if kb >= 1024 * 1024 {
        let gib = kb as f64 / (1024.0 * 1024.0);
        format!("{gib:.2} GiB ({kb} kB)")
    } else {
        let mib = kb as f64 / 1024.0;
        format!("{mib:.1} MiB ({kb} kB)")
    }
}

fn parse_uptime_seconds(content: &str) -> Option<f64> {
    let first = content.split_whitespace().next()?;
    let secs = first.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(secs)
    } else {
        None
    }
}

fn format_uptime(secs_opt: Option<f64>) -> String {
    let Some(secs) = secs_opt else {
        return UNAVAILABLE.to_string();
    };
    let whole = secs.floor() as u64;
    let days = whole / 86_400;
    let hours = (whole % 86_400) / 3_600;
    let mins = (whole % 3_600) / 60;
    let rem_secs = whole % 60;

    if days > 0 {
        format!("{days}d {hours:02}:{mins:02}:{rem_secs:02} ({secs:.2} s)")
    } else {
        format!("{hours:02}:{mins:02}:{rem_secs:02} ({secs:.2} s)")
    }
}

fn parse_cpuinfo(content: &str, dt_cpu_compat: Option<&str>) -> (Option<String>, usize) {
    let mut model_name = None;
    let mut hardware = None;
    let mut implementer = None;
    let mut arch = None;
    let mut part = None;
    let mut processor_count = 0usize;

    for line in content.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "processor" => processor_count += 1,
            "model name" | "Processor" | "cpu model" if model_name.is_none() => {
                model_name = Some(val.to_string());
            }
            "Hardware" if hardware.is_none() => {
                hardware = Some(val.to_string());
            }
            "CPU implementer" if implementer.is_none() => {
                implementer = Some(val.to_string());
            }
            "CPU architecture" if arch.is_none() => {
                arch = Some(val.to_string());
            }
            "CPU part" if part.is_none() => {
                part = Some(val.to_string());
            }
            _ => {}
        }
    }

    let model = if let Some(m) = model_name {
        Some(m)
    } else {
        let mut details = Vec::new();
        if let Some(dt) = dt_cpu_compat {
            details.push(dt.to_string());
        } else if let Some(hw) = hardware {
            details.push(hw);
        }

        let mut id_bits = Vec::new();
        if let Some(imp) = implementer {
            id_bits.push(format!("impl {imp}"));
        }
        if let Some(a) = arch {
            id_bits.push(format!("arch {a}"));
        }
        if let Some(p) = part {
            id_bits.push(format!("part {p}"));
        }

        if !details.is_empty() && !id_bits.is_empty() {
            Some(format!("{} ({})", details[0], id_bits.join(", ")))
        } else if !details.is_empty() {
            Some(details[0].clone())
        } else if !id_bits.is_empty() {
            Some(id_bits.join(", "))
        } else {
            None
        }
    };

    (model, processor_count)
}

fn count_online_cpus_from_sys() -> Option<String> {
    if let Some(online) = read_trimmed("/sys/devices/system/cpu/online") {
        return Some(online);
    }
    let cpu_dir = Path::new("/sys/devices/system/cpu");
    let entries = fs::read_dir(cpu_dir).ok()?;
    let count = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| {
            name.starts_with("cpu")
                && name.len() > 3
                && name[3..].bytes().all(|b| b.is_ascii_digit())
        })
        .count();
    if count > 0 {
        Some(format!("{count} logical"))
    } else {
        None
    }
}

fn read_cpu_summary() -> String {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let dt_compat = read_nul_strings("/proc/device-tree/cpus/cpu@0/compatible")
        .or_else(|| read_nul_strings("/sys/firmware/devicetree/base/cpus/cpu@0/compatible"));
    let (model_opt, proc_count) = parse_cpuinfo(&cpuinfo, dt_compat.as_deref());

    let cpu_label = match model_opt {
        Some(m) => m,
        None => return UNAVAILABLE.to_string(),
    };

    if proc_count > 0 {
        format!("{cpu_label} [{proc_count} core(s)]")
    } else if let Some(online) = count_online_cpus_from_sys() {
        format!("{cpu_label} [online: {online}]")
    } else {
        cpu_label
    }
}

fn main() {
    let hostname = read_hostname();
    let kernel = read_kernel_version();
    let arch = std::env::consts::ARCH;
    let cpu_model = read_cpu_summary();
    let machine_model = read_nul_strings("/proc/device-tree/model")
        .or_else(|| read_nul_strings("/sys/firmware/devicetree/base/model"));

    let meminfo_raw = fs::read_to_string("/proc/meminfo").ok();
    let meminfo = meminfo_raw
        .as_deref()
        .map(parse_meminfo)
        .unwrap_or(MemoryInfo {
            total_kb: None,
            available_kb: None,
        });

    let uptime_raw = fs::read_to_string("/proc/uptime").ok();
    let uptime_secs = uptime_raw.as_deref().and_then(parse_uptime_seconds);
    let os_release = read_os_release();

    println!("==========================================");
    println!("  DOWN OS — Native System Information");
    println!("  Utility : down-info v{}", env!("CARGO_PKG_VERSION"));
    println!("==========================================");
    println!(
        "OS Identity      : {}",
        format_os_identity(os_release.as_ref())
    );
    println!("Hostname         : {hostname}");
    println!("Kernel           : {kernel}");
    println!("Architecture     : {arch}");
    println!("CPU Model        : {cpu_model}");
    if let Some(board) = machine_model {
        println!("Machine Model    : {board}");
    }
    println!("Total Memory     : {}", format_memory_kb(meminfo.total_kb));
    println!(
        "Available Memory : {}",
        format_memory_kb(meminfo.available_kb)
    );
    println!("Uptime           : {}", format_uptime(uptime_secs));
    println!(
        "OS Release       : {}",
        format_os_release(os_release.as_ref())
    );
    println!("==========================================");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arm64_cpuinfo_with_device_tree() {
        let sample = "\
processor\t: 0
BogoMIPS\t: 125.00
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd03
CPU revision\t: 4
";
        let (model, count) = parse_cpuinfo(sample, Some("arm,cortex-a53"));
        assert_eq!(count, 1);
        assert_eq!(
            model.as_deref(),
            Some("arm,cortex-a53 (impl 0x41, arch 8, part 0xd03)")
        );
    }

    #[test]
    fn parses_x86_model_name_cpuinfo() {
        let sample = "\
processor\t: 0
model name\t: Intel(R) Core(TM) i7
processor\t: 1
model name\t: Intel(R) Core(TM) i7
";
        let (model, count) = parse_cpuinfo(sample, None);
        assert_eq!(count, 2);
        assert_eq!(model.as_deref(), Some("Intel(R) Core(TM) i7"));
    }

    #[test]
    fn handles_empty_cpuinfo_gracefully() {
        let (model, count) = parse_cpuinfo("", None);
        assert_eq!(count, 0);
        assert_eq!(model, None);
    }

    #[test]
    fn parses_and_formats_meminfo() {
        let sample = "\
MemTotal:         114684 kB
MemFree:           98540 kB
MemAvailable:      98424 kB
";
        let parsed = parse_meminfo(sample);
        assert_eq!(parsed.total_kb, Some(114_684));
        assert_eq!(parsed.available_kb, Some(98_424));
        assert_eq!(format_memory_kb(parsed.total_kb), "112.0 MiB (114684 kB)");
        assert_eq!(format_memory_kb(None), "Unavailable");
    }

    #[test]
    fn parses_and_formats_uptime() {
        assert_eq!(parse_uptime_seconds("1.02 0.13\n"), Some(1.02));
        assert_eq!(format_uptime(Some(1.02)), "00:00:01 (1.02 s)");
        assert_eq!(format_uptime(Some(90_061.5)), "1d 01:01:01 (90061.50 s)");
        assert_eq!(parse_uptime_seconds("invalid"), None);
        assert_eq!(format_uptime(None), "Unavailable");
    }

    #[test]
    fn parses_os_release_with_quotes_and_comments() {
        let sample = "\
# Buildroot release
NAME=Buildroot
VERSION=2026.11
ID=buildroot
VERSION_ID=2026.11
PRETTY_NAME=\"Buildroot 2026.11\"
";
        let parsed = parse_os_release(sample);
        assert_eq!(
            parsed,
            OsReleaseInfo {
                name: Some("Buildroot".to_string()),
                version: Some("2026.11".to_string()),
                pretty_name: Some("Buildroot 2026.11".to_string()),
                id: Some("buildroot".to_string()),
                id_like: None,
                version_id: Some("2026.11".to_string()),
            }
        );
        assert_eq!(format_os_identity(Some(&parsed)), "Buildroot");
        assert_eq!(
            format_os_release(Some(&parsed)),
            "Buildroot 2026.11 (id=buildroot, version=2026.11)"
        );
    }

    #[test]
    fn parses_down_os_release_metadata() {
        let sample = "\
NAME=\"DOWN OS\"
ID=down
PRETTY_NAME=\"DOWN OS\"
VERSION_ID=\"0.1.0\"
VERSION=\"0.1.0\"
ID_LIKE=buildroot
";
        let parsed = parse_os_release(sample);
        assert_eq!(
            parsed,
            OsReleaseInfo {
                name: Some("DOWN OS".to_string()),
                version: Some("0.1.0".to_string()),
                pretty_name: Some("DOWN OS".to_string()),
                id: Some("down".to_string()),
                id_like: Some("buildroot".to_string()),
                version_id: Some("0.1.0".to_string()),
            }
        );
        assert_eq!(format_os_identity(Some(&parsed)), "DOWN OS");
        assert_eq!(
            format_os_release(Some(&parsed)),
            "DOWN OS (id=down, version=0.1.0, id_like=buildroot)"
        );
    }

    #[test]
    fn handles_missing_os_release_gracefully() {
        assert_eq!(format_os_identity(None), "Unavailable");
        assert_eq!(format_os_release(None), "Unavailable");
    }
}
