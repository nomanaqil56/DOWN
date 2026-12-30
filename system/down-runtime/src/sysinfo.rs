//! Reusable `/proc`, `/sys`, device-tree, and `/etc/os-release` parsers for DOWN OS.

use std::fs;
use std::path::Path;

use crate::error::{DownError, Result};
use crate::ffi;

pub const UNAVAILABLE: &str = "Unavailable";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsReleaseInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    pub pretty_name: Option<String>,
    pub id: Option<String>,
    pub id_like: Option<String>,
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub total_kb: Option<u64>,
    pub available_kb: Option<u64>,
    pub free_kb: Option<u64>,
    pub buffers_kb: Option<u64>,
    pub cached_kb: Option<u64>,
    pub slab_kb: Option<u64>,
    pub swap_total_kb: Option<u64>,
    pub swap_free_kb: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuStat {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuStat {
    pub const fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    pub const fn busy(&self) -> u64 {
        self.total()
            .saturating_sub(self.idle.saturating_add(self.iowait))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UptimeInfo {
    pub uptime_secs: f64,
    pub idle_secs: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    pub runnable: Option<u32>,
    pub total_entities: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcStatus {
    pub name: Option<String>,
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub threads: Option<u32>,
    pub vm_size_kb: Option<u64>,
    pub vm_rss_kb: Option<u64>,
    pub vm_hwm_kb: Option<u64>,
    pub vm_stk_kb: Option<u64>,
}

pub fn read_trimmed(path: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn read_nul_strings(path: &str) -> Option<String> {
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

pub fn read_hostname() -> String {
    read_trimmed("/proc/sys/kernel/hostname")
        .or_else(|| read_trimmed("/etc/hostname"))
        .unwrap_or_else(|| UNAVAILABLE.to_string())
}

pub fn read_kernel_version() -> String {
    let release = read_trimmed("/proc/sys/kernel/osrelease");
    let ostype = read_trimmed("/proc/sys/kernel/ostype");
    match (ostype, release) {
        (Some(t), Some(r)) => format!("{t} {r}"),
        (None, Some(r)) => r,
        (Some(t), None) => t,
        (None, None) => UNAVAILABLE.to_string(),
    }
}

pub fn read_machine_model() -> Option<String> {
    read_nul_strings("/proc/device-tree/model")
        .or_else(|| read_nul_strings("/sys/firmware/devicetree/base/model"))
}

pub fn parse_os_release(content: &str) -> OsReleaseInfo {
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
        let val = unquote_os_release(raw_val.trim());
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

fn unquote_os_release(val: &str) -> String {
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

pub fn read_os_release() -> Option<OsReleaseInfo> {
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

pub fn format_os_identity(os_release: Option<&OsReleaseInfo>) -> String {
    os_release
        .and_then(|rel| rel.name.as_ref().or(rel.pretty_name.as_ref()))
        .cloned()
        .unwrap_or_else(|| UNAVAILABLE.to_string())
}

pub fn format_os_release(os_release: Option<&OsReleaseInfo>) -> String {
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

pub fn parse_meminfo(content: &str) -> MemInfo {
    let mut info = MemInfo::default();
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value_kb = rest
            .split_whitespace()
            .next()
            .and_then(|num| num.parse::<u64>().ok());
        match key.trim() {
            "MemTotal" => info.total_kb = value_kb,
            "MemAvailable" => info.available_kb = value_kb,
            "MemFree" => info.free_kb = value_kb,
            "Buffers" => info.buffers_kb = value_kb,
            "Cached" => info.cached_kb = value_kb,
            "Slab" => info.slab_kb = value_kb,
            "SwapTotal" => info.swap_total_kb = value_kb,
            "SwapFree" => info.swap_free_kb = value_kb,
            _ => {}
        }
    }
    info
}

pub fn read_meminfo() -> Result<MemInfo> {
    let raw = fs::read_to_string("/proc/meminfo")?;
    Ok(parse_meminfo(&raw))
}

pub fn format_memory_kb(kb_opt: Option<u64>) -> String {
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

pub fn parse_cpu_stat(content: &str) -> Result<CpuStat> {
    let line = content
        .lines()
        .find(|l| l.starts_with("cpu "))
        .ok_or_else(|| DownError::Parse {
            source: "/proc/stat",
            detail: "missing aggregate 'cpu ' line".to_string(),
        })?;

    let mut fields = line.split_whitespace().skip(1);
    let mut next_u64 = || -> Result<u64> {
        let tok = fields.next().ok_or_else(|| DownError::Parse {
            source: "/proc/stat",
            detail: "truncated cpu fields".to_string(),
        })?;
        tok.parse::<u64>().map_err(|_| DownError::Parse {
            source: "/proc/stat",
            detail: format!("invalid integer '{tok}'"),
        })
    };

    Ok(CpuStat {
        user: next_u64()?,
        nice: next_u64()?,
        system: next_u64()?,
        idle: next_u64()?,
        iowait: fields.next().and_then(|t| t.parse().ok()).unwrap_or(0),
        irq: fields.next().and_then(|t| t.parse().ok()).unwrap_or(0),
        softirq: fields.next().and_then(|t| t.parse().ok()).unwrap_or(0),
        steal: fields.next().and_then(|t| t.parse().ok()).unwrap_or(0),
    })
}

pub fn read_cpu_stat() -> Result<CpuStat> {
    let raw = fs::read_to_string("/proc/stat")?;
    parse_cpu_stat(&raw)
}

pub fn parse_uptime(content: &str) -> Result<UptimeInfo> {
    let mut parts = content.split_whitespace();
    let up_str = parts.next().ok_or_else(|| DownError::Parse {
        source: "/proc/uptime",
        detail: "empty uptime".to_string(),
    })?;
    let uptime_secs = up_str.parse::<f64>().map_err(|_| DownError::Parse {
        source: "/proc/uptime",
        detail: format!("invalid uptime value '{up_str}'"),
    })?;
    if !uptime_secs.is_finite() || uptime_secs < 0.0 {
        return Err(DownError::Parse {
            source: "/proc/uptime",
            detail: "non-finite or negative uptime".to_string(),
        });
    }

    let idle_secs = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);

    Ok(UptimeInfo {
        uptime_secs,
        idle_secs,
    })
}

pub fn parse_uptime_seconds(content: &str) -> Option<f64> {
    parse_uptime(content).ok().map(|u| u.uptime_secs)
}

pub fn read_uptime() -> Result<UptimeInfo> {
    let raw = fs::read_to_string("/proc/uptime")?;
    parse_uptime(&raw)
}

pub fn format_uptime(secs_opt: Option<f64>) -> String {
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

pub fn parse_loadavg(content: &str) -> Result<LoadAvg> {
    let mut parts = content.split_whitespace();
    let mut next_f64 = |label: &str| -> Result<f64> {
        let s = parts.next().ok_or_else(|| DownError::Parse {
            source: "/proc/loadavg",
            detail: format!("missing {label} load average"),
        })?;
        let val = s.parse::<f64>().map_err(|_| DownError::Parse {
            source: "/proc/loadavg",
            detail: format!("invalid {label} value '{s}'"),
        })?;
        if !val.is_finite() || val < 0.0 {
            return Err(DownError::Parse {
                source: "/proc/loadavg",
                detail: format!("invalid non-finite {label} value"),
            });
        }
        Ok(val)
    };

    let one = next_f64("1m")?;
    let five = next_f64("5m")?;
    let fifteen = next_f64("15m")?;

    let (runnable, total_entities) = match parts.next().and_then(|s| s.split_once('/')) {
        Some((r, t)) => (r.parse::<u32>().ok(), t.parse::<u32>().ok()),
        None => (None, None),
    };

    Ok(LoadAvg {
        one,
        five,
        fifteen,
        runnable,
        total_entities,
    })
}

pub fn read_loadavg() -> Result<LoadAvg> {
    let raw = fs::read_to_string("/proc/loadavg")?;
    parse_loadavg(&raw)
}

pub fn parse_proc_status(content: &str) -> ProcStatus {
    let mut status = ProcStatus::default();
    for line in content.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        let first_num_u64 = || {
            val.split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
        };
        let first_num_u32 = || {
            val.split_whitespace()
                .next()
                .and_then(|s| s.parse::<u32>().ok())
        };

        match key {
            "Name" => status.name = (!val.is_empty()).then(|| val.to_string()),
            "State" => status.state = (!val.is_empty()).then(|| val.to_string()),
            "Pid" => status.pid = first_num_u32(),
            "PPid" => status.ppid = first_num_u32(),
            "Threads" => status.threads = first_num_u32(),
            "VmSize" => status.vm_size_kb = first_num_u64(),
            "VmRSS" => status.vm_rss_kb = first_num_u64(),
            "VmHWM" => status.vm_hwm_kb = first_num_u64(),
            "VmStk" => status.vm_stk_kb = first_num_u64(),
            _ => {}
        }
    }
    status
}

pub fn read_proc_status(pid: u32) -> Result<ProcStatus> {
    let raw = fs::read_to_string(format!("/proc/{pid}/status"))?;
    Ok(parse_proc_status(&raw))
}

pub fn read_self_status() -> Result<ProcStatus> {
    let raw = fs::read_to_string("/proc/self/status")?;
    Ok(parse_proc_status(&raw))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcStatTimes {
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub starttime_ticks: u64,
}

impl ProcStatTimes {
    pub const fn total_cpu_ticks(&self) -> u64 {
        self.utime_ticks.saturating_add(self.stime_ticks)
    }
}

pub fn parse_proc_stat_times(content: &str) -> Result<ProcStatTimes> {
    let rparen = content.rfind(')').ok_or_else(|| DownError::Parse {
        source: "/proc/<pid>/stat",
        detail: "missing closing ')' in comm field".to_string(),
    })?;
    let after_comm = &content[rparen + 1..];
    let mut fields = after_comm.split_ascii_whitespace();
    let utime_str = fields.nth(11).ok_or_else(|| DownError::Parse {
        source: "/proc/<pid>/stat",
        detail: "missing utime field (14)".to_string(),
    })?;
    let stime_str = fields.next().ok_or_else(|| DownError::Parse {
        source: "/proc/<pid>/stat",
        detail: "missing stime field (15)".to_string(),
    })?;
    let starttime_str = fields.nth(6).ok_or_else(|| DownError::Parse {
        source: "/proc/<pid>/stat",
        detail: "missing starttime field (22)".to_string(),
    })?;

    let parse_field = |raw: &str, name: &str| -> Result<u64> {
        raw.parse::<u64>().map_err(|_| DownError::Parse {
            source: "/proc/<pid>/stat",
            detail: format!("invalid {name} '{raw}'"),
        })
    };

    Ok(ProcStatTimes {
        utime_ticks: parse_field(utime_str, "utime")?,
        stime_ticks: parse_field(stime_str, "stime")?,
        starttime_ticks: parse_field(starttime_str, "starttime")?,
    })
}

pub fn read_proc_stat_times(pid: i32) -> Result<ProcStatTimes> {
    if pid <= 0 {
        return Err(DownError::InvalidInput(
            "PID for /proc/<pid>/stat must be positive",
        ));
    }
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_stat_times(&raw)
}

pub fn parse_proc_stat_starttime(content: &str) -> Result<u64> {
    parse_proc_stat_times(content).map(|times| times.starttime_ticks)
}

pub fn read_proc_starttime(pid: i32) -> Result<u64> {
    read_proc_stat_times(pid).map(|times| times.starttime_ticks)
}

pub fn parse_smaps_rollup_pss_kb(content: &str) -> Option<u64> {
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "Pss" {
            return rest
                .split_whitespace()
                .next()
                .and_then(|num| num.parse::<u64>().ok());
        }
    }
    None
}

pub fn read_proc_pss_kb(pid: i32) -> Option<u64> {
    if pid <= 0 {
        return None;
    }
    let raw = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?;
    parse_smaps_rollup_pss_kb(&raw)
}

pub fn monotonic_millis() -> u64 {
    let mut ts = ffi::TimeSpec::default();
    let rc = unsafe { ffi::clock_gettime(ffi::CLOCK_MONOTONIC, &mut ts) };
    if rc < 0 || ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
}

pub fn cpu_ticks_per_second() -> u64 {
    let raw = unsafe { ffi::sysconf(ffi::_SC_CLK_TCK) };
    if raw > 0 { raw as u64 } else { 100 }
}

pub fn parse_cpuinfo(content: &str, dt_cpu_compat: Option<&str>) -> (Option<String>, usize) {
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

pub fn count_online_cpus_from_sys() -> Option<String> {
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

pub fn read_cpu_summary() -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_fields() {
        let sample = "\
MemTotal:         114684 kB
MemFree:           98540 kB
MemAvailable:      98424 kB
Buffers:             356 kB
Cached:             2852 kB
Slab:               4120 kB
SwapTotal:         65536 kB
SwapFree:          49152 kB
";
        let mem = parse_meminfo(sample);
        assert_eq!(mem.total_kb, Some(114_684));
        assert_eq!(mem.free_kb, Some(98_540));
        assert_eq!(mem.available_kb, Some(98_424));
        assert_eq!(mem.buffers_kb, Some(356));
        assert_eq!(mem.cached_kb, Some(2852));
        assert_eq!(mem.slab_kb, Some(4120));
        assert_eq!(mem.swap_total_kb, Some(65_536));
        assert_eq!(mem.swap_free_kb, Some(49_152));
        assert_eq!(format_memory_kb(mem.total_kb), "112.0 MiB (114684 kB)");
        assert_eq!(format_memory_kb(None), "Unavailable");
    }

    #[test]
    fn parses_proc_stat_cpu_counters() {
        let sample = "cpu  120 5 45 9800 12 3 4 1\ncpu0 120 5 45 9800 12 3 4 1\n";
        let stat = parse_cpu_stat(sample).unwrap();
        assert_eq!(stat.user, 120);
        assert_eq!(stat.nice, 5);
        assert_eq!(stat.system, 45);
        assert_eq!(stat.idle, 9800);
        assert_eq!(stat.iowait, 12);
        assert_eq!(stat.total(), 9990);
        assert_eq!(stat.busy(), 178);
    }

    #[test]
    fn parses_uptime_and_loadavg() {
        let up = parse_uptime("125.50 110.25\n").unwrap();
        assert_eq!(up.uptime_secs, 125.50);
        assert_eq!(up.idle_secs, 110.25);
        assert_eq!(format_uptime(Some(90_061.5)), "1d 01:01:01 (90061.50 s)");
        assert!(parse_uptime("bad").is_err());

        let load = parse_loadavg("0.12 0.34 0.56 2/91 142\n").unwrap();
        assert_eq!(load.one, 0.12);
        assert_eq!(load.five, 0.34);
        assert_eq!(load.fifteen, 0.56);
        assert_eq!(load.runnable, Some(2));
        assert_eq!(load.total_entities, Some(91));
    }

    #[test]
    fn parses_proc_status_and_reads_live_self_status() {
        let sample = "\
Name:\tdown-info
State:\tR (running)
Pid:\t42
PPid:\t1
Threads:\t1
VmSize:\t    3400 kB
VmHWM:\t     812 kB
VmRSS:\t     768 kB
VmStk:\t     132 kB
";
        let st = parse_proc_status(sample);
        assert_eq!(st.name.as_deref(), Some("down-info"));
        assert_eq!(st.pid, Some(42));
        assert_eq!(st.ppid, Some(1));
        assert_eq!(st.threads, Some(1));
        assert_eq!(st.vm_size_kb, Some(3400));
        assert_eq!(st.vm_rss_kb, Some(768));
        assert_eq!(st.vm_hwm_kb, Some(812));
        assert_eq!(st.vm_stk_kb, Some(132));

        let live = read_self_status().unwrap();
        assert_eq!(live.pid, Some(std::process::id()));
        assert!(live.vm_rss_kb.unwrap_or(0) > 0);
    }

    #[test]
    fn parses_down_os_release_and_cpuinfo() {
        let os = parse_os_release(
            "NAME=\"DOWN OS\"\nID=down\nPRETTY_NAME=\"DOWN OS\"\nVERSION_ID=\"0.1.0\"\nVERSION=\"0.1.0\"\nID_LIKE=buildroot\n",
        );
        assert_eq!(format_os_identity(Some(&os)), "DOWN OS");
        assert_eq!(
            format_os_release(Some(&os)),
            "DOWN OS (id=down, version=0.1.0, id_like=buildroot)"
        );

        let (model, count) = parse_cpuinfo(
            "processor\t: 0\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU part\t: 0xd03\n",
            Some("arm,cortex-a53"),
        );
        assert_eq!(count, 1);
        assert_eq!(
            model.as_deref(),
            Some("arm,cortex-a53 (impl 0x41, arch 8, part 0xd03)")
        );
    }

    #[test]
    fn parses_proc_stat_starttime_even_with_parens_and_spaces_in_comm() {
        let sample = "4242 (down (svc) 1) S 1 4242 4242 0 -1 4194304 100 0 0 0 11 22 0 0 20 0 1 0 987654321 3481600 192 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n";
        let times = parse_proc_stat_times(sample).unwrap();
        assert_eq!(times.utime_ticks, 11);
        assert_eq!(times.stime_ticks, 22);
        assert_eq!(times.total_cpu_ticks(), 33);
        assert_eq!(times.starttime_ticks, 987_654_321);
        assert_eq!(parse_proc_stat_starttime(sample).unwrap(), 987_654_321);

        let self_times = read_proc_stat_times(std::process::id() as i32).unwrap();
        assert_eq!(
            self_times.starttime_ticks,
            read_proc_starttime(std::process::id() as i32).unwrap()
        );
        assert!(self_times.starttime_ticks > 0);
        assert!(matches!(
            read_proc_starttime(0),
            Err(DownError::InvalidInput(_))
        ));
    }

    #[test]
    fn parses_smaps_rollup_pss_and_clock_helpers() {
        let smaps = "0001000-0002000 ---p 00000000 00:00 0 [rollup]\nRss: 2000 kB\nPss: 813 kB\n";
        assert_eq!(parse_smaps_rollup_pss_kb(smaps), Some(813));
        assert_eq!(parse_smaps_rollup_pss_kb("Rss: 2000 kB\n"), None);
        assert!(read_proc_pss_kb(std::process::id() as i32).is_some());
        assert_eq!(read_proc_pss_kb(0), None);
        assert!(cpu_ticks_per_second() >= 1);
        assert!(monotonic_millis() > 0);
    }
}
