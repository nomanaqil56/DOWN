//! Reusable zero-hot-allocation Linux `/proc` telemetry readers and delta calculators.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use down_runtime::sysinfo::{
    CpuStat, cpu_ticks_per_second, monotonic_millis, parse_cpu_stat, parse_loadavg, parse_meminfo,
    parse_proc_stat_times, parse_proc_status, parse_smaps_rollup_pss_kb, parse_uptime,
};

const MAX_PROC_READ_BYTES: usize = 64 * 1024;
const INITIAL_SCRATCH_CAP: usize = 8 * 1024;
pub const MAX_TRACKED_PROCS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuSampleStatus {
    PendingBaseline,
    CounterReset,
    Valid,
    ReadError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuMetrics {
    pub status: CpuSampleStatus,
    pub interval_ms: Option<u64>,
    pub total_pct_x10: Option<u16>,
    pub user_pct_x10: Option<u16>,
    pub system_pct_x10: Option<u16>,
    pub idle_pct_x10: Option<u16>,
    pub user_ticks_delta: Option<u64>,
    pub system_ticks_delta: Option<u64>,
    pub idle_ticks_delta: Option<u64>,
    pub user_ticks_total: Option<u64>,
    pub system_ticks_total: Option<u64>,
    pub idle_ticks_total: Option<u64>,
}

impl Default for CpuMetrics {
    fn default() -> Self {
        Self {
            status: CpuSampleStatus::PendingBaseline,
            interval_ms: None,
            total_pct_x10: None,
            user_pct_x10: None,
            system_pct_x10: None,
            idle_pct_x10: None,
            user_ticks_delta: None,
            system_ticks_delta: None,
            idle_ticks_delta: None,
            user_ticks_total: None,
            system_ticks_total: None,
            idle_ticks_total: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryMetrics {
    pub valid: bool,
    pub total_kb: Option<u64>,
    pub available_kb: Option<u64>,
    pub used_kb: Option<u64>,
    pub used_pct_x10: Option<u16>,
    pub free_kb: Option<u64>,
    pub buffers_kb: Option<u64>,
    pub cached_kb: Option<u64>,
    pub slab_kb: Option<u64>,
    pub swap_present: bool,
    pub swap_total_kb: Option<u64>,
    pub swap_free_kb: Option<u64>,
    pub swap_used_kb: Option<u64>,
    pub swap_used_pct_x10: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UptimeMetrics {
    pub valid: bool,
    pub system_uptime_ms: Option<u64>,
    pub monitoring_uptime_ms: u64,
    pub load_1m_x100: Option<u32>,
    pub load_5m_x100: Option<u32>,
    pub load_15m_x100: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessHealthSample {
    pub name: String,
    pub service_state: String,
    pub pid: Option<u32>,
    pub exists: Option<bool>,
    pub responsive: Option<bool>,
    pub vm_rss_kb: Option<u64>,
    pub pss_kb: Option<u64>,
    pub threads: Option<u32>,
    pub cpu_pct_x10: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default)]
struct PrevProcSample {
    pid: u32,
    starttime_ticks: u64,
    total_cpu_ticks: u64,
    monotonic_ms: u64,
    valid: bool,
}

#[derive(Debug, Clone)]
pub struct HealthPaths {
    pub proc_root: PathBuf,
}

impl HealthPaths {
    pub fn production() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
        }
    }

    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
        }
    }
}

pub struct TelemetryCollector {
    proc_root: PathBuf,
    scratch: String,
    path_scratch: String,
    prev_cpu: Option<(CpuStat, u64)>,
    prev_procs: Vec<(String, PrevProcSample)>,
    clk_tck: u64,
    started_ms: u64,
}

impl TelemetryCollector {
    pub fn new(proc_root: PathBuf, started_ms: u64) -> Self {
        Self {
            proc_root,
            scratch: String::with_capacity(INITIAL_SCRATCH_CAP),
            path_scratch: String::with_capacity(128),
            prev_cpu: None,
            prev_procs: Vec::with_capacity(MAX_TRACKED_PROCS),
            clk_tck: cpu_ticks_per_second(),
            started_ms,
        }
    }

    pub fn sample_cpu(&mut self, now_ms: u64) -> CpuMetrics {
        let Some(raw) = self.read_proc_file("stat") else {
            return CpuMetrics {
                status: CpuSampleStatus::ReadError,
                ..CpuMetrics::default()
            };
        };
        let Ok(curr) = parse_cpu_stat(raw) else {
            return CpuMetrics {
                status: CpuSampleStatus::ReadError,
                ..CpuMetrics::default()
            };
        };

        let user_total = curr.user.saturating_add(curr.nice);
        let sys_total = curr
            .system
            .saturating_add(curr.irq)
            .saturating_add(curr.softirq)
            .saturating_add(curr.steal);
        let idle_total = curr.idle.saturating_add(curr.iowait);

        let Some((prev, prev_ms)) = self.prev_cpu else {
            self.prev_cpu = Some((curr, now_ms));
            return CpuMetrics {
                status: CpuSampleStatus::PendingBaseline,
                user_ticks_total: Some(user_total),
                system_ticks_total: Some(sys_total),
                idle_ticks_total: Some(idle_total),
                ..CpuMetrics::default()
            };
        };

        let regressed = curr.user < prev.user
            || curr.nice < prev.nice
            || curr.system < prev.system
            || curr.idle < prev.idle
            || curr.iowait < prev.iowait
            || curr.irq < prev.irq
            || curr.softirq < prev.softirq
            || curr.steal < prev.steal
            || curr.total() < prev.total()
            || now_ms < prev_ms;

        if regressed {
            self.prev_cpu = Some((curr, now_ms));
            return CpuMetrics {
                status: CpuSampleStatus::CounterReset,
                user_ticks_total: Some(user_total),
                system_ticks_total: Some(sys_total),
                idle_ticks_total: Some(idle_total),
                ..CpuMetrics::default()
            };
        }

        let delta_total = curr.total() - prev.total();
        if delta_total == 0 {
            return CpuMetrics {
                status: CpuSampleStatus::PendingBaseline,
                user_ticks_total: Some(user_total),
                system_ticks_total: Some(sys_total),
                idle_ticks_total: Some(idle_total),
                ..CpuMetrics::default()
            };
        }

        let interval_ms = now_ms.saturating_sub(prev_ms);
        let prev_user = prev.user.saturating_add(prev.nice);
        let prev_sys = prev
            .system
            .saturating_add(prev.irq)
            .saturating_add(prev.softirq)
            .saturating_add(prev.steal);
        let prev_idle = prev.idle.saturating_add(prev.iowait);

        let d_user = user_total - prev_user;
        let d_sys = sys_total - prev_sys;
        let d_idle = idle_total - prev_idle;
        let d_busy = d_user.saturating_add(d_sys);

        self.prev_cpu = Some((curr, now_ms));

        CpuMetrics {
            status: CpuSampleStatus::Valid,
            interval_ms: Some(interval_ms),
            total_pct_x10: Some(ratio_permille(d_busy, delta_total)),
            user_pct_x10: Some(ratio_permille(d_user, delta_total)),
            system_pct_x10: Some(ratio_permille(d_sys, delta_total)),
            idle_pct_x10: Some(ratio_permille(d_idle, delta_total)),
            user_ticks_delta: Some(d_user),
            system_ticks_delta: Some(d_sys),
            idle_ticks_delta: Some(d_idle),
            user_ticks_total: Some(user_total),
            system_ticks_total: Some(sys_total),
            idle_ticks_total: Some(idle_total),
        }
    }

    pub fn sample_memory(&mut self) -> MemoryMetrics {
        let Some(raw) = self.read_proc_file("meminfo") else {
            return MemoryMetrics::default();
        };
        let info = parse_meminfo(raw);
        let (Some(total_kb), Some(available_kb)) = (info.total_kb, info.available_kb) else {
            return MemoryMetrics {
                valid: false,
                total_kb: info.total_kb,
                available_kb: info.available_kb,
                free_kb: info.free_kb,
                buffers_kb: info.buffers_kb,
                cached_kb: info.cached_kb,
                slab_kb: info.slab_kb,
                ..MemoryMetrics::default()
            };
        };

        if total_kb == 0 || available_kb > total_kb {
            return MemoryMetrics {
                valid: false,
                total_kb: Some(total_kb),
                available_kb: Some(available_kb),
                free_kb: info.free_kb,
                buffers_kb: info.buffers_kb,
                cached_kb: info.cached_kb,
                slab_kb: info.slab_kb,
                ..MemoryMetrics::default()
            };
        }

        let used_kb = total_kb - available_kb;
        let used_pct_x10 = ratio_permille(used_kb, total_kb);

        let (swap_present, swap_used_kb, swap_used_pct_x10) =
            match (info.swap_total_kb, info.swap_free_kb) {
                (Some(st), Some(sf)) if st > 0 && sf <= st => {
                    let s_used = st - sf;
                    (true, Some(s_used), Some(ratio_permille(s_used, st)))
                }
                (Some(st), _) if st > 0 => (true, None, None),
                _ => (false, None, None),
            };

        MemoryMetrics {
            valid: true,
            total_kb: Some(total_kb),
            available_kb: Some(available_kb),
            used_kb: Some(used_kb),
            used_pct_x10: Some(used_pct_x10),
            free_kb: info.free_kb,
            buffers_kb: info.buffers_kb,
            cached_kb: info.cached_kb,
            slab_kb: info.slab_kb,
            swap_present,
            swap_total_kb: info.swap_total_kb,
            swap_free_kb: info.swap_free_kb,
            swap_used_kb,
            swap_used_pct_x10,
        }
    }

    pub fn sample_uptime(&mut self, now_ms: u64) -> UptimeMetrics {
        let system_uptime_ms = self
            .read_proc_file("uptime")
            .and_then(|raw| parse_uptime(raw).ok())
            .map(|u| (u.uptime_secs * 1000.0).round().max(0.0) as u64);

        let load = self
            .read_proc_file("loadavg")
            .and_then(|raw| parse_loadavg(raw).ok());

        UptimeMetrics {
            valid: system_uptime_ms.is_some(),
            system_uptime_ms,
            monitoring_uptime_ms: now_ms.saturating_sub(self.started_ms),
            load_1m_x100: load.map(|l| (l.one * 100.0).round().max(0.0) as u32),
            load_5m_x100: load.map(|l| (l.five * 100.0).round().max(0.0) as u32),
            load_15m_x100: load.map(|l| (l.fifteen * 100.0).round().max(0.0) as u32),
        }
    }

    pub fn sample_process(&mut self, slot: &mut ProcessHealthSample, now_ms: u64) {
        slot.exists = None;
        slot.vm_rss_kb = None;
        slot.pss_kb = None;
        slot.threads = None;
        slot.cpu_pct_x10 = None;

        let Some(pid) = slot.pid.filter(|&p| p > 0) else {
            return;
        };

        let Some(status_raw) = self.read_pid_file(pid, "status") else {
            slot.exists = Some(false);
            return;
        };
        let status = parse_proc_status(status_raw);
        slot.exists = Some(true);
        slot.vm_rss_kb = status.vm_rss_kb;
        slot.threads = status.threads;

        if let Some(smaps_raw) = self.read_pid_file(pid, "smaps_rollup") {
            slot.pss_kb = parse_smaps_rollup_pss_kb(smaps_raw);
        }

        let Some(stat_raw) = self.read_pid_file(pid, "stat") else {
            return;
        };
        let Ok(times) = parse_proc_stat_times(stat_raw) else {
            return;
        };

        let curr_ticks = times.total_cpu_ticks();
        let clk_tck = self.clk_tck;
        let entry = self.get_or_insert_prev_proc(&slot.name);
        if entry.valid
            && entry.pid == pid
            && entry.starttime_ticks == times.starttime_ticks
            && curr_ticks >= entry.total_cpu_ticks
            && now_ms > entry.monotonic_ms
        {
            let delta_ticks = curr_ticks - entry.total_cpu_ticks;
            let interval_ms = now_ms - entry.monotonic_ms;
            let denom = (interval_ms as u128).saturating_mul(clk_tck as u128);
            if let Some(scaled) = (delta_ticks as u128)
                .saturating_mul(1_000_000)
                .checked_div(denom)
            {
                let pct_x10 = scaled.min(u128::from(u32::MAX)) as u32;
                slot.cpu_pct_x10 = Some(pct_x10);
            }
        }

        *entry = PrevProcSample {
            pid,
            starttime_ticks: times.starttime_ticks,
            total_cpu_ticks: curr_ticks,
            monotonic_ms: now_ms,
            valid: true,
        };
    }

    pub fn current_monotonic_ms(&self) -> u64 {
        monotonic_millis()
    }

    fn get_or_insert_prev_proc(&mut self, name: &str) -> &mut PrevProcSample {
        if let Some(idx) = self.prev_procs.iter().position(|(n, _)| n == name) {
            return &mut self.prev_procs[idx].1;
        }
        if self.prev_procs.len() >= MAX_TRACKED_PROCS {
            self.prev_procs.remove(0);
        }
        self.prev_procs
            .push((name.to_string(), PrevProcSample::default()));
        let last = self.prev_procs.len() - 1;
        &mut self.prev_procs[last].1
    }

    fn read_proc_file(&mut self, rel: &str) -> Option<&str> {
        self.path_scratch.clear();
        let _ = write!(self.path_scratch, "{}/{}", self.proc_root.display(), rel);
        read_into_scratch(Path::new(&self.path_scratch), &mut self.scratch)
    }

    fn read_pid_file(&mut self, pid: u32, leaf: &str) -> Option<&str> {
        self.path_scratch.clear();
        let _ = write!(
            self.path_scratch,
            "{}/{}/{}",
            self.proc_root.display(),
            pid,
            leaf
        );
        read_into_scratch(Path::new(&self.path_scratch), &mut self.scratch)
    }
}

fn read_into_scratch<'a>(path: &Path, scratch: &'a mut String) -> Option<&'a str> {
    let file = File::open(path).ok()?;
    scratch.clear();
    file.take(MAX_PROC_READ_BYTES as u64)
        .read_to_string(scratch)
        .ok()?;
    Some(scratch.as_str())
}

pub fn ratio_permille(num: u64, den: u64) -> u16 {
    if den == 0 {
        return 0;
    }
    ((u128::from(num) * 1000) / u128::from(den)).min(1000) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_proc(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "down-healthd-proc-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn calculates_cpu_utilization_and_handles_counter_reset_or_invalid_stat() {
        let root = temp_proc("cpu");
        let mut col = TelemetryCollector::new(root.clone(), 1000);

        // Missing /proc/stat -> ReadError
        let err = col.sample_cpu(1000);
        assert_eq!(err.status, CpuSampleStatus::ReadError);
        assert_eq!(err.total_pct_x10, None);

        // Corrupt /proc/stat -> ReadError
        fs::write(root.join("stat"), "garbage\n").unwrap();
        assert_eq!(col.sample_cpu(1100).status, CpuSampleStatus::ReadError);

        // Sample 0 establishes baseline -> PendingBaseline, not fake 0%
        fs::write(root.join("stat"), "cpu  100 0 50 850 0 0 0 0\n").unwrap();
        let s0 = col.sample_cpu(2000);
        assert_eq!(s0.status, CpuSampleStatus::PendingBaseline);
        assert_eq!(s0.total_pct_x10, None);
        assert_eq!(s0.user_ticks_total, Some(100));

        // Sample 1: +200 user, +50 system, +750 idle = +1000 total -> 25.0% total, 20.0% user, 5.0% sys, 75.0% idle
        fs::write(root.join("stat"), "cpu  300 0 100 1600 0 0 0 0\n").unwrap();
        let s1 = col.sample_cpu(3000);
        assert_eq!(s1.status, CpuSampleStatus::Valid);
        assert_eq!(s1.interval_ms, Some(1000));
        assert_eq!(s1.total_pct_x10, Some(250));
        assert_eq!(s1.user_pct_x10, Some(200));
        assert_eq!(s1.system_pct_x10, Some(50));
        assert_eq!(s1.idle_pct_x10, Some(750));

        // Counter reset must not underflow
        fs::write(root.join("stat"), "cpu  10 0 5 85 0 0 0 0\n").unwrap();
        let reset = col.sample_cpu(4000);
        assert_eq!(reset.status, CpuSampleStatus::CounterReset);
        assert_eq!(reset.total_pct_x10, None);

        // Next sample after reset recovers cleanly
        fs::write(root.join("stat"), "cpu  60 0 45 895 0 0 0 0\n").unwrap();
        let s2 = col.sample_cpu(5000);
        assert_eq!(s2.status, CpuSampleStatus::Valid);
        assert_eq!(s2.total_pct_x10, Some(100)); // 90/900 = 10.0% = 100 permille

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn parses_memavailable_not_memfree_and_detects_swap_and_uptime() {
        let root = temp_proc("mem");
        let mut col = TelemetryCollector::new(root.clone(), 5000);

        // MemFree is low (1000) while MemAvailable is high (80000) -> used must be 20.0%, NOT 99%
        fs::write(
            root.join("meminfo"),
            "\
MemTotal:       100000 kB
MemFree:          1000 kB
MemAvailable:    80000 kB
Buffers:          5000 kB
Cached:          65000 kB
Slab:             9000 kB
SwapTotal:           0 kB
SwapFree:            0 kB
",
        )
        .unwrap();
        let m0 = col.sample_memory();
        assert!(m0.valid);
        assert_eq!(m0.total_kb, Some(100_000));
        assert_eq!(m0.available_kb, Some(80_000));
        assert_eq!(m0.used_kb, Some(20_000));
        assert_eq!(m0.used_pct_x10, Some(200));
        assert!(!m0.swap_present);
        assert_eq!(m0.swap_used_pct_x10, None);

        // Swap present case + missing MemAvailable case
        fs::write(
            root.join("meminfo"),
            "\
MemTotal:       100000 kB
MemAvailable:    50000 kB
SwapTotal:       20000 kB
SwapFree:         5000 kB
",
        )
        .unwrap();
        let m1 = col.sample_memory();
        assert!(m1.valid);
        assert!(m1.swap_present);
        assert_eq!(m1.swap_used_kb, Some(15_000));
        assert_eq!(m1.swap_used_pct_x10, Some(750));

        // Missing MemAvailable must NOT silently use MemFree
        fs::write(
            root.join("meminfo"),
            "MemTotal: 100000 kB\nMemFree: 50000 kB\n",
        )
        .unwrap();
        let invalid = col.sample_memory();
        assert!(!invalid.valid);
        assert_eq!(invalid.used_pct_x10, None);

        fs::write(root.join("uptime"), "12.50 10.00\n").unwrap();
        fs::write(root.join("loadavg"), "0.25 0.50 0.75 1/40 99\n").unwrap();
        let up = col.sample_uptime(15_000);
        assert!(up.valid);
        assert_eq!(up.system_uptime_ms, Some(12_500));
        assert_eq!(up.monitoring_uptime_ms, 10_000);
        assert_eq!(up.load_1m_x100, Some(25));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tracks_process_memory_threads_cpu_and_pid_reuse_guard() {
        let root = temp_proc("proc");
        let pdir = root.join("75");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("status"),
            "Name:\tdown-logd\nThreads:\t1\nVmRSS:\t1744 kB\n",
        )
        .unwrap();
        fs::write(pdir.join("smaps_rollup"), "Rss: 1744 kB\nPss: 557 kB\n").unwrap();
        fs::write(
            pdir.join("stat"),
            "75 (down-logd) S 73 75 75 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 100 0 0 0\n",
        )
        .unwrap();

        let mut col = TelemetryCollector::new(root.clone(), 0);
        col.clk_tck = 100;
        let mut slot = ProcessHealthSample {
            name: "down-logd".to_string(),
            service_state: "Ready".to_string(),
            pid: Some(75),
            exists: None,
            responsive: Some(true),
            vm_rss_kb: None,
            pss_kb: None,
            threads: None,
            cpu_pct_x10: None,
        };

        col.sample_process(&mut slot, 1000);
        assert_eq!(slot.exists, Some(true));
        assert_eq!(slot.vm_rss_kb, Some(1744));
        assert_eq!(slot.pss_kb, Some(557));
        assert_eq!(slot.threads, Some(1));
        assert_eq!(slot.cpu_pct_x10, None); // First sample has no prior tick delta

        // Advance +10 ticks over 1000 ms at clk_tck=100 -> 10.0% = 100 permille
        fs::write(
            pdir.join("stat"),
            "75 (down-logd) S 73 75 75 0 -1 0 0 0 0 0 17 8 0 0 20 0 1 0 100 0 0 0\n",
        )
        .unwrap();
        col.sample_process(&mut slot, 2000);
        assert_eq!(slot.cpu_pct_x10, Some(100));

        // Same PID with different starttime resets baseline safely (no delta leaked from old PID)
        fs::write(
            pdir.join("stat"),
            "75 (other) S 73 75 75 0 -1 0 0 0 0 0 25 25 0 0 20 0 1 0 999 0 0 0\n",
        )
        .unwrap();
        col.sample_process(&mut slot, 3000);
        assert_eq!(slot.cpu_pct_x10, None);

        fs::remove_dir_all(&root).unwrap();
    }
}
