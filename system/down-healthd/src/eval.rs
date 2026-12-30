//! Bounded health-state evaluation engine with consecutive-sample debouncing and hysteresis.

use std::fmt::Write as _;

use crate::config::HealthdConfig;
use crate::telemetry::{CpuMetrics, CpuSampleStatus, MemoryMetrics, UptimeMetrics};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Healthy,
    Degraded,
    Critical,
    Unknown,
}

impl HealthState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Degraded => "DEGRADED",
            Self::Critical => "CRITICAL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MetricSeverity {
    Ok,
    Degraded,
    Critical,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ThresholdTracker {
    severity: MetricSeverity,
    warn_streak: u32,
    crit_streak: u32,
    recover_warn_streak: u32,
    recover_crit_streak: u32,
}

impl Default for MetricSeverity {
    fn default() -> Self {
        Self::Ok
    }
}

impl ThresholdTracker {
    pub fn severity(&self) -> MetricSeverity {
        self.severity
    }

    pub fn update(
        &mut self,
        sample_pct_x10: Option<u16>,
        warn_pct: u16,
        crit_pct: u16,
        hysteresis_pct: u16,
        degraded_samples: u32,
        critical_samples: u32,
        recovery_samples: u32,
    ) -> MetricSeverity {
        let Some(val) = sample_pct_x10 else {
            // Preserve state on temporary PendingBaseline/CounterReset without clearing streak falsely,
            // except do not escalate on missing reading.
            return self.severity;
        };

        let warn_x10 = warn_pct.saturating_mul(10);
        let crit_x10 = crit_pct.saturating_mul(10);
        let warn_clear_x10 = warn_pct.saturating_sub(hysteresis_pct).saturating_mul(10);
        let crit_clear_x10 = crit_pct.saturating_sub(hysteresis_pct).saturating_mul(10);

        match self.severity {
            MetricSeverity::Ok => {
                if val >= crit_x10 {
                    self.crit_streak = self.crit_streak.saturating_add(1);
                    self.warn_streak = self.warn_streak.saturating_add(1);
                } else if val >= warn_x10 {
                    self.crit_streak = 0;
                    self.warn_streak = self.warn_streak.saturating_add(1);
                } else {
                    self.crit_streak = 0;
                    self.warn_streak = 0;
                }

                if self.crit_streak >= critical_samples {
                    self.severity = MetricSeverity::Critical;
                    self.reset_streaks();
                } else if self.warn_streak >= degraded_samples {
                    self.severity = MetricSeverity::Degraded;
                    self.reset_streaks();
                }
            }
            MetricSeverity::Degraded => {
                if val >= crit_x10 {
                    self.crit_streak = self.crit_streak.saturating_add(1);
                    self.recover_warn_streak = 0;
                    if self.crit_streak >= critical_samples {
                        self.severity = MetricSeverity::Critical;
                        self.reset_streaks();
                    }
                } else if val < warn_clear_x10 {
                    self.crit_streak = 0;
                    self.recover_warn_streak = self.recover_warn_streak.saturating_add(1);
                    if self.recover_warn_streak >= recovery_samples {
                        self.severity = MetricSeverity::Ok;
                        self.reset_streaks();
                    }
                } else {
                    self.crit_streak = 0;
                    self.recover_warn_streak = 0;
                }
            }
            MetricSeverity::Critical => {
                if val < warn_clear_x10 {
                    self.recover_warn_streak = self.recover_warn_streak.saturating_add(1);
                    self.recover_crit_streak = self.recover_crit_streak.saturating_add(1);
                } else if val < crit_clear_x10 {
                    self.recover_warn_streak = 0;
                    self.recover_crit_streak = self.recover_crit_streak.saturating_add(1);
                } else {
                    self.recover_warn_streak = 0;
                    self.recover_crit_streak = 0;
                }

                if self.recover_warn_streak >= recovery_samples {
                    self.severity = MetricSeverity::Ok;
                    self.reset_streaks();
                } else if self.recover_crit_streak >= recovery_samples {
                    self.severity = MetricSeverity::Degraded;
                    self.reset_streaks();
                }
            }
        }

        self.severity
    }

    fn reset_streaks(&mut self) {
        self.warn_streak = 0;
        self.crit_streak = 0;
        self.recover_warn_streak = 0;
        self.recover_crit_streak = 0;
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AvailabilityTracker {
    severity: MetricSeverity,
    fail_streak: u32,
    ok_streak: u32,
    total_failures: u64,
}

impl AvailabilityTracker {
    pub fn severity(&self) -> MetricSeverity {
        self.severity
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.fail_streak
    }

    pub fn total_failures(&self) -> u64 {
        self.total_failures
    }

    pub fn update(
        &mut self,
        available: bool,
        required: bool,
        degraded_samples: u32,
        critical_samples: u32,
        recovery_samples: u32,
    ) -> MetricSeverity {
        if !required {
            self.severity = MetricSeverity::Ok;
            if available {
                self.fail_streak = 0;
                self.ok_streak = self.ok_streak.saturating_add(1);
            } else {
                self.ok_streak = 0;
                self.fail_streak = self.fail_streak.saturating_add(1);
                self.total_failures = self.total_failures.saturating_add(1);
            }
            return MetricSeverity::Ok;
        }

        if available {
            self.fail_streak = 0;
            self.ok_streak = self.ok_streak.saturating_add(1);
            if self.severity != MetricSeverity::Ok && self.ok_streak >= recovery_samples {
                self.severity = MetricSeverity::Ok;
                self.ok_streak = 0;
            }
        } else {
            self.ok_streak = 0;
            self.fail_streak = self.fail_streak.saturating_add(1);
            self.total_failures = self.total_failures.saturating_add(1);
            if self.fail_streak >= critical_samples {
                self.severity = MetricSeverity::Critical;
            } else if self.fail_streak >= degraded_samples && self.severity == MetricSeverity::Ok {
                self.severity = MetricSeverity::Degraded;
            }
        }
        self.severity
    }
}

pub const COND_CPU_WARN: usize = 0;
pub const COND_CPU_CRIT: usize = 1;
pub const COND_MEM_WARN: usize = 2;
pub const COND_MEM_CRIT: usize = 3;
pub const COND_SWAP_WARN: usize = 4;
pub const COND_SWAP_CRIT: usize = 5;
pub const COND_LOGD_UNAVAIL: usize = 6;
pub const COND_SVCMGR_UNAVAIL: usize = 7;
pub const COND_TELEMETRY_INVALID: usize = 8;
pub const COND_SERVICE_UNHEALTHY: usize = 9;
pub const CONDITION_COUNT: usize = 10;

pub const CONDITION_NAMES: [&str; CONDITION_COUNT] = [
    "cpu_high",
    "cpu_critical",
    "mem_high",
    "mem_critical",
    "swap_high",
    "swap_critical",
    "logd_unavailable",
    "svcmgr_unavailable",
    "telemetry_invalid",
    "service_unhealthy",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceEvalInput<'a> {
    pub service_id: &'a str,
    pub state: &'a str,
    pub required: bool,
    pub process_exists: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvaluationOutcome {
    pub state: HealthState,
    pub condition_mask: u32,
}

impl Default for HealthState {
    fn default() -> Self {
        Self::Unknown
    }
}

impl EvaluationOutcome {
    pub fn has_condition(&self, cond_idx: usize) -> bool {
        cond_idx < CONDITION_COUNT && (self.condition_mask & (1u32 << cond_idx)) != 0
    }

    pub fn format_reasons_into(&self, out: &mut String) {
        out.clear();
        if self.condition_mask == 0 {
            out.push_str(match self.state {
                HealthState::Healthy => "none",
                HealthState::Unknown => "uninitialized",
                HealthState::Degraded | HealthState::Critical => "unspecified",
            });
            return;
        }
        let mut first = true;
        for (idx, name) in CONDITION_NAMES.iter().enumerate() {
            if self.has_condition(idx) {
                if !first {
                    let _ = out.push(',');
                }
                let _ = write!(out, "{name}");
                first = false;
            }
        }
    }
}

pub struct HealthEvaluator {
    cpu: ThresholdTracker,
    mem: ThresholdTracker,
    swap: ThresholdTracker,
    logd: AvailabilityTracker,
    svcmgr: AvailabilityTracker,
    telemetry_fault_streak: u32,
    telemetry_recover_streak: u32,
    telemetry_unknown: bool,
    last_state: HealthState,
    last_mask: u32,
}

impl HealthEvaluator {
    pub fn new() -> Self {
        Self {
            cpu: ThresholdTracker::default(),
            mem: ThresholdTracker::default(),
            swap: ThresholdTracker::default(),
            logd: AvailabilityTracker::default(),
            svcmgr: AvailabilityTracker::default(),
            telemetry_fault_streak: 0,
            telemetry_recover_streak: 0,
            telemetry_unknown: false,
            last_state: HealthState::Unknown,
            last_mask: 0,
        }
    }

    pub fn evaluate(
        &mut self,
        cfg: &HealthdConfig,
        cpu: &CpuMetrics,
        mem: &MemoryMetrics,
        uptime: &UptimeMetrics,
        logd_available: bool,
        svcmgr_available: bool,
        monitored: &[ServiceEvalInput<'_>],
    ) -> EvaluationOutcome {
        let cpu_sev = self.cpu.update(
            cpu.total_pct_x10,
            cfg.cpu_warn_percent,
            cfg.cpu_crit_percent,
            cfg.hysteresis_percent,
            cfg.degraded_samples,
            cfg.critical_samples,
            cfg.recovery_samples,
        );
        let mem_sev = self.mem.update(
            mem.used_pct_x10,
            cfg.mem_warn_percent,
            cfg.mem_crit_percent,
            cfg.hysteresis_percent,
            cfg.degraded_samples,
            cfg.critical_samples,
            cfg.recovery_samples,
        );
        let swap_sample = if mem.swap_present {
            mem.swap_used_pct_x10
        } else {
            None
        };
        let swap_sev = if mem.swap_present {
            self.swap.update(
                swap_sample,
                cfg.swap_warn_percent,
                cfg.swap_crit_percent,
                cfg.hysteresis_percent,
                cfg.degraded_samples,
                cfg.critical_samples,
                cfg.recovery_samples,
            )
        } else {
            self.swap = ThresholdTracker::default();
            MetricSeverity::Ok
        };

        let logd_sev = self.logd.update(
            logd_available,
            cfg.logd_required,
            cfg.ipc_failure_degraded_samples,
            cfg.ipc_failure_critical_samples,
            cfg.recovery_samples,
        );
        let svcmgr_sev = self.svcmgr.update(
            svcmgr_available,
            cfg.svcmgr_required,
            cfg.ipc_failure_degraded_samples,
            cfg.ipc_failure_critical_samples,
            cfg.recovery_samples,
        );

        let proc_bad =
            matches!(cpu.status, CpuSampleStatus::ReadError) || !mem.valid || !uptime.valid;
        if proc_bad {
            self.telemetry_recover_streak = 0;
            self.telemetry_fault_streak = self.telemetry_fault_streak.saturating_add(1);
            // First sample with invalid telemetry starts directly UNKNOWN; after startup,
            // consecutive fault count guards transient single-tick glitches if configured.
            if self.last_state == HealthState::Unknown
                || self.telemetry_fault_streak >= cfg.degraded_samples
            {
                self.telemetry_unknown = true;
            }
        } else {
            self.telemetry_fault_streak = 0;
            if self.telemetry_unknown {
                self.telemetry_recover_streak = self.telemetry_recover_streak.saturating_add(1);
                if self.telemetry_recover_streak >= cfg.recovery_samples {
                    self.telemetry_unknown = false;
                    self.telemetry_recover_streak = 0;
                }
            }
        }

        let mut svc_degraded = false;
        let mut svc_critical = false;
        for svc in monitored {
            if matches!(svc.state, "Quarantined" | "Failed") || svc.process_exists == Some(false) {
                if svc.required {
                    svc_critical = true;
                } else {
                    svc_degraded = true;
                }
            } else if matches!(svc.state, "Stopped" | "Stopping") && svc.required {
                svc_degraded = true;
            }
        }

        let mut mask = 0u32;
        if cpu_sev == MetricSeverity::Critical {
            mask |= 1 << COND_CPU_CRIT;
        } else if cpu_sev == MetricSeverity::Degraded {
            mask |= 1 << COND_CPU_WARN;
        }
        if mem_sev == MetricSeverity::Critical {
            mask |= 1 << COND_MEM_CRIT;
        } else if mem_sev == MetricSeverity::Degraded {
            mask |= 1 << COND_MEM_WARN;
        }
        if swap_sev == MetricSeverity::Critical {
            mask |= 1 << COND_SWAP_CRIT;
        } else if swap_sev == MetricSeverity::Degraded {
            mask |= 1 << COND_SWAP_WARN;
        }
        if logd_sev != MetricSeverity::Ok {
            mask |= 1 << COND_LOGD_UNAVAIL;
        }
        if svcmgr_sev != MetricSeverity::Ok {
            mask |= 1 << COND_SVCMGR_UNAVAIL;
        }
        if self.telemetry_unknown {
            mask |= 1 << COND_TELEMETRY_INVALID;
        }
        if svc_critical || svc_degraded {
            mask |= 1 << COND_SERVICE_UNHEALTHY;
        }

        let any_critical = cpu_sev == MetricSeverity::Critical
            || mem_sev == MetricSeverity::Critical
            || swap_sev == MetricSeverity::Critical
            || logd_sev == MetricSeverity::Critical
            || svcmgr_sev == MetricSeverity::Critical
            || svc_critical;

        let any_degraded = cpu_sev == MetricSeverity::Degraded
            || mem_sev == MetricSeverity::Degraded
            || swap_sev == MetricSeverity::Degraded
            || logd_sev == MetricSeverity::Degraded
            || svcmgr_sev == MetricSeverity::Degraded
            || svc_degraded;

        let state = if any_critical {
            HealthState::Critical
        } else if self.telemetry_unknown {
            HealthState::Unknown
        } else if any_degraded {
            HealthState::Degraded
        } else {
            HealthState::Healthy
        };

        self.last_state = state;
        self.last_mask = mask;
        EvaluationOutcome {
            state,
            condition_mask: mask,
        }
    }

    pub fn last_state(&self) -> HealthState {
        self.last_state
    }

    pub fn last_mask(&self) -> u32 {
        self.last_mask
    }

    pub fn logd_tracker(&self) -> &AvailabilityTracker {
        &self.logd
    }

    pub fn svcmgr_tracker(&self) -> &AvailabilityTracker {
        &self.svcmgr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_mem(pct_x10: u16) -> MemoryMetrics {
        MemoryMetrics {
            valid: true,
            total_kb: Some(100_000),
            available_kb: Some(100_000 - u64::from(pct_x10) * 100),
            used_kb: Some(u64::from(pct_x10) * 100),
            used_pct_x10: Some(pct_x10),
            ..MemoryMetrics::default()
        }
    }

    fn ok_cpu(pct_x10: u16) -> CpuMetrics {
        CpuMetrics {
            status: CpuSampleStatus::Valid,
            interval_ms: Some(1000),
            total_pct_x10: Some(pct_x10),
            ..CpuMetrics::default()
        }
    }

    fn ok_uptime() -> UptimeMetrics {
        UptimeMetrics {
            valid: true,
            system_uptime_ms: Some(10_000),
            monitoring_uptime_ms: 5_000,
            ..UptimeMetrics::default()
        }
    }

    #[test]
    fn enforces_consecutive_samples_and_hysteresis_without_oscillation() {
        let mut cfg = HealthdConfig::default();
        cfg.cpu_warn_percent = 80;
        cfg.cpu_crit_percent = 95;
        cfg.hysteresis_percent = 5; // warn clears < 75.0%; crit clears < 90.0%
        cfg.degraded_samples = 2;
        cfg.critical_samples = 2;
        cfg.recovery_samples = 2;

        let mut ev = HealthEvaluator::new();
        let mem = ok_mem(300);
        let up = ok_uptime();

        // Single spike to 85% does NOT flap to DEGRADED (needs 2)
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(850), &mem, &up, true, true, &[])
                .state,
            HealthState::Healthy
        );
        // Dropping back to 70% resets streak
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(700), &mem, &up, true, true, &[])
                .state,
            HealthState::Healthy
        );
        // Two consecutive >= 80% enter DEGRADED
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(810), &mem, &up, true, true, &[])
                .state,
            HealthState::Healthy
        );
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(810), &mem, &up, true, true, &[])
                .state,
            HealthState::Degraded
        );

        // Hovering in hysteresis deadband (76%..79%) stays DEGRADED
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(780), &mem, &up, true, true, &[])
                .state,
            HealthState::Degraded
        );
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(760), &mem, &up, true, true, &[])
                .state,
            HealthState::Degraded
        );

        // Two consecutive < 75% (warn - hysteresis) step back down to HEALTHY
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(740), &mem, &up, true, true, &[])
                .state,
            HealthState::Degraded
        );
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(740), &mem, &up, true, true, &[])
                .state,
            HealthState::Healthy
        );

        // Jump to CRITICAL (2x >= 95%) then step down CRITICAL -> DEGRADED -> HEALTHY
        ev.evaluate(&cfg, &ok_cpu(960), &mem, &up, true, true, &[]);
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(960), &mem, &up, true, true, &[])
                .state,
            HealthState::Critical
        );
        // 91% is still within crit hysteresis band (95 - 5 = 90)
        ev.evaluate(&cfg, &ok_cpu(910), &mem, &up, true, true, &[]);
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(910), &mem, &up, true, true, &[])
                .state,
            HealthState::Critical
        );
        // Two samples at 85% (< 90% crit clear, >= 75% warn clear) step down cleanly to DEGRADED
        ev.evaluate(&cfg, &ok_cpu(850), &mem, &up, true, true, &[]);
        assert_eq!(
            ev.evaluate(&cfg, &ok_cpu(850), &mem, &up, true, true, &[])
                .state,
            HealthState::Degraded
        );
    }

    #[test]
    fn handles_ipc_failures_quarantined_units_and_invalid_proc_unknown_state() {
        let mut cfg = HealthdConfig::default();
        cfg.ipc_failure_degraded_samples = 2;
        cfg.ipc_failure_critical_samples = 4;
        cfg.degraded_samples = 2;
        cfg.recovery_samples = 2;

        let mut ev = HealthEvaluator::new();
        let cpu = ok_cpu(100);
        let mem = ok_mem(250);
        let up = ok_uptime();

        // Consecutive logd IPC failures escalate cleanly and recover cleanly
        assert_eq!(
            ev.evaluate(&cfg, &cpu, &mem, &up, false, true, &[]).state,
            HealthState::Healthy
        );
        assert_eq!(
            ev.evaluate(&cfg, &cpu, &mem, &up, false, true, &[]).state,
            HealthState::Degraded
        );
        assert_eq!(
            ev.evaluate(&cfg, &cpu, &mem, &up, false, true, &[]).state,
            HealthState::Degraded
        );
        assert_eq!(
            ev.evaluate(&cfg, &cpu, &mem, &up, false, true, &[]).state,
            HealthState::Critical
        );
        ev.evaluate(&cfg, &cpu, &mem, &up, true, true, &[]);
        assert_eq!(
            ev.evaluate(&cfg, &cpu, &mem, &up, true, true, &[]).state,
            HealthState::Healthy
        );

        // Quarantined required unit pushes CRITICAL immediately
        let unit = [ServiceEvalInput {
            service_id: "down-logd",
            state: "Quarantined",
            required: true,
            process_exists: Some(false),
        }];
        let res = ev.evaluate(&cfg, &cpu, &mem, &up, true, true, &unit);
        assert_eq!(res.state, HealthState::Critical);
        assert!(res.has_condition(COND_SERVICE_UNHEALTHY));

        // Corrupt meminfo enters UNKNOWN after degraded_samples without faking HEALTHY
        let bad_mem = MemoryMetrics::default();
        ev.evaluate(&cfg, &cpu, &bad_mem, &up, true, true, &[]);
        let unk = ev.evaluate(&cfg, &cpu, &bad_mem, &up, true, true, &[]);
        assert_eq!(unk.state, HealthState::Unknown);
        assert!(unk.has_condition(COND_TELEMETRY_INVALID));
    }
}
