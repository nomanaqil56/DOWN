//! Single multiplexed `TimerFd` deadline scheduler (`timer.rs`).

use std::time::Duration;

use down_runtime::error::Result;
use down_runtime::event::TimerFd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerTarget {
    PreGateTimeout(usize),
    ExecConfirm(usize),
    StartTimeout(usize),
    StopTermTimeout(usize),
    StopKillReapTimeout(usize),
    CgroupDrainTimeout(usize),
    RestartBackoff(usize),
    HealthWindowReset(usize),
    RecoveryStopTimeout(usize),
    RecoveryKillTimeout(usize),
    ShutdownWallTimeout,
    IpcIdleCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TimerEntry {
    target: TimerTarget,
    deadline_ms: u64,
}

pub const IPC_IDLE_SWEEP_MS: u64 = 1_000;

/// Tracks all manager timeouts cleanly atop one kernel `TimerFd`.
pub struct TimerScheduler {
    entries: Vec<TimerEntry>,
    armed_deadline_ms: Option<u64>,
}

impl Default for TimerScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerScheduler {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(64),
            armed_deadline_ms: None,
        }
    }

    pub fn schedule(&mut self, target: TimerTarget, deadline_ms: u64) {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.target == target) {
            existing.deadline_ms = deadline_ms;
        } else {
            self.entries.push(TimerEntry {
                target,
                deadline_ms,
            });
        }
    }

    pub fn cancel(&mut self, target: TimerTarget) {
        self.entries.retain(|e| e.target != target);
    }

    pub fn cancel_all_for_unit(&mut self, unit_idx: usize) {
        self.entries.retain(|e| match e.target {
            TimerTarget::PreGateTimeout(u)
            | TimerTarget::ExecConfirm(u)
            | TimerTarget::StartTimeout(u)
            | TimerTarget::StopTermTimeout(u)
            | TimerTarget::StopKillReapTimeout(u)
            | TimerTarget::CgroupDrainTimeout(u)
            | TimerTarget::RestartBackoff(u)
            | TimerTarget::HealthWindowReset(u)
            | TimerTarget::RecoveryStopTimeout(u)
            | TimerTarget::RecoveryKillTimeout(u) => u != unit_idx,
            TimerTarget::ShutdownWallTimeout | TimerTarget::IpcIdleCheck => true,
        });
    }

    /// Recomputes the earliest pending deadline and updates the kernel `TimerFd` only when needed.
    pub fn sync_timerfd(&mut self, timerfd: &TimerFd, now_ms: u64) -> Result<()> {
        let earliest = self.entries.iter().map(|e| e.deadline_ms).min();
        if earliest == self.armed_deadline_ms && earliest.is_some_and(|d| d > now_ms) {
            return Ok(());
        }
        self.armed_deadline_ms = earliest;
        match earliest {
            None => timerfd.disarm(),
            Some(deadline) => {
                let delta_ms = deadline.saturating_sub(now_ms).max(1);
                timerfd.arm_one_shot(Duration::from_millis(delta_ms))
            }
        }
    }

    /// Pops and returns all timers whose deadline `<= now_ms`.
    pub fn take_expired(&mut self, now_ms: u64) -> Vec<TimerTarget> {
        let mut fired = Vec::new();
        let mut i = 0;
        while i < self.entries.len() {
            if self.entries[i].deadline_ms <= now_ms {
                fired.push(self.entries[i].target);
                self.entries.swap_remove(i);
            } else {
                i += 1;
            }
        }
        self.armed_deadline_ms = None;
        fired
    }

    pub fn pending_len(&self) -> usize {
        self.entries.len()
    }

    pub fn deadline_of(&self, target: TimerTarget) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| e.target == target)
            .map(|e| e.deadline_ms)
    }

    pub fn entries_snapshot(&self) -> Vec<(TimerTarget, u64)> {
        self.entries
            .iter()
            .map(|e| (e.target, e.deadline_ms))
            .collect()
    }

    pub fn remap_unit_indices(&mut self, map_idx: &impl Fn(usize) -> Option<usize>) {
        let map_target = |t: TimerTarget| -> Option<TimerTarget> {
            match t {
                TimerTarget::PreGateTimeout(u) => map_idx(u).map(TimerTarget::PreGateTimeout),
                TimerTarget::ExecConfirm(u) => map_idx(u).map(TimerTarget::ExecConfirm),
                TimerTarget::StartTimeout(u) => map_idx(u).map(TimerTarget::StartTimeout),
                TimerTarget::StopTermTimeout(u) => map_idx(u).map(TimerTarget::StopTermTimeout),
                TimerTarget::StopKillReapTimeout(u) => {
                    map_idx(u).map(TimerTarget::StopKillReapTimeout)
                }
                TimerTarget::CgroupDrainTimeout(u) => {
                    map_idx(u).map(TimerTarget::CgroupDrainTimeout)
                }
                TimerTarget::RestartBackoff(u) => map_idx(u).map(TimerTarget::RestartBackoff),
                TimerTarget::HealthWindowReset(u) => map_idx(u).map(TimerTarget::HealthWindowReset),
                TimerTarget::RecoveryStopTimeout(u) => {
                    map_idx(u).map(TimerTarget::RecoveryStopTimeout)
                }
                TimerTarget::RecoveryKillTimeout(u) => {
                    map_idx(u).map(TimerTarget::RecoveryKillTimeout)
                }
                TimerTarget::ShutdownWallTimeout | TimerTarget::IpcIdleCheck => Some(t),
            }
        };
        let mut next = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            if let Some(target) = map_target(entry.target) {
                next.push(TimerEntry {
                    target,
                    deadline_ms: entry.deadline_ms,
                });
            }
        }
        self.entries = next;
        self.armed_deadline_ms = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_cancels_and_multiplexes_on_real_timerfd() {
        let tfd = TimerFd::new().unwrap();
        let mut sched = TimerScheduler::new();

        sched.schedule(TimerTarget::ExecConfirm(0), 200);
        sched.schedule(TimerTarget::StartTimeout(1), 110);
        sched.schedule(TimerTarget::StartTimeout(1), 105);
        sched.schedule(TimerTarget::RestartBackoff(2), 150);
        sched.cancel(TimerTarget::RestartBackoff(2));

        sched.sync_timerfd(&tfd, 100).unwrap();
        assert_eq!(sched.pending_len(), 2);

        let fired_early = sched.take_expired(104);
        assert!(fired_early.is_empty());

        let fired_105 = sched.take_expired(105);
        assert_eq!(fired_105, vec![TimerTarget::StartTimeout(1)]);

        sched.cancel_all_for_unit(0);
        sched.sync_timerfd(&tfd, 105).unwrap();
        assert_eq!(sched.pending_len(), 0);
    }
}
