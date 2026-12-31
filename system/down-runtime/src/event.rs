//! Safe Linux `epoll`, `timerfd`, and `signalfd` event-loop abstractions.

use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use crate::error::{DownError, Result};
use crate::ffi;

pub mod signals {
    use crate::ffi;
    pub const SIGINT: i32 = ffi::SIGINT;
    pub const SIGTERM: i32 = ffi::SIGTERM;
    pub const SIGCHLD: i32 = ffi::SIGCHLD;
    pub const SIGUSR1: i32 = ffi::SIGUSR1;
    pub const SIGUSR2: i32 = ffi::SIGUSR2;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventMask(u32);

impl EventMask {
    pub const IN: Self = Self(ffi::EPOLLIN);
    pub const PRI: Self = Self(ffi::EPOLLPRI);
    pub const OUT: Self = Self(ffi::EPOLLOUT);
    pub const ERR: Self = Self(ffi::EPOLLERR);
    pub const HUP: Self = Self(ffi::EPOLLHUP);
    pub const RDHUP: Self = Self(ffi::EPOLLRDHUP);
    pub const ET: Self = Self(ffi::EPOLLET);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
}

impl core::ops::BitOr for EventMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEvent {
    pub token: u64,
    pub mask: EventMask,
}

impl Default for EventMask {
    fn default() -> Self {
        Self::empty()
    }
}

pub struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    pub fn new() -> Result<Self> {
        let raw = unsafe { ffi::epoll_create1(ffi::EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    pub fn add(&self, target: BorrowedFd<'_>, token: u64, interests: EventMask) -> Result<()> {
        self.ctl(ffi::EPOLL_CTL_ADD, target.as_raw_fd(), token, interests)
    }

    pub fn modify(&self, target: BorrowedFd<'_>, token: u64, interests: EventMask) -> Result<()> {
        self.ctl(ffi::EPOLL_CTL_MOD, target.as_raw_fd(), token, interests)
    }

    pub fn delete(&self, target: BorrowedFd<'_>) -> Result<()> {
        let rc = unsafe {
            ffi::epoll_ctl(
                self.fd.as_raw_fd(),
                ffi::EPOLL_CTL_DEL,
                target.as_raw_fd(),
                core::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(())
    }

    pub fn wait(&self, out: &mut [EpollEvent], timeout_ms: i32) -> Result<usize> {
        if out.is_empty() {
            return Err(DownError::InvalidInput(
                "epoll event buffer cannot be empty",
            ));
        }

        // Stack scratch buffer for up to 64 events avoids heap allocation on every wait call.
        const STACK_CAP: usize = 64;
        let max_events = out.len().min(STACK_CAP).min(ffi::c_int::MAX as usize);
        let mut raw_buf = [ffi::EpollEvent::default(); STACK_CAP];

        let count = loop {
            let n = unsafe {
                ffi::epoll_wait(
                    self.fd.as_raw_fd(),
                    raw_buf.as_mut_ptr(),
                    max_events as ffi::c_int,
                    timeout_ms,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ffi::EINTR) {
                    continue;
                }
                return Err(DownError::Io(err));
            }
            break n as usize;
        };

        for (dst, src) in out.iter_mut().zip(raw_buf.iter()).take(count) {
            dst.token = src.data;
            dst.mask = EventMask::from_bits(src.events);
        }

        Ok(count)
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    fn ctl(
        &self,
        op: ffi::c_int,
        target_fd: RawFd,
        token: u64,
        interests: EventMask,
    ) -> Result<()> {
        let mut ev = ffi::EpollEvent {
            events: interests.bits(),
            data: token,
        };
        let rc = unsafe { ffi::epoll_ctl(self.fd.as_raw_fd(), op, target_fd, &mut ev) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(())
    }
}

pub struct TimerFd {
    fd: OwnedFd,
}

impl TimerFd {
    pub fn new() -> Result<Self> {
        let raw = unsafe {
            ffi::timerfd_create(ffi::CLOCK_MONOTONIC, ffi::TFD_NONBLOCK | ffi::TFD_CLOEXEC)
        };
        if raw < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    pub fn arm_one_shot(&self, delay: Duration) -> Result<()> {
        if delay.is_zero() {
            return Err(DownError::InvalidInput(
                "one-shot timer delay must be non-zero",
            ));
        }
        self.settime(delay, Duration::ZERO)
    }

    pub fn arm_periodic(&self, initial: Duration, interval: Duration) -> Result<()> {
        if initial.is_zero() || interval.is_zero() {
            return Err(DownError::InvalidInput(
                "periodic timer initial and interval durations must be non-zero",
            ));
        }
        self.settime(initial, interval)
    }

    pub fn disarm(&self) -> Result<()> {
        self.settime(Duration::ZERO, Duration::ZERO)
    }

    pub fn read_expirations(&self) -> Result<u64> {
        let mut expirations: u64 = 0;
        let rc = unsafe {
            ffi::read(
                self.fd.as_raw_fd(),
                (&mut expirations as *mut u64).cast::<ffi::c_void>(),
                size_of::<u64>(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ffi::EAGAIN) {
                return Ok(0);
            }
            return Err(DownError::Io(err));
        }
        if rc as usize != size_of::<u64>() {
            return Err(DownError::InvalidInput("short read from timerfd"));
        }
        Ok(expirations)
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    fn settime(&self, initial: Duration, interval: Duration) -> Result<()> {
        let spec = ffi::ITimerSpec {
            it_interval: duration_to_timespec(interval)?,
            it_value: duration_to_timespec(initial)?,
        };
        let rc =
            unsafe { ffi::timerfd_settime(self.fd.as_raw_fd(), 0, &spec, core::ptr::null_mut()) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(())
    }
}

fn duration_to_timespec(d: Duration) -> Result<ffi::TimeSpec> {
    let sec = i64::try_from(d.as_secs())
        .map_err(|_| DownError::InvalidInput("duration seconds overflow i64"))?;
    Ok(ffi::TimeSpec {
        tv_sec: sec,
        tv_nsec: d.subsec_nanos() as i64,
    })
}

#[derive(Clone, Copy)]
pub struct SignalSet {
    raw: ffi::SigSet,
}

impl SignalSet {
    pub fn empty() -> Result<Self> {
        let mut raw = ffi::SigSet::default();
        let rc = unsafe { ffi::sigemptyset(&mut raw) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(Self { raw })
    }

    pub fn add(&mut self, signo: i32) -> Result<()> {
        let rc = unsafe { ffi::sigaddset(&mut self.raw, signo) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(())
    }

    pub fn block(&self) -> Result<SignalMaskGuard> {
        let mut prev = ffi::SigSet::default();
        let rc = unsafe { ffi::pthread_sigmask(ffi::SIG_BLOCK, &self.raw, &mut prev) };
        if rc != 0 {
            return Err(DownError::Io(std::io::Error::from_raw_os_error(rc)));
        }
        Ok(SignalMaskGuard { prev })
    }
}

/// Restores the calling thread's previous signal mask when dropped.
pub struct SignalMaskGuard {
    prev: ffi::SigSet,
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        let _ =
            unsafe { ffi::pthread_sigmask(ffi::SIG_SETMASK, &self.prev, core::ptr::null_mut()) };
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalInfo {
    pub signo: u32,
    pub pid: u32,
    pub uid: u32,
}

pub struct SignalFd {
    fd: OwnedFd,
}

impl SignalFd {
    pub fn new(mask: &SignalSet) -> Result<Self> {
        let raw = unsafe { ffi::signalfd(-1, &mask.raw, ffi::SFD_NONBLOCK | ffi::SFD_CLOEXEC) };
        if raw < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    pub fn read_signal(&self) -> Result<Option<SignalInfo>> {
        let mut info = core::mem::MaybeUninit::<ffi::SignalfdSiginfo>::zeroed();
        let rc = unsafe {
            ffi::read(
                self.fd.as_raw_fd(),
                info.as_mut_ptr().cast::<ffi::c_void>(),
                size_of::<ffi::SignalfdSiginfo>(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ffi::EAGAIN) {
                return Ok(None);
            }
            return Err(DownError::Io(err));
        }
        if rc as usize != size_of::<ffi::SignalfdSiginfo>() {
            return Err(DownError::InvalidInput("short read from signalfd"));
        }
        let info = unsafe { info.assume_init() };
        Ok(Some(SignalInfo {
            signo: info.ssi_signo,
            pid: info.ssi_pid,
            uid: info.ssi_uid,
        }))
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn epoll_registers_dispatches_modifies_and_deletes() {
        let epoll = Epoll::new().unwrap();
        let (mut writer, reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();

        const TOKEN: u64 = 0xDEAD_BEEF;
        epoll
            .add(reader.as_fd(), TOKEN, EventMask::IN)
            .expect("epoll add");

        let mut events = [EpollEvent::default(); 4];
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);

        writer.write_all(b"ping").unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token, TOKEN);
        assert!(events[0].mask.contains(EventMask::IN));

        epoll
            .modify(reader.as_fd(), TOKEN + 1, EventMask::IN | EventMask::RDHUP)
            .expect("epoll modify");
        drop(writer);

        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token, TOKEN + 1);
        assert!(
            events[0]
                .mask
                .intersects(EventMask::IN | EventMask::HUP | EventMask::RDHUP)
        );

        epoll.delete(reader.as_fd()).expect("epoll delete");
    }

    #[test]
    fn timerfd_fires_in_epoll_and_resets_cleanly() {
        let epoll = Epoll::new().unwrap();
        let timer = TimerFd::new().unwrap();
        const TIMER_TOKEN: u64 = 42;

        epoll
            .add(timer.as_fd(), TIMER_TOKEN, EventMask::IN)
            .unwrap();
        timer.arm_one_shot(Duration::from_millis(15)).unwrap();

        let mut events = [EpollEvent::default(); 4];
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token, TIMER_TOKEN);
        assert!(events[0].mask.contains(EventMask::IN));

        let exp = timer.read_expirations().unwrap();
        assert!(exp >= 1);
        assert_eq!(timer.read_expirations().unwrap(), 0);

        assert!(matches!(
            timer.arm_one_shot(Duration::ZERO),
            Err(DownError::InvalidInput(_))
        ));

        timer
            .arm_periodic(Duration::from_millis(10), Duration::from_millis(10))
            .unwrap();
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert!(timer.read_expirations().unwrap() >= 1);

        timer.disarm().unwrap();
    }

    #[test]
    fn signalfd_captures_blocked_signal_and_guard_restores_mask() {
        let epoll = Epoll::new().unwrap();
        let mut mask = SignalSet::empty().unwrap();
        mask.add(ffi::SIGUSR1).unwrap();
        let guard = mask.block().unwrap();
        let sfd = SignalFd::new(&mask).unwrap();

        const SIG_TOKEN: u64 = 99;
        epoll.add(sfd.as_fd(), SIG_TOKEN, EventMask::IN).unwrap();

        // Send SIGUSR1 to the current thread so cargo test parallel threads do not intercept it.
        let rc = unsafe { ffi::raise(ffi::SIGUSR1) };
        assert_eq!(rc, 0);

        let mut events = [EpollEvent::default(); 4];
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].token, SIG_TOKEN);

        let sig = sfd.read_signal().unwrap().expect("signal must be readable");
        assert_eq!(sig.signo, ffi::SIGUSR1 as u32);
        assert_eq!(sfd.read_signal().unwrap(), None);

        drop(sfd);
        drop(guard);
    }

    #[test]
    fn owned_fds_do_not_leak_across_create_and_drop_cycles() {
        const CYCLES: usize = 512;
        let baseline = fs::read_dir("/proc/self/fd").unwrap().count();
        let mut first_epoll_fd = None;
        let mut last_epoll_fd = 0;
        for _ in 0..CYCLES {
            let epoll = Epoll::new().unwrap();
            let raw = epoll.as_fd().as_raw_fd();
            if first_epoll_fd.is_none() {
                first_epoll_fd = Some(raw);
            }
            last_epoll_fd = raw;
            let timer = TimerFd::new().unwrap();
            epoll.add(timer.as_fd(), 1, EventMask::IN).unwrap();
        }
        let after = fs::read_dir("/proc/self/fd").unwrap().count();
        // Allow slack for concurrent unit-test threads holding transient descriptors, while still
        // catching any leak across CYCLES*2 = 1024 descriptor create/drop operations.
        assert!(
            after < baseline + 256,
            "FD count grew unexpectedly: baseline={baseline}, after={after}"
        );
        let first_fd = first_epoll_fd.unwrap();
        assert!(
            last_epoll_fd < first_fd + 256,
            "FD numbers drifted without reuse: first={first_fd}, last={last_epoll_fd}"
        );
    }

    #[test]
    fn event_mask_pri_matches_linux_epollpri() {
        assert_eq!(EventMask::PRI.bits(), ffi::EPOLLPRI);
        assert_eq!(EventMask::PRI.bits(), 0x002);
        let combined = EventMask::PRI | EventMask::ERR;
        assert!(combined.contains(EventMask::PRI));
        assert!(combined.contains(EventMask::ERR));
        assert!(!combined.contains(EventMask::IN));
    }
}
