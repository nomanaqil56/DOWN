//! Direct glibc FFI bindings verified against Linux 6.18.7 / glibc 2.44 on x86_64 and aarch64.

#![allow(non_camel_case_types)]

use std::mem::{align_of, offset_of, size_of};
use std::os::fd::RawFd;

pub type c_int = i32;
pub type c_long = isize;
pub type c_void = core::ffi::c_void;
pub type size_t = usize;
pub type ssize_t = isize;
pub type socklen_t = u32;
pub type sa_family_t = u16;
pub type pid_t = i32;
pub type uid_t = u32;
pub type gid_t = u32;
pub type mode_t = u32;

pub const AF_UNIX: c_int = 1;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_SEQPACKET: c_int = 5;
pub const SOCK_NONBLOCK: c_int = 2048;
pub const SOCK_CLOEXEC: c_int = 524_288;

pub const SOL_SOCKET: c_int = 1;
pub const SO_TYPE: c_int = 3;
pub const SO_ERROR: c_int = 4;
pub const SO_PASSCRED: c_int = 16;
pub const SO_PEERCRED: c_int = 17;
pub const SO_ACCEPTCONN: c_int = 30;
pub const SO_DOMAIN: c_int = 39;
pub const SCM_CREDENTIALS: c_int = 2;

pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;

pub const MSG_CTRUNC: c_int = 8;
pub const MSG_TRUNC: c_int = 32;
pub const MSG_DONTWAIT: c_int = 64;
pub const MSG_NOSIGNAL: c_int = 16_384;

pub const EPOLL_CLOEXEC: c_int = 524_288;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLPRI: u32 = 0x002;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLET: u32 = 0x8000_0000;

pub const CLOCK_MONOTONIC: c_int = 1;
pub const _SC_CLK_TCK: c_int = 2;
pub const TFD_NONBLOCK: c_int = 2048;
pub const TFD_CLOEXEC: c_int = 524_288;

pub const SFD_NONBLOCK: c_int = 2048;
pub const SFD_CLOEXEC: c_int = 524_288;

pub const SIG_BLOCK: c_int = 0;
pub const SIG_SETMASK: c_int = 2;

pub const F_GETFD: c_int = 1;
pub const F_SETFD: c_int = 2;
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const FD_CLOEXEC: c_int = 1;
pub const AT_FDCWD: c_int = -100;
pub const O_RDONLY: c_int = 0;
pub const O_NONBLOCK: c_int = 2048;
pub const O_CLOEXEC: c_int = 524_288;
#[cfg(target_arch = "x86_64")]
pub const O_DIRECTORY: c_int = 0o200_000;
#[cfg(target_arch = "aarch64")]
pub const O_DIRECTORY: c_int = 0o040_000;
#[cfg(target_arch = "x86_64")]
pub const O_NOFOLLOW: c_int = 0o400_000;
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: c_int = 0o100_000;

#[cfg(target_arch = "x86_64")]
pub const SYS_GETDENTS64: c_long = 217;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETDENTS64: c_long = 61;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EISCONN: i32 = 106;
pub const ENOTCONN: i32 = 107;
pub const EALREADY: i32 = 114;
pub const EINPROGRESS: i32 = 115;
#[cfg(test)]
pub const ECONNREFUSED: i32 = 111;

pub type nfds_t = usize;

pub const SIGINT: c_int = 2;
pub const SIGTERM: c_int = 15;
pub const SIGCHLD: c_int = 17;
pub const SIGUSR1: c_int = 10;
pub const SIGUSR2: c_int = 12;

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ITimerSpec {
    pub it_interval: TimeSpec,
    pub it_value: TimeSpec,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
pub struct SigSet {
    pub val: [u64; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub ssi_addr_lsb: u16,
    pub _pad2: u16,
    pub ssi_syscall: i32,
    pub ssi_call_addr: u64,
    pub ssi_arch: u32,
    pub _pad: [u8; 28],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: RawFd,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: sa_family_t,
    pub sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UCred {
    pub pid: pid_t,
    pub uid: uid_t,
    pub gid: gid_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Iovec {
    pub iov_base: *mut c_void,
    pub iov_len: size_t,
}

#[repr(C)]
pub struct MsgHdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: socklen_t,
    pub msg_iov: *mut Iovec,
    pub msg_iovlen: size_t,
    pub msg_control: *mut c_void,
    pub msg_controllen: size_t,
    pub msg_flags: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CMsgHdr {
    pub cmsg_len: size_t,
    pub cmsg_level: c_int,
    pub cmsg_type: c_int,
}

#[repr(C, align(8))]
#[derive(Default)]
pub struct CmsgUcredSpace {
    pub buf: [u8; 32],
}

pub const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

pub const fn cmsg_len(data_len: usize) -> usize {
    cmsg_align(size_of::<CMsgHdr>()) + data_len
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(size_of::<EpollEvent>() == 12);
    assert!(align_of::<EpollEvent>() == 1);
    assert!(offset_of!(EpollEvent, events) == 0);
    assert!(offset_of!(EpollEvent, data) == 4);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    assert!(size_of::<EpollEvent>() == 16);
    assert!(align_of::<EpollEvent>() == 8);
    assert!(offset_of!(EpollEvent, events) == 0);
    assert!(offset_of!(EpollEvent, data) == 8);
};

const _: () = {
    assert!(size_of::<c_long>() == 8);
    assert!(size_of::<TimeSpec>() == 16);
    assert!(size_of::<ITimerSpec>() == 32);
    assert!(size_of::<SigSet>() == 128);
    assert!(align_of::<SigSet>() == 8);
    assert!(size_of::<SignalfdSiginfo>() == 128);
    assert!(offset_of!(SignalfdSiginfo, ssi_signo) == 0);
    assert!(offset_of!(SignalfdSiginfo, ssi_pid) == 12);
    assert!(offset_of!(SignalfdSiginfo, ssi_uid) == 16);
    assert!(size_of::<SockAddrUn>() == 110);
    assert!(offset_of!(SockAddrUn, sun_family) == 0);
    assert!(offset_of!(SockAddrUn, sun_path) == 2);
    assert!(size_of::<PollFd>() == 8);
    assert!(align_of::<PollFd>() == 4);
    assert!(offset_of!(PollFd, fd) == 0);
    assert!(offset_of!(PollFd, events) == 4);
    assert!(offset_of!(PollFd, revents) == 6);
    assert!(size_of::<UCred>() == 12);
    assert!(size_of::<Iovec>() == 16);
    assert!(size_of::<MsgHdr>() == 56);
    assert!(offset_of!(MsgHdr, msg_name) == 0);
    assert!(offset_of!(MsgHdr, msg_namelen) == 8);
    assert!(offset_of!(MsgHdr, msg_iov) == 16);
    assert!(offset_of!(MsgHdr, msg_iovlen) == 24);
    assert!(offset_of!(MsgHdr, msg_control) == 32);
    assert!(offset_of!(MsgHdr, msg_controllen) == 40);
    assert!(offset_of!(MsgHdr, msg_flags) == 48);
    assert!(size_of::<CMsgHdr>() == 16);
    assert!(offset_of!(CMsgHdr, cmsg_level) == 8);
    assert!(offset_of!(CMsgHdr, cmsg_type) == 12);
    assert!(cmsg_len(size_of::<UCred>()) == 28);
};

unsafe extern "C" {
    pub fn openat(dirfd: c_int, pathname: *const u8, flags: c_int, ...) -> RawFd;
    pub fn close(fd: RawFd) -> c_int;
    pub fn read(fd: RawFd, buf: *mut c_void, count: size_t) -> ssize_t;
    pub fn fcntl(fd: RawFd, cmd: c_int, ...) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: nfds_t, timeout: c_int) -> c_int;
    pub fn syscall(number: c_long, ...) -> c_long;

    pub fn epoll_create1(flags: c_int) -> RawFd;
    pub fn epoll_ctl(epfd: RawFd, op: c_int, fd: RawFd, event: *mut EpollEvent) -> c_int;
    pub fn epoll_wait(
        epfd: RawFd,
        events: *mut EpollEvent,
        maxevents: c_int,
        timeout: c_int,
    ) -> c_int;

    pub fn timerfd_create(clockid: c_int, flags: c_int) -> RawFd;
    pub fn timerfd_settime(
        fd: RawFd,
        flags: c_int,
        new_value: *const ITimerSpec,
        old_value: *mut ITimerSpec,
    ) -> c_int;

    pub fn sigemptyset(set: *mut SigSet) -> c_int;
    pub fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
    pub fn pthread_sigmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    pub fn signalfd(fd: RawFd, mask: *const SigSet, flags: c_int) -> RawFd;
    #[cfg(test)]
    pub fn raise(sig: c_int) -> c_int;

    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> RawFd;
    pub fn bind(sockfd: RawFd, addr: *const c_void, addrlen: socklen_t) -> c_int;
    pub fn fchmod(fd: RawFd, mode: mode_t) -> c_int;
    pub fn listen(sockfd: RawFd, backlog: c_int) -> c_int;
    pub fn accept4(
        sockfd: RawFd,
        addr: *mut c_void,
        addrlen: *mut socklen_t,
        flags: c_int,
    ) -> RawFd;
    pub fn connect(sockfd: RawFd, addr: *const c_void, addrlen: socklen_t) -> c_int;
    pub fn getpeername(sockfd: RawFd, addr: *mut c_void, addrlen: *mut socklen_t) -> c_int;
    pub fn send(sockfd: RawFd, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn sendto(
        sockfd: RawFd,
        buf: *const c_void,
        len: size_t,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: socklen_t,
    ) -> ssize_t;
    pub fn recvmsg(sockfd: RawFd, msg: *mut MsgHdr, flags: c_int) -> ssize_t;
    pub fn setsockopt(
        sockfd: RawFd,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: socklen_t,
    ) -> c_int;
    pub fn getsockopt(
        sockfd: RawFd,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut socklen_t,
    ) -> c_int;

    pub fn clock_gettime(clk_id: c_int, tp: *mut TimeSpec) -> c_int;
    pub fn sysconf(name: c_int) -> c_long;
}
