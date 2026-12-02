#![cfg(unix)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MAGIC: u32 = 0x534C_4E47; // "SLNG"
static SEQ_COUNTER: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketKind {
    Dgram,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcmpSupport {
    Dgram,
    Raw,
    Unavailable,
}

static ICMP_SUPPORT: OnceLock<IcmpSupport> = OnceLock::new();

fn detect_icmp_support() -> IcmpSupport {
    *ICMP_SUPPORT.get_or_init(|| {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return IcmpSupport::Dgram;
        }
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return IcmpSupport::Raw;
        }
        IcmpSupport::Unavailable
    })
}

pub fn icmp_mode_description() -> &'static str {
    match detect_icmp_support() {
        IcmpSupport::Dgram => "Linux ICMP (Unprivileged DGRAM)",
        IcmpSupport::Raw => "Linux ICMP (RAW Socket)",
        IcmpSupport::Unavailable => "TCP Fallback (ICMP Restricted)",
    }
}

struct ThreadSocket {
    fd: RawFd,
    kind: SocketKind,
}

impl Drop for ThreadSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}

thread_local! {
    static LOCAL_ICMP_SOCK: RefCell<Option<ThreadSocket>> = const { RefCell::new(None) };
}

fn open_icmp_socket() -> Option<ThreadSocket> {
    match detect_icmp_support() {
        IcmpSupport::Dgram => {
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
            if fd >= 0 {
                return Some(ThreadSocket {
                    fd,
                    kind: SocketKind::Dgram,
                });
            }
            None
        }
        IcmpSupport::Raw => {
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
            if fd >= 0 {
                return Some(ThreadSocket {
                    fd,
                    kind: SocketKind::Raw,
                });
            }
            None
        }
        IcmpSupport::Unavailable => None,
    }
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in chunks.by_ref() {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn icmp_ping_v4(target: Ipv4Addr, timeout: Duration) -> Option<f32> {
    if detect_icmp_support() == IcmpSupport::Unavailable {
        return None;
    }

    LOCAL_ICMP_SOCK.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.is_none() {
            *guard = open_icmp_socket();
        }
        let sock = guard.as_ref()?;
        let fd = sock.fd;
        let kind = sock.kind;

        // Drain any stale queued responses before sending.
        let mut drain_buf = [0u8; 256];
        loop {
            let n = unsafe {
                libc::recv(
                    fd,
                    drain_buf.as_mut_ptr() as *mut libc::c_void,
                    drain_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }
        }

        let token = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
        let seq = (token & 0xFFFF) as u16;
        let pid_id = (unsafe { libc::getpid() } as u16).wrapping_add((fd as u16).wrapping_mul(31));

        let mut pkt = [0u8; 20];
        pkt[0] = 8; // ICMP Echo Request
        pkt[1] = 0;
        // pkt[2..4] checksum filled below
        pkt[4..6].copy_from_slice(&pid_id.to_be_bytes());
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        pkt[8..12].copy_from_slice(&MAGIC.to_be_bytes());
        pkt[12..16].copy_from_slice(&token.to_be_bytes());
        pkt[16..20].copy_from_slice(&target.octets());
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());

        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 0;
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(target.octets()),
        };

        let start = Instant::now();
        let sent = unsafe {
            libc::sendto(
                fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return None;
        }

        let mut recv_buf = [0u8; 512];
        loop {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return None;
            }
            let remaining_ms = (timeout - elapsed).as_millis().clamp(1, 5000) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if prc <= 0 {
                return None;
            }
            if (pfd.revents & libc::POLLIN) == 0 {
                return None;
            }

            let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    recv_buf.as_mut_ptr() as *mut libc::c_void,
                    recv_buf.len(),
                    0,
                    &mut from as *mut libc::sockaddr_in as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n <= 0 {
                continue;
            }
            let rtt_ms = start.elapsed().as_secs_f32() * 1000.0;
            let n = n as usize;

            let icmp_offset = match kind {
                SocketKind::Dgram => 0usize,
                SocketKind::Raw => {
                    if n < 20 {
                        continue;
                    }
                    ((recv_buf[0] & 0x0F) as usize) * 4
                }
            };
            if n < icmp_offset + 20 {
                continue;
            }
            let icmp = &recv_buf[icmp_offset..n];
            // Type 0 = Echo Reply
            if icmp[0] != 0 || icmp[1] != 0 {
                continue;
            }
            let rx_magic = u32::from_be_bytes([icmp[8], icmp[9], icmp[10], icmp[11]]);
            let rx_token = u32::from_be_bytes([icmp[12], icmp[13], icmp[14], icmp[15]]);
            if rx_magic == MAGIC && rx_token == token {
                // Verify source matches target when raw socket hears other replies
                if kind == SocketKind::Raw {
                    let from_ip = Ipv4Addr::from(from.sin_addr.s_addr.to_ne_bytes());
                    if from_ip != target {
                        continue;
                    }
                }
                return Some(rtt_ms.max(0.05));
            }
        }
    })
}

pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/arp") else {
        return out;
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            if let Ok(ip) = cols[0].parse::<Ipv4Addr>() {
                let mac = cols[3].to_ascii_uppercase();
                if mac.len() == 17 && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF" {
                    out.insert(ip, mac);
                }
            }
        }
    }
    out
}

pub fn reverse_dns_unix(ip: IpAddr) -> Option<String> {
    let mut host_buf = [0 as libc::c_char; 256];
    let rc = match ip {
        IpAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            unsafe {
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            unsafe {
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let bytes: Vec<u8> = host_buf
        .iter()
        .take_while(|&&b| b != 0)
        // `c_char` is i8 on x86_64 but u8 on aarch64; to_ne_bytes works for both.
        .map(|&b| b.to_ne_bytes()[0])
        .collect();
    let name = String::from_utf8(bytes).ok()?.trim().to_string();
    if name.is_empty() || name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}
