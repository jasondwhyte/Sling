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

            let Some(icmp_offset) = icmp_payload_offset(kind, &recv_buf[..n]) else {
                continue;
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

/// Where the ICMP message starts in a received datagram. Raw sockets always deliver the IPv4
/// header first. Datagram ICMP sockets deliver just the ICMP message on Linux but prepend the
/// IPv4 header on macOS and the BSDs; an echo reply starts with type 0, while an IPv4 header
/// starts with version nibble 4, so the two cases cannot be confused.
fn icmp_payload_offset(kind: SocketKind, pkt: &[u8]) -> Option<usize> {
    let first = *pkt.first()?;
    let has_ip_header = kind == SocketKind::Raw || first >> 4 == 4;
    if !has_ip_header {
        return Some(0);
    }
    let ihl = ((first & 0x0F) as usize) * 4;
    (first >> 4 == 4 && ihl >= 20 && pkt.len() >= ihl).then_some(ihl)
}

/// The OS neighbour (ARP) table: IPv4 address -> upper-case `AA:BB:CC:DD:EE:FF` MAC.
#[cfg(target_os = "linux")]
pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    match std::fs::read_to_string("/proc/net/arp") {
        Ok(text) => parse_proc_net_arp(&text),
        Err(_) => HashMap::new(),
    }
}

/// The OS neighbour (ARP) table, from `arp -an` (macOS and the BSDs have no /proc/net/arp).
#[cfg(not(target_os = "linux"))]
pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    match std::process::Command::new("arp").arg("-an").output() {
        Ok(out) if out.status.success() => parse_arp_an(&String::from_utf8_lossy(&out.stdout)),
        _ => HashMap::new(),
    }
}

/// Normalises a MAC written with `:` or `-` separators and 1- or 2-digit groups (macOS prints
/// `0:1b:63:a:b:c`) to `AA:BB:CC:DD:EE:FF`. Rejects all-zero and broadcast addresses.
fn normalize_mac(raw: &str) -> Option<String> {
    let groups: Vec<u8> = raw
        .split([':', '-'])
        .map(|g| if g.is_empty() || g.len() > 2 { None } else { u8::from_str_radix(g, 16).ok() })
        .collect::<Option<_>>()?;
    if groups.len() != 6 || groups.iter().all(|&b| b == 0) || groups.iter().all(|&b| b == 0xFF) {
        return None;
    }
    Some(
        groups
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Parses BSD/macOS `arp -an` lines: `? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]`.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn parse_arp_an(text: &str) -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let Some(ip) = line
            .split_once('(')
            .and_then(|(_, rest)| rest.split_once(')'))
            .and_then(|(ip, _)| ip.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let Some(mac) = line
            .split_once(" at ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .and_then(normalize_mac)
        else {
            continue;
        };
        out.insert(ip, mac);
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_arp(text: &str) -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            if let (Ok(ip), Some(mac)) = (cols[0].parse::<Ipv4Addr>(), normalize_mac(cols[3])) {
                out.insert(ip, mac);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_icmp_after_optional_ip_header() {
        let echo_reply = [0u8, 0, 0x12, 0x34, 0, 1, 0, 1];
        assert_eq!(icmp_payload_offset(SocketKind::Dgram, &echo_reply), Some(0));

        let mut with_header = vec![0x45u8];
        with_header.extend_from_slice(&[0; 19]);
        with_header.extend_from_slice(&echo_reply);
        assert_eq!(icmp_payload_offset(SocketKind::Dgram, &with_header), Some(20));
        assert_eq!(icmp_payload_offset(SocketKind::Raw, &with_header), Some(20));

        // Truncated or nonsense headers are skipped rather than misread.
        assert_eq!(icmp_payload_offset(SocketKind::Raw, &with_header[..10]), None);
        assert_eq!(icmp_payload_offset(SocketKind::Raw, &echo_reply), None);
        assert_eq!(icmp_payload_offset(SocketKind::Dgram, &[]), None);
    }

    #[test]
    fn parses_proc_net_arp() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.1.1      0x1         0x2         a4:2b:b0:11:22:33     *        eth0\n\
                    192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        let t = parse_proc_net_arp(text);
        assert_eq!(t.len(), 1);
        assert_eq!(t[&Ipv4Addr::new(192, 168, 1, 1)], "A4:2B:B0:11:22:33");
    }

    #[test]
    fn parses_bsd_arp_an() {
        let text = "? (192.168.1.1) at 0:1b:63:a:b:c on en0 ifscope [ethernet]\n\
                    ? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]\n\
                    ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n\
                    router.lan (192.168.1.254) at a4:2b:b0:11:22:33 on en0 ifscope permanent [ethernet]\n";
        let t = parse_arp_an(text);
        assert_eq!(t.len(), 2);
        assert_eq!(t[&Ipv4Addr::new(192, 168, 1, 1)], "00:1B:63:0A:0B:0C");
        assert_eq!(t[&Ipv4Addr::new(192, 168, 1, 254)], "A4:2B:B0:11:22:33");
    }
}
