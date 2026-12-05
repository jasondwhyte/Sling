#![cfg(target_os = "windows")]

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[repr(C)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[repr(C)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options: IpOptionInformation,
}

#[repr(C)]
struct MibIpNetRow {
    dw_index: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_addr: u32,
    dw_type: u32,
}

const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
const IP_SUCCESS: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn IcmpCloseHandle(icmp_handle: *mut c_void) -> i32;
    fn IcmpSendEcho(
        icmp_handle: *mut c_void,
        destination_address: u32,
        request_data: *const c_void,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
    fn GetIpNetTable(p_ip_net_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
}

pub fn icmp_mode_description() -> &'static str {
    "Win32 ICMP (Unprivileged)"
}

pub fn icmp_ping_v4(target: Ipv4Addr, timeout: Duration) -> Option<f32> {
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let payload: [u8; 16] = *b"SLING-ECHO-PULSE";
    let mut reply_buf = [0u64; 24]; // 192 bytes, 8-byte aligned
    let dest_addr = u32::from_ne_bytes(target.octets());
    let timeout_ms = timeout.as_millis().clamp(50, 5000) as u32;

    let start = Instant::now();
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            std::ptr::null(),
            reply_buf.as_mut_ptr() as *mut c_void,
            (reply_buf.len() * std::mem::size_of::<u64>()) as u32,
            timeout_ms,
        )
    };
    let wall_ms = start.elapsed().as_secs_f32() * 1000.0;
    unsafe {
        IcmpCloseHandle(handle);
    }

    if count == 0 {
        return None;
    }

    let reply = unsafe { &*(reply_buf.as_ptr() as *const IcmpEchoReply) };
    if reply.status != IP_SUCCESS {
        return None;
    }

    // Win32 ICMP returns integer milliseconds, so 0ms LAN hosts benefit from Instant sub-ms precision.
    let reported = reply.round_trip_time as f32;
    if reply.round_trip_time == 0 {
        Some(wall_ms.clamp(0.08, 0.99))
    } else if (wall_ms - reported).abs() <= 2.5 {
        Some(wall_ms.max(0.1))
    } else {
        Some(reported)
    }
}

pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    let mut size: u32 = 0;
    let rc = unsafe { GetIpNetTable(std::ptr::null_mut(), &mut size, 0) };
    if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > 4 * 1024 * 1024 {
        return out;
    }
    let mut buf = vec![0u8; size as usize + 64];
    let mut buf_size = buf.len() as u32;
    let rc2 = unsafe { GetIpNetTable(buf.as_mut_ptr(), &mut buf_size, 0) };
    if rc2 != 0 || buf_size < 4 {
        return out;
    }

    let num_entries = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibIpNetRow>();
    let max_rows = (buf_size as usize).saturating_sub(4) / row_size;
    let count = num_entries.min(max_rows);

    for i in 0..count {
        let offset = 4 + i * row_size;
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const MibIpNetRow) };
        // dw_type: 3 = dynamic, 4 = static
        if row.dw_phys_addr_len == 6 && (row.dw_type == 3 || row.dw_type == 4) {
            let m = &row.b_phys_addr[..6];
            if m.iter().all(|&b| b == 0) || m.iter().all(|&b| b == 0xff) {
                continue;
            }
            let ip = Ipv4Addr::from(row.dw_addr.to_ne_bytes());
            let mac = format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            );
            out.insert(ip, mac);
        }
    }
    out
}

/// Initialises Winsock for this process once. `getnameinfo` fails with WSANOTINITIALISED
/// unless something has called `WSAStartup`; std only does so when it opens its first socket,
/// so relying on that would make reverse DNS depend on which code happened to run first.
/// Winsock reference-counts startups, so this never interferes with std's own call.
fn ensure_winsock() -> bool {
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version_requested: u16, wsa_data: *mut c_void) -> i32;
    }
    static STARTED: OnceLock<bool> = OnceLock::new();
    *STARTED.get_or_init(|| {
        // WSADATA is about 400 bytes on 64-bit Windows; hand it a larger, 8-byte aligned buffer.
        let mut wsa_data = [0u64; 128];
        unsafe { WSAStartup(0x0202, wsa_data.as_mut_ptr() as *mut c_void) == 0 }
    })
}

pub fn reverse_dns_win(ip: std::net::IpAddr) -> Option<String> {
    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn getnameinfo(
            sa: *const c_void,
            salen: i32,
            host: *mut u8,
            hostlen: u32,
            serv: *mut u8,
            servlen: u32,
            flags: i32,
        ) -> i32;
    }

    let std::net::IpAddr::V4(v4) = ip else {
        return None;
    };
    if !ensure_winsock() {
        return None;
    }
    let sa = SockAddrIn {
        sin_family: 2, // AF_INET
        sin_port: 0,
        sin_addr: v4.octets(),
        sin_zero: [0; 8],
    };
    let mut host_buf = [0u8; 256];
    // NI_NAMEREQD = 0x04
    let rc = unsafe {
        getnameinfo(
            &sa as *const SockAddrIn as *const c_void,
            std::mem::size_of::<SockAddrIn>() as i32,
            host_buf.as_mut_ptr(),
            host_buf.len() as u32,
            std::ptr::null_mut(),
            0,
            0x04,
        )
    };
    if rc != 0 {
        return None;
    }
    let nul = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
    let name = std::str::from_utf8(&host_buf[..nul]).ok()?.trim().to_string();
    if name.is_empty() || name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}
