use crate::engine::probe::system_reverse_dns;
use crate::model::{classify_device, is_private_ip, DeviceKind};
use crate::oui::lookup_vendor;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

/// Signature service ports checked on private/LAN hosts to infer crisp device badges.
pub const SIGNATURE_PORTS_LAN: &[u16] = &[
    21, 22, 23, 53, 80, 139, 443, 445, 548, 554, 631, 3389, 5000, 8080, 8443,
];

/// Polite minimal port list for public WAN endpoints/beacons.
pub const SIGNATURE_PORTS_WAN: &[u16] = &[53, 80, 443];

#[derive(Debug, Clone)]
pub struct EnrichmentResult {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub open_ports: Vec<u16>,
    pub device_kind: DeviceKind,
}

pub fn enrich_host(
    ip: IpAddr,
    is_explicit_endpoint: bool,
    existing_label: Option<&str>,
    arp_cache: &HashMap<Ipv4Addr, String>,
) -> EnrichmentResult {
    let private = is_private_ip(ip);

    // 1. MAC & OUI vendor from local ARP table
    let mac = match ip {
        IpAddr::V4(v4) => arp_cache.get(&v4).cloned(),
        IpAddr::V6(_) => None,
    };
    let vendor = mac.as_deref().and_then(lookup_vendor).map(|s| s.to_string());

    // 2. Hostname discovery: try fast LAN mDNS PTR + NetBIOS Node Status, then system rDNS
    let mut hostname: Option<String> = None;
    if private {
        if let IpAddr::V4(v4) = ip {
            hostname = query_mdns_ptr(v4).or_else(|| query_netbios_name(v4));
        }
    }
    if hostname.is_none() {
        hostname = system_reverse_dns(ip);
    }
    if hostname.is_none() {
        hostname = existing_label.map(|s| s.to_string());
    }

    // 3. Lightweight signature port probe
    let (ports, timeout) = if private {
        (SIGNATURE_PORTS_LAN, Duration::from_millis(130))
    } else {
        (SIGNATURE_PORTS_WAN, Duration::from_millis(280))
    };

    let mut open_ports = Vec::new();
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            open_ports.push(port);
        }
    }

    let device_kind = classify_device(
        ip,
        is_explicit_endpoint,
        &open_ports,
        vendor.as_deref(),
        hostname.as_deref(),
    );

    EnrichmentResult {
        ip,
        hostname,
        mac,
        vendor,
        open_ports,
        device_kind,
    }
}

/// Unicast mDNS reverse PTR query (`d.c.b.a.in-addr.arpa`) directly to `ip:5353`.
fn query_mdns_ptr(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(220)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(150)));

    let o = ip.octets();
    let qname = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);

    let mut pkt = Vec::with_capacity(64);
    // Transaction ID, Flags (standard query), QDCOUNT=1, AN/NS/AR=0
    pkt.extend_from_slice(&[0x53, 0x4C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.split('.') {
        let b = label.as_bytes();
        if b.len() > 63 {
            return None;
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR (12)
    pkt.extend_from_slice(&[0x80, 0x01]); // QCLASS = IN | unicast-response bit (QU)

    sock.send_to(&pkt, SocketAddr::new(IpAddr::V4(ip), 5353)).ok()?;

    let mut resp = [0u8; 512];
    let (n, _) = sock.recv_from(&mut resp).ok()?;
    parse_dns_ptr_answer(&resp[..n])
}

fn parse_dns_ptr_answer(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut idx = 12usize;
    for _ in 0..qdcount {
        idx = skip_dns_name(pkt, idx)?;
        idx = idx.checked_add(4)?;
        if idx > pkt.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        idx = skip_dns_name(pkt, idx)?;
        if idx + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
        let rdlen = u16::from_be_bytes([pkt[idx + 8], pkt[idx + 9]]) as usize;
        idx += 10;
        if idx + rdlen > pkt.len() {
            return None;
        }
        if rtype == 12 {
            // PTR record
            let name = read_dns_name(pkt, idx, 0)?;
            let cleaned = name.trim_end_matches('.').to_string();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
        idx += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut idx: usize) -> Option<usize> {
    let mut steps = 0;
    while idx < pkt.len() && steps < 64 {
        steps += 1;
        let len = pkt[idx];
        if len == 0 {
            return Some(idx + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if idx + 2 <= pkt.len() { Some(idx + 2) } else { None };
        }
        idx = idx.checked_add(1 + len as usize)?;
    }
    None
}

fn read_dns_name(pkt: &[u8], mut idx: usize, depth: u8) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let mut parts = Vec::new();
    let mut steps = 0;
    while idx < pkt.len() && steps < 64 {
        steps += 1;
        let len = pkt[idx];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if idx + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[idx + 1] as usize);
            if let Some(rest) = read_dns_name(pkt, ptr, depth + 1) {
                if !rest.is_empty() {
                    parts.push(rest);
                }
            }
            break;
        }
        let start = idx + 1;
        let end = start + len as usize;
        if end > pkt.len() {
            return None;
        }
        if let Ok(seg) = std::str::from_utf8(&pkt[start..end]) {
            parts.push(seg.to_string());
        }
        idx = end;
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

/// RFC 1002 NetBIOS Node Status (NBSTAT) UDP 137 query to discover Windows / Samba hostnames.
fn query_netbios_name(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(220)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(150)));

    // Standard 50-byte NBSTAT wildcard query ("*" encoded as CKAA...AA)
    let mut req = [0u8; 50];
    req[0] = 0x53;
    req[1] = 0x4C;
    req[5] = 0x01; // QDCOUNT = 1
    req[12] = 0x20; // Label length 32
    req[13] = b'C';
    req[14] = b'K';
    for b in &mut req[15..45] {
        *b = b'A';
    }
    req[45] = 0x00;
    req[46] = 0x00;
    req[47] = 0x21; // QTYPE = NBSTAT (0x0021)
    req[48] = 0x00;
    req[49] = 0x01; // QCLASS = IN

    sock.send_to(&req, SocketAddr::new(IpAddr::V4(ip), 137)).ok()?;

    let mut resp = [0u8; 512];
    let (n, _) = sock.recv_from(&mut resp).ok()?;
    if n < 57 {
        return None;
    }
    let num_names = resp[56] as usize;
    let mut offset = 57usize;
    for _ in 0..num_names {
        if offset + 18 > n {
            break;
        }
        let raw_name = &resp[offset..offset + 15];
        let suffix = resp[offset + 15];
        let flags = u16::from_be_bytes([resp[offset + 16], resp[offset + 17]]);
        let is_group = (flags & 0x8000) != 0;
        // Unique Workstation (0x00) or File Server (0x20) name
        if !is_group && (suffix == 0x00 || suffix == 0x20) {
            if let Ok(s) = std::str::from_utf8(raw_name) {
                let clean = s.trim();
                if !clean.is_empty() && clean.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    return Some(clean.to_string());
                }
            }
        }
        offset += 18;
    }
    None
}
