use crate::engine::probe::system_reverse_dns;
use crate::model::{classify_device, is_private_ip, DeviceKind};
use crate::oui::lookup_vendor;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// Transaction id sent in mDNS and NetBIOS queries; replies must echo it.
const QUERY_TXID: [u8; 2] = [0x53, 0x4C];

/// How long to wait for a matching mDNS / NetBIOS reply.
const UDP_REPLY_TIMEOUT: Duration = Duration::from_millis(220);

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

/// Discover hostname, MAC/vendor and (when `service_scan` is true) open signature ports for
/// `ip`. `hostname` in the result only ever holds a discovered name; `existing_label` (the
/// user's label from the target spec) is used solely as a keyword hint for device
/// classification when nothing was discovered.
pub fn enrich_host(
    ip: IpAddr,
    is_explicit_endpoint: bool,
    existing_label: Option<&str>,
    arp_cache: &HashMap<Ipv4Addr, String>,
    service_scan: bool,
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

    // 3. Lightweight signature port probe (opt-out via `service_scan: false` in the config)
    let mut open_ports = Vec::new();
    if service_scan {
        let (ports, timeout) = if private {
            (SIGNATURE_PORTS_LAN, Duration::from_millis(130))
        } else {
            (SIGNATURE_PORTS_WAN, Duration::from_millis(280))
        };
        for &port in ports {
            let addr = SocketAddr::new(ip, port);
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                open_ports.push(port);
            }
        }
    }

    let device_kind = classify_device(
        ip,
        is_explicit_endpoint,
        &open_ports,
        vendor.as_deref(),
        hostname.as_deref().or(existing_label),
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
    let _ = sock.set_write_timeout(Some(Duration::from_millis(150)));

    let o = ip.octets();
    let qname = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);

    let mut pkt = Vec::with_capacity(64);
    // Transaction ID, Flags (standard query), QDCOUNT=1, AN/NS/AR=0
    pkt.extend_from_slice(&QUERY_TXID);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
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
    let n = recv_matching_reply(&sock, ip, &mut resp, UDP_REPLY_TIMEOUT)?;
    parse_dns_ptr_answer(&resp[..n])
}

/// True when a datagram from `src` is a reply to our query sent to `expected`: it must come
/// from the queried address and echo our transaction id.
fn is_matching_reply(src: SocketAddr, expected: Ipv4Addr, pkt: &[u8]) -> bool {
    src.ip() == IpAddr::V4(expected) && pkt.len() >= 2 && pkt[..2] == QUERY_TXID
}

/// Reads datagrams until one matches (see `is_matching_reply`) or `timeout` elapses.
/// Returns the length of the matching reply in `buf`.
fn recv_matching_reply(sock: &UdpSocket, expected: Ipv4Addr, buf: &mut [u8], timeout: Duration) -> Option<usize> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        sock.set_read_timeout(Some(remaining)).ok()?;
        let (n, src) = sock.recv_from(buf).ok()?;
        if is_matching_reply(src, expected, &buf[..n]) {
            return Some(n);
        }
    }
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
            let name = read_dns_name(pkt, idx)?;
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

/// Reads a (possibly compressed) DNS name starting at `idx`.
///
/// Each compression pointer must point strictly before the start of the label run it was found
/// in (as every real encoder emits them), so jump targets strictly decrease and pointer loops
/// are impossible; the total name length is capped at
/// the RFC 1035 limit of 255 bytes. Returns None on malformed or truncated input.
fn read_dns_name(pkt: &[u8], mut idx: usize) -> Option<String> {
    let mut parts = Vec::new();
    let mut total_len = 0usize;
    let mut run_start = idx;
    loop {
        let len = *pkt.get(idx)?;
        match len & 0xC0 {
            0x00 if len == 0 => break,
            0x00 => {
                let start = idx + 1;
                let end = start + len as usize;
                let seg = pkt.get(start..end)?;
                total_len += 1 + len as usize;
                if total_len > 255 {
                    return None;
                }
                if let Ok(seg) = std::str::from_utf8(seg) {
                    parts.push(seg.to_string());
                }
                idx = end;
            }
            0xC0 => {
                let lo = *pkt.get(idx + 1)?;
                let ptr = (((len & 0x3F) as usize) << 8) | lo as usize;
                if ptr >= run_start {
                    return None;
                }
                run_start = ptr;
                idx = ptr;
            }
            _ => return None, // reserved label types
        }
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
    let _ = sock.set_write_timeout(Some(Duration::from_millis(150)));

    // Standard 50-byte NBSTAT wildcard query ("*" encoded as CKAA...AA)
    let mut req = [0u8; 50];
    req[..2].copy_from_slice(&QUERY_TXID);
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
    let n = recv_matching_reply(&sock, ip, &mut resp, UDP_REPLY_TIMEOUT)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a DNS response: question `4.3.2.1.in-addr.arpa PTR`, one PTR answer whose name is a
    /// compression pointer to the question and whose RDATA is `rdata`.
    fn ptr_response(rdata: &[u8]) -> Vec<u8> {
        let mut p = vec![0x53, 0x4C, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        for label in ["4", "3", "2", "1", "in-addr", "arpa"] {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // QTYPE PTR, QCLASS IN
        p.extend_from_slice(&[0xC0, 0x0C]); // answer name -> question name at offset 12
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78]); // PTR, IN, TTL 120
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        p.extend_from_slice(rdata);
        p
    }

    /// Offset of the "arpa" label inside the question built by `ptr_response`.
    const ARPA_LABEL_OFFSET: u8 = 12 + 2 * 4 + 8;

    #[test]
    fn parses_ptr_answer_with_compression_pointer() {
        let mut rdata = vec![6];
        rdata.extend_from_slice(b"myhost");
        rdata.extend_from_slice(&[0xC0, ARPA_LABEL_OFFSET]);
        let pkt = ptr_response(&rdata);
        assert_eq!(parse_dns_ptr_answer(&pkt).as_deref(), Some("myhost.arpa"));
    }

    #[test]
    fn parses_uncompressed_ptr_answer() {
        let mut rdata = vec![6];
        rdata.extend_from_slice(b"nas-01");
        rdata.push(5);
        rdata.extend_from_slice(b"local");
        rdata.push(0);
        let pkt = ptr_response(&rdata);
        assert_eq!(parse_dns_ptr_answer(&pkt).as_deref(), Some("nas-01.local"));
    }

    #[test]
    fn truncated_packet_is_rejected() {
        let mut rdata = vec![6];
        rdata.extend_from_slice(b"myhost");
        rdata.extend_from_slice(&[0xC0, ARPA_LABEL_OFFSET]);
        let pkt = ptr_response(&rdata);
        for cut in [1, 3, 8, pkt.len() - 12, pkt.len() - 1] {
            assert_eq!(parse_dns_ptr_answer(&pkt[..pkt.len() - cut]), None, "cut {}", cut);
        }
        assert_eq!(parse_dns_ptr_answer(&pkt[..11]), None);
        assert_eq!(parse_dns_ptr_answer(&[]), None);
    }

    #[test]
    fn pointer_loop_is_rejected() {
        let rdata_offset = ptr_response(&[]).len() as u8;
        // RDATA pointing at itself
        let pkt = ptr_response(&[0xC0, rdata_offset]);
        assert_eq!(parse_dns_ptr_answer(&pkt), None);
        // A label followed by a pointer back to that label
        let pkt = ptr_response(&[1, b'a', 0xC0, rdata_offset]);
        assert_eq!(parse_dns_ptr_answer(&pkt), None);
        // A forward pointer
        let pkt = ptr_response(&[0xC0, rdata_offset + 2, 1, b'a', 0]);
        assert_eq!(parse_dns_ptr_answer(&pkt), None);
    }

    #[test]
    fn reply_must_come_from_queried_ip_with_our_txid() {
        let target = Ipv4Addr::new(192, 168, 1, 20);
        let from_target = SocketAddr::new(IpAddr::V4(target), 5353);
        let from_other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21)), 5353);
        assert!(is_matching_reply(from_target, target, &[0x53, 0x4C, 0x84, 0x00]));
        assert!(!is_matching_reply(from_other, target, &[0x53, 0x4C, 0x84, 0x00]));
        assert!(!is_matching_reply(from_target, target, &[0x00, 0x00, 0x84, 0x00]));
        assert!(!is_matching_reply(from_target, target, &[0x53]));
    }

    #[test]
    fn recv_skips_foreign_datagrams_until_match() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dest = sock.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(&[0x00, 0x01, 0xAA], dest).unwrap(); // wrong txid
        sender.send_to(&[0x53, 0x4C, 0xBB], dest).unwrap(); // match
        let mut buf = [0u8; 64];
        let n = recv_matching_reply(&sock, Ipv4Addr::LOCALHOST, &mut buf, Duration::from_millis(500));
        assert_eq!(n, Some(3));
        assert_eq!(buf[2], 0xBB);

        // Only foreign traffic: times out
        sender.send_to(&[0x00, 0x01], dest).unwrap();
        let start = Instant::now();
        assert_eq!(recv_matching_reply(&sock, Ipv4Addr::LOCALHOST, &mut buf, Duration::from_millis(100)), None);
        assert!(start.elapsed() >= Duration::from_millis(90));
    }

    #[test]
    fn enrich_skips_port_probe_when_service_scan_disabled() {
        // Positive control: listen on an unprivileged signature port on loopback if one is free.
        let listener = [8080u16, 8443, 5000, 3389]
            .iter()
            .find_map(|&port| std::net::TcpListener::bind(("127.0.0.1", port)).ok().map(|l| (port, l)));
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let arp = HashMap::new();

        let res = enrich_host(ip, false, Some("printer"), &arp, false);
        assert!(res.open_ports.is_empty(), "{:?}", res.open_ports);
        // The label is never reported as a discovered hostname.
        assert_ne!(res.hostname.as_deref(), Some("printer"));

        if let Some((port, _l)) = &listener {
            let scanned = enrich_host(ip, false, None, &arp, true);
            assert!(scanned.open_ports.contains(port), "{:?}", scanned.open_ports);
        }
    }
}
