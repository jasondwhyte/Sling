use crate::model::ProbeMethod;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[cfg(unix)]
use super::icmp_unix as platform;
#[cfg(target_os = "windows")]
use super::icmp_win as platform;

pub fn icmp_mode_label() -> String {
    platform::icmp_mode_description().to_string()
}

pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    platform::read_arp_table()
}

pub fn system_reverse_dns(ip: IpAddr) -> Option<String> {
    #[cfg(unix)]
    {
        platform::reverse_dns_unix(ip)
    }
    #[cfg(target_os = "windows")]
    {
        platform::reverse_dns_win(ip)
    }
}

/// Pure native unprivileged ICMP echo probe (IPv4).
pub fn icmp_only_probe(ip: IpAddr, timeout: Duration) -> Option<f32> {
    match ip {
        IpAddr::V4(v4) => platform::icmp_ping_v4(v4, timeout),
        IpAddr::V6(_) => None,
    }
}

/// Fast TCP handshake probe: both SYN-ACK (open port) and TCP RST (ConnectionRefused)
/// prove the target host is alive and yield an accurate round-trip time!
pub fn tcp_rtt_probe(ip: IpAddr, ports: &[u16], per_port_timeout: Duration) -> Option<(f32, ProbeMethod)> {
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        let start = Instant::now();
        match TcpStream::connect_timeout(&addr, per_port_timeout) {
            Ok(stream) => {
                let rtt = start.elapsed().as_secs_f32() * 1000.0;
                drop(stream);
                return Some((rtt.max(0.08), ProbeMethod::TcpSyn));
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                let rtt = start.elapsed().as_secs_f32() * 1000.0;
                return Some((rtt.max(0.08), ProbeMethod::TcpRst));
            }
            Err(_) => {}
        }
    }
    None
}

/// Hybrid probe: tries native unprivileged ICMP first, then falls back to TCP handshake
/// RTT probing for ICMP-firewalled or IPv6 hosts.
pub fn hybrid_probe(
    ip: IpAddr,
    icmp_timeout: Duration,
    tcp_ports: &[u16],
    tcp_timeout: Duration,
) -> (Option<f32>, ProbeMethod) {
    if let Some(rtt) = icmp_only_probe(ip, icmp_timeout) {
        return (Some(rtt), ProbeMethod::Icmp);
    }
    if !tcp_ports.is_empty() {
        if let Some((rtt, method)) = tcp_rtt_probe(ip, tcp_ports, tcp_timeout) {
            return (Some(rtt), method);
        }
    }
    (None, ProbeMethod::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_probe_succeeds() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (rtt, method) = hybrid_probe(
            ip,
            Duration::from_millis(300),
            &[80, 443, 22],
            Duration::from_millis(150),
        );
        assert!(rtt.is_some(), "Expected loopback probe to succeed via {:?}", method);
        assert!(rtt.unwrap() < 100.0);
    }
}
