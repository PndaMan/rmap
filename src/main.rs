use chrono::Local;
use cidr::IpCidr;
use clap::Parser;
use crossterm::{
    cursor, execute,
    style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor},
};
use dns_lookup::lookup_addr;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::timeout;
use x509_parser::prelude::*;

const VERSION: &str = "1.1.0";

const BANNER_ART: &str = r#"
    ██████╗ ███╗   ███╗ █████╗ ██████╗
    ██╔══██╗████╗ ████║██╔══██╗██╔══██╗
    ██████╔╝██╔████╔██║███████║██████╔╝
    ██╔══██╗██║╚██╔╝██║██╔══██║██╔═══╝
    ██║  ██║██║ ╚═╝ ██║██║  ██║██║
    ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝
"#;

const TAGLINE: &str = "  sehr quick";

fn known_services() -> HashMap<u16, &'static str> {
    let pairs: &[(u16, &str)] = &[
        (7, "echo"), (20, "ftp-data"), (21, "ftp"), (22, "ssh"), (23, "telnet"),
        (25, "smtp"), (43, "whois"), (53, "dns"), (67, "dhcp-s"), (68, "dhcp-c"),
        (69, "tftp"), (80, "http"), (88, "kerberos"), (110, "pop3"), (111, "rpcbind"),
        (119, "nntp"), (123, "ntp"), (135, "msrpc"), (137, "netbios-ns"), (138, "netbios-dgm"),
        (139, "netbios-ssn"), (143, "imap"), (161, "snmp"), (162, "snmptrap"),
        (179, "bgp"), (194, "irc"), (389, "ldap"), (443, "https"), (445, "smb"),
        (464, "kpasswd"), (465, "smtps"), (514, "syslog"), (515, "printer"),
        (520, "rip"), (523, "ibm-db2"), (530, "rpc"), (543, "klogin"),
        (544, "kshell"), (548, "afp"), (554, "rtsp"), (587, "submission"),
        (593, "http-rpc"), (631, "ipp"), (636, "ldaps"), (646, "ldp"),
        (873, "rsync"), (902, "vmware"), (990, "ftps"), (993, "imaps"),
        (995, "pop3s"), (1080, "socks"), (1099, "rmiregistry"), (1194, "openvpn"),
        (1433, "mssql"), (1434, "mssql-m"), (1521, "oracle"), (1723, "pptp"),
        (1883, "mqtt"), (2049, "nfs"), (2082, "cpanel"), (2083, "cpanel-ssl"),
        (2181, "zookeeper"), (2222, "directadmin"), (2375, "docker"),
        (2376, "docker-s"), (3000, "grafana"), (3128, "squid"), (3268, "msad-gc"),
        (3306, "mysql"), (3389, "rdp"), (3690, "svn"), (4000, "remoteanything"),
        (4443, "pharos"), (4444, "krb524"), (4567, "tram"),
        (4848, "appserv-http"), (5000, "upnp"), (5001, "commplex"),
        (5060, "sip"), (5222, "xmpp"), (5432, "postgresql"), (5555, "freeciv"),
        (5601, "kibana"), (5672, "amqp"), (5900, "vnc"), (5984, "couchdb"),
        (6379, "redis"), (6443, "k8s-api"), (6660, "irc-alt"),
        (6667, "irc"), (6697, "irc-ssl"), (7001, "afs3"), (7077, "spark"),
        (7474, "neo4j"), (8000, "http-alt"), (8008, "http-alt2"),
        (8080, "http-proxy"), (8081, "blackice"), (8088, "radan"),
        (8443, "https-alt"), (8888, "sun-answerbook"), (8983, "solr"),
        (9000, "cslistener"), (9042, "cassandra"), (9090, "prometheus"),
        (9092, "kafka"), (9200, "elasticsearch"), (9300, "es-transport"),
        (9418, "git"), (9999, "abyss"), (10000, "webmin"), (10250, "kubelet"),
        (11211, "memcached"), (15672, "rabbitmq-mgmt"), (25565, "minecraft"),
        (27017, "mongodb"), (27018, "mongodb-s"), (28017, "mongodb-web"),
        (50000, "sap"), (50070, "hdfs"),
    ];
    pairs.iter().cloned().collect()
}

fn top_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = vec![
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 179, 443, 445,
        465, 514, 548, 554, 587, 631, 636, 873, 990, 993, 995, 1080, 1194,
        1433, 1434, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2222, 2375,
        3000, 3128, 3306, 3389, 3690, 4443, 4848, 5000, 5060, 5222, 5432,
        5601, 5672, 5900, 5984, 6379, 6443, 6667, 6697, 7001, 7077, 7474,
        8000, 8008, 8080, 8081, 8088, 8443, 8888, 8983, 9000, 9042, 9090,
        9092, 9200, 9300, 9418, 9999, 10000, 10250, 11211, 15672, 25565,
        27017, 50000, 50070,
    ];
    for p in 1..=1024u16 {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports.sort();
    ports.dedup();
    ports
}

// ── CLI ──────────────────────────────────────────────────────

#[derive(Debug, Parser)]
#[command(
    name = "rmap",
    version = VERSION,
    about = "rmap — sehr quick",
    long_about = None,
)]
struct Args {
    /// Target(s): IP, CIDR, hostname, URL, comma-separated, or file path
    #[arg(value_name = "TARGETS")]
    targets: Vec<String>,

    /// Port spec: single (80), range (1-1024), list (22,80,443), "top", or "all"
    #[arg(short = 'p', long, default_value = "top")]
    ports: String,

    /// Max concurrent connections
    #[arg(short = 'c', long, default_value_t = 2000)]
    concurrency: usize,

    /// Connection timeout in milliseconds
    #[arg(short = 't', long, default_value_t = 1500)]
    timeout_ms: u64,

    /// Service/banner detection on open ports
    #[arg(short = 'S', long = "service-detect")]
    service_detect: bool,

    /// OS fingerprinting (TTL + banner heuristic)
    #[arg(short = 'O', long = "os-detect")]
    os_detect: bool,

    /// Save results (.json, .xml, .csv, .txt)
    #[arg(short = 'o', long)]
    output: Option<String>,

    /// Timing profile: 1(sneaky) 2(polite) 3(normal) 4(aggressive) 5(insane)
    #[arg(short = 'T', long, default_value_t = 4)]
    timing: u8,

    /// Quiet mode — only print results
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Exclude targets (IP, CIDR, hostname — comma-separated)
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,

    /// File with targets to exclude (one per line)
    #[arg(long = "exclude-file")]
    exclude_file: Option<String>,

    /// Ping sweep — discover live hosts before scanning
    #[arg(long = "ping")]
    ping_sweep: bool,

    /// UDP scan (in addition to TCP)
    #[arg(short = 'U', long = "udp")]
    udp: bool,

    /// SSL/TLS certificate extraction on open SSL ports
    #[arg(long = "ssl")]
    ssl: bool,

    /// Reverse DNS lookup on discovered hosts
    #[arg(long = "rdns")]
    rdns: bool,

    /// Only scan IPv4 addresses
    #[arg(short = '4', long = "ipv4")]
    ipv4_only: bool,

    /// Only scan IPv6 addresses
    #[arg(short = '6', long = "ipv6")]
    ipv6_only: bool,

    /// Randomize port scan order
    #[arg(long = "randomize")]
    randomize: bool,

    /// Rate limit (max connections per second, 0 = unlimited)
    #[arg(long = "rate", default_value_t = 0)]
    rate_limit: u32,
}

// ── Data Types ───────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
struct SslInfo {
    subject: String,
    issuer: String,
    not_before: String,
    not_after: String,
    sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct PortResult {
    port: u16,
    protocol: String,
    state: String,
    service: String,
    banner: String,
    ttl_guess: Option<u8>,
    ssl: Option<SslInfo>,
}

#[derive(Debug, Clone, Serialize)]
struct HostResult {
    ip: String,
    rdns: String,
    os_guess: String,
    open_ports: Vec<PortResult>,
    scan_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct ScanReport {
    version: String,
    timestamp: String,
    total_hosts: usize,
    total_open: usize,
    total_ports_scanned: usize,
    hosts: Vec<HostResult>,
    elapsed_secs: f64,
}

// ── Terminal Drawing ─────────────────────────────────────────

fn c(color: Color, text: &str) -> String {
    format!(
        "\x1b[{}m{}\x1b[0m",
        match color {
            Color::Red => "31",
            Color::Green => "32",
            Color::Yellow => "33",
            Color::Blue => "34",
            Color::Magenta => "35",
            Color::Cyan => "36",
            Color::White => "37",
            Color::DarkGrey => "90",
            Color::DarkGreen => "32;2",
            _ => "0",
        },
        text
    )
}

fn print_banner() {
    let mut out = io::stdout();
    let _ = execute!(out, SetForegroundColor(Color::Cyan));
    for line in BANNER_ART.lines() {
        let _ = execute!(
            out,
            SetForegroundColor(Color::Cyan),
            SetAttribute(Attribute::Bold),
            Print(line),
            Print("\n"),
        );
    }
    let _ = execute!(
        out,
        SetForegroundColor(Color::DarkGrey),
        Print(format!("  v{VERSION}")),
        Print("  |  "),
        SetForegroundColor(Color::Yellow),
        Print(TAGLINE),
        Print("\n"),
        ResetColor,
    );
    println!();
}

fn separator() {
    println!(
        "{}",
        c(Color::DarkGrey, "  ─────────────────────────────────────────────────────────")
    );
}

fn section(icon: &str, title: &str) {
    println!(
        "\n  {} {}",
        c(Color::Cyan, icon),
        c(Color::White, title)
    );
    separator();
}

fn bullet(key: &str, val: &str) {
    println!(
        "  {} {} {}",
        c(Color::DarkGrey, "|"),
        c(Color::Magenta, key),
        val
    );
}

fn print_progress(scanned: u32, total: u32, open: u32, host: &str) {
    let pct = if total > 0 {
        (scanned as f64 / total as f64 * 100.0) as u32
    } else {
        0
    };
    let bar_len = 30usize;
    let filled = (pct as usize * bar_len) / 100;
    let bar: String = format!(
        "{}{}",
        "█".repeat(filled),
        "░".repeat(bar_len.saturating_sub(filled))
    );
    let line = format!(
        "\r  {} {} {} {} {} {} {}",
        c(Color::DarkGrey, "|"),
        c(Color::Cyan, &bar),
        c(Color::White, &format!("{pct:>3}%")),
        c(Color::DarkGrey, "|"),
        c(Color::Yellow, &format!("{scanned}/{total}")),
        c(Color::Green, &format!("[{open} open]")),
        c(Color::DarkGrey, host),
    );
    let _ = execute!(
        io::stdout(),
        cursor::SavePosition,
        Print(line),
        cursor::RestorePosition,
    );
    let _ = io::stdout().flush();
}

// ── Target Resolution ────────────────────────────────────────

fn resolve_targets(raw: &[String]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for entry in raw {
        if let Ok(contents) = fs::read_to_string(entry) {
            for line in contents.lines() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    addrs.extend(parse_target(line));
                }
            }
            continue;
        }
        for part in entry.split(',') {
            addrs.extend(parse_target(part.trim()));
        }
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

fn resolve_excludes(exclude_args: &[String], exclude_file: &Option<String>) -> HashSet<IpAddr> {
    let mut excluded = HashSet::new();
    for entry in exclude_args {
        for part in entry.split(',') {
            excluded.extend(parse_target(part.trim()));
        }
    }
    if let Some(ref path) = exclude_file {
        if let Ok(contents) = fs::read_to_string(path) {
            for line in contents.lines() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    excluded.extend(parse_target(line));
                }
            }
        }
    }
    excluded
}

fn parse_target(s: &str) -> Vec<IpAddr> {
    if let Ok(ip) = IpAddr::from_str(s) {
        return vec![ip];
    }
    if let Ok(cidr) = IpCidr::from_str(s) {
        return cidr.iter().map(|a| a.address()).collect();
    }
    if s.contains('-') {
        if let Some(addrs) = parse_ip_range(s) {
            return addrs;
        }
    }
    let host = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s)
        .split('/')
        .next()
        .unwrap_or(s)
        .split(':')
        .next()
        .unwrap_or(s);
    if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(host, 0)) {
        let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        if !ips.is_empty() {
            return ips;
        }
    }
    eprintln!("  {} could not resolve: {}", c(Color::Red, "x"), s);
    Vec::new()
}

fn parse_ip_range(s: &str) -> Option<Vec<IpAddr>> {
    let parts: Vec<&str> = s.splitn(2, '-').collect();
    if parts.len() != 2 { return None; }
    let start: IpAddr = parts[0].parse().ok()?;
    match start {
        IpAddr::V4(s4) => {
            let octets = s4.octets();
            if let Ok(end_octet) = parts[1].parse::<u8>() {
                let mut addrs = Vec::new();
                for o in octets[3]..=end_octet {
                    addrs.push(IpAddr::V4(std::net::Ipv4Addr::new(
                        octets[0], octets[1], octets[2], o,
                    )));
                }
                return Some(addrs);
            }
            if let Ok(IpAddr::V4(e4)) = parts[1].parse::<IpAddr>() {
                let su: u32 = u32::from(s4);
                let eu: u32 = u32::from(e4);
                if eu >= su {
                    return Some(
                        (su..=eu)
                            .map(|n| IpAddr::V4(std::net::Ipv4Addr::from(n)))
                            .collect(),
                    );
                }
            }
        }
        _ => {}
    }
    None
}

// ── Port Parsing ─────────────────────────────────────────────

fn resolve_ports(spec: &str) -> Vec<u16> {
    if spec.eq_ignore_ascii_case("top") {
        return top_ports();
    }
    if spec == "-" || spec.eq_ignore_ascii_case("all") {
        return (1..=65535).collect();
    }
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let bounds: Vec<&str> = part.splitn(2, '-').collect();
            if let (Ok(a), Ok(b)) = (bounds[0].parse::<u16>(), bounds[1].parse::<u16>()) {
                if a > 0 {
                    ports.extend(a..=b);
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            if p > 0 {
                ports.push(p);
            }
        }
    }
    ports.sort();
    ports.dedup();
    ports
}

// ── Timing ───────────────────────────────────────────────────

fn timing_params(level: u8) -> (usize, u64) {
    match level {
        1 => (50, 5000),
        2 => (200, 3000),
        3 => (800, 2000),
        4 => (2000, 1500),
        5 => (8000, 800),
        _ => (2000, 1500),
    }
}

fn timing_name(level: u8) -> &'static str {
    match level {
        1 => "sneaky",
        2 => "polite",
        3 => "normal",
        4 => "aggressive",
        5 => "insane",
        _ => "custom",
    }
}

// ── Shuffle ──────────────────────────────────────────────────

fn shuffle<T>(v: &mut [T]) {
    let len = v.len();
    if len <= 1 { return; }
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    for i in (1..len).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let j = (seed as usize) % (i + 1);
        v.swap(i, j);
    }
}

// ── Ping Sweep ───────────────────────────────────────────────

async fn ping_host(addr: IpAddr, timeout_dur: Duration) -> bool {
    let probe_ports: &[u16] = &[80, 443, 22, 25, 445, 8080];
    let mut handles = Vec::new();
    for &port in probe_ports {
        handles.push(tokio::spawn(async move {
            match timeout(timeout_dur, TcpStream::connect((addr, port))).await {
                Ok(Ok(_)) => true,
                Ok(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionRefused => true,
                _ => false,
            }
        }));
    }
    for h in handles {
        if let Ok(true) = h.await { return true; }
    }
    false
}

async fn ping_sweep(targets: &[IpAddr], concurrency: usize, timeout_dur: Duration, quiet: bool) -> Vec<IpAddr> {
    let sem = Arc::new(Semaphore::new(concurrency));
    let (tx, mut rx) = mpsc::channel::<IpAddr>(targets.len().max(1));
    let total = targets.len();

    for &addr in targets {
        let sem = sem.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            if ping_host(addr, timeout_dur).await {
                let _ = tx.send(addr).await;
            }
        });
    }
    drop(tx);

    let mut alive = Vec::new();
    while let Some(addr) = rx.recv().await {
        alive.push(addr);
    }
    alive.sort();

    if !quiet {
        println!(
            "  {} {}/{} hosts alive",
            c(Color::Green, ">>"),
            alive.len(),
            total
        );
    }

    alive
}

// ── UDP Scanning ─────────────────────────────────────────────

fn top_udp_ports() -> Vec<u16> {
    vec![
        53, 67, 68, 69, 111, 123, 135, 137, 138, 139, 161, 162,
        443, 500, 514, 520, 623, 631, 1434, 1900, 4500, 5060,
        5353, 11211, 27015,
    ]
}

fn udp_probe(port: u16) -> Vec<u8> {
    match port {
        // DNS query for version.bind
        53 => vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x07, 0x76, 0x65, 0x72,
            0x73, 0x69, 0x6f, 0x6e, 0x04, 0x62, 0x69, 0x6e,
            0x64, 0x00, 0x00, 0x10, 0x00, 0x03,
        ],
        // SNMP v1 get-request (public community)
        161 => vec![
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70,
            0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0, 0x19, 0x02,
            0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00,
            0x02, 0x01, 0x00, 0x30, 0x0b, 0x30, 0x09, 0x06,
            0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00,
        ],
        // NTP v3 client mode
        123 => {
            let mut pkt = vec![0u8; 48];
            pkt[0] = 0x1b;
            pkt
        }
        // Generic empty probe
        _ => vec![0x00],
    }
}

#[derive(Debug)]
enum UdpState {
    Open,
    OpenFiltered,
}

async fn scan_udp_port(addr: IpAddr, port: u16, timeout_dur: Duration) -> Option<(u16, UdpState)> {
    let bind_addr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let result = timeout(timeout_dur, async {
        let sock = UdpSocket::bind(bind_addr).await.ok()?;
        sock.connect((addr, port)).await.ok()?;
        let probe = udp_probe(port);
        sock.send(&probe).await.ok()?;

        let mut buf = vec![0u8; 512];
        match tokio::time::timeout(Duration::from_millis(1000), sock.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => Some((port, UdpState::Open)),
            Ok(Err(_)) => None, // ICMP unreachable = closed
            Err(_) => Some((port, UdpState::OpenFiltered)),
            _ => None,
        }
    })
    .await;
    result.ok().flatten()
}

async fn scan_udp_host(
    addr: IpAddr,
    ports: &[u16],
    concurrency: usize,
    timeout_dur: Duration,
) -> Vec<PortResult> {
    let svc_map = known_services();
    let sem = Arc::new(Semaphore::new(concurrency.min(500))); // UDP needs lower concurrency
    let (tx, mut rx) = mpsc::channel::<(u16, UdpState)>(ports.len().max(1));

    for &port in ports {
        let sem = sem.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            if let Some(result) = scan_udp_port(addr, port, timeout_dur).await {
                let _ = tx.send(result).await;
            }
        });
    }
    drop(tx);

    let mut results = Vec::new();
    while let Some((port, state)) = rx.recv().await {
        let svc_name = svc_map
            .get(&port)
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".into());
        let state_str = match state {
            UdpState::Open => "open".into(),
            UdpState::OpenFiltered => "open|filtered".into(),
        };
        results.push(PortResult {
            port,
            protocol: "udp".into(),
            state: state_str,
            service: svc_name,
            banner: String::new(),
            ttl_guess: None,
            ssl: None,
        });
    }
    results.sort_by_key(|p| p.port);
    results
}

// ── SSL/TLS Certificate ─────────────────────────────────────

fn is_ssl_port(port: u16) -> bool {
    matches!(port, 443 | 465 | 636 | 853 | 990 | 993 | 995 | 2083 | 2376 | 4443 | 6443 | 6697 | 8443)
}

async fn extract_ssl_info(addr: IpAddr, port: u16, timeout_dur: Duration) -> Option<SslInfo> {
    let result = timeout(timeout_dur, async {
        let tcp = TcpStream::connect((addr, port)).await.ok()?;
        let connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .ok()?;
        let connector = tokio_native_tls::TlsConnector::from(connector);
        let host = addr.to_string();
        let tls = connector.connect(&host, tcp).await.ok()?;
        let cert = tls.get_ref().peer_certificate().ok()??;
        let der = cert.to_der().ok()?;
        parse_cert_der(&der)
    })
    .await;
    result.ok().flatten()
}

fn parse_cert_der(der: &[u8]) -> Option<SslInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let not_before = cert.validity().not_before.to_string();
    let not_after = cert.validity().not_after.to_string();
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(s) => Some(s.to_string()),
                    GeneralName::IPAddress(bytes) => {
                        if bytes.len() == 4 {
                            Some(format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]))
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    Some(SslInfo { subject, issuer, not_before, not_after, sans })
}

// ── Reverse DNS ──────────────────────────────────────────────

async fn reverse_dns(addr: IpAddr) -> String {
    tokio::task::spawn_blocking(move || lookup_addr(&addr).unwrap_or_default())
        .await
        .unwrap_or_default()
}

// ── Banner Grabbing ──────────────────────────────────────────

async fn grab_banner(addr: IpAddr, port: u16, timeout_dur: Duration) -> String {
    let result = timeout(timeout_dur, async {
        let mut stream = TcpStream::connect((addr, port)).await.ok()?;
        let mut buf = vec![0u8; 512];
        match timeout(Duration::from_millis(800), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => return Some(sanitize_banner(&buf[..n])),
            _ => {}
        }
        if matches!(port, 80 | 443 | 8080 | 8443 | 8000 | 8888 | 3000 | 9090) {
            let probe = b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n";
            let _ = stream.write_all(probe).await;
            match timeout(Duration::from_millis(800), stream.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => return Some(sanitize_banner(&buf[..n])),
                _ => {}
            }
        }
        None
    })
    .await;
    match result {
        Ok(Some(b)) => b,
        _ => String::new(),
    }
}

fn sanitize_banner(data: &[u8]) -> String {
    let s: String = data
        .iter()
        .take(128)
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    s.trim().to_string()
}

// ── OS Fingerprinting ────────────────────────────────────────

fn guess_os_from_ttl(ttl: Option<u8>) -> String {
    match ttl {
        Some(t) if t <= 64 && t > 32 => "Linux/Unix (TTL~64)".into(),
        Some(t) if t <= 128 && t > 64 => "Windows (TTL~128)".into(),
        Some(t) if t > 128 => "Cisco/Network device (TTL~255)".into(),
        Some(t) if t <= 32 => "Embedded/IoT (TTL<=32)".into(),
        Some(t) => format!("Unknown (TTL={t})"),
        None => "Unknown".into(),
    }
}

fn guess_os_from_services(ports: &[PortResult]) -> String {
    let port_nums: Vec<u16> = ports.iter().map(|p| p.port).collect();
    let banners: Vec<&str> = ports.iter().map(|p| p.banner.as_str()).collect();

    for b in &banners {
        let bl = b.to_lowercase();
        if bl.contains("ubuntu") || bl.contains("debian") || bl.contains("fedora")
            || bl.contains("centos") || bl.contains("linux") || bl.contains("openssh")
        {
            return "Linux".into();
        }
        if bl.contains("windows") || bl.contains("microsoft") || bl.contains("iis") {
            return "Windows".into();
        }
        if bl.contains("freebsd") { return "FreeBSD".into(); }
        if bl.contains("cisco") || bl.contains("junos") { return "Network Device".into(); }
    }

    if port_nums.contains(&3389) || (port_nums.contains(&445) && port_nums.contains(&135)) {
        return "Windows (port heuristic)".into();
    }
    if port_nums.contains(&22) && !port_nums.contains(&3389) {
        return "Linux/Unix (port heuristic)".into();
    }

    for p in ports {
        if let Some(ttl) = p.ttl_guess {
            return guess_os_from_ttl(Some(ttl));
        }
    }

    "Unknown".into()
}

// ── TCP Scanner ──────────────────────────────────────────────

async fn scan_port(addr: IpAddr, port: u16, timeout_dur: Duration) -> Option<(u16, Duration)> {
    let start = Instant::now();
    match timeout(timeout_dur, TcpStream::connect((addr, port))).await {
        Ok(Ok(_stream)) => Some((port, start.elapsed())),
        _ => None,
    }
}

async fn scan_host(
    addr: IpAddr,
    ports: &[u16],
    concurrency: usize,
    timeout_dur: Duration,
    service_detect: bool,
    os_detect: bool,
    ssl_detect: bool,
    scanned_counter: Arc<AtomicU32>,
    open_counter: Arc<AtomicU32>,
    rate_limit: u32,
) -> HostResult {
    let host_start = Instant::now();
    let svc_map = known_services();
    let sem = Arc::new(Semaphore::new(concurrency));
    let (tx, mut rx) = mpsc::channel::<(u16, Duration)>(ports.len().max(1));
    let total = ports.len() as u32;
    let addr_str = addr.to_string();

    let rate_delay = if rate_limit > 0 {
        Some(Duration::from_secs_f64(1.0 / rate_limit as f64))
    } else {
        None
    };

    for &port in ports {
        let sem = sem.clone();
        let tx = tx.clone();
        if let Some(delay) = rate_delay {
            tokio::time::sleep(delay).await;
        }
        tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            if let Some(result) = scan_port(addr, port, timeout_dur).await {
                let _ = tx.send(result).await;
            }
        });
    }
    drop(tx);

    let mut open_ports: Vec<(u16, Duration)> = Vec::new();
    while let Some(result) = rx.recv().await {
        open_ports.push(result);
        open_counter.fetch_add(1, Ordering::Relaxed);
    }
    scanned_counter.fetch_add(total, Ordering::Relaxed);
    open_ports.sort_by_key(|&(p, _)| p);

    // Grab banners + SSL in parallel for all open ports
    let mut handles = Vec::new();
    for &(port, _) in &open_ports {
        let svc_name = svc_map
            .get(&port)
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".into());
        handles.push(tokio::spawn(async move {
            let banner = if service_detect {
                grab_banner(addr, port, Duration::from_millis(2000)).await
            } else {
                String::new()
            };
            let ssl = if ssl_detect && is_ssl_port(port) {
                extract_ssl_info(addr, port, Duration::from_millis(3000)).await
            } else {
                None
            };
            (port, svc_name, banner, ssl)
        }));
    }

    let mut results: Vec<PortResult> = Vec::new();
    for h in handles {
        if let Ok((port, svc_name, banner, ssl)) = h.await {
            let refined_svc = if !banner.is_empty() {
                refine_service(&banner, &svc_name)
            } else {
                svc_name
            };
            results.push(PortResult {
                port,
                protocol: "tcp".into(),
                state: "open".into(),
                service: refined_svc,
                banner: if banner.len() > 80 {
                    format!("{}...", &banner[..77])
                } else {
                    banner
                },
                ttl_guess: None,
                ssl,
            });
        }
    }
    results.sort_by_key(|p| p.port);

    let os_guess = if os_detect {
        guess_os_from_services(&results)
    } else {
        String::new()
    };

    HostResult {
        ip: addr_str,
        rdns: String::new(),
        os_guess,
        open_ports: results,
        scan_duration_ms: host_start.elapsed().as_millis() as u64,
    }
}

fn refine_service(banner: &str, default: &str) -> String {
    let bl = banner.to_lowercase();
    if bl.contains("ssh") { return "ssh".into(); }
    if bl.contains("http") || bl.contains("html") || bl.contains("server:") {
        if let Some(idx) = bl.find("server:") {
            let rest = &banner[idx + 7..];
            let end = rest.find('\r').or(rest.find('\n')).unwrap_or(rest.len());
            return rest[..end].trim().to_string();
        }
        return "http".into();
    }
    if bl.contains("ftp") { return "ftp".into(); }
    if bl.contains("smtp") || bl.contains("postfix") || bl.contains("exim") { return "smtp".into(); }
    if bl.contains("mysql") || bl.contains("mariadb") { return "mysql".into(); }
    if bl.contains("postgresql") || bl.contains("postgres") { return "postgresql".into(); }
    if bl.contains("redis") { return "redis".into(); }
    if bl.contains("mongo") { return "mongodb".into(); }
    if bl.contains("imap") { return "imap".into(); }
    if bl.contains("pop") { return "pop3".into(); }
    default.to_string()
}

// ── Progress Monitor ─────────────────────────────────────────

async fn progress_monitor(
    total: u32,
    scanned: Arc<AtomicU32>,
    open: Arc<AtomicU32>,
    host_label: String,
    quiet: bool,
) {
    if quiet { return; }
    loop {
        let s = scanned.load(Ordering::Relaxed);
        let o = open.load(Ordering::Relaxed);
        print_progress(s, total, o, &host_label);
        if s >= total { break; }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    println!();
}

// ── Result Display ───────────────────────────────────────────

fn print_host_results(host: &HostResult, os_detect: bool, show_rdns: bool) {
    let nopen = host.open_ports.len();
    let status_color = if nopen > 0 { Color::Green } else { Color::DarkGrey };

    let rdns_str = if show_rdns && !host.rdns.is_empty() {
        format!(" ({})", host.rdns)
    } else {
        String::new()
    };

    println!(
        "\n  {} {}{}  {}",
        c(Color::Cyan, "+-"),
        c(Color::White, &format!("Host: {}", host.ip)),
        c(Color::DarkGrey, &rdns_str),
        c(status_color, &format!("({} open port{})", nopen, if nopen != 1 { "s" } else { "" })),
    );

    if os_detect && !host.os_guess.is_empty() {
        println!(
            "  {} {}  {}",
            c(Color::Cyan, "|"),
            c(Color::DarkGrey, "OS:"),
            c(Color::Yellow, &host.os_guess),
        );
    }

    println!(
        "  {} Scanned in {}ms",
        c(Color::Cyan, "|"),
        host.scan_duration_ms,
    );

    if nopen == 0 {
        println!(
            "  {} {}",
            c(Color::Cyan, "+-"),
            c(Color::DarkGrey, "No open ports found"),
        );
        return;
    }

    println!("  {}", c(Color::Cyan, "|"));
    println!(
        "  {}  {:<10} {:<6} {:<16} {:<20} {}",
        c(Color::Cyan, "|"),
        c(Color::DarkGrey, "PORT"),
        c(Color::DarkGrey, "PROTO"),
        c(Color::DarkGrey, "STATE"),
        c(Color::DarkGrey, "SERVICE"),
        c(Color::DarkGrey, "BANNER"),
    );
    println!(
        "  {}  {}",
        c(Color::Cyan, "|"),
        c(Color::DarkGrey, "────────── ────── ──────────────── ──────────────────── ──────────────"),
    );

    for p in &host.open_ports {
        let port_str = format!("{}", p.port);
        let state_color = match p.state.as_str() {
            "open" => Color::Green,
            "open|filtered" => Color::Yellow,
            _ => Color::DarkGrey,
        };
        let banner_display = if p.banner.is_empty() {
            c(Color::DarkGrey, "-")
        } else {
            c(Color::DarkGrey, &p.banner)
        };
        println!(
            "  {}  {:<10} {:<6} {:<16} {:<20} {}",
            c(Color::Cyan, "|"),
            c(Color::White, &port_str),
            c(Color::DarkGrey, &p.protocol),
            c(state_color, &p.state),
            c(Color::Yellow, &p.service),
            banner_display,
        );

        if let Some(ref ssl) = p.ssl {
            println!(
                "  {}    {} {}",
                c(Color::Cyan, "|"),
                c(Color::Magenta, "SSL Subject:"),
                c(Color::White, &ssl.subject),
            );
            println!(
                "  {}    {} {}",
                c(Color::Cyan, "|"),
                c(Color::Magenta, "SSL Issuer: "),
                c(Color::DarkGrey, &ssl.issuer),
            );
            println!(
                "  {}    {} {} -> {}",
                c(Color::Cyan, "|"),
                c(Color::Magenta, "SSL Valid:  "),
                c(Color::DarkGrey, &ssl.not_before),
                c(Color::DarkGrey, &ssl.not_after),
            );
            if !ssl.sans.is_empty() {
                println!(
                    "  {}    {} {}",
                    c(Color::Cyan, "|"),
                    c(Color::Magenta, "SSL SANs:   "),
                    c(Color::DarkGrey, &ssl.sans.join(", ")),
                );
            }
        }
    }

    println!("  {}", c(Color::Cyan, "+-"));
}

fn print_summary(report: &ScanReport) {
    section("*", "SCAN SUMMARY");
    bullet("Hosts scanned :", &format!("{}", report.total_hosts));
    bullet("Open ports    :", &c(Color::Green, &format!("{}", report.total_open)));
    bullet("Total time    :", &format!("{:.2}s", report.elapsed_secs));
    bullet("Throughput    :", &format!("{:.0} ports/sec",
        if report.elapsed_secs > 0.0 {
            report.total_ports_scanned as f64 / report.elapsed_secs
        } else { 0.0 }
    ));
    separator();
    println!(
        "\n  {} {}",
        c(Color::Green, ">>"),
        c(Color::White, "scan complete"),
    );
    println!();
}

// ── File Output ──────────────────────────────────────────────

fn save_report(report: &ScanReport, path: &str) -> io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    if path.ends_with(".json") {
        let json = serde_json::to_string_pretty(report)?;
        fs::write(path, json)?;
    } else if path.ends_with(".xml") {
        fs::write(path, report_to_xml(report))?;
    } else if path.ends_with(".csv") {
        fs::write(path, report_to_csv(report))?;
    } else {
        fs::write(path, report_to_txt(report))?;
    }
    Ok(())
}

fn report_to_txt(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("rmap v{} scan report\n", report.version));
    out.push_str(&format!("Timestamp: {}\n", report.timestamp));
    out.push_str(&format!(
        "Hosts: {}  Open: {}  Duration: {:.2}s\n",
        report.total_hosts, report.total_open, report.elapsed_secs
    ));
    out.push_str(&"=".repeat(80));
    out.push('\n');
    for host in &report.hosts {
        out.push_str(&format!("\nHost: {}", host.ip));
        if !host.rdns.is_empty() {
            out.push_str(&format!(" ({})", host.rdns));
        }
        out.push('\n');
        if !host.os_guess.is_empty() {
            out.push_str(&format!("OS: {}\n", host.os_guess));
        }
        out.push_str(&format!(
            "{:<10} {:<6} {:<16} {:<20} {}\n",
            "PORT", "PROTO", "STATE", "SERVICE", "BANNER"
        ));
        out.push_str(&"-".repeat(80));
        out.push('\n');
        for p in &host.open_ports {
            out.push_str(&format!(
                "{:<10} {:<6} {:<16} {:<20} {}\n",
                p.port, p.protocol, p.state, p.service, p.banner
            ));
            if let Some(ref ssl) = p.ssl {
                out.push_str(&format!("  SSL: {} | Issuer: {} | Valid: {} -> {}\n",
                    ssl.subject, ssl.issuer, ssl.not_before, ssl.not_after));
                if !ssl.sans.is_empty() {
                    out.push_str(&format!("  SANs: {}\n", ssl.sans.join(", ")));
                }
            }
        }
    }
    out
}

fn report_to_xml(report: &ScanReport) -> String {
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str(&format!(
        "<rmap version=\"{}\" timestamp=\"{}\" elapsed=\"{:.2}\">\n",
        xml_escape(&report.version),
        xml_escape(&report.timestamp),
        report.elapsed_secs
    ));
    for host in &report.hosts {
        x.push_str(&format!(
            "  <host ip=\"{}\" rdns=\"{}\" os=\"{}\" duration_ms=\"{}\">\n",
            xml_escape(&host.ip),
            xml_escape(&host.rdns),
            xml_escape(&host.os_guess),
            host.scan_duration_ms
        ));
        for p in &host.open_ports {
            x.push_str(&format!(
                "    <port number=\"{}\" protocol=\"{}\" state=\"{}\" service=\"{}\" banner=\"{}\"/>\n",
                p.port,
                xml_escape(&p.protocol),
                xml_escape(&p.state),
                xml_escape(&p.service),
                xml_escape(&p.banner),
            ));
            if let Some(ref ssl) = p.ssl {
                x.push_str(&format!(
                    "    <ssl subject=\"{}\" issuer=\"{}\" not_before=\"{}\" not_after=\"{}\">\n",
                    xml_escape(&ssl.subject),
                    xml_escape(&ssl.issuer),
                    xml_escape(&ssl.not_before),
                    xml_escape(&ssl.not_after),
                ));
                for san in &ssl.sans {
                    x.push_str(&format!("      <san>{}</san>\n", xml_escape(san)));
                }
                x.push_str("    </ssl>\n");
            }
        }
        x.push_str("  </host>\n");
    }
    x.push_str(&format!(
        "  <summary hosts=\"{}\" open=\"{}\" elapsed=\"{:.2}\"/>\n",
        report.total_hosts, report.total_open, report.elapsed_secs
    ));
    x.push_str("</rmap>\n");
    x
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn report_to_csv(report: &ScanReport) -> String {
    let mut csv = String::new();
    csv.push_str("host,rdns,os,port,protocol,state,service,banner,ssl_subject,ssl_issuer,ssl_not_before,ssl_not_after,ssl_sans\n");
    for host in &report.hosts {
        for p in &host.open_ports {
            let (ssl_subj, ssl_iss, ssl_nb, ssl_na, ssl_sans) = match &p.ssl {
                Some(ssl) => (
                    ssl.subject.clone(),
                    ssl.issuer.clone(),
                    ssl.not_before.clone(),
                    ssl.not_after.clone(),
                    ssl.sans.join(";"),
                ),
                None => (String::new(), String::new(), String::new(), String::new(), String::new()),
            };
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&host.ip),
                csv_escape(&host.rdns),
                csv_escape(&host.os_guess),
                p.port,
                csv_escape(&p.protocol),
                csv_escape(&p.state),
                csv_escape(&p.service),
                csv_escape(&p.banner),
                csv_escape(&ssl_subj),
                csv_escape(&ssl_iss),
                csv_escape(&ssl_nb),
                csv_escape(&ssl_na),
                csv_escape(&ssl_sans),
            ));
        }
    }
    csv
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

// ── Main ─────────────────────────────────────────────────────

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if !args.quiet {
        print_banner();
    }

    let (timing_conc, timing_to) = timing_params(args.timing);
    let concurrency = if args.concurrency != 2000 { args.concurrency } else { timing_conc };
    let timeout_ms = if args.timeout_ms != 1500 { args.timeout_ms } else { timing_to };

    // Resolve and filter targets
    let mut targets = resolve_targets(&args.targets);
    let excluded = resolve_excludes(&args.exclude, &args.exclude_file);
    if !excluded.is_empty() {
        let before = targets.len();
        targets.retain(|t| !excluded.contains(t));
        if !args.quiet && before != targets.len() {
            eprintln!(
                "  {} excluded {} target(s)",
                c(Color::Yellow, ">>"),
                before - targets.len()
            );
        }
    }

    // Filter by address family
    if args.ipv4_only {
        targets.retain(|t| t.is_ipv4());
    }
    if args.ipv6_only {
        targets.retain(|t| t.is_ipv6());
    }

    if targets.is_empty() {
        eprintln!(
            "  {} no valid targets. Use: rmap <IP|CIDR|HOST|URL> [-p PORTS]",
            c(Color::Red, "x")
        );
        std::process::exit(1);
    }

    let mut ports = resolve_ports(&args.ports);
    if ports.is_empty() {
        eprintln!("  {} no valid ports specified", c(Color::Red, "x"));
        std::process::exit(1);
    }

    if args.randomize {
        shuffle(&mut ports);
    }

    if !args.quiet {
        section(">>", "SCAN CONFIG");
        bullet(
            "Targets       :",
            &format!("{} host{}", targets.len(), if targets.len() != 1 { "s" } else { "" }),
        );
        if targets.len() <= 5 {
            for t in &targets {
                println!("  {}   {}", c(Color::DarkGrey, "|"), c(Color::White, &t.to_string()));
            }
        }
        bullet("Ports         :", &format!("{} ports", ports.len()));
        bullet("Timing        :", &format!("T{} ({})", args.timing, timing_name(args.timing)));
        bullet("Concurrency   :", &format!("{}", concurrency));
        bullet("Timeout       :", &format!("{}ms", timeout_ms));
        if args.rate_limit > 0 {
            bullet("Rate limit    :", &format!("{}/sec", args.rate_limit));
        }
        let on = |b: bool| if b { c(Color::Green, "ON") } else { c(Color::DarkGrey, "off") };
        bullet("Svc detect    :", &on(args.service_detect));
        bullet("OS detect     :", &on(args.os_detect));
        bullet("SSL certs     :", &on(args.ssl));
        bullet("Reverse DNS   :", &on(args.rdns));
        bullet("UDP scan      :", &on(args.udp));
        bullet("Ping sweep    :", &on(args.ping_sweep));
        bullet("Randomize     :", &on(args.randomize));
        if !excluded.is_empty() {
            bullet("Excluded      :", &format!("{} addr(s)", excluded.len()));
        }
        if let Some(ref o) = args.output {
            bullet("Output        :", o);
        }
    }

    let timeout_dur = Duration::from_millis(timeout_ms);
    let global_start = Instant::now();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(num_cpus())
        .build()?;

    let all_results: Vec<HostResult> = rt.block_on(async {
        let mut scan_targets = targets.clone();

        // Ping sweep
        if args.ping_sweep {
            if !args.quiet {
                section(">>", "PING SWEEP");
            }
            scan_targets = ping_sweep(&scan_targets, concurrency, Duration::from_millis(1500), args.quiet).await;
            if scan_targets.is_empty() {
                eprintln!("  {} no hosts responded to ping", c(Color::Red, "x"));
                return Vec::new();
            }
        }

        if !args.quiet {
            section(">>", "SCANNING");
        }

        let mut results = Vec::new();

        for &addr in &scan_targets {
            let scanned = Arc::new(AtomicU32::new(0));
            let open = Arc::new(AtomicU32::new(0));
            let total = ports.len() as u32;
            let host_label = addr.to_string();

            let prog_scanned = scanned.clone();
            let prog_open = open.clone();
            let prog_label = host_label.clone();
            let quiet = args.quiet;
            let prog_handle = tokio::spawn(progress_monitor(
                total, prog_scanned, prog_open, prog_label, quiet,
            ));

            let mut host_result = scan_host(
                addr, &ports, concurrency, timeout_dur,
                args.service_detect, args.os_detect, args.ssl,
                scanned, open, args.rate_limit,
            ).await;

            prog_handle.abort();
            let _ = prog_handle.await;

            if !quiet {
                print_progress(total, total, host_result.open_ports.len() as u32, &host_label);
                println!();
            }

            // UDP scan + reverse DNS in parallel
            let do_udp = args.udp;
            let do_rdns = args.rdns;
            let udp_ports = top_udp_ports();

            let udp_handle = if do_udp {
                if !quiet {
                    println!("  {} UDP scanning {}...", c(Color::Cyan, ">>"), host_label);
                }
                Some(tokio::spawn(async move {
                    scan_udp_host(addr, &udp_ports, concurrency, timeout_dur).await
                }))
            } else {
                None
            };

            let rdns_handle = if do_rdns {
                Some(tokio::spawn(reverse_dns(addr)))
            } else {
                None
            };

            if let Some(h) = udp_handle {
                if let Ok(udp_results) = h.await {
                    host_result.open_ports.extend(udp_results);
                }
            }
            if let Some(h) = rdns_handle {
                if let Ok(rdns) = h.await {
                    host_result.rdns = rdns;
                }
            }

            print_host_results(&host_result, args.os_detect, args.rdns);
            results.push(host_result);
        }

        results
    });

    let elapsed = global_start.elapsed().as_secs_f64();
    let total_open: usize = all_results.iter().map(|h| h.open_ports.len()).sum();

    let total_ports_scanned = all_results.len() * ports.len();
    let report = ScanReport {
        version: VERSION.into(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        total_hosts: all_results.len(),
        total_open,
        total_ports_scanned,
        hosts: all_results,
        elapsed_secs: elapsed,
    };

    if !args.quiet {
        print_summary(&report);
    }

    if let Some(ref path) = args.output {
        match save_report(&report, path) {
            Ok(()) => println!(
                "  {} saved to {}",
                c(Color::Green, ">>"),
                c(Color::White, path)
            ),
            Err(e) => eprintln!(
                "  {} failed to save: {}",
                c(Color::Red, "x"),
                e
            ),
        }
    }

    if args.quiet {
        for host in &report.hosts {
            for p in &host.open_ports {
                println!("{} {}/{} {} {} {}", host.ip, p.port, p.protocol, p.state, p.service, p.banner);
            }
        }
    }

    Ok(())
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}
