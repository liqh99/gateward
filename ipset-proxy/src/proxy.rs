use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

enum Action {
    Add,
    Remove,
}

enum Target {
    V4Addr(Ipv4Addr),
    V4Cidr { net: Ipv4Addr, prefix: u8 },
    V6Addr(Ipv6Addr),
    V6Cidr { net: Ipv6Addr, prefix: u8 },
}

impl Target {
    fn is_v6(&self) -> bool {
        matches!(self, Target::V6Addr(_) | Target::V6Cidr { .. })
    }

    fn as_arg(&self) -> String {
        match self {
            Target::V4Addr(ip) => ip.to_string(),
            Target::V4Cidr { net, prefix } => format!("{net}/{prefix}"),
            Target::V6Addr(ip) => ip.to_string(),
            Target::V6Cidr { net, prefix } => format!("{net}/{prefix}"),
        }
    }
}

pub fn run(endpoint: &str) -> io::Result<()> {
    transport::listen(endpoint, |line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        match handle_line(trimmed) {
            Ok(summary) => log::info!("{summary}"),
            Err(reason) => log::warn!("ignored command '{trimmed}': {reason}"),
        }
    })
}

fn handle_line(line: &str) -> Result<String, String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err("missing arguments".into());
    }

    let action = match parts[0] {
        "add" => Action::Add,
        "remove" => Action::Remove,
        _ => return Err("unknown action, expected add or remove".into()),
    };

    let target = parse_target(parts[1])?;

    let timeout_sec: Option<u64> = match action {
        Action::Add => {
            if parts.len() >= 3 {
                let sec: u64 = parts[2]
                    .parse()
                    .map_err(|_| "invalid timeout seconds".to_string())?;
                if sec == 0 || sec > 31_536_000 {
                    return Err("timeout out of range (1..=31536000)".into());
                }
                Some(sec)
            } else {
                None
            }
        }
        Action::Remove => {
            if parts.len() > 2 {
                return Err("remove does not accept timeout".into());
            }
            None
        }
    };

    apply_firewall(action, &target, timeout_sec)
}

fn parse_target(raw: &str) -> Result<Target, String> {
    if let Some((addr_part, prefix_part)) = raw.split_once('/') {
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| "invalid CIDR prefix".to_string())?;

        if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
            if prefix != 24 {
                return Err("IPv4 CIDR only supports /24".into());
            }
            let mask: u32 = u32::MAX << (32 - prefix);
            let net_bits = u32::from(v4) & mask;
            return Ok(Target::V4Cidr {
                net: Ipv4Addr::from(net_bits),
                prefix,
            });
        }

        if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
            if prefix != 64 {
                return Err("IPv6 CIDR only supports /64".into());
            }
            let mask: u128 = u128::MAX << (128 - prefix);
            let net_bits = u128::from(v6) & mask;
            return Ok(Target::V6Cidr {
                net: Ipv6Addr::from(net_bits),
                prefix,
            });
        }

        return Err("invalid IP address in CIDR".into());
    }

    match raw.parse::<IpAddr>()? {
        IpAddr::V4(v4) => Ok(Target::V4Addr(v4)),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                Ok(Target::V4Addr(mapped_v4))
            } else {
                Ok(Target::V6Addr(v6))
            }
        }
    }
}

/// 将来切换其他防火墙后端（nftables / iptables / 脚本等），优先改这里即可
fn apply_firewall(
    action: Action,
    target: &Target,
    timeout_sec: Option<u64>,
) -> Result<String, String> {
    let set_name = if target.is_v6() {
        "guard_v6"
    } else {
        "guard_v4"
    };
    let item = target.as_arg();

    let mut args: Vec<String> = Vec::new();
    match action {
        Action::Add => {
            args.push("add".into());
            args.push(set_name.into());
            args.push(item.clone());
            if let Some(sec) = timeout_sec {
                args.push("timeout".into());
                args.push(sec.to_string());
            }
            args.push("-exist".into());
        }
        Action::Remove => {
            args.push("del".into());
            args.push(set_name.into());
            args.push(item.clone());
            args.push("-exist".into());
        }
    }

    let output = Command::new("ipset")
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run ipset: {e}"))?;

    if output.status.success() {
        match action {
            Action::Add => match timeout_sec {
                Some(sec) => Ok(format!("add {item} -> {set_name} ({sec}s)")),
                None => Ok(format!("add {item} -> {set_name}")),
            },
            Action::Remove => Ok(format!("remove {item} <- {set_name}")),
        }
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("firewall backend error: {stderr}"))
    }
}

fn consume_reader<R: io::Read, F: FnMut(&str)>(reader: R, mut on_line: F) {
    let mut buf = BufReader::new(reader);
    let mut line = String::new();
    loop {
        line.clear();
        match buf.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => on_line(&line),
            Err(e) => {
                log::warn!("stream read error: {e}");
                break;
            }
        }
    }
}

mod transport {
    use super::consume_reader;
    use std::io;
    use std::net::{TcpListener, UdpSocket};

    pub fn listen<F>(endpoint: &str, mut on_line: F) -> io::Result<()>
    where
        F: FnMut(&str),
    {
        if let Some(addr) = endpoint.strip_prefix("tcp:") {
            return listen_tcp(addr, &mut on_line);
        }
        if let Some(addr) = endpoint.strip_prefix("udp:") {
            return listen_udp(addr, &mut on_line);
        }
        if let Some(sock_path) = endpoint.strip_prefix("unix:") {
            return listen_unix(sock_path, &mut on_line);
        }

        #[cfg(unix)]
        {
            listen_unix(endpoint, &mut on_line)
        }
        #[cfg(not(unix))]
        {
            listen_udp(endpoint, &mut on_line)
        }
    }

    fn listen_tcp<F: FnMut(&str)>(addr: &str, on_line: &mut F) -> io::Result<()> {
        let listener = TcpListener::bind(addr)?;
        log::info!("ipset-proxy listening on tcp://{addr} (one-way)");
        for conn in listener.incoming() {
            match conn {
                Ok(stream) => consume_reader(stream, &mut *on_line),
                Err(e) => log::warn!("tcp accept error: {e}"),
            }
        }
        Ok(())
    }

    fn listen_udp<F: FnMut(&str)>(addr: &str, on_line: &mut F) -> io::Result<()> {
        let sock = UdpSocket::bind(addr)?;
        log::info!("ipset-proxy listening on udp://{addr} (one-way)");
        let mut buf = [0u8; 2048];
        loop {
            match sock.recv_from(&mut buf) {
                Ok((len, _peer)) => {
                    let text = String::from_utf8_lossy(&buf[..len]);
                    for single_line in text.lines() {
                        on_line(single_line);
                    }
                }
                Err(e) => log::warn!("udp recv error: {e}"),
            }
        }
    }

    #[cfg(unix)]
    fn listen_unix<F: FnMut(&str)>(sock_path: &str, on_line: &mut F) -> io::Result<()> {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::path::Path;

        let path = Path::new(sock_path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if path.exists() {
            fs::remove_file(path)?;
        }

        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        log::info!("ipset-proxy listening on unix:{sock_path} (one-way)");

        for conn in listener.incoming() {
            match conn {
                Ok(stream) => consume_reader(stream, &mut *on_line),
                Err(e) => log::warn!("unix accept error: {e}"),
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn listen_unix<F: FnMut(&str)>(sock_path: &str, _on_line: &mut F) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unix socket '{sock_path}' is not supported on this OS"),
        ))
    }
}