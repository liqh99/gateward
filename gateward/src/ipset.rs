use crate::cfg::BlockConfig;
use std::net::IpAddr;
use std::process::Command;

pub fn block_ip(block: &BlockConfig, ip_str: &str, timeout_sec: u64) {
    let addr: IpAddr = match ip_str.parse() {
        Ok(a) => a,
        Err(e) => {
            log::warn!("invalid ip format '{ip_str}': {e}");
            return;
        }
    };

    let set_name = match addr {
        IpAddr::V4(_) => &block.ip_set_v4,
        IpAddr::V6(_) => &block.ip_set_v6,
    };

    if set_name.is_empty() {
        return;
    }

    let res = Command::new("ipset")
        .args([
            "add",
            set_name,
            &addr.to_string(),
            "timeout",
            &timeout_sec.to_string(),
            "-exist",
        ])
        .output();

    match res {
        Ok(out) if out.status.success() => {
            log::info!("ipset add {addr} -> {set_name} timeout={timeout_sec}s");
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            log::error!(
                "ipset add {addr} -> {set_name} failed (code={:?}): {}",
                out.status.code(),
                stderr.trim()
            );
        }
        Err(e) => {
            log::error!("execute ipset command failed: {e}");
        }
    }
}