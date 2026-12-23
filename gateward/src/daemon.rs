use crate::cfg::APP_CFG;
use crate::core::PolicyCore;
use crate::ipset;
use crate::scanner::LogScanner;
use std::thread;
use std::time::Duration;

pub fn run() {
    let cfg = &*APP_CFG;

    let mut scanner =
        LogScanner::from_config(&cfg.log_files).expect("invalid log regex in config");
    let mut policy_core =
        PolicyCore::from_policy(&cfg.policy).expect("invalid danger path regex in config");

    let tick = Duration::from_secs(cfg.tick_sec.max(1));
    log::info!("fail2ban daemon started, tick={}s", tick.as_secs());

    loop {
        let lines = scanner.scan();
        if !lines.is_empty() {
            let decisions = policy_core.process_lines(&lines, &cfg.policy);
            for d in decisions {
                log::info!(
                    "ban ip={} reason={} duration={}s",
                    d.ip,
                    d.reason,
                    d.ban_sec
                );
                ipset::block_ip(&cfg.block, &d.ip, d.ban_sec);
            }
        }

        policy_core.cleanup(&cfg.policy);
        thread::sleep(tick);
    }
}