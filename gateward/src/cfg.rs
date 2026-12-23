use serde::Deserialize;
use std::{error::Error, fs::File, io::BufReader, sync::LazyLock};

pub static APP_CFG: LazyLock<AppConfig> = LazyLock::new(|| match AppConfig::new() {
    Ok(cfg) => cfg,
    Err(e) => {
        log::error!("error in load app config!{e}");
        panic!("error in load app config!{e}");
    }
});

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub tick_sec: u64,
    pub policy: PolicyConfig,
    pub block: BlockConfig,
    pub log_files: Vec<LogFileConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    pub danger: DangerPolicy,
    pub auth: StatusPolicy,
    pub noise: StatusPolicy,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DangerPolicy {
    pub paths: Vec<String>,
    pub win_sec: u64,
    pub ban_hits: u32,
    pub step_ban_sec: u64,
    pub max_ban_sec: u64,
    pub hit_reset_sec: u64,
    pub ban_reset_sec: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusPolicy {
    pub statuses: Vec<u16>,
    pub win_sec: u64,
    pub ban_hits: u32,
    pub ban_sec: u64,
    pub hit_reset_sec: u64,
    pub ban_reset_sec: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockConfig {
    pub ip_set_v4: String,
    pub ip_set_v6: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LogFileConfig {
    pub path: String,
    pub line_re: String,
}

impl AppConfig {
    fn new() -> Result<Self, Box<dyn Error>> {
        let mut cfg_file = std::env::current_exe()?;
        cfg_file.pop();
        cfg_file.push("assets");
        cfg_file.push("config.yaml");

        let file = File::open(&cfg_file)?;
        let rdr = BufReader::new(file);
        let cfg: AppConfig = serde_yaml::from_reader(rdr)?;

        Ok(cfg)
    }
}
