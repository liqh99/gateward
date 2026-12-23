use crate::cfg::{DangerPolicy, PolicyConfig, StatusPolicy};
use crate::scanner::ParsedLine;
use regex::Regex;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct BanDecision {
    pub ip: String,
    pub ban_sec: u64,
    pub reason: &'static str,
}

#[derive(Default)]
struct Counter {
    hits: u32,
    last_hit_at: u64,
    has_banned: bool,
}

impl Counter {
    fn refresh_reset(&mut self, now: u64, hit_reset_sec: u64, ban_reset_sec: u64) {
        if self.hits == 0 {
            return;
        }
        let limit = if self.has_banned {
            ban_reset_sec
        } else {
            hit_reset_sec
        };
        if now.saturating_sub(self.last_hit_at) >= limit {
            self.hits = 0;
            self.has_banned = false;
        }
    }

    fn record_hit(&mut self, now: u64) {
        self.hits += 1;
        self.last_hit_at = now;
    }
}

#[derive(Default)]
struct IpCounters {
    danger: Counter,
    auth: Counter,
    noise: Counter,
}

pub struct PolicyCore {
    danger_res: Vec<Regex>,
    states: HashMap<String, IpCounters>,
}

impl PolicyCore {
    pub fn from_policy(policy: &PolicyConfig) -> Result<Self, regex::Error> {
        let mut danger_res = Vec::with_capacity(policy.danger.paths.len());
        for p in &policy.danger.paths {
            danger_res.push(Regex::new(p)?);
        }
        Ok(Self {
            danger_res,
            states: HashMap::new(),
        })
    }

    pub fn process_lines(
        &mut self,
        lines: &[ParsedLine],
        policy: &PolicyConfig,
    ) -> Vec<BanDecision> {
        let now = now_sec();
        let mut decisions = Vec::new();

        for line in lines {
            if let Some(d) = self.eval_one(line, policy, now) {
                decisions.push(d);
            }
        }
        decisions
    }

    pub fn cleanup(&mut self, policy: &PolicyConfig) {
        let now = now_sec();
        self.states.retain(|_, c| {
            c.danger.refresh_reset(
                now,
                policy.danger.hit_reset_sec,
                policy.danger.ban_reset_sec,
            );
            c.auth
                .refresh_reset(now, policy.auth.hit_reset_sec, policy.auth.ban_reset_sec);
            c.noise.refresh_reset(
                now,
                policy.noise.hit_reset_sec,
                policy.noise.ban_reset_sec,
            );
            c.danger.hits > 0 || c.auth.hits > 0 || c.noise.hits > 0
        });
    }

    fn eval_one(
        &mut self,
        line: &ParsedLine,
        policy: &PolicyConfig,
        now: u64,
    ) -> Option<BanDecision> {
        let counters = self.states.entry(line.ip.clone()).or_default();

        let is_danger = self.danger_res.iter().any(|re| re.is_match(&line.path));
        if is_danger {
            counters.danger.refresh_reset(
                now,
                policy.danger.hit_reset_sec,
                policy.danger.ban_reset_sec,
            );
            counters.danger.record_hit(now);
            if let Some(ban_sec) = calc_danger_ban(counters.danger.hits, &policy.danger) {
                counters.danger.has_banned = true;
                return Some(BanDecision {
                    ip: line.ip.clone(),
                    ban_sec,
                    reason: "danger",
                });
            }
            return None;
        }

        if policy.auth.statuses.contains(&line.status) {
            counters
                .auth
                .refresh_reset(now, policy.auth.hit_reset_sec, policy.auth.ban_reset_sec);
            counters.auth.record_hit(now);
            if let Some(ban_sec) = calc_status_ban(counters.auth.hits, &policy.auth) {
                counters.auth.has_banned = true;
                return Some(BanDecision {
                    ip: line.ip.clone(),
                    ban_sec,
                    reason: "auth",
                });
            }
            return None;
        }

        if policy.noise.statuses.contains(&line.status) {
            counters.noise.refresh_reset(
                now,
                policy.noise.hit_reset_sec,
                policy.noise.ban_reset_sec,
            );
            counters.noise.record_hit(now);
            if let Some(ban_sec) = calc_status_ban(counters.noise.hits, &policy.noise) {
                counters.noise.has_banned = true;
                return Some(BanDecision {
                    ip: line.ip.clone(),
                    ban_sec,
                    reason: "noise",
                });
            }
        }

        None
    }
}

fn calc_danger_ban(current_hits: u32, p: &DangerPolicy) -> Option<u64> {
    if current_hits < p.ban_hits {
        return None;
    }
    let steps = (current_hits - p.ban_hits + 1) as u64;
    Some(steps.saturating_mul(p.step_ban_sec).min(p.max_ban_sec))
}

fn calc_status_ban(current_hits: u32, p: &StatusPolicy) -> Option<u64> {
    if current_hits < p.ban_hits {
        return None;
    }
    Some(p.ban_sec)
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}