//! Private pipe format shared by prefixdctl and the standalone router reader.
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, num::NonZeroU16};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LiveRules {
    pub schema: Schema,
    pub pop: String,
    pub listed_at: Timestamp,
    pub rules: Vec<LiveRule>,
}

#[derive(Deserialize, Serialize)]
pub enum Schema {
    #[serde(rename = "prefixd-router-rules-v1")]
    V1,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LiveRule {
    pub mitigation_id: Uuid,
    pub expires_at: Timestamp,
    pub expected: Expected,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Expected {
    UdpDiscard { host: IpAddr, port: NonZeroU16 },
    Unsupported,
}

pub fn valid_pop(pop: &str) -> bool {
    !pop.trim().is_empty() && pop != "all" && !pop.chars().any(char::is_control)
}

impl LiveRules {
    pub fn validate(&self, now: Timestamp) -> Result<(), &'static str> {
        if !valid_pop(&self.pop) {
            return Err("invalid controller POP");
        }
        if self.rules.len() > 512 {
            return Err("more than 512 live rules; refusing a partial check");
        }
        let mut ids = HashSet::with_capacity(self.rules.len());
        if self.rules.iter().any(|r| !ids.insert(r.mitigation_id)) {
            return Err("duplicate mitigation ID");
        }
        self.check_time(now)
    }

    pub fn check_time(&self, now: Timestamp) -> Result<(), &'static str> {
        if !(SignedDuration::ZERO..SignedDuration::from_secs(30)).contains(&(now - self.listed_at))
        {
            return Err("live rule list is stale or from the future; list again");
        }
        Ok(())
    }
}
