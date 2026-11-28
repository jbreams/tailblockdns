use std::net::IpAddr;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Stable internal key for a blocklist. External (wire) IDs stay strings.
pub type ListId = u32;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    pub hostname: String,
    pub os: String,
    pub user: Option<String>,
    pub online: bool,
    pub addrs: Vec<IpAddr>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ListFormat {
    /// hosts file format: `<ip> <domain>` lines.
    #[default]
    Hosts,
    /// One domain per line.
    Domains,
    /// RPZ zone format: `<domain> CNAME .` lines (a `.` target means block).
    Rpz,
    /// Adblock-style domain rules such as `||example.com^`.
    Adblock,
    /// Detect per line: IP-first lines are treated as hosts entries.
    Auto,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Blocklist {
    /// External ID used by the HTTP API and UI.
    pub id: String,
    /// Internal numeric key used by state, policies, and the trie.
    #[serde(default, skip)]
    pub key: ListId,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub format: ListFormat,
    pub enabled: bool,
    pub last_fetched: Option<Timestamp>,
    pub entry_count: Option<u64>,
    /// Number of domains from this list currently loaded into the trie.
    #[serde(default, skip)]
    pub loaded_entries: usize,
    /// Suggested refresh interval from the list's `; Expires:`/SOA metadata.
    #[serde(default, skip)]
    pub refresh_interval: Option<Duration>,
    /// Instant at which this list is next due for refresh.
    #[serde(default, skip)]
    pub next_refresh_at: Option<Timestamp>,
    /// HTTP validators used for conditional refreshes.
    #[serde(default, skip)]
    pub etag: Option<String>,
    #[serde(default, skip)]
    pub last_modified: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum BlockMode {
    #[default]
    NXDomain,
    Sinkhole,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientPolicy {
    /// `None` is the catch-all policy applied to any client without an explicit policy.
    pub client_ip: Option<IpAddr>,
    pub blocklist_ids: Vec<ListId>,
}
