use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use snafu::prelude::*;

use crate::model::BlockMode;

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

/// Environment variable that overrides `web.auth_token`.
pub const AUTH_TOKEN_ENV: &str = "TAILBLOCKDNS_AUTH_TOKEN";
/// Environment variable that overrides `web.bind`.
pub const WEB_BIND_ENV: &str = "TAILBLOCKDNS_WEB_BIND";

fn default_refresh() -> Duration {
    Duration::from_secs(86_400)
}

fn default_timeout() -> Duration {
    Duration::from_secs(5)
}

/// Deserialize an integer number of seconds into a [`Duration`].
fn deserialize_secs<'de, D>(deserializer: D) -> std::result::Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Duration::from_secs(u64::deserialize(deserializer)?))
}

fn default_port() -> u16 {
    8477
}

fn default_dns_port() -> u16 {
    53
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_port")]
    pub port: u16,
    /// Address to bind the web UI to. Defaults to the first Tailscale IPv4, or
    /// loopback when none is available. Set `127.0.0.1` when fronted by
    /// Tailscale Serve.
    #[serde(default)]
    pub bind: Option<IpAddr>,
    pub auth_token: String,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            port: default_port(),
            bind: None,
            auth_token: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsConfig {
    /// Addresses to bind the DNS server to. An empty list uses this node's
    /// Tailscale IPs. Entries may be `host:port`, `ip:port`, or a bare host/IP
    /// (which uses `port`).
    #[serde(default)]
    pub addrs: Vec<String>,
    /// DNS port used for auto-discovered addresses and entries without a port.
    #[serde(default = "default_dns_port")]
    pub port: u16,
    #[serde(default = "default_upstream")]
    pub upstream: String,
    #[serde(
        rename = "timeout_secs",
        default = "default_timeout",
        deserialize_with = "deserialize_secs"
    )]
    pub timeout: Duration,
    #[serde(default)]
    pub block_mode: BlockMode,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            addrs: Vec::new(),
            port: default_dns_port(),
            upstream: default_upstream(),
            timeout: default_timeout(),
            block_mode: BlockMode::default(),
        }
    }
}

fn default_upstream() -> String {
    "cloudflare".to_string()
}

fn default_enabled() -> bool {
    true
}

/// A blocklist declared in the config file and seeded at startup.
#[derive(Debug, Clone, Deserialize)]
pub struct SeedBlocklist {
    pub name: String,
    pub url: String,
    /// One of `auto`, `hosts`, `domains`, `rpz`, or `adblock`. Defaults to auto.
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(
        rename = "list_refresh_interval_secs",
        default = "default_refresh",
        deserialize_with = "deserialize_secs"
    )]
    pub list_refresh_interval: Duration,
    /// Blocklists added to the in-memory state on every startup.
    #[serde(default)]
    pub blocklists: Vec<SeedBlocklist>,
}

fn auth_token_from_env() -> Option<String> {
    std::env::var_os(AUTH_TOKEN_ENV)
        .map(|token| token.to_string_lossy().into_owned())
        .filter(|token| !token.is_empty())
}

impl AppConfig {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).whatever_context("filed to read config file")?;
        let mut cfg: AppConfig =
            toml::from_str(&raw).whatever_context("failed to parse config file")?;
        if let Some(token) = auth_token_from_env() {
            cfg.web.auth_token = token;
        }
        if let Ok(bind) = std::env::var(WEB_BIND_ENV)
            && !bind.is_empty()
        {
            cfg.web.bind = Some(
                bind.parse::<IpAddr>()
                    .with_whatever_context(|_| format!("invalid IP in {WEB_BIND_ENV}"))?,
            );
        }
        if cfg.web.auth_token.is_empty() {
            whatever!(
                "web.auth_token must be set in the config file or via the {AUTH_TOKEN_ENV} \
                 environment variable (the token used to manage the UI)"
            );
        }
        Ok(cfg)
    }

    pub fn upstream(&self) -> Result<Upstream> {
        match self.dns.upstream.as_str() {
            "cloudflare" => Ok(Upstream::Cloudflare),
            "quad9" => Ok(Upstream::Quad9),
            other => {
                whatever!("unsupported upstream `{other}` (expected \"cloudflare\" or \"quad9\")")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    Cloudflare,
    Quad9,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations_from_integer_seconds() {
        let cfg: AppConfig = toml::from_str(
            r#"
list_refresh_interval_secs = 123
[web]
auth_token = "x"
[dns]
timeout_secs = 7
"#,
        )
        .unwrap();
        assert_eq!(cfg.list_refresh_interval, Duration::from_secs(123));
        assert_eq!(cfg.dns.timeout, Duration::from_secs(7));
    }

    #[test]
    fn parses_seed_blocklists() {
        let cfg: AppConfig = toml::from_str(
            r#"
[web]
auth_token = "x"

[[blocklists]]
name = "a"
url = "https://example.test/a"

[[blocklists]]
name = "b"
url = "https://example.test/b"
format = "rpz"
enabled = false
"#,
        )
        .unwrap();
        assert_eq!(cfg.blocklists.len(), 2);
        assert_eq!(cfg.blocklists[0].format, None);
        assert!(cfg.blocklists[0].enabled);
        assert_eq!(cfg.blocklists[1].format.as_deref(), Some("rpz"));
        assert!(!cfg.blocklists[1].enabled);
    }

    #[test]
    fn example_config_parses() {
        let raw = include_str!("../config.toml.example");
        let _: AppConfig = toml::from_str(raw).unwrap();
    }

    #[test]
    fn dns_port_defaults_and_parses() {
        let cfg: AppConfig = toml::from_str("[web]\nauth_token = \"x\"\n").unwrap();
        assert_eq!(cfg.dns.port, 53);
        assert_eq!(cfg.web.bind, None);
        let cfg: AppConfig = toml::from_str(
            "[web]\nauth_token = \"x\"\nbind = \"127.0.0.1\"\n[dns]\nport = 5354\n",
        )
        .unwrap();
        assert_eq!(cfg.dns.port, 5354);
        assert_eq!(cfg.web.bind, Some("127.0.0.1".parse().unwrap()));
    }
}
