use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use snafu::prelude::*;
use tokio::process::Command;
use tokio::sync::RwLock;
use tokio::time::interval;
use tracing::{info, warn};

use crate::model::PeerInfo;

/// A periodically-refreshed snapshot of the tailnet, derived from
/// `tailscale status --json`.
#[derive(Debug, Default)]
pub struct PeersSnapshot {
    by_ip: HashMap<IpAddr, PeerInfo>,
    by_fqdn: HashMap<String, Vec<IpAddr>>,
    /// Short hostname (first MagicDNS label) -> addresses.
    by_short: HashMap<String, Vec<IpAddr>>,
    /// One entry per node (both IPv4 and IPv6 addresses are in `PeerInfo::addrs`).
    nodes: Vec<PeerInfo>,
    magic_suffix: Option<String>,
    tailnet: Option<String>,
    self_ips: Vec<IpAddr>,
}

impl PeersSnapshot {
    /// Resolve a peer by MagicDNS name, short hostname, or `<hostname>.local`.
    pub fn addrs_for_name(&self, name: &str) -> Option<&[IpAddr]> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return None;
        }
        if let Some(addrs) = self.by_fqdn.get(&name) {
            return Some(addrs);
        }
        if let Some(rest) = name.strip_suffix(".local") {
            if let Some(addrs) = self.by_fqdn.get(rest) {
                return Some(addrs);
            }
            if !rest.contains('.') {
                return self.by_short.get(rest).map(Vec::as_slice);
            }
        }
        if !name.contains('.') {
            return self.by_short.get(&name).map(Vec::as_slice);
        }
        None
    }

    pub fn magic_suffix(&self) -> Option<&str> {
        self.magic_suffix.as_deref()
    }

    pub fn tailnet(&self) -> Option<&str> {
        self.tailnet.as_deref()
    }

    pub fn self_ips(&self) -> &[IpAddr] {
        &self.self_ips
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerInfo> {
        self.nodes.iter()
    }
}

#[derive(Deserialize)]
struct TailscaleStatus {
    #[serde(rename = "Self")]
    this: StatusNode,
    #[serde(rename = "Peer")]
    peers: HashMap<String, StatusNode>,
    #[serde(rename = "MagicDNSSuffix", default)]
    magic_dns_suffix: String,
    #[serde(rename = "CurrentTailnet")]
    current_tailnet: Option<CurrentTailnet>,
    #[serde(rename = "User", default)]
    users: HashMap<String, StatusUser>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CurrentTailnet {
    name: Option<String>,
    magic_dns_suffix: Option<String>,
}

#[derive(Deserialize)]
struct StatusNode {
    #[serde(rename = "HostName")]
    host_name: String,
    #[serde(rename = "DNSName")]
    dns_name: String,
    #[serde(rename = "OS")]
    os: String,
    #[serde(rename = "UserID")]
    user_id: Option<u64>,
    #[serde(rename = "Online")]
    online: Option<bool>,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Vec<String>,
    #[serde(rename = "Tags", default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct StatusUser {
    #[serde(rename = "ID")]
    id: u64,
    #[serde(rename = "LoginName")]
    login_name: Option<String>,
    #[serde(rename = "DisplayName")]
    display_name: Option<String>,
}

/// Shared accessor for the current tailnet snapshot. The polling task keeps it
/// up to date.
pub type SharedPeers = Arc<RwLock<PeersSnapshot>>;

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

pub async fn fetch_snapshot() -> Result<PeersSnapshot> {
    let mut cmd = Command::new("tailscale");
    // The CLI ignores TS_SOCKET on its own, so pass it explicitly when set.
    if let Some(socket) = std::env::var_os("TS_SOCKET") {
        let socket = socket.to_string_lossy();
        if !socket.is_empty() {
            cmd.arg(format!("--socket={socket}"));
        }
    }
    let out = cmd
        .arg("status")
        .arg("--json")
        .output()
        .await
        .whatever_context("error running tailscale status")?;
    if !out.status.success() {
        whatever!(
            "tailscale status failed ({}); stdout: {}; stderr: {}",
            out.status,
            output_preview(&out.stdout),
            output_preview(&out.stderr)
        );
    }
    let status: TailscaleStatus = match serde_json::from_slice(&out.stdout) {
        Ok(status) => status,
        Err(e) => {
            whatever!(
                "error parsing tailscale status json: {e}; stdout: {}",
                output_preview(&out.stdout)
            )
        }
    };
    Ok(build_snapshot(status))
}

/// Trim captured command output for an error message, bounding its length.
fn output_preview(bytes: &[u8]) -> String {
    const LIMIT: usize = 4096;
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.chars().count() <= LIMIT {
        text.to_string()
    } else {
        let start: String = text.chars().take(LIMIT).collect();
        format!("{start}… (truncated, {} chars)", text.chars().count())
    }
}

#[allow(clippy::field_reassign_with_default)]
fn build_snapshot(status: TailscaleStatus) -> PeersSnapshot {
    let mut snap = PeersSnapshot::default();
    snap.magic_suffix = status
        .current_tailnet
        .as_ref()
        .and_then(|ct| ct.magic_dns_suffix.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| normalize_fqdn(&status.magic_dns_suffix))
        .or_else(|| {
            status
                .current_tailnet
                .as_ref()
                .and_then(|ct| ct.name.clone())
                .and_then(|n| normalize_fqdn(&n))
        });
    snap.tailnet = status
        .current_tailnet
        .as_ref()
        .and_then(|ct| ct.name.clone());
    let user_names: HashMap<u64, Option<String>> = status
        .users
        .into_values()
        .map(|u| (u.id, u.display_name.or(u.login_name)))
        .collect();

    let mut nodes: Vec<(StatusNode, bool)> = Vec::with_capacity(status.peers.len() + 1);
    nodes.push((status.this, true));
    for node in status.peers.into_values() {
        nodes.push((node, false));
    }

    for (node, is_self) in nodes {
        let ips: Vec<IpAddr> = node
            .tailscale_ips
            .iter()
            .filter_map(|s| IpAddr::from_str(s).ok())
            .collect();
        let info = PeerInfo {
            hostname: display_hostname(&node),
            os: node.os.clone(),
            user: node
                .user_id
                .and_then(|uid| user_names.get(&uid).cloned().flatten()),
            online: node.online.unwrap_or(false),
            addrs: ips.clone(),
        };
        let fqdn = normalize_fqdn(&node.dns_name).unwrap_or_else(|| info.hostname.clone());
        let short = fqdn
            .split('.')
            .next()
            .filter(|label| !label.is_empty())
            .map(str::to_string);
        for ip in &ips {
            snap.by_ip.insert(*ip, info.clone());
        }
        let entry = snap.by_fqdn.entry(fqdn).or_default();
        entry.extend(ips.iter().copied());
        if let Some(short) = short {
            snap.by_short
                .entry(short)
                .or_default()
                .extend(ips.iter().copied());
        }
        if is_self {
            snap.self_ips = ips;
        }
        // Mullvad exit nodes are infrastructure, not tailnet clients, so keep
        // them out of the per-client policy list. They remain resolvable by IP
        // and MagicDNS name above.
        if is_self || !is_mullvad_exit_node(&node) {
            snap.nodes.push(info);
        }
    }
    snap
}

fn is_mullvad_exit_node(node: &StatusNode) -> bool {
    node.tags.iter().any(|t| t == "tag:mullvad-exit-node")
        || node
            .dns_name
            .to_ascii_lowercase()
            .contains(".mullvad.ts.net")
}

/// Tailscale nodes such as iOS devices report `HostName` as "localhost"; fall
/// back to the first MagicDNS label so peers remain distinguishable.
fn display_hostname(node: &StatusNode) -> String {
    let generic = node.host_name.is_empty() || node.host_name.eq_ignore_ascii_case("localhost");
    if !generic {
        return node.host_name.clone();
    }
    let label = node
        .dns_name
        .trim()
        .trim_end_matches('.')
        .split('.')
        .next()
        .unwrap_or_default();
    if label.is_empty() {
        node.host_name.clone()
    } else {
        label.to_string()
    }
}

fn normalize_fqdn(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() { None } else { Some(s) }
}

/// Spawn the polling loop that keeps `shared` up to date, one poll every
/// `every` seconds (default 30s).
pub async fn run_poller(shared: SharedPeers, every: Duration) {
    refresh(&shared).await;
    let mut tick = interval(every.max(Duration::from_secs(5)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        refresh(&shared).await;
    }
}

async fn refresh(shared: &SharedPeers) {
    match fetch_snapshot().await {
        Ok(snap) => {
            let prev = shared.read().await.magic_suffix().map(String::from);
            *shared.write().await = snap;
            let now = shared.read().await.magic_suffix().map(String::from);
            if prev != now {
                info!(magic_dns_suffix = ?now, "tailnet poll updated");
            }
        }
        Err(e) => warn!(error = %e, "tailscale status poll failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_status() -> serde_json::Value {
        json!({
            "MagicDNSSuffix": "example-tailnet.ts.net.",
            "CurrentTailnet": {
                "Name": "alice@example.com",
                "MagicDNSSuffix": "example-tailnet.ts.net.",
                "MagicDNSEnabled": true
            },
            "Self": {
                "HostName": "server",
                "DNSName": "server.example-tailnet.ts.net.",
                "OS": "linux",
                "UserID": 1,
                "Online": true,
                "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1111:2222"]
            },
            "Peer": {
                "nodekey:abc": {
                    "HostName": "laptop",
                    "DNSName": "laptop.example-tailnet.ts.net.",
                    "OS": "iOS",
                    "UserID": 2,
                    "Online": false,
                    "TailscaleIPs": ["100.104.105.106", "fd7a:115c:a1e0::3333:4444"]
                },
                "nodekey:mullvad": {
                    "HostName": "us-lax-wg-402",
                    "DNSName": "us-lax-wg-402.mullvad.ts.net.",
                    "OS": "",
                    "Online": true,
                    "TailscaleIPs": ["100.75.147.32"],
                    "Tags": ["tag:mullvad-exit-node"]
                },
                "nodekey:ios": {
                    "HostName": "localhost",
                    "DNSName": "iphone183.example-tailnet.ts.net.",
                    "OS": "iOS",
                    "UserID": 2,
                    "Online": true,
                    "TailscaleIPs": ["100.92.168.17", "fd7a:115c:a1e0::4701:a8ae"]
                }
            },
            "User": {
                "1": {"ID": 1, "LoginName": "alice@example.com"},
                "2": {"ID": 2, "LoginName": "alice+laptop@example.com"}
            }
        })
    }

    #[test]
    fn parses_status() {
        let status: TailscaleStatus = serde_json::from_value(sample_status()).unwrap();
        let snap = build_snapshot(status);
        let server: IpAddr = "100.101.102.103".parse().unwrap();
        let server_entry = snap
            .peers()
            .find(|p| p.addrs.contains(&server))
            .expect("server in snapshot");
        assert_eq!(server_entry.hostname, "server");
        assert_eq!(server_entry.user.as_deref(), Some("alice@example.com"));
        assert_eq!(
            snap.addrs_for_name("laptop.example-tailnet.ts.net"),
            Some(
                &vec![
                    "100.104.105.106".parse::<IpAddr>().unwrap(),
                    "fd7a:115c:a1e0::3333:4444".parse::<IpAddr>().unwrap(),
                ][..]
            )
        );
        assert_eq!(snap.magic_suffix(), Some("example-tailnet.ts.net"));
        assert_eq!(
            snap.self_ips(),
            &[
                server,
                "fd7a:115c:a1e0::1111:2222".parse::<IpAddr>().unwrap(),
            ]
        );

        // Mullvad exit nodes are excluded from the client list but still
        // resolvable by their MagicDNS name.
        assert!(snap.peers().all(|p| p.hostname != "us-lax-wg-402"));
        assert_eq!(
            snap.addrs_for_name("us-lax-wg-402.mullvad.ts.net"),
            Some(&vec!["100.75.147.32".parse::<IpAddr>().unwrap()][..])
        );

        // iOS reports HostName "localhost"; use the MagicDNS label instead.
        let iphone = snap
            .peers()
            .find(|p| p.hostname == "iphone183")
            .expect("iphone in snapshot");
        assert_eq!(iphone.os, "iOS");

        // Short and .local names resolve to the same peer as the FQDN.
        let iphone_fqdn = snap.addrs_for_name("iphone183.example-tailnet.ts.net");
        assert!(iphone_fqdn.is_some());
        assert_eq!(snap.addrs_for_name("iphone183"), iphone_fqdn);
        assert_eq!(snap.addrs_for_name("iphone183.local"), iphone_fqdn);
        assert_eq!(snap.addrs_for_name("IPHONE183."), iphone_fqdn);
        assert!(snap.addrs_for_name("unknown-host").is_none());
    }

    #[test]
    fn previews_command_output() {
        assert_eq!(output_preview(b"  no daemon  \n"), "no daemon");
        let long = "a".repeat(5000);
        let preview = output_preview(long.as_bytes());
        assert!(preview.contains("truncated"));
        assert!(preview.chars().count() < long.len());
    }
}
