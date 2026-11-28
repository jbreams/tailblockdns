mod blocklist;
mod config;
mod dns;
mod model;
mod state;
mod tailnet;
mod web;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hickory_server::Server;
use jiff::Timestamp;
use snafu::prelude::*;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

use crate::blocklist::FetchOutcome;
use crate::config::{AppConfig, SeedBlocklist};
use crate::dns::DnsHandler;
use crate::model::{Blocklist, ListFormat};
use crate::state::AppState;
use crate::tailnet::SharedPeers;

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config.toml"));
    let config = AppConfig::load(&config_path)?;
    info!(path = %config_path.display(), "loaded config");

    // Build the DoH upstream resolver.
    let upstream = config.upstream()?;
    let resolver = state::build_resolver(upstream, config.dns.timeout)?;
    info!(upstream = ?upstream, "built DNS-over-HTTPS upstream resolver");

    // Discover the tailnet and keep it fresh.
    let peers: SharedPeers = Arc::new(RwLock::new(tailnet::PeersSnapshot::default()));
    {
        let snap = tailnet::fetch_snapshot().await;
        match snap {
            Ok(snap) => *peers.write().await = snap,
            Err(e) => {
                warn!(error = %e, "initial tailscale status poll failed (is `tailscale` installed & logged in?)")
            }
        }
    }
    let poll_every = Duration::from_secs(30);
    tokio::spawn(tailnet::run_poller(peers.clone(), poll_every));

    let state = Arc::new(AppState::new(config.clone(), resolver, peers.clone()));
    seed_config_blocklists(&state, &config.blocklists);
    info!("initialized in-memory state");

    // Periodic blocklist refresh.
    let periodic_state = state.clone();
    tokio::spawn(async move {
        refresh_all_lists(&periodic_state).await;
        // Wake often enough to honor per-list expiry hints; each list only
        // refetches when its own next_refresh_at is due.
        let tick_interval = periodic_state
            .config
            .list_refresh_interval
            .clamp(Duration::from_secs(30), Duration::from_secs(300));
        let mut tick = tokio::time::interval(tick_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            refresh_all_lists(&periodic_state).await;
        }
    });

    // Resolve DNS listen addresses.
    let dns_addrs = resolve_dns_addrs(&config, &state, &peers).await;
    let handler = DnsHandler {
        state: state.clone(),
    };
    let mut dns_server = bind_dns_server(handler, &dns_addrs).await?;

    // Web UI address.
    let web_addr = resolve_web_addr(&config, &state, &peers).await;

    // Run both together. The DNS server's handlers live on spawned tasks keyed
    // to the server's join set; `block_until_done` simply waits on them.
    let web_handle = tokio::spawn(web::serve(state.clone(), web_addr));
    info!(web = %web_addr, dns = ?dns_addrs, "tailblockdns running");

    tokio::select! {
        result = dns_server.block_until_done() => {
            if let Err(e) = result {
                error!(error = %e, "DNS server exited with error");
            }
        }
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
        }
    }

    web_handle.abort();
    Ok(())
}

/// Add blocklists declared in the config file to the fresh in-memory state.
fn seed_config_blocklists(state: &AppState, seeds: &[SeedBlocklist]) {
    let mut used: HashSet<String> = state
        .lists_state
        .load()
        .lists
        .iter()
        .map(|list| list.id.clone())
        .collect();

    for (index, seed) in seeds.iter().enumerate() {
        let format = match seed.format.as_deref() {
            None => ListFormat::Auto,
            Some(raw) => match blocklist::parse_format(raw) {
                Some(format) => format,
                None => {
                    warn!(list = %seed.name, format = raw, "unknown blocklist format; skipping seed");
                    continue;
                }
            },
        };
        let id = unique_seed_id(&seed.name, index, &mut used);
        let list = Blocklist {
            id: id.clone(),
            key: 0,
            name: seed.name.clone(),
            url: seed.url.clone(),
            format,
            enabled: seed.enabled,
            last_fetched: None,
            entry_count: None,
            loaded_entries: 0,
            refresh_interval: None,
            next_refresh_at: None,
            etag: None,
            last_modified: None,
        };
        let key = state.add_blocklist(list, Arc::new(Default::default()));
        info!(list = %seed.name, %id, key, enabled = seed.enabled, "pre-seeded blocklist");
    }
}

fn unique_seed_id(name: &str, index: usize, used: &mut HashSet<String>) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let base = slug.trim_matches('-');
    let base = if base.is_empty() {
        format!("seed-{index}")
    } else {
        base.to_string()
    };
    let mut id = base.clone();
    let mut suffix = 2;
    while used.contains(&id) {
        id = format!("{base}-{suffix}");
        suffix += 1;
    }
    used.insert(id.clone());
    id
}

async fn refresh_all_lists(state: &AppState) {
    let config_interval = state.config.list_refresh_interval;
    let now = Timestamp::now();
    let lists = state.lists_state.load().lists.clone();
    for mut list in lists {
        if !list.enabled {
            continue;
        }
        if list.next_refresh_at.is_some_and(|at| at > now) {
            continue;
        }
        match blocklist::fetch_list(
            &list.url,
            list.format,
            list.etag.as_deref(),
            list.last_modified.as_deref(),
        )
        .await
        {
            Ok(FetchOutcome::NotModified) => {
                blocklist::reschedule(&mut list, config_interval);
                state.update_blocklist_meta(&list);
            }
            Ok(FetchOutcome::Fetched {
                entries,
                count,
                meta,
            }) => {
                list.entry_count = Some(count);
                blocklist::apply_fetch_meta(&mut list, &meta, config_interval);
                state.upsert_blocklist(&list, Arc::new(entries));
                info!(list = %list.name, entries = count, "refreshed blocklist");
            }
            Err(e) => warn!(list = %list.name, error = %e, "blocklist refresh failed"),
        }
    }
}

async fn resolve_dns_addrs(
    config: &AppConfig,
    _state: &AppState,
    peers: &SharedPeers,
) -> Vec<SocketAddr> {
    let port = config.dns.port;
    let mut out: Vec<SocketAddr> = Vec::new();
    let use_discovered = config.dns.addrs.is_empty();

    for entry in &config.dns.addrs {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        match resolve_listen_addr(entry, port).await {
            Ok(mut addrs) => out.append(&mut addrs),
            Err(e) => warn!(addr = entry, error = %e, "failed to resolve dns.addrs entry"),
        }
    }

    if use_discovered {
        let ips = peers.read().await.self_ips().to_vec();
        if ips.is_empty() {
            warn!(
                port,
                "no Tailscale IPs discovered; binding loopback until the tailnet is up"
            );
        } else {
            info!(port, "binding DNS to discovered Tailscale IPs");
        }
        out.extend(ips.into_iter().map(|ip| SocketAddr::new(ip, port)));
    }

    out.sort_unstable();
    out.dedup();

    if out.is_empty() {
        warn!(
            port,
            "no DNS listen addresses resolved; binding 127.0.0.1 only"
        );
        out.push(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port,
        ));
    }
    out
}

/// Resolve one `dns.addrs` entry into concrete socket addresses.
///
/// Accepts `ip:port`, `host:port`, a bare IP/host (using `default_port`), and
/// resolves DNS names such as `localhost`.
async fn resolve_listen_addr(entry: &str, default_port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = entry.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, default_port)]);
    }
    // `host:port` (including names such as localhost).
    if let Ok(addrs) = tokio::net::lookup_host(entry).await {
        let addrs: Vec<_> = addrs.collect();
        if !addrs.is_empty() {
            return Ok(addrs);
        }
    }
    // Bare hostname: apply the configured DNS port.
    let with_port = format!("{entry}:{default_port}");
    let addrs: Vec<_> = tokio::net::lookup_host(&with_port).await?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("no addresses found for {entry}"),
        ));
    }
    Ok(addrs)
}

async fn resolve_web_addr(
    config: &AppConfig,
    _state: &AppState,
    peers: &SharedPeers,
) -> SocketAddr {
    let port = config.web.port;
    if let Some(bind) = config.web.bind {
        return SocketAddr::new(bind, port);
    }
    let first_v4 = peers
        .read()
        .await
        .self_ips()
        .iter()
        .find(|ip| ip.is_ipv4())
        .copied();
    match first_v4 {
        Some(ip) => SocketAddr::new(ip, port),
        None => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
    }
}

async fn bind_dns_server(handler: DnsHandler, addrs: &[SocketAddr]) -> Result<Server<DnsHandler>> {
    let mut server = Server::new(handler);
    for addr in addrs {
        let udp = tokio::net::UdpSocket::bind(addr).await.with_whatever_context(|_| {
            format!("failed to bind DNS UDP on {addr} (need root, a privileged port allowance, or CAP_NET_BIND_SERVICE)")
        })?;
        server.register_socket(udp);
        let tcp = tokio::net::TcpListener::bind(addr)
            .await
            .with_whatever_context(|_| format!("failed to bind DNS TCP on {addr}"))?;
        server.register_listener(tcp, Duration::from_secs(10), 4096);
        info!(%addr, "DNS listener bound (UDP+TCP)");
    }
    Ok(server)
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,hickory_server=warn,tailblockdns=debug")
            }),
        )
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_listen_addr_forms() {
        assert_eq!(
            resolve_listen_addr("127.0.0.1:5353", 53).await.unwrap(),
            vec!["127.0.0.1:5353".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve_listen_addr("127.0.0.1", 5354).await.unwrap(),
            vec!["127.0.0.1:5354".parse::<SocketAddr>().unwrap()]
        );
        let localhost = resolve_listen_addr("localhost", 5355).await.unwrap();
        assert!(!localhost.is_empty());
        assert!(localhost.iter().all(|addr| addr.port() == 5355));
    }
}
