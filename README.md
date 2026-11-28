# tailblockdns

A caching DNS server for your Tailscale tailnet with **per-client blocklist
policies**. Run it on one tailnet node, point the tailnet's DNS at that node,
and every client resolves through it:

- **Blocking** — each tailnet client has its own set of enabled blocklists
  (adware/malware lists), editable live in a small web UI. `example.com` can be
  blocked for your phone but allowed for your laptop.
- **Encrypted upstream** — every non-blocked query is sent over **DNS-over-HTTPS**
  to Cloudflare 1.1.1.1 or Quad9, and answers are cached with TTL/negative
  caching.
- **MagicDNS without a loop** — `*.ts.net` names, short hostnames, and
  `<hostname>.local` are answered directly from the live `tailscale status`
  peer map, so the node never recurses into itself (and MagicDNS can be
  disabled if you need all queries to hit per-client policies).
- **In-memory state** — blocklist config and per-client policies live in
  memory and start fresh on every boot. Enabled lists are re-fetched on startup
  and periodically, so blocking behavior recovers automatically; list/policy
  edits made in the UI do not survive a restart.

## Architecture

One Rust binary, two listeners sharing one `AppState`:

```
tailnet clients ──► DNS server (UDP/TCP :53 on Tailscale IPs)
                        │
                        ├─ ts.net name ──► peers map (tailscale status --json)
                        ├─ blocked name ─► NXDOMAIN / sinkhole (per client policy)
                        └─ everything ───► hickory-resolver ── DoH ──► 1.1.1.1 / quad9
                                              └─ TTL cache

web UI (TCP 8xxx on Tailscale IP, token auth) ──► config API ──► in-memory state
```

- `src/dns/` — the `RequestHandler`: tailnet zone, per-client blocklist
  evaluation, upstream forwarding.
- `src/blocklist.rs` — hosts/plain-domain/RPZ/adblock parsers + a domain-suffix trie that
  makes `ads.example.com` and every subdomain match.
- `src/tailnet.rs` — polls `tailscale status --json`; source of the client list
  and the ts.net answers.
- `src/state.rs` — shared in-memory state + policy evaluation (`policy_lists_for`).
- `src/web.rs` + `ui/index.html` — axum API and the embedded single-page UI.

## Build

Requires Rust.

```sh
cargo build --release
```

## Docker (Tailscale sidecar)

`Dockerfile`, `docker-compose.yml`, and `.env.example` run the app behind a
Tailscale sidecar that shares its network namespace, so the app binds DNS
directly on the node's Tailscale IPs. The UI is exposed through **Tailscale
Serve** over HTTPS (no extra port).

```sh
cp .env.example .env                 # set TS_AUTHKEY + TAILBLOCKDNS_AUTH_TOKEN
cp config.toml.example config.toml   # keep dns.addrs = []
docker compose up -d --build
```

Then verify the node and point the tailnet at it:

```sh
docker compose exec tailscale tailscale status
# Tailscale admin -> DNS -> Custom nameservers: add this node's 100.x IP
```

Open the UI at `https://tailblockdns.<your-tailnet>.ts.net` (enable
**HTTPS Certificates** in the Tailscale admin console's DNS settings). The
sidecar's `tailscale/serve.json` terminates TLS and proxies to the app on
`127.0.0.1:8477`; the app is bound to loopback via `TAILBLOCKDNS_WEB_BIND`.

Notes:

- The app runs `tailscale status --json`; the image includes the `tailscale`
  CLI and talks to the sidecar over the shared `tailscale-socket` volume. Both
  containers use `TS_SOCKET=/var/run/tailscale/api.sock`; the app passes it as
  `tailscale --socket=...` (the CLI does not read `TS_SOCKET` itself).
- Keep `dns.addrs = []` in Docker, otherwise DNS binds loopback inside
  the sidecar namespace and tailnet clients cannot reach it. The port comes
  from `dns.port` (default `53`).
- Tailscale state persists in the `tailscale-state` volume, so restarts do not
  re-register the node. The compose file still expects `TS_AUTHKEY` to be set
  in `.env`.
- To skip Serve and expose the UI directly, drop `TS_SERVE_CONFIG` and the
  `./tailscale` mount from the sidecar, and remove `TAILBLOCKDNS_WEB_BIND` so
  the app binds the node's Tailscale IP (UI at `http://<node-ip>:8477`).
- Rebuild after code changes with `docker compose up -d --build`.

## Configure

```sh
cp config.toml.example config.toml
$EDITOR config.toml
```

Key settings:

| key | default | meaning |
| --- | --- | --- |
| `web.port` | `8477` | web UI port |
| `web.bind` | – | UI bind IP; defaults to the node's first Tailscale IPv4 (or loopback). Set `127.0.0.1` behind Tailscale Serve, or via `TAILBLOCKDNS_WEB_BIND` |
| `web.auth_token` | – | token required for every API call; can be set here or via `TAILBLOCKDNS_AUTH_TOKEN` (env wins) |
| `dns.addrs` | `[]` | DNS listen addrs; empty binds this node's Tailscale IPs. Entries: `host:port`, `ip:port`, or bare host/IP (uses `dns.port`) |
| `dns.port` | `53` | DNS port for auto-discovered addresses and entries without a port |
| `dns.upstream` | `cloudflare` | `cloudflare` or `quad9`, both over DoH |
| `dns.block_mode` | `NXDomain` | what to return for blocked names |
| `list_refresh_interval_secs` | `86400` | maximum list refresh interval; per-list `; Expires:`/SOA hints schedule earlier refreshes |

The management token may be set as `web.auth_token` in the file or exported as
`TAILBLOCKDNS_AUTH_TOKEN` (the environment variable takes precedence).

### Pre-seeded blocklists

Declare lists under `[[blocklists]]`; they're added to the in-memory state on
every startup and fetched/refreshed like UI-created lists:

```toml
[[blocklists]]
name = "hagezi-fake-sites"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/fake.txt"
format = "rpz"          # auto | hosts | domains | rpz | adblock
# enabled = true        # default
```

Seeding only defines the lists; nothing is blocked until you assign lists to
clients (or the catch-all policy) in the web UI. The example config ships a
suggested privacy/tracker set.

## Run

```sh
./target/release/tailblockdns config.toml
```

Port 53 needs root, `CAP_NET_BIND_SERVICE`, or a low-port allowance:

```sh
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=53   # one-time
```

Then open the UI: `https://<node-ip>:8477` (Tailscale serves TLS for your
nodes) or `http://<node-ip>:8477`, and enter the token.

### Logging

Per-query DNS logging is at `trace` level (`tailblockdns=trace`).
`hickory-server`'s verbose per-request lines are at `info`; the default filter
sets `hickory_server=warn` to keep them quiet. Example:

```sh
RUST_LOG=info,hickory_server=warn,tailblockdns=trace ./target/release/tailblockdns config.toml
```

### Point the tailnet at it

1. In the Tailscale admin console → **DNS** → **Custom nameservers**, add this
   node's Tailscale IP (e.g. `100.101.102.103`).
2. Make sure **"Override local DNS"** (the option that makes all clients use
   these nameservers) is on. MagicDNS is optional: keep it on, or turn it off
   and let tailblockdns answer `*.ts.net` and short peer names itself.
3. Restart/interpolate the other machines so they pick up the new resolver.

Now every client's DNS goes through tailblockdns. Each client still gets its
own blocking policy because the server keys policies by the source Tailscale IP.

## Using it

In the web UI you can:

- **Blocklists** — add a list with a name and URL (supports `hosts` files like
  StevenBlack, plain domain lists, RPZ zone lists like HaGeZi's `rpz/*.txt`,
  and Adblock domain rules like `||example.com^`; `auto` detects the format).
  Toggle enable/disable, refresh, delete. Lists can also be pre-seeded from
  `config.toml`.
- **Per-client policy** — pick which blocklists apply to each tailnet client,
  or to the catch-all default.
- **Settings** — switch blocked-name behavior between NXDOMAIN and sinkhole
  (`0.0.0.0`).

Changes apply immediately — no restart.

### Test it

```sh
dig @<node-ip> example.com          # NXDOMAIN if blocked
dig @<node-ip> example.org          # forwarded over DoH, cached
dig @<node-ip> <hostname>.ts.net    # answered from the live peer map
dig @<node-ip> <hostname>           # short peer name
dig @<node-ip> <hostname>.local     # short peer name with .local
```

### Name resolution notes

- Short names use each node's first MagicDNS label (e.g. `iphone183` for
  `iphone183.tailnet.ts.net`). If two peers share a short name, their addresses
  are merged.
- `<hostname>.local` is answered by tailblockdns, but some operating systems
  (notably macOS) resolve `.local` via mDNS before DNS, so those queries may
  never reach it.
