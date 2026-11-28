use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use arc_swap::ArcSwap;
use hickory_resolver::{
    TokioResolver,
    config::{ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};
use snafu::prelude::*;

use crate::blocklist::{BlocklistsTrie, ParsedList, ParsedLists, PolicyAction};
use crate::config::{AppConfig, Upstream};
use crate::model::{BlockMode, Blocklist, ClientPolicy};
use crate::tailnet::SharedPeers;

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

#[derive(Default)]
pub struct ListsState {
    /// All registered blocklists (config + last fetch metadata).
    pub lists: Vec<Blocklist>,

    /// Last parsed content per blocklist id: `domain -> policy`.
    pub parsed_lists: ParsedLists,

    /// Combined immutable trie over all parsed lists; swapped wholesale on any
    /// list change. Reads are lock-free.
    pub combined: Arc<BlocklistsTrie>,
}

impl ListsState {
    fn parts(&self) -> (Vec<Blocklist>, ParsedLists) {
        (self.lists.clone(), self.parsed_lists.clone())
    }

    fn from_parts(lists: Vec<Blocklist>, parsed_lists: ParsedLists) -> Self {
        let combined = Arc::new(BlocklistsTrie::build(&parsed_lists));
        Self {
            lists,
            parsed_lists,
            combined,
        }
    }

    /// Replace the list metadata without rebuilding the trie (parsed entries
    /// are unchanged, e.g. after a `304 Not Modified`).
    fn with_lists(&self, lists: Vec<Blocklist>) -> Self {
        Self {
            lists,
            parsed_lists: self.parsed_lists.clone(),
            combined: self.combined.clone(),
        }
    }

    /// Number of in-memory entries currently loaded for `id`.
    pub fn loaded_entries(&self, id: &str) -> usize {
        self.parsed_lists.get(id).map(|p| p.len()).unwrap_or(0)
    }
}

/// All shared, runtime-mutable application state.
pub struct AppState {
    pub config: AppConfig,
    pub peers: SharedPeers,

    pub lists_state: ArcSwap<ListsState>,
    /// Client policies; at most one entry is the catch-all (client_ip == None).
    pub policies: RwLock<Vec<ClientPolicy>>,
    pub block_mode: RwLock<BlockMode>,
    pub resolver: TokioResolver,
}

impl AppState {
    pub fn new(config: AppConfig, resolver: TokioResolver, peers: SharedPeers) -> Self {
        let block_mode = config.dns.block_mode;
        Self {
            config,
            peers,
            lists_state: ArcSwap::default(),
            policies: RwLock::new(Vec::new()),
            block_mode: RwLock::new(block_mode),
            resolver,
        }
    }

    pub fn default_policy_lists(policies: &[ClientPolicy]) -> Vec<String> {
        policies
            .iter()
            .find(|p| p.client_ip.is_none())
            .map(|p| p.blocklist_ids.clone())
            .unwrap_or_default()
    }

    pub fn policy_lists_for(policies: &[ClientPolicy], ip: &IpAddr) -> Vec<String> {
        policies
            .iter()
            .find(|p| p.client_ip == Some(*ip))
            .or_else(|| policies.iter().find(|p| p.client_ip.is_none()))
            .map(|p| p.blocklist_ids.clone())
            .unwrap_or_default()
    }

    /// Returns the policy action for `qname` for the client at `src`, if any.
    pub fn policy_action(&self, src: &IpAddr, qname: &str) -> Option<PolicyAction> {
        let list_ids = {
            let policies = self.policies.read().unwrap();
            Self::policy_lists_for(&policies, src)
        };
        if list_ids.is_empty() {
            return None;
        }
        self.lists_state
            .load()
            .combined
            .match_action(qname, &list_ids)
    }

    // ----- blocklists -----

    // Updates the list state with an updated block list. This will atomically swap out all the list
    // state. If yoou want to set a list to disabled but not remove its definition, pass an Arc to
    // an empty hash map as a the `entries` parameter.
    //
    // This rebuilds the whole blocklist trie, so this call may do CPU intensive work.
    pub fn upsert_blocklist(&self, bl: &Blocklist, entries: Arc<ParsedList>) {
        let (mut lists, mut parsed_lists) = self.lists_state.load().parts();

        match lists.iter_mut().find(|b| b.id == bl.id) {
            Some(existing) => *existing = bl.clone(),
            None => lists.push(bl.clone()),
        }
        parsed_lists.insert(bl.id.clone(), entries);

        self.lists_state
            .store(Arc::new(ListsState::from_parts(lists, parsed_lists)));
    }

    /// Update a list's metadata (last fetch, validators, scheduling) without
    /// touching its parsed entries or rebuilding the trie.
    pub fn update_blocklist_meta(&self, bl: &Blocklist) {
        let current = self.lists_state.load();
        let mut lists = current.lists.clone();
        match lists.iter_mut().find(|b| b.id == bl.id) {
            Some(existing) => *existing = bl.clone(),
            None => lists.push(bl.clone()),
        }
        self.lists_state
            .store(Arc::new(current.with_lists(lists)));
    }

    // Updates the list state by removing a block list. This will atomically swap out all the list
    // state.
    //
    // This rebuilds the whole blocklist trie, so this call may do CPU intensive work.
    pub fn delete_blocklist(&self, id: &str) {
        let (mut lists, mut parsed_lists) = self.lists_state.load().parts();

        lists.retain(|b| b.id != id);
        parsed_lists.remove(id);
        self.lists_state
            .store(Arc::new(ListsState::from_parts(lists, parsed_lists)));

        // Drop the id from every policy so stale references never matter.
        let mut policies = self.policies.write().unwrap();
        for policy in policies.iter_mut() {
            policy.blocklist_ids.retain(|x| x != id);
        }
    }

    // ----- policies -----

    pub fn upsert_policy(&self, policy: &ClientPolicy) {
        let mut policies = self.policies.write().unwrap();
        if let Some(existing) = policies
            .iter_mut()
            .find(|p| p.client_ip == policy.client_ip)
        {
            *existing = policy.clone();
        } else {
            policies.push(policy.clone());
        }
    }

    pub fn delete_policy(&self, ip: &Option<IpAddr>) {
        let mut policies = self.policies.write().unwrap();
        policies.retain(|p| p.client_ip != *ip);
    }

    // ----- block mode -----

    pub fn set_block_mode(&self, mode: BlockMode) {
        *self.block_mode.write().unwrap() = mode;
    }
}

/// Build the recursive (caching, DoH) upstream resolver.
pub fn build_resolver(
    upstream: Upstream,
    timeout: std::time::Duration,
) -> Result<TokioResolver> {
    let servers = match upstream {
        Upstream::Cloudflare => hickory_resolver::config::CLOUDFLARE,
        Upstream::Quad9 => hickory_resolver::config::QUAD9,
    };
    let config = ResolverConfig::https(&servers);
    let mut opts = ResolverOpts::default();
    opts.timeout = timeout.max(std::time::Duration::from_secs(1));
    opts.cache_size = 8192;
    opts.attempts = 2;

    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .whatever_context("building resolver")
}

use hickory_resolver::Resolver;
