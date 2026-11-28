use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, RwLock};

use arc_swap::ArcSwap;
use hickory_resolver::{
    TokioResolver,
    config::{ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};
use snafu::prelude::*;

use crate::blocklist::{
    BlocklistsTrie, DomainEntries, ParsedList, PolicyAction, merge_list, remove_list,
};
use crate::config::{AppConfig, Upstream};
use crate::model::{BlockMode, Blocklist, ClientPolicy, ListId};
use crate::tailnet::SharedPeers;

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

/// Heavy blocklist contents shared by snapshots. Grouped behind one Arc so a
/// metadata-only update can reuse it without cloning the map or trie.
#[derive(Default)]
pub struct ListsContents {
    /// Canonical merged view: `domain -> per-list rules`.
    pub entries: DomainEntries,

    /// Immutable trie over `entries`; rebuilt when entries change.
    pub combined: BlocklistsTrie,
}

#[derive(Default)]
pub struct ListsState {
    /// All registered blocklists (config + last fetch metadata).
    pub lists: Vec<Blocklist>,

    /// Merged entries + derived trie, shared across metadata-only snapshots.
    pub contents: Arc<ListsContents>,
}

impl ListsState {
    fn from_entries(lists: Vec<Blocklist>, entries: DomainEntries) -> Self {
        let combined = BlocklistsTrie::build(&entries);
        Self {
            lists,
            contents: Arc::new(ListsContents { entries, combined }),
        }
    }

    /// Replace the list metadata without cloning entries or rebuilding the
    /// trie (parsed entries are unchanged, e.g. after a `304 Not Modified`).
    fn with_lists(&self, lists: Vec<Blocklist>) -> Self {
        Self {
            lists,
            contents: self.contents.clone(),
        }
    }

    /// Find a list's internal key from its external (wire) id.
    pub fn key_for_id(&self, id: &str) -> Option<ListId> {
        self.lists.iter().find(|l| l.id == id).map(|l| l.key)
    }

    /// Find a list's external (wire) id from its internal key.
    pub fn id_for_key(&self, key: ListId) -> Option<&str> {
        self.lists.iter().find(|l| l.key == key).map(|l| l.id.as_str())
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
    next_list_key: AtomicU32,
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
            next_list_key: AtomicU32::new(1),
        }
    }

    pub fn default_policy_lists(policies: &[ClientPolicy]) -> &[ListId] {
        policies
            .iter()
            .find(|p| p.client_ip.is_none())
            .map(|p| p.blocklist_ids.as_slice())
            .unwrap_or_default()
    }

    pub fn policy_lists_for<'a>(policies: &'a [ClientPolicy], ip: &IpAddr) -> &'a [ListId] {
        policies
            .iter()
            .find(|p| p.client_ip == Some(*ip))
            .or_else(|| policies.iter().find(|p| p.client_ip.is_none()))
            .map(|p| p.blocklist_ids.as_slice())
            .unwrap_or_default()
    }

    /// Returns the policy action for `qname` for the client at `src`, if any.
    pub fn policy_action(&self, src: &IpAddr, qname: &str) -> Option<PolicyAction> {
        let policies = self.policies.read().unwrap();
        let list_ids = Self::policy_lists_for(&policies, src);
        if list_ids.is_empty() {
            return None;
        }
        self.lists_state
            .load()
            .contents
            .combined
            .match_action(qname, list_ids)
    }

    // ----- blocklists -----

    /// Add a list, assigning a new internal key. Returns that key.
    pub fn add_blocklist(&self, mut bl: Blocklist, parsed: Arc<ParsedList>) -> ListId {
        let key = self.next_list_key.fetch_add(1, Ordering::Relaxed);
        bl.key = key;

        let current = self.lists_state.load();
        let mut lists = current.lists.clone();
        let mut entries = current.contents.entries.clone();
        merge_list(&mut entries, key, &parsed);
        bl.loaded_entries = parsed.len();
        lists.push(bl);
        self.lists_state
            .store(Arc::new(ListsState::from_entries(lists, entries)));
        key
    }

    // Updates the list state with an updated block list. This atomically swaps
    // out all list state. If you want to set a list to disabled but not remove
    // its definition, pass an empty parsed map.
    //
    // This rebuilds the blocklist trie, so this call may do CPU intensive work.
    pub fn upsert_blocklist(&self, bl: &Blocklist, parsed: Arc<ParsedList>) {
        let current = self.lists_state.load();
        let mut lists = current.lists.clone();
        let mut entries = current.contents.entries.clone();
        remove_list(&mut entries, bl.key);
        merge_list(&mut entries, bl.key, &parsed);
        let mut updated = bl.clone();
        updated.loaded_entries = parsed.len();
        match lists.iter_mut().find(|b| b.key == bl.key) {
            Some(existing) => *existing = updated,
            None => lists.push(updated),
        }
        self.lists_state
            .store(Arc::new(ListsState::from_entries(lists, entries)));
    }

    /// Update a list's metadata (last fetch, validators, scheduling) without
    /// touching its parsed entries or rebuilding the trie.
    pub fn update_blocklist_meta(&self, bl: &Blocklist) {
        let current = self.lists_state.load();
        let mut lists = current.lists.clone();
        match lists.iter_mut().find(|b| b.key == bl.key) {
            Some(existing) => {
                let loaded = existing.loaded_entries;
                *existing = bl.clone();
                existing.loaded_entries = loaded;
            }
            None => lists.push(bl.clone()),
        }
        self.lists_state.store(Arc::new(current.with_lists(lists)));
    }

    // Updates the list state by removing a block list. This will atomically swap out all the list
    // state.
    //
    // This rebuilds the whole blocklist trie, so this call may do CPU intensive work.
    pub fn delete_blocklist(&self, id: &str) {
        let current = self.lists_state.load();
        let Some(pos) = current.lists.iter().position(|b| b.id == id) else {
            return;
        };
        let key = current.lists[pos].key;

        let mut lists = current.lists.clone();
        lists.remove(pos);
        let mut entries = current.contents.entries.clone();
        remove_list(&mut entries, key);
        self.lists_state
            .store(Arc::new(ListsState::from_entries(lists, entries)));

        // Drop the key from every policy so stale references never matter.
        let mut policies = self.policies.write().unwrap();
        for policy in policies.iter_mut() {
            policy.blocklist_ids.retain(|x| *x != key);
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
pub fn build_resolver(upstream: Upstream, timeout: std::time::Duration) -> Result<TokioResolver> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ListFormat;

    #[test]
    fn maps_external_ids_to_internal_keys() {
        let mut state = ListsState::default();
        state.lists.push(Blocklist {
            id: "alpha".to_string(),
            key: 3,
            name: "Alpha".to_string(),
            url: String::new(),
            format: ListFormat::Auto,
            enabled: true,
            last_fetched: None,
            entry_count: None,
            loaded_entries: 0,
            refresh_interval: None,
            next_refresh_at: None,
            etag: None,
            last_modified: None,
        });
        assert_eq!(state.key_for_id("alpha"), Some(3));
        assert_eq!(state.id_for_key(3), Some("alpha"));
        assert_eq!(state.key_for_id("missing"), None);
        assert_eq!(state.id_for_key(99), None);
    }
}
