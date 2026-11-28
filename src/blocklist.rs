use std::collections::HashMap;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use snafu::prelude::*;
use trie_rs::map::{Trie, TrieBuilder};
use trie_rs::try_collect::Collect;

use crate::model::{Blocklist, ListFormat, ListId};

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

/// Action encoded by a blocklist/RPZ entry for a matching QNAME.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAction {
    /// Return NXDOMAIN (RPZ `CNAME .`, plain blocklist entry).
    NxDomain,
    /// Return an empty answer (RPZ `CNAME *.`).
    NoData,
    /// Explicitly exempt the name and let resolution continue (`rpz-passthru.`).
    Passthru,
    /// Drop the query without sending a response (`rpz-drop.`).
    Drop,
    /// Reply truncated over UDP so the client retries over TCP (`rpz-tcp-only.`).
    TcpOnly,
}

/// Per-domain policy for one list.
///
/// `exact` applies to the domain itself; `wildcard` applies to the domain and
/// its subdomains (written as `*.domain` in the source list).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedEntry {
    pub exact: Option<PolicyAction>,
    pub wildcard: Option<PolicyAction>,
}

impl ParsedEntry {
    fn is_empty(&self) -> bool {
        self.exact.is_none() && self.wildcard.is_none()
    }

    fn set(&mut self, wildcard: bool, action: PolicyAction) {
        if wildcard {
            self.wildcard = Some(action);
        } else {
            self.exact = Some(action);
        }
    }
}

/// Parsed `domain -> policy` map for a single blocklist.
pub type ParsedList = HashMap<String, ParsedEntry>;
/// Canonical merged view: domain -> per-list rules.
pub type DomainEntries = HashMap<String, BlocklistEntry>;

#[derive(Clone, Debug)]
struct Rule {
    list_key: ListId,
    exact: Option<PolicyAction>,
    wildcard: Option<PolicyAction>,
}

/// Per-domain policy contributions from every loaded list.
#[derive(Clone, Debug, Default)]
pub struct BlocklistEntry {
    rules: Vec<Rule>,
}

impl BlocklistEntry {
    /// Pick the applicable action for a query matching this domain.
    ///
    /// Exact rules are considered before wildcard rules so an exact block is
    /// not overridden by a less-specific wildcard passthru. Within a tier a
    /// passthru wins (allow-list semantics), otherwise the action from the
    /// earliest subscribed list is used.
    fn action(&self, subscribed: &[ListId], is_exact: bool) -> Option<PolicyAction> {
        if is_exact && let Some(action) = self.select(subscribed, |r| r.exact) {
            return Some(action);
        }
        self.select(subscribed, |r| r.wildcard)
    }

    fn select(
        &self,
        subscribed: &[ListId],
        pick: impl Fn(&Rule) -> Option<PolicyAction>,
    ) -> Option<PolicyAction> {
        let mut chosen: Option<(usize, PolicyAction)> = None;
        for rule in &self.rules {
            let Some(pos) = subscribed.iter().position(|key| *key == rule.list_key) else {
                continue;
            };
            let Some(action) = pick(rule) else {
                continue;
            };
            if action == PolicyAction::Passthru {
                return Some(action);
            }
            match chosen {
                Some((best, _)) if best <= pos => {}
                _ => chosen = Some((pos, action)),
            }
        }
        chosen.map(|(_, action)| action)
    }
}

/// Merge one parsed list into the canonical domain map.
pub fn merge_list(entries: &mut DomainEntries, list_key: ListId, parsed: &ParsedList) {
    for (domain, parsed) in parsed {
        if domain.is_empty() || parsed.is_empty() {
            continue;
        }
        let entry = entries.entry(domain.clone()).or_default();
        match entry.rules.iter_mut().find(|rule| rule.list_key == list_key) {
            Some(existing) => {
                existing.exact = parsed.exact;
                existing.wildcard = parsed.wildcard;
            }
            None => entry.rules.push(Rule {
                list_key,
                exact: parsed.exact,
                wildcard: parsed.wildcard,
            }),
        }
    }
}

/// Remove all rules contributed by one list, dropping domains left empty.
pub fn remove_list(entries: &mut DomainEntries, list_key: ListId) {
    entries.retain(|_, entry| {
        entry.rules.retain(|rule| rule.list_key != list_key);
        !entry.rules.is_empty()
    });
}

/// An immutable trie of every domain in the merged map.
///
/// Keys are the domain's reversed labels as raw bytes (e.g. `example.com` is
/// stored as `moc.elpmaxe`), so a blocked domain is a byte-prefix of any of its
/// subdomains' reversed names. Lookups are a single prefix search with no
/// locking; the trie is built once and swapped wholesale via [`ArcSwap`].
///
/// [`ArcSwap`]: arc_swap::ArcSwap
#[derive(Debug)]
pub struct BlocklistsTrie {
    trie: Trie<u8, BlocklistEntry>,
    num_entries: usize,
}

impl Default for BlocklistsTrie {
    fn default() -> Self {
        Self {
            trie: TrieBuilder::new().build(),
            num_entries: 0,
        }
    }
}

impl BlocklistsTrie {
    /// Build the trie from the already-merged domain map.
    pub fn build(entries: &DomainEntries) -> Self {
        let mut builder: TrieBuilder<u8, BlocklistEntry> = TrieBuilder::new();
        let mut num_entries = 0usize;
        for (domain, entry) in entries {
            if domain.is_empty() || entry.rules.is_empty() {
                continue;
            }
            let rev: String = domain.chars().rev().collect();
            builder.push(rev.as_str(), entry.clone());
            num_entries += 1;
        }
        Self {
            trie: builder.build(),
            num_entries,
        }
    }

    /// Return the policy action for `fqdn` among the subscribed lists, if any.
    ///
    /// An exact match is preferred over a wildcard ancestor match. To prevent
    /// cross-label false positives (`badexample.com` vs `example.com`), an
    /// ancestor match must end on a label boundary.
    pub fn match_action(&self, fqdn: &str, subscribed: &[ListId]) -> Option<PolicyAction> {
        let fqdn = fqdn.trim_end_matches('.').to_ascii_lowercase();
        if fqdn.is_empty() {
            return None;
        }
        let rev: String = fqdn.chars().rev().collect();
        let rev_bytes = rev.as_bytes();
        let mut best_ancestor: Option<(usize, PolicyAction)> = None;
        for (prefix, entry) in self
            .trie
            .common_prefix_search::<Vec<u8>, Collect>(rev.as_str())
        {
            let is_exact = prefix.len() == rev.len();
            if !is_exact && rev_bytes.get(prefix.len()) != Some(&b'.') {
                continue;
            }
            let action = entry.action(subscribed, is_exact);
            if is_exact {
                if action.is_some() {
                    return action;
                }
            } else if let Some(action) = action {
                let len = prefix.len();
                match best_ancestor {
                    Some((best, _)) if best >= len => {}
                    _ => best_ancestor = Some((len, action)),
                }
            }
        }
        best_ancestor.map(|(_, action)| action)
    }

    /// Number of unique domains referenced across all lists.
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.num_entries
    }
}

/// Parse one domain token from a list line into `(domain, wildcard)`.
///
/// Lowercases, strips a trailing dot and tolerates a leading `*.` marker which
/// marks the entry as a wildcard match for subdomains.
fn parse_domain(raw: &str) -> Option<(String, bool)> {
    let mut wildcard = false;
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("*.") {
        wildcard = true;
        s = rest;
    }
    let s = s.trim_end_matches('.').to_ascii_lowercase();
    if !valid_domain(&s) {
        return None;
    }
    Some((s, wildcard))
}

/// Parse raw list content into a per-domain policy map plus the number of unique
/// domains, auto-detecting the format when `ListFormat::Auto`.
pub fn parse_list(content: &str, format: ListFormat) -> (ParsedList, u64) {
    let detection = match format {
        ListFormat::Auto => detect_format(content),
        other => other,
    };
    let mut entries: ParsedList = HashMap::new();
    for line in content.lines() {
        let line = strip_comment(line);
        if line.is_empty() {
            continue;
        }
        let parsed = match detection {
            ListFormat::Domains => parse_domain(line)
                .map(|(domain, wildcard)| (domain, wildcard, PolicyAction::NxDomain)),
            ListFormat::Hosts => {
                let mut it = line.split_whitespace();
                let _ip = it.next();
                it.next()
                    .and_then(parse_domain)
                    .map(|(domain, wildcard)| (domain, wildcard, PolicyAction::NxDomain))
            }
            ListFormat::Rpz => parse_rpz_line(line),
            ListFormat::Adblock => parse_adblock_line(line),
            ListFormat::Auto => unreachable!("auto resolved above"),
        };
        if let Some((domain, wildcard, action)) = parsed {
            entries.entry(domain).or_default().set(wildcard, action);
        }
    }
    let count = entries.len() as u64;
    (entries, count)
}

fn strip_comment(line: &str) -> &str {
    let line = line.trim_start();
    match line.chars().next() {
        Some('#') | Some('!') | Some(';') => "",
        _ => line,
    }
}

/// Parse one RPZ record line into `(domain, wildcard, action)`.
///
/// Only QNAME triggers are supported; client-IP, response-IP, NSDNAME and NSIP
/// triggers (`.rpz-*`) and non-policy record types are ignored.
fn parse_rpz_line(line: &str) -> Option<(String, bool, PolicyAction)> {
    let mut it = line.split_whitespace();
    let owner = it.next()?;
    let rtype = it.next()?;
    let target = it.next()?;
    if is_non_qname_trigger(owner) {
        return None;
    }
    let action = match rtype.to_ascii_uppercase().as_str() {
        "CNAME" => match target.to_ascii_lowercase().trim_end_matches('.') {
            "" => PolicyAction::NxDomain, // "."
            "*" => PolicyAction::NoData,  // "*."
            "rpz-passthru" => PolicyAction::Passthru,
            "rpz-drop" => PolicyAction::Drop,
            "rpz-tcp-only" => PolicyAction::TcpOnly,
            // Local Data (walled garden etc.): block rather than synthesize.
            _ => PolicyAction::NxDomain,
        },
        // Local Data of other types is treated as a block.
        "A" | "AAAA" => PolicyAction::NxDomain,
        // SOA, NS, DNAME, DNSSEC and anything else is not a policy action.
        _ => return None,
    };
    let (domain, wildcard) = parse_domain(owner)?;
    Some((domain, wildcard, action))
}

fn is_non_qname_trigger(owner: &str) -> bool {
    let owner = owner.to_ascii_lowercase();
    [".rpz-client-ip", ".rpz-ip", ".rpz-nsdname", ".rpz-nsip"]
        .iter()
        .any(|suffix| owner.ends_with(suffix))
}

/// Parse a host-anchored Adblock domain rule (`||example.com^`).
///
/// Adblock domain rules match the domain and its subdomains, so the entry is
/// recorded as a wildcard block.
fn parse_adblock_line(line: &str) -> Option<(String, bool, PolicyAction)> {
    let rule = line.trim();
    // Drop `$modifiers` (e.g. `||ads.example^$third-party`).
    let rule = rule.split('$').next().unwrap_or(rule);
    let domain = rule.strip_prefix("||")?;
    let domain = domain.trim_end_matches('^').trim_end_matches('/');
    let (domain, _) = parse_domain(domain)?;
    Some((domain, true, PolicyAction::NxDomain))
}

/// Parse a format name (case-insensitive) as used by the API and config.
pub fn parse_format(raw: &str) -> Option<ListFormat> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Some(ListFormat::Auto),
        "hosts" => Some(ListFormat::Hosts),
        "domains" => Some(ListFormat::Domains),
        "rpz" => Some(ListFormat::Rpz),
        "adblock" => Some(ListFormat::Adblock),
        _ => None,
    }
}

fn detect_format(content: &str) -> ListFormat {
    let mut hosts = 0usize;
    let mut rpz = 0usize;
    let mut adblock = 0usize;
    let mut other = 0usize;
    for line in content.lines().take(500) {
        let line = strip_comment(line);
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let first = it.next().unwrap_or_default();
        // Skip RPZ zone preamble (`$TTL`, `@ SOA ...`, `NS ...`).
        if first.starts_with('$') || first.starts_with('@') || first.eq_ignore_ascii_case("NS") {
            continue;
        }
        if first.starts_with("||") {
            adblock += 1;
        } else if first.parse::<std::net::IpAddr>().is_ok() {
            hosts += 1;
        } else if it.next().is_some_and(|t| t.eq_ignore_ascii_case("CNAME")) {
            rpz += 1;
        } else {
            other += 1;
        }
    }
    if rpz > hosts && rpz > adblock && rpz > other {
        ListFormat::Rpz
    } else if adblock > hosts && adblock > other {
        ListFormat::Adblock
    } else if hosts > other && (hosts + other) > 0 {
        ListFormat::Hosts
    } else {
        ListFormat::Domains
    }
}

fn valid_domain(s: &str) -> bool {
    if !s.contains('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    labels
        .iter()
        .any(|l| l.chars().any(|c| c.is_ascii_alphabetic()))
        && labels.iter().all(|l| !l.is_empty())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Refresh metadata advertised by a list.
#[derive(Clone, Debug, Default)]
pub struct ListMeta {
    /// Suggested refresh interval parsed from `; Expires:` or the SOA refresh.
    pub refresh_interval: Option<Duration>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// Result of fetching a list, honoring conditional-request validators.
#[derive(Debug)]
pub enum FetchOutcome {
    NotModified,
    Fetched {
        entries: ParsedList,
        count: u64,
        meta: ListMeta,
    },
}

/// Download a blocklist, using `etag`/`last_modified` for a conditional GET.
pub async fn fetch_list(
    url: &str,
    format: ListFormat,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<FetchOutcome> {
    let client = reqwest::Client::builder()
        .user_agent(format!("tailblockdns/{}", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(90))
        .build()
        .whatever_context("building fetch blocklist request")?;
    let mut req = client.get(url);
    if let Some(etag) = etag {
        req = req.header(reqwest::header::IF_NONE_MATCH, etag);
    }
    if let Some(last_modified) = last_modified {
        req = req.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
    }
    let resp = req.send().await.whatever_context("fetching blocklist")?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(FetchOutcome::NotModified);
    }
    if !resp.status().is_success() {
        whatever!("GET {url} -> HTTP {}", resp.status());
    }
    let etag = header_string(resp.headers(), reqwest::header::ETAG);
    let last_modified = header_string(resp.headers(), reqwest::header::LAST_MODIFIED);
    let bytes = resp.bytes().await.whatever_context("reading blocklist")?;
    let content = String::from_utf8_lossy(&bytes);
    let (entries, count) = parse_list(&content, format);
    let meta = ListMeta {
        refresh_interval: parse_expires(&content),
        etag,
        last_modified,
    };
    Ok(FetchOutcome::Fetched {
        entries,
        count,
        meta,
    })
}

fn header_string(
    headers: &reqwest::header::HeaderMap,
    name: reqwest::header::HeaderName,
) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Parse the refresh hint from an RPZ header comment (`; Expires: 8 hours`) or,
/// failing that, the SOA `refresh` field.
pub fn parse_expires(content: &str) -> Option<Duration> {
    let mut soa_refresh = None;
    for line in content.lines().take(2000) {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(';').map(str::trim)
            && let Some(value) = rest.strip_prefix("expires:")
            && let Some(interval) = parse_duration(value.trim())
        {
            return Some(interval);
        }
        if soa_refresh.is_none() {
            soa_refresh = parse_soa_refresh(trimmed);
        }
    }
    soa_refresh
}

fn parse_soa_refresh(line: &str) -> Option<Duration> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let soa = tokens.iter().position(|t| t.eq_ignore_ascii_case("SOA"))?;
    let seconds = tokens.get(soa + 4)?.parse::<u64>().ok()?;
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

fn parse_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let split = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let num: u64 = num.trim().parse().ok()?;
    let multiplier = match unit.trim().trim_end_matches('s') {
        "" | "second" | "sec" => 1,
        "minute" | "min" | "m" => 60,
        "hour" | "hr" | "h" => 3600,
        "day" | "d" => 86_400,
        "week" | "wk" | "w" => 604_800,
        _ => return None,
    };
    num.checked_mul(multiplier).map(Duration::from_secs)
}

/// Per-list refresh interval: the list's hint clamped to a floor and the
/// configured maximum.
pub fn effective_refresh_interval(hint: Option<Duration>, config_interval: Duration) -> Duration {
    let cap = config_interval.max(Duration::from_secs(1));
    let floor = Duration::from_secs(300).min(cap);
    hint.unwrap_or(cap).clamp(floor, cap)
}

/// Record a successful (modified) fetch and schedule the next refresh.
pub fn apply_fetch_meta(list: &mut Blocklist, meta: &ListMeta, config_interval: Duration) {
    list.refresh_interval = meta.refresh_interval;
    list.etag.clone_from(&meta.etag);
    list.last_modified.clone_from(&meta.last_modified);
    reschedule(list, config_interval);
}

/// Record a `304 Not Modified` and schedule the next refresh.
pub fn reschedule(list: &mut Blocklist, config_interval: Duration) {
    let now = Timestamp::now();
    let interval = effective_refresh_interval(list.refresh_interval, config_interval);
    let next = SignedDuration::try_from(interval)
        .ok()
        .and_then(|interval| now.checked_add(interval).ok())
        .unwrap_or(now);
    list.last_fetched = Some(now);
    list.next_refresh_at = Some(next);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(exact: Option<PolicyAction>, wildcard: Option<PolicyAction>) -> ParsedEntry {
        ParsedEntry { exact, wildcard }
    }

    fn lists_of(pairs: &[(ListId, Vec<(&str, ParsedEntry)>)]) -> DomainEntries {
        let mut entries = DomainEntries::new();
        for (id, items) in pairs {
            let parsed: ParsedList =
                items.iter().map(|(d, e)| (d.to_string(), *e)).collect();
            merge_list(&mut entries, *id, &parsed);
        }
        entries
    }

    fn single(id: ListId, entries: &[(&str, ParsedEntry)]) -> DomainEntries {
        lists_of(&[(id, entries.to_vec())])
    }

    fn nx() -> Option<PolicyAction> {
        Some(PolicyAction::NxDomain)
    }

    #[test]
    fn exact_domain_only() {
        let lists = single(1, &[("ads.example.com", pe(nx(), None))]);
        let trie = BlocklistsTrie::build(&lists);
        let sub = vec![1];
        assert_eq!(trie.match_action("ads.example.com", &sub), nx());
        assert_eq!(trie.match_action("sub.ads.example.com", &sub), None);
        assert_eq!(trie.match_action("example.com", &sub), None);
    }

    #[test]
    fn wildcard_matches_subdomains() {
        let lists = single(1, &[("tracker.io", pe(None, nx()))]);
        let trie = BlocklistsTrie::build(&lists);
        let sub = vec![1];
        assert_eq!(trie.match_action("tracker.io", &sub), nx());
        assert_eq!(trie.match_action("a.tracker.io", &sub), nx());
        assert_eq!(trie.match_action("a.b.tracker.io", &sub), nx());
        assert_eq!(trie.match_action("tracker.io.evil.com", &sub), None);
        // Label-boundary guard: not a real subdomain.
        assert_eq!(trie.match_action("eviltracker.io", &sub), None);
        assert_eq!(trie.match_action("badexample.com", &sub), None);
    }

    #[test]
    fn subscription_intersection() {
        let lists = lists_of(&[
            (1, vec![("ads.example.com", pe(nx(), None))]),
            (2, vec![("tracker.io", pe(None, nx()))]),
        ]);
        let trie = BlocklistsTrie::build(&lists);
        let only_a = vec![1];
        let both = vec![1, 2];
        assert_eq!(trie.match_action("ads.example.com", &only_a), nx());
        assert_eq!(trie.match_action("tracker.io", &only_a), None);
        assert_eq!(trie.match_action("ads.example.com", &both), nx());
        assert_eq!(trie.match_action("x.tracker.io", &both), nx());
        assert_eq!(trie.match_action("ads.example.com", &[]), None);
    }

    #[test]
    fn domain_in_multiple_lists_merged() {
        let lists = lists_of(&[
            (1, vec![("ads.example.com", pe(nx(), None))]),
            (2, vec![("ads.example.com", pe(None, nx()))]),
        ]);
        let trie = BlocklistsTrie::build(&lists);
        assert_eq!(
            trie.match_action("ads.example.com", &[2]),
            nx()
        );
        assert_eq!(
            trie.match_action("sub.ads.example.com", &[2]),
            nx()
        );
        assert_eq!(trie.len(), 1);
    }

    #[test]
    fn passthru_overrides_block_at_same_specificity() {
        let lists = lists_of(&[
            (1, vec![("ads.example.com", pe(nx(), nx()))]),
            (
                2,
                vec![("ads.example.com", pe(Some(PolicyAction::Passthru), None))],
            ),
        ]);
        let trie = BlocklistsTrie::build(&lists);
        let both = vec![1, 2];
        assert_eq!(
            trie.match_action("ads.example.com", &both),
            Some(PolicyAction::Passthru)
        );
        // Subdomains only match the block list's wildcard.
        assert_eq!(
            trie.match_action("sub.ads.example.com", &both),
            Some(PolicyAction::NxDomain)
        );
    }

    #[test]
    fn exact_block_not_overridden_by_wildcard_passthru() {
        let lists = lists_of(&[
            (1, vec![("ads.example.com", pe(nx(), None))]),
            (
                2,
                vec![("ads.example.com", pe(None, Some(PolicyAction::Passthru)))],
            ),
        ]);
        let trie = BlocklistsTrie::build(&lists);
        let both = vec![1, 2];
        assert_eq!(
            trie.match_action("ads.example.com", &both),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            trie.match_action("sub.ads.example.com", &both),
            Some(PolicyAction::Passthru)
        );
    }

    #[test]
    fn case_and_trailing_dot_normalized() {
        let lists = single(1, &[("example.com", pe(nx(), None))]);
        let trie = BlocklistsTrie::build(&lists);
        assert_eq!(trie.match_action("example.com", &[1]), nx());
        assert_eq!(trie.match_action("ExAmPlE.COM.", &[1]), nx());
    }

    #[test]
    fn invalid_entries_ignored() {
        let (_, count) = parse_list("\n   \n1.2.3.4\nlocalhost\n", ListFormat::Domains);
        assert_eq!(count, 0);
        let trie = BlocklistsTrie::build(&single(1, &[("", pe(nx(), None))]));
        assert_eq!(trie.len(), 0);
    }

    #[test]
    fn wildcard_prefix_parsed() {
        let (entries, count) = parse_list("*.tracker.io\ntracker.io\n", ListFormat::Domains);
        assert_eq!(count, 1);
        assert_eq!(
            entries["tracker.io"],
            pe(Some(PolicyAction::NxDomain), Some(PolicyAction::NxDomain))
        );
    }

    #[test]
    fn hosts_format_parsed() {
        let content = "# comment\n0.0.0.0 ads.example.com\n127.0.0.1 tracker.io\ntracker.io\n";
        let (entries, count) = parse_list(content, ListFormat::Auto);
        assert_eq!(count, 2);
        assert_eq!(entries["ads.example.com"], pe(nx(), None));
        assert_eq!(entries["tracker.io"], pe(nx(), None));
    }

    #[test]
    fn domains_format_parsed() {
        let content = "! comment\n! another\nads.example.com\n*.tracker.io\n";
        let (entries, count) = parse_list(content, ListFormat::Domains);
        assert_eq!(count, 2);
        assert_eq!(entries["ads.example.com"], pe(nx(), None));
        assert_eq!(entries["tracker.io"], pe(None, nx()));
    }

    #[test]
    fn rpz_format_auto_detected() {
        let content = "\
$TTL 3600
@ SOA localhost. root.localhost. 1 28800 3600 259200 3600
  NS  localhost.
;
; comment
;
ledger.com.ag CNAME .
*.markt.agency CNAME .
";
        let (entries, count) = parse_list(content, ListFormat::Auto);
        assert_eq!(count, 2);
        assert_eq!(entries["ledger.com.ag"], pe(nx(), None));
        assert_eq!(entries["markt.agency"], pe(None, nx()));
        assert!(!entries.contains_key("localhost"));
    }

    #[test]
    fn rpz_actions_parsed() {
        let content = "\
$TTL 3600
@ SOA localhost. root.localhost. 1 28800 3600 259200 3600
  NS  localhost.
block.example CNAME .
*.block.example CNAME .
nodata.example CNAME *.
ok.example CNAME rpz-passthru.
drop.example CNAME rpz-drop.
tcp.example CNAME rpz-tcp-only.
garden.example CNAME garden.example.net.
v4.example A 192.0.2.1
24.0.2.0.192.rpz-client-ip CNAME rpz-passthru.
24.0.2.0.192.rpz-ip CNAME .
";
        let (entries, count) = parse_list(content, ListFormat::Rpz);
        assert_eq!(count, 7);
        assert_eq!(
            entries["block.example"],
            pe(Some(PolicyAction::NxDomain), Some(PolicyAction::NxDomain))
        );
        assert_eq!(
            entries["nodata.example"],
            pe(Some(PolicyAction::NoData), None)
        );
        assert_eq!(
            entries["ok.example"],
            pe(Some(PolicyAction::Passthru), None)
        );
        assert_eq!(entries["drop.example"], pe(Some(PolicyAction::Drop), None));
        assert_eq!(
            entries["tcp.example"],
            pe(Some(PolicyAction::TcpOnly), None)
        );
        // Local Data is treated as a block.
        assert_eq!(entries["garden.example"], pe(nx(), None));
        assert_eq!(entries["v4.example"], pe(nx(), None));
        // Non-QNAME triggers are ignored.
        assert!(!entries.contains_key("24.0.2.0.192.rpz-client-ip"));
        assert!(!entries.contains_key("24.0.2.0.192.rpz-ip"));
    }

    #[test]
    fn adblock_format_parsed() {
        let content = "! comment\n||ads.example.com^\n||tracker.io^$third-party\n";
        let (entries, count) = parse_list(content, ListFormat::Auto);
        assert_eq!(count, 2);
        assert_eq!(entries["ads.example.com"], pe(None, nx()));
        assert_eq!(entries["tracker.io"], pe(None, nx()));
        assert_eq!(parse_format("AdBlock"), Some(ListFormat::Adblock));
        assert_eq!(parse_format("bogus"), None);
    }

    #[test]
    fn remove_list_drops_its_rules() {
        let mut entries = DomainEntries::new();
        let a: ParsedList = [("a.example".to_string(), pe(nx(), None))]
            .into_iter()
            .collect();
        let b: ParsedList = [("a.example".to_string(), pe(None, nx()))]
            .into_iter()
            .collect();
        merge_list(&mut entries, 1, &a);
        merge_list(&mut entries, 2, &b);
        assert_eq!(entries.len(), 1);

        let trie = BlocklistsTrie::build(&entries);
        assert_eq!(trie.match_action("a.example", &[1, 2]), nx());

        remove_list(&mut entries, 1);
        let trie = BlocklistsTrie::build(&entries);
        assert_eq!(trie.match_action("a.example", &[1]), None);
        assert_eq!(trie.match_action("a.example", &[2]), nx());
        assert_eq!(trie.match_action("sub.a.example", &[2]), nx());

        remove_list(&mut entries, 2);
        assert!(entries.is_empty());
    }

    #[test]
    fn expiry_parsing() {
        assert_eq!(
            parse_expires("; Expires: 8 hours\n"),
            Some(Duration::from_secs(8 * 3600))
        );
        assert_eq!(
            parse_expires("; Expires: 2 days\n"),
            Some(Duration::from_secs(2 * 86_400))
        );
        assert_eq!(
            parse_expires("; Expires: 30 minutes\n"),
            Some(Duration::from_secs(1800))
        );
        assert_eq!(
            parse_expires("; Expires: 6h\n"),
            Some(Duration::from_secs(6 * 3600))
        );
        assert_eq!(
            parse_expires("@ SOA localhost. root.localhost. 1 28800 3600 259200 3600\n"),
            Some(Duration::from_secs(28800))
        );
        assert_eq!(parse_expires("no metadata here\n"), None);
    }

    #[test]
    fn refresh_interval_clamped() {
        let day = Duration::from_secs(86_400);
        assert_eq!(
            effective_refresh_interval(Some(Duration::from_secs(8 * 3600)), day),
            Duration::from_secs(8 * 3600)
        );
        assert_eq!(
            effective_refresh_interval(Some(Duration::from_secs(10)), day),
            Duration::from_secs(300)
        );
        assert_eq!(effective_refresh_interval(None, day), day);
        assert_eq!(
            effective_refresh_interval(Some(Duration::from_secs(999_999)), day),
            day
        );
        assert_eq!(
            effective_refresh_interval(None, Duration::from_secs(60)),
            Duration::from_secs(60)
        );
    }
}
