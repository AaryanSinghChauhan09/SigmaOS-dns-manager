//! SigmaOS dns-manager — DNS resolver configuration and cache management.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in DNS operations.
#[derive(Debug, Error)]
pub enum DnsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Server not found: {0}")]
    ServerNotFound(String),
    #[error("Invalid server address: {0}")]
    InvalidServer(String),
    #[error("Invalid domain: {0}")]
    InvalidDomain(String),
}

/// Transport security for an upstream DNS server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DnsTransport {
    /// Plain UDP/TCP DNS.
    Plain,
    /// DNS over TLS.
    Dot,
    /// DNS over HTTPS.
    Doh,
    /// DNS over QUIC.
    Doq,
}

impl DnsTransport {
    /// Returns the transport name.
    pub fn as_str(&self) -> &str {
        match self {
            DnsTransport::Plain => "plain",
            DnsTransport::Dot => "dot",
            DnsTransport::Doh => "doh",
            DnsTransport::Doq => "doq",
        }
    }
}

/// An upstream DNS server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsServer {
    /// Server address (IP or hostname).
    pub address: String,
    /// Transport security.
    pub transport: DnsTransport,
    /// Priority (lower is preferred).
    pub priority: u32,
    /// Whether the server is enabled.
    pub enabled: bool,
    /// Whether DNSSEC validation is required.
    pub dnssec: bool,
    /// Number of successful queries.
    pub query_count: u64,
    /// Number of failed queries.
    pub failure_count: u64,
    /// Average query latency in milliseconds.
    pub avg_latency_ms: Option<u64>,
    /// When the server was added.
    pub added_at: DateTime<Utc>,
}

impl DnsServer {
    /// Creates a new DNS server entry.
    pub fn new(address: String, transport: DnsTransport) -> Result<Self, DnsError> {
        if address.trim().is_empty() {
            return Err(DnsError::InvalidServer(address));
        }
        Ok(Self {
            address,
            transport,
            priority: 100,
            enabled: true,
            dnssec: false,
            query_count: 0,
            failure_count: 0,
            avg_latency_ms: None,
            added_at: Utc::now(),
        })
    }

    /// Records a successful query with latency.
    pub fn record_success(&mut self, latency_ms: u64) {
        self.query_count += 1;
        let total = self
            .avg_latency_ms
            .map(|a| a * (self.query_count - 1) + latency_ms)
            .unwrap_or(latency_ms);
        self.avg_latency_ms = Some(total / self.query_count);
    }

    /// Records a failed query.
    pub fn record_failure(&mut self) {
        self.failure_count += 1;
    }
}

/// A cached DNS response entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    /// The queried name.
    pub name: String,
    /// The record type (A, AAAA, CNAME, MX, ...).
    pub record_type: String,
    /// Resolved addresses or target.
    pub data: Vec<String>,
    /// Time-to-live in seconds at insertion.
    pub ttl_secs: u64,
    /// When the entry was cached.
    pub cached_at: DateTime<Utc>,
}

impl CacheEntry {
    /// Returns true if the entry is expired.
    pub fn is_expired(&self) -> bool {
        let age = Utc::now()
            .signed_duration_since(self.cached_at)
            .num_seconds() as u64;
        age >= self.ttl_secs
    }
}

/// DNS manager configuration and state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Upstream servers sorted by priority.
    pub servers: Vec<DnsServer>,
    /// Search domains appended to unqualified names.
    pub search_domains: Vec<String>,
    /// Local domain name.
    pub local_domain: Option<String>,
    /// Whether DNSSEC validation is enforced globally.
    pub dnssec_enabled: bool,
    /// Whether the local cache is enabled.
    pub cache_enabled: bool,
    /// Maximum cache entries before eviction.
    pub cache_max_entries: usize,
    /// Response cache.
    pub cache: HashMap<String, CacheEntry>,
    /// Cache hits counter.
    pub cache_hits: u64,
    /// Cache misses counter.
    pub cache_misses: u64,
    /// Whether the manager is enabled.
    pub enabled: bool,
}

impl DnsConfig {
    /// Creates a new configuration with sensible defaults.
    pub fn new() -> Self {
        Self {
            servers: Vec::new(),
            search_domains: Vec::new(),
            local_domain: None,
            dnssec_enabled: false,
            cache_enabled: true,
            cache_max_entries: 10_000,
            cache: HashMap::new(),
            cache_hits: 0,
            cache_misses: 0,
            enabled: true,
        }
    }

    /// Adds an upstream server, keeping priority order.
    pub fn add_server(&mut self, server: DnsServer) -> Result<(), DnsError> {
        self.servers.push(server);
        self.servers.sort_by_key(|s| s.priority);
        Ok(())
    }

    /// Removes a server by address.
    pub fn remove_server(&mut self, address: &str) -> bool {
        let before = self.servers.len();
        self.servers.retain(|s| s.address != address);
        self.servers.len() != before
    }

    /// Lists enabled servers in priority order.
    pub fn active_servers(&self) -> Vec<&DnsServer> {
        let mut v: Vec<&DnsServer> = self.servers.iter().filter(|s| s.enabled).collect();
        v.sort_by_key(|s| s.priority);
        v
    }

    /// Finds a server by address.
    pub fn get_server(&self, address: &str) -> Option<&DnsServer> {
        self.servers.iter().find(|s| s.address == address)
    }

    /// Finds a mutable server by address.
    pub fn get_server_mut(&mut self, address: &str) -> Option<&mut DnsServer> {
        self.servers.iter_mut().find(|s| s.address == address)
    }

    /// Caches a response if caching is enabled and under capacity.
    pub fn cache_response(
        &mut self,
        name: &str,
        record_type: &str,
        data: Vec<String>,
        ttl_secs: u64,
    ) {
        if !self.cache_enabled {
            return;
        }
        if self.cache.len() >= self.cache_max_entries {
            self.evict_expired();
            if self.cache.len() >= self.cache_max_entries {
                return; // still full; refuse insert
            }
        }
        let key = format!("{}:{}", name.to_lowercase(), record_type.to_uppercase());
        self.cache.insert(
            key,
            CacheEntry {
                name: name.to_string(),
                record_type: record_type.to_uppercase(),
                data,
                ttl_secs,
                cached_at: Utc::now(),
            },
        );
    }

    /// Looks up a cached response.
    pub fn lookup_cache(&mut self, name: &str, record_type: &str) -> Option<CacheEntry> {
        let key = format!("{}:{}", name.to_lowercase(), record_type.to_uppercase());
        match self.cache.get(&key) {
            Some(entry) if !entry.is_expired() => {
                self.cache_hits += 1;
                Some(entry.clone())
            }
            Some(_) => {
                self.cache.remove(&key);
                self.cache_misses += 1;
                None
            }
            None => {
                self.cache_misses += 1;
                None
            }
        }
    }

    /// Removes expired cache entries; returns count removed.
    pub fn evict_expired(&mut self) -> usize {
        let before = self.cache.len();
        self.cache.retain(|_, e| !e.is_expired());
        before - self.cache.len()
    }

    /// Cache hit ratio as a percentage (0-100).
    pub fn cache_hit_ratio(&self) -> f64 {
        let total = self.cache_hits + self.cache_misses;
        if total == 0 {
            return 0.0;
        }
        (self.cache_hits as f64 / total as f64) * 100.0
    }

    /// Adds a search domain after validation.
    pub fn add_search_domain(&mut self, domain: &str) -> Result<(), DnsError> {
        if domain.trim().is_empty() || domain.contains(char::is_whitespace) {
            return Err(DnsError::InvalidDomain(domain.to_string()));
        }
        if !self.search_domains.iter().any(|d| d == domain) {
            self.search_domains.push(domain.to_string());
        }
        Ok(())
    }

    /// Clears the entire cache.
    pub fn flush_cache(&mut self) {
        self.cache.clear();
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// DNS manager with JSON persistence.
pub struct DnsManager {
    pub config: DnsConfig,
    pub state_path: PathBuf,
}

impl DnsManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, DnsError> {
        let config = if state_path.exists() {
            let content = fs::read_to_string(&state_path)?;
            serde_json::from_str(&content)?
        } else {
            DnsConfig::new()
        };
        Ok(Self { config, state_path })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), DnsError> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &self.state_path,
            serde_json::to_string_pretty(&self.config)?,
        )?;
        Ok(())
    }

    /// Adds an upstream server.
    pub fn add_server(&mut self, address: &str, transport: DnsTransport) -> Result<(), DnsError> {
        let server = DnsServer::new(address.to_string(), transport)?;
        self.config.add_server(server)
    }

    /// Removes an upstream server.
    pub fn remove_server(&mut self, address: &str) -> bool {
        self.config.remove_server(address)
    }

    /// Lists servers.
    pub fn list_servers(&self) -> Vec<&DnsServer> {
        self.config.servers.iter().collect()
    }

    /// Resolves a name through cache then real upstream servers.
    /// Returns cached or freshly queried data; `None` on total failure.
    pub fn resolve(&mut self, name: &str, record_type: &str) -> Option<Vec<String>> {
        if let Some(entry) = self.config.lookup_cache(name, record_type) {
            return Some(entry.data);
        }
        let servers: Vec<String> = self
            .config
            .active_servers()
            .iter()
            .map(|s| s.address.clone())
            .collect();
        for addr in servers {
            match query_upstream(&addr, name, record_type) {
                Some((data, ttl_secs, latency_ms)) => {
                    if let Some(s) = self.config.get_server_mut(&addr) {
                        s.record_success(latency_ms);
                    }
                    self.config
                        .cache_response(name, record_type, data.clone(), ttl_secs);
                    return Some(data);
                }
                None => {
                    if let Some(s) = self.config.get_server_mut(&addr) {
                        s.record_failure();
                    }
                }
            }
        }
        None
    }
}

/// TTL used when the resolver cannot report one (getent path).
const FALLBACK_TTL_SECS: u64 = 300;

/// Queries one upstream server for `name`/`record_type`.
/// Returns `(answer data, ttl_secs, latency_ms)` on success.
fn query_upstream(server: &str, name: &str, record_type: &str) -> Option<(Vec<String>, u64, u64)> {
    let start = std::time::Instant::now();
    let latency = || start.elapsed().as_millis() as u64;
    match query_dig(server, name, record_type) {
        Ok(Some((data, ttl))) => Some((data, ttl, latency())),
        // dig absent → fall back to the system resolver via getent.
        Err(_) => query_getent(name, record_type).map(|data| (data, FALLBACK_TTL_SECS, latency())),
        // dig ran and failed → this server cannot answer.
        Ok(None) => None,
    }
}

/// `dig +noall +answer @server name TYPE` — parses real TTLs and rdata.
/// `Err` means dig could not be executed; `Ok(None)` means it ran and
/// produced no usable answer. Returns `(answer data, min ttl)`.
fn query_dig(
    server: &str,
    name: &str,
    record_type: &str,
) -> Result<Option<(Vec<String>, u64)>, std::io::Error> {
    let out = std::process::Command::new("dig")
        .args([
            "+time=2",
            "+tries=1",
            "+noall",
            "+answer",
            &format!("@{server}"),
            name,
            &record_type.to_uppercase(),
        ])
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut data = Vec::new();
    let mut ttl = FALLBACK_TTL_SECS;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        // "name. 300 IN A 192.0.2.1" — fields: name ttl class type rdata...
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 5 {
            if let Ok(t) = fields[1].parse::<u64>() {
                ttl = ttl.min(t.max(1));
            }
            data.push(fields[4..].join(" "));
        }
    }
    if data.is_empty() {
        return Ok(None);
    }
    Ok(Some((data, ttl)))
}

/// `getent ahostsv4/ahostsv6` fallback for A/AAAA when dig is absent.
fn query_getent(name: &str, record_type: &str) -> Option<Vec<String>> {
    let family = match record_type.to_uppercase().as_str() {
        "A" => "ahostsv4",
        "AAAA" => "ahostsv6",
        _ => return None,
    };
    let out = std::process::Command::new("getent")
        .args([family, name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let data: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect();
    if data.is_empty() {
        None
    } else {
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_server_creation() {
        let s = DnsServer::new("1.1.1.1".to_string(), DnsTransport::Dot).unwrap();
        assert_eq!(s.address, "1.1.1.1");
        assert_eq!(s.transport, DnsTransport::Dot);
        assert!(s.enabled);
    }

    #[test]
    fn test_server_validation() {
        assert!(DnsServer::new("".to_string(), DnsTransport::Plain).is_err());
        assert!(DnsServer::new("  ".to_string(), DnsTransport::Plain).is_err());
    }

    #[test]
    fn test_server_stats() {
        let mut s = DnsServer::new("8.8.8.8".to_string(), DnsTransport::Plain).unwrap();
        s.record_success(20);
        s.record_success(40);
        assert_eq!(s.query_count, 2);
        assert_eq!(s.avg_latency_ms, Some(30));
        s.record_failure();
        assert_eq!(s.failure_count, 1);
    }

    #[test]
    fn test_priority_ordering() {
        let mut config = DnsConfig::new();
        let mut s1 = DnsServer::new("a".to_string(), DnsTransport::Plain).unwrap();
        s1.priority = 200;
        let mut s2 = DnsServer::new("b".to_string(), DnsTransport::Plain).unwrap();
        s2.priority = 50;
        config.add_server(s1).unwrap();
        config.add_server(s2).unwrap();

        let active = config.active_servers();
        assert_eq!(active[0].address, "b");
        assert_eq!(active[1].address, "a");
    }

    #[test]
    fn test_cache_store_and_lookup() {
        let mut config = DnsConfig::new();
        config.cache_response("example.com", "A", vec!["93.184.216.34".to_string()], 3600);
        let result = config.lookup_cache("example.com", "A");
        assert!(result.is_some());
        assert_eq!(result.unwrap().data, vec!["93.184.216.34".to_string()]);
        assert_eq!(config.cache_hits, 1);
    }

    #[test]
    fn test_cache_miss() {
        let mut config = DnsConfig::new();
        assert!(config.lookup_cache("missing.example", "A").is_none());
        assert_eq!(config.cache_misses, 1);
    }

    #[test]
    fn test_cache_expiry() {
        let mut config = DnsConfig::new();
        // ttl=0 expires immediately (age >= 0)
        config.cache_response("old.example", "A", vec!["1.2.3.4".to_string()], 0);
        assert!(config.lookup_cache("old.example", "A").is_none());
    }

    #[test]
    fn test_cache_capacity() {
        let mut config = DnsConfig::new();
        config.cache_max_entries = 2;
        config.cache_response("a.example", "A", vec!["1.1.1.1".to_string()], 3600);
        config.cache_response("b.example", "A", vec!["2.2.2.2".to_string()], 3600);
        config.cache_response("c.example", "A", vec!["3.3.3.3".to_string()], 3600);
        assert!(config.cache.len() <= 2);
    }

    #[test]
    fn test_flush_cache() {
        let mut config = DnsConfig::new();
        config.cache_response("a.example", "A", vec!["1.1.1.1".to_string()], 3600);
        config.flush_cache();
        assert!(config.cache.is_empty());
    }

    #[test]
    fn test_hit_ratio() {
        let mut config = DnsConfig::new();
        config.cache_response("a.example", "A", vec!["1.1.1.1".to_string()], 3600);
        config.lookup_cache("a.example", "A"); // hit
        config.lookup_cache("b.example", "A"); // miss
        assert_eq!(config.cache_hit_ratio(), 50.0);
    }

    #[test]
    fn test_search_domains() {
        let mut config = DnsConfig::new();
        config.add_search_domain("example.com").unwrap();
        config.add_search_domain("example.com").unwrap(); // dup
        config.add_search_domain("bad domain").unwrap_err();
        assert_eq!(config.search_domains.len(), 1);
    }

    #[test]
    fn test_manager_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("dns.json");
        let mut mgr = DnsManager::new(path.clone()).unwrap();
        mgr.add_server("1.1.1.1", DnsTransport::Dot).unwrap();
        mgr.save().unwrap();

        let loaded = DnsManager::new(path).unwrap();
        assert_eq!(loaded.config.servers.len(), 1);
    }
}
