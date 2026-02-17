//! Token validation cache for the TBIT validator.
//!
//! Caches validated token claims to avoid re-verifying Ed25519 signatures
//! on every request. Cache entries are time-limited and automatically evicted.

use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::RwLock;
use tracing::debug;

use tbit_issuer::claims::TbitClaims;

/// A cached validation result.
#[derive(Debug, Clone)]
struct CacheEntry {
    /// The validated claims
    claims: TbitClaims,
    /// When this cache entry was created
    cached_at: DateTime<Utc>,
    /// When this cache entry expires
    expires_at: DateTime<Utc>,
    /// Number of times this entry has been accessed
    hit_count: u64,
}

/// Thread-safe token validation cache.
pub struct TokenCache {
    /// Cache storage: token_hash -> CacheEntry
    entries: RwLock<HashMap<String, CacheEntry>>,
    /// Cache TTL in seconds
    ttl: u64,
}

impl TokenCache {
    /// Create a new token cache with the given TTL.
    pub fn new(ttl: u64) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            ttl,
        }
    }

    /// Look up a token by its hash. Returns None if not cached or expired.
    pub fn get(&self, token_hash: &str) -> Option<TbitClaims> {
        let mut entries = self.entries.write().ok()?;

        if let Some(entry) = entries.get_mut(token_hash) {
            let now = Utc::now();

            // Check if the cache entry itself has expired
            if now > entry.expires_at {
                debug!(
                    token_hash = %token_hash,
                    "cache entry expired, evicting"
                );
                entries.remove(token_hash);
                return None;
            }

            // Check if the underlying token has expired
            if now.timestamp() > entry.claims.exp {
                debug!(
                    token_hash = %token_hash,
                    "cached token expired, evicting"
                );
                entries.remove(token_hash);
                return None;
            }

            entry.hit_count += 1;
            Some(entry.claims.clone())
        } else {
            None
        }
    }

    /// Insert a validated token into the cache.
    pub fn put(&self, token_hash: &str, claims: &TbitClaims) {
        if let Ok(mut entries) = self.entries.write() {
            let now = Utc::now();

            // Cache TTL is the minimum of our configured TTL and the token's remaining lifetime
            let token_remaining = (claims.exp - now.timestamp()).max(0) as u64;
            let effective_ttl = self.ttl.min(token_remaining);

            let entry = CacheEntry {
                claims: claims.clone(),
                cached_at: now,
                expires_at: now + chrono::Duration::seconds(effective_ttl as i64),
                hit_count: 0,
            };

            entries.insert(token_hash.to_string(), entry);

            debug!(
                token_hash = %token_hash,
                effective_ttl = effective_ttl,
                "cached validation result"
            );
        }
    }

    /// Remove a specific token from the cache (e.g., on revocation).
    pub fn invalidate(&self, token_hash: &str) {
        if let Ok(mut entries) = self.entries.write() {
            entries.remove(token_hash);
            debug!(token_hash = %token_hash, "cache entry invalidated");
        }
    }

    /// Remove all expired entries from the cache.
    pub fn evict_expired(&self) -> usize {
        if let Ok(mut entries) = self.entries.write() {
            let now = Utc::now();
            let before = entries.len();

            entries.retain(|_, entry| {
                now <= entry.expires_at && now.timestamp() <= entry.claims.exp
            });

            let evicted = before - entries.len();
            if evicted > 0 {
                debug!(evicted = evicted, remaining = entries.len(), "cache eviction");
            }
            evicted
        } else {
            0
        }
    }

    /// Get the current number of entries in the cache.
    pub fn len(&self) -> usize {
        self.entries.read().map(|e| e.len()).unwrap_or(0)
    }

    /// Check if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clear all entries from the cache.
    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.write() {
            entries.clear();
        }
    }

    /// Get cache statistics.
    pub fn stats(&self) -> CacheStats {
        if let Ok(entries) = self.entries.read() {
            let total_hits: u64 = entries.values().map(|e| e.hit_count).sum();
            CacheStats {
                entries: entries.len(),
                total_hits,
            }
        } else {
            CacheStats {
                entries: 0,
                total_hits: 0,
            }
        }
    }
}

/// Cache statistics.
#[derive(Debug, Clone)]
pub struct CacheStats {
    pub entries: usize,
    pub total_hits: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tbit_issuer::claims::TbitClaimsBuilder;

    fn make_claims(ttl: u64) -> TbitClaims {
        TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/agent/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into()])
            .max_ttl(ttl)
            .build()
            .unwrap()
    }

    #[test]
    fn test_cache_put_and_get() {
        let cache = TokenCache::new(60);
        let claims = make_claims(300);

        cache.put("hash-001", &claims);
        let result = cache.get("hash-001");

        assert!(result.is_some());
        assert_eq!(result.unwrap().task_id, "task-123");
    }

    #[test]
    fn test_cache_miss() {
        let cache = TokenCache::new(60);
        assert!(cache.get("nonexistent").is_none());
    }

    #[test]
    fn test_cache_invalidate() {
        let cache = TokenCache::new(60);
        let claims = make_claims(300);

        cache.put("hash-001", &claims);
        assert!(cache.get("hash-001").is_some());

        cache.invalidate("hash-001");
        assert!(cache.get("hash-001").is_none());
    }

    #[test]
    fn test_cache_clear() {
        let cache = TokenCache::new(60);
        let claims = make_claims(300);

        cache.put("hash-001", &claims);
        cache.put("hash-002", &claims);
        assert_eq!(cache.len(), 2);

        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn test_cache_stats() {
        let cache = TokenCache::new(60);
        let claims = make_claims(300);

        cache.put("hash-001", &claims);
        cache.get("hash-001");
        cache.get("hash-001");

        let stats = cache.stats();
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.total_hits, 2);
    }
}
