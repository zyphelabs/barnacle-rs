use async_trait::async_trait;
#[cfg(feature = "redis")]
use deadpool_redis::redis::{AsyncCommands, Script};
#[cfg(feature = "redis")]
use deadpool_redis::Pool;
#[cfg(feature = "fred")]
use fred::{
    clients::Pool as FredPool,
    interfaces::{ClientLike, KeysInterface},
    types::{
        config::{Config as FredConfig, ReconnectPolicy},
        Builder as FredBuilder, CustomCommand, Expiration, MultipleKeys, Value as FredValue,
    },
};
#[cfg(feature = "redis")]
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
#[cfg(any(feature = "redis", feature = "fred"))]
use std::sync::Arc;

use crate::error::BarnacleError;
#[cfg(feature = "fred")]
use crate::fred_store::{FredPoolOptions, Script as FredScript};
#[cfg(feature = "redis")]
use crate::redis_store::{
    connect_manager, default_connection_manager_config, RedisBackend, RedisConn,
};
#[cfg(any(feature = "redis", feature = "fred"))]
use crate::types::{redact_api_key, sha256_hex_bytes};
use crate::types::{ApiKeyValidationResult, BarnacleConfig, StaticApiKeyConfig};
#[cfg(any(feature = "redis", feature = "fred"))]
use crate::{
    BARNACLE_API_KEY_PREFIX, BARNACLE_CUSTOM_PREFIX, BARNACLE_EMAIL_KEY_PREFIX, BARNACLE_IP_PREFIX,
};

/// Trait for API key validation and configuration retrieval
#[async_trait]
pub trait ApiKeyStore: Send + Sync {
    /// Validate an API key and return its configuration.
    ///
    /// `Ok(ApiKeyValidationResult::invalid())` means the key does not exist; an
    /// infrastructure failure (the store is unreachable, a query failed) must be
    /// reported as `Err`, so that a backend outage is answered with a 5xx instead of
    /// looking like an invalid key.
    async fn validate_key(&self, api_key: &str) -> Result<ApiKeyValidationResult, BarnacleError>;

    /// Optional: Get rate limit configuration for a specific key
    /// This allows for dynamic per-key configuration
    async fn get_rate_limit_config(&self, api_key: &str) -> Option<BarnacleConfig> {
        // Default implementation returns None, letting validate_key handle config
        let _ = api_key;
        None
    }

    /// Optional: Cache a validated API key for future requests
    /// Default implementation does nothing - stores can override if they support caching
    async fn try_cache_key(
        &self,
        api_key: &str,
        config: &BarnacleConfig,
        ttl_seconds: Option<u64>,
    ) -> Result<(), BarnacleError> {
        let _ = (api_key, config, ttl_seconds);
        Ok(()) // Default: do nothing
    }
}

/// Reads an API key entry and its config, migrating what 0.3 wrote in clear text.
///
/// KEYS[1] = key entry, KEYS[2] = config entry (both under the SHA-256 of the key),
/// KEYS[3] and KEYS[4] = the same two entries under 0.3's clear text names.
/// Returns `{exists (0/1), config or ''}`.
///
/// `RENAME` keeps the remaining TTL of the entry it moves (a key provisioned without
/// expiry stays without one) and removes the clear text name in the same step, so an
/// upgraded deployment keeps working and drains its clear text entries as they are used.
#[cfg(any(feature = "redis", feature = "fred"))]
const LOOKUP_SCRIPT: &str = r#"
local exists = redis.call('EXISTS', KEYS[1])
if exists == 0 and redis.call('EXISTS', KEYS[3]) == 1 then
  redis.call('RENAME', KEYS[3], KEYS[1])
  exists = 1
  if redis.call('EXISTS', KEYS[2]) == 0 and redis.call('EXISTS', KEYS[4]) == 1 then
    redis.call('RENAME', KEYS[4], KEYS[2])
  end
end
return {exists, redis.call('GET', KEYS[2]) or ''}
"#;

/// Atomically writes both the API key existence entry and its JSON config in one round trip.
///
/// KEYS[1] = key entry, KEYS[2] = config entry, ARGV[1] = ttl seconds, ARGV[2] = config JSON.
#[cfg(feature = "fred")]
const SAVE_KEY_WITH_CONFIG_SCRIPT: &str = r#"
local ttl = tonumber(ARGV[1])
redis.call('SET', KEYS[1], 1, 'EX', ttl)
redis.call('SET', KEYS[2], ARGV[2], 'EX', ttl)
return 1
"#;

#[cfg(any(feature = "redis", feature = "fred"))]
const SCAN_BATCH_COUNT: usize = 500;

#[cfg(any(feature = "redis", feature = "fred"))]
fn format_key(prefix: &str, middle: Option<&str>, suffix: &str) -> String {
    let extra = middle.map_or(0, |m| m.len() + 1);
    let mut out = String::with_capacity(prefix.len() + 1 + extra + suffix.len());
    out.push_str(prefix);
    out.push(':');
    if let Some(m) = middle {
        out.push_str(m);
        out.push(':');
    }
    out.push_str(suffix);
    out
}

/// Escapes Redis `SCAN MATCH` glob metacharacters so `prefix` matches only literally.
#[cfg(any(feature = "redis", feature = "fred"))]
fn scan_match_pattern(prefix: &str) -> String {
    let mut pattern = String::with_capacity(prefix.len() + 2);
    for ch in prefix.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '\\') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push_str(":*");
    pattern
}

#[cfg(any(feature = "redis", feature = "fred"))]
fn is_hashed_counter_under(prefix: &str, key: &str) -> bool {
    let Some(rest) = key.strip_prefix(prefix).and_then(|s| s.strip_prefix(':')) else {
        return false;
    };
    let Some((first, after_first)) = rest.split_once(':') else {
        return false;
    };
    first.len() == 64
        && first
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && after_first.contains(':')
}

/// Returns `true` when `prefix` is a strict parent namespace of `namespace` (e.g. `"barnacle"`
/// for `"barnacle:ip"`), so scanning `prefix:*` would sweep into `namespace:*` while `prefix`
/// itself is not inside `namespace`.
#[cfg(any(feature = "redis", feature = "fred"))]
fn is_proper_ancestor(prefix: &str, namespace: &str) -> bool {
    namespace
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with(':'))
}

/// Returns `true` when `key` is a Barnacle rate-limit counter rather than an API key cache entry.
///
/// Checks both the fixed hashed counter namespaces (so a broad custom prefix like `"barnacle"`
/// still preserves real counters) and `prefix` itself, without misclassifying cache entries
/// stored under descendant prefixes like `"barnacle:custom:cache"` or `"barnacle:ip:cache"`.
#[cfg(any(feature = "redis", feature = "fred"))]
pub(crate) fn is_counter_key(prefix: &str, key: &str) -> bool {
    is_hashed_counter_under(BARNACLE_API_KEY_PREFIX, key)
        || is_hashed_counter_under(BARNACLE_EMAIL_KEY_PREFIX, key)
        || is_hashed_counter_under(prefix, key)
        || (is_proper_ancestor(prefix, BARNACLE_IP_PREFIX)
            && key
                .strip_prefix(BARNACLE_IP_PREFIX)
                .is_some_and(|rest| rest.starts_with(':')))
        || (is_proper_ancestor(prefix, BARNACLE_CUSTOM_PREFIX)
            && key
                .strip_prefix(BARNACLE_CUSTOM_PREFIX)
                .is_some_and(|rest| rest.starts_with(':')))
}

/// Whether a scanned key belongs literally to `prefix:` and is an API key cache entry (not a counter).
#[cfg(any(feature = "redis", feature = "fred"))]
fn is_deletable_cache_key(prefix: &str, key: &str) -> bool {
    key.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with(':'))
        && !is_counter_key(prefix, key)
}

#[cfg(any(feature = "redis", feature = "fred"))]
fn parse_config_or_default(
    default_config: &BarnacleConfig,
    config: Option<String>,
) -> BarnacleConfig {
    let Some(config_json) = config else {
        return default_config.clone();
    };
    serde_json::from_str::<BarnacleConfig>(&config_json).unwrap_or_else(|e| {
        tracing::warn!("Failed to parse config for API key, using default: {}", e);
        default_config.clone()
    })
}

#[cfg(feature = "redis")]
#[derive(Clone)]
pub struct RedisApiKeyStore {
    backend: RedisBackend,
    default_config: BarnacleConfig,
    key_prefix: String,
    lookup_script: Arc<Script>,
}

#[cfg(feature = "redis")]
impl RedisApiKeyStore {
    pub fn new(pool: Pool) -> Self {
        Self::new_with_config(pool, BarnacleConfig::default())
    }

    pub fn new_with_config(pool: Pool, config: BarnacleConfig) -> Self {
        Self::from_backend(RedisBackend::Pool(pool), config)
    }

    /// Create a store backed by a multiplexed [`ConnectionManager`] (single RTT, no per-request
    /// recycle `PING`, no pool checkout contention).
    pub fn from_connection_manager(manager: ConnectionManager) -> Self {
        Self::from_connection_manager_with_config(manager, BarnacleConfig::default())
    }

    /// Create a store backed by a multiplexed [`ConnectionManager`] with a default rate-limit config.
    pub fn from_connection_manager_with_config(
        manager: ConnectionManager,
        config: BarnacleConfig,
    ) -> Self {
        Self::from_backend(RedisBackend::Manager(manager), config)
    }

    /// Connect a multiplexed [`ConnectionManager`] to `url` with default timeouts.
    pub async fn connect(url: &str) -> Result<Self, redis::RedisError> {
        Self::connect_with_config(url, default_connection_manager_config()).await
    }

    /// Connect a multiplexed [`ConnectionManager`] to `url` with custom [`ConnectionManagerConfig`].
    pub async fn connect_with_config(
        url: &str,
        config: ConnectionManagerConfig,
    ) -> Result<Self, redis::RedisError> {
        Ok(Self::from_connection_manager(
            connect_manager(url, config).await?,
        ))
    }

    fn from_backend(backend: RedisBackend, config: BarnacleConfig) -> Self {
        Self {
            backend,
            default_config: config,
            key_prefix: "barnacle:api_keys".to_string(),
            lookup_script: Arc::new(Script::new(LOOKUP_SCRIPT)),
        }
    }

    /// Create a store from a Redis URL, with the default [`crate::RedisPoolOptions`]
    pub fn from_url(url: &str) -> Result<Self, deadpool_redis::PoolError> {
        Self::from_url_with_options(url, crate::RedisPoolOptions::default())
    }

    /// Create a store from a Redis URL with the given pool size and timeouts
    pub fn from_url_with_options(
        url: &str,
        options: crate::RedisPoolOptions,
    ) -> Result<Self, deadpool_redis::PoolError> {
        Ok(Self::new(crate::redis_store::create_pool(url, &options)?))
    }

    pub fn with_key_prefix(mut self, prefix: String) -> Self {
        self.key_prefix = prefix;
        self
    }

    /// Whether the key exists and its raw config, migrating clear text entries left
    /// by 0.3 (see [`LOOKUP_SCRIPT`]).
    async fn lookup(
        &self,
        conn: &mut RedisConn,
        api_key: &str,
    ) -> Result<(bool, Option<String>), BarnacleError> {
        let hex = sha256_hex_bytes(api_key);
        let hash = std::str::from_utf8(&hex).expect("hex digits are valid UTF-8");
        let (exists, config): (i64, String) = self
            .lookup_script
            .key(format_key(&self.key_prefix, None, hash))
            .key(format_key(&self.key_prefix, Some("config"), hash))
            .key(format_key(&self.key_prefix, None, api_key))
            .key(format_key(&self.key_prefix, Some("config"), api_key))
            .invoke_async(conn)
            .await
            .map_err(|e| {
                BarnacleError::store_error_with_source("Failed to look up API key", Box::new(e))
            })?;

        Ok((exists == 1, (!config.is_empty()).then_some(config)))
    }

    pub async fn save_key(
        &self,
        api_key: &str,
        config: Option<&BarnacleConfig>,
        ttl_seconds: Option<u64>,
    ) -> Result<(), BarnacleError> {
        let hex = sha256_hex_bytes(api_key);
        let hash = std::str::from_utf8(&hex).expect("hex digits are valid UTF-8");
        let redis_key = format_key(&self.key_prefix, None, hash);
        let default_ttl: u64 = 24 * 60 * 60; // 24 hours
        let ttl_api_key_secs: u64 = ttl_seconds.unwrap_or(default_ttl);

        // Serialize before checking out a connection so the pool slot is held only for I/O
        let config_entry = match config {
            Some(cfg) => {
                let config_json = serde_json::to_string(cfg)
                    .map_err(|e| BarnacleError::json_error("Failed to serialize config", e))?;
                let config_key = format_key(&self.key_prefix, Some("config"), hash);
                Some((config_key, config_json))
            }
            None => None,
        };

        tracing::debug!("Saving API key: {}", redact_api_key(api_key));

        let mut conn = self.backend.get_connection().await?;

        if let Some((config_key, config_json)) = config_entry {
            let mut pipe = redis::pipe();
            pipe.atomic()
                .set_ex(&redis_key, 1, ttl_api_key_secs)
                .ignore()
                .set_ex(&config_key, config_json, ttl_api_key_secs)
                .ignore();
            pipe.query_async::<()>(&mut conn).await.map_err(|e| {
                BarnacleError::store_error_with_source("Failed to save API key", Box::new(e))
            })?;
        } else {
            conn.set_ex::<_, _, ()>(&redis_key, 1, ttl_api_key_secs)
                .await
                .map_err(|e| {
                    BarnacleError::store_error_with_source("Failed to save API key", Box::new(e))
                })?;
        }

        Ok(())
    }

    /// Validates an API key with a fallback mechanism:
    /// 1. First checks if the key exists in Redis
    /// 2. If not (or if Redis is unreachable), calls the provided validator function
    /// 3. If the validator returns a valid result, saves the key to Redis
    ///
    /// This is useful for validating API keys against a database only when needed
    pub async fn validate_key_with_fallback<F, Fut, E>(
        &self,
        api_key: &str,
        validator: F,
        config: Option<&BarnacleConfig>,
        ttl_seconds: Option<u64>,
    ) -> Result<ApiKeyValidationResult, E>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Result<Option<String>, E>>,
        E: std::fmt::Debug,
    {
        // First try Redis
        match self.validate_key(api_key).await {
            Ok(validation_result) if validation_result.valid => {
                tracing::debug!("API key found in Redis cache: {}", redact_api_key(api_key));
                return Ok(validation_result);
            }
            Ok(_) => {}
            // The cache is unavailable, not the source of truth: ask the validator
            // instead of rejecting a key that may well be valid
            Err(e) => tracing::warn!("API key cache lookup failed, validating externally: {}", e),
        }

        // If not in Redis, validate with the provided function
        tracing::debug!(
            "API key not found in Redis, validating externally: {}",
            redact_api_key(api_key)
        );

        match validator(api_key.to_string()).await {
            Ok(Some(key_id)) => {
                tracing::debug!(
                    "API key validated successfully: {}",
                    redact_api_key(api_key)
                );

                // Save to Redis for future use
                let rate_limit_config = config
                    .cloned()
                    .unwrap_or_else(|| self.default_config.clone());

                if let Err(e) = self
                    .save_key(api_key, Some(&rate_limit_config), ttl_seconds)
                    .await
                {
                    tracing::warn!("Failed to cache API key in Redis: {}", e);
                    // Continue even if caching fails
                }

                Ok(ApiKeyValidationResult::valid_with_config(
                    key_id,
                    rate_limit_config,
                ))
            }
            Ok(None) => {
                tracing::warn!("API key validation failed: {}", redact_api_key(api_key));
                Ok(ApiKeyValidationResult::invalid())
            }
            Err(e) => {
                tracing::error!("API key validation error: {:?}", e);
                Ok(ApiKeyValidationResult::invalid())
            }
        }
    }

    /// Removes one API key from the Redis cache, including any entry 0.3 wrote in
    /// clear text, and returns how many entries were deleted.
    pub async fn invalidate_key(&self, api_key: &str) -> Result<u32, BarnacleError> {
        tracing::debug!("Invalidating API key: {}", redact_api_key(api_key));

        let hex = sha256_hex_bytes(api_key);
        let hash = std::str::from_utf8(&hex).expect("hex digits are valid UTF-8");
        let keys = [
            format_key(&self.key_prefix, None, hash),
            format_key(&self.key_prefix, Some("config"), hash),
            format_key(&self.key_prefix, None, api_key),
            format_key(&self.key_prefix, Some("config"), api_key),
        ];

        let mut conn = self.backend.get_connection().await?;
        conn.del(&keys).await.map_err(|e| {
            BarnacleError::store_error_with_source("Failed to delete API key", Box::new(e))
        })
    }

    /// Invalidates all API keys from the Redis cache without blocking Redis (`SCAN` + `UNLINK`)
    /// and without deleting rate-limit counters sharing the `barnacle:api_keys` prefix.
    ///
    /// Covers both hashed entries and any clear text entry left by 0.3.
    pub async fn invalidate_all_keys(&self) -> Result<u32, BarnacleError> {
        tracing::trace!("Invalidating all API keys from Redis cache");

        let mut conn = self.backend.get_connection().await?;
        let pattern = scan_match_pattern(&self.key_prefix);
        let mut cursor: u64 = 0;
        let mut deleted_total: u32 = 0;

        loop {
            let (next_cursor, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(SCAN_BATCH_COUNT)
                .query_async(&mut conn)
                .await
                .map_err(|e| {
                    BarnacleError::store_error_with_source("Failed to scan API keys", Box::new(e))
                })?;

            let to_delete: Vec<String> = batch
                .into_iter()
                .filter(|key| is_deletable_cache_key(&self.key_prefix, key))
                .collect();

            if !to_delete.is_empty() {
                let mut cmd = redis::cmd("UNLINK");
                for key in &to_delete {
                    cmd.arg(key);
                }
                let deleted: u32 = cmd.query_async(&mut conn).await.map_err(|e| {
                    BarnacleError::store_error_with_source("Failed to delete keys", Box::new(e))
                })?;
                deleted_total = deleted_total.saturating_add(deleted);
            }

            if next_cursor == 0 {
                break;
            }
            cursor = next_cursor;
        }

        tracing::debug!("Invalidated {} API key cache entries", deleted_total);
        Ok(deleted_total)
    }
}

#[cfg(feature = "redis")]
#[async_trait]
impl ApiKeyStore for RedisApiKeyStore {
    async fn validate_key(&self, api_key: &str) -> Result<ApiKeyValidationResult, BarnacleError> {
        tracing::debug!("Validating API key: {}", redact_api_key(api_key));

        // A Redis outage is an infrastructure failure, not an invalid key: reporting it
        // as invalid would answer 401 and, with a failed validation limit configured,
        // count the blip against the client
        let mut conn = self.backend.get_connection().await?;
        let (key_exists, config) = self.lookup(&mut conn, api_key).await?;
        // Release the connection before JSON deserialization
        drop(conn);

        if !key_exists {
            tracing::debug!("API key not found: {}", redact_api_key(api_key));
            return Ok(ApiKeyValidationResult::invalid());
        }

        Ok(ApiKeyValidationResult::valid_with_config(
            api_key.to_string(),
            parse_config_or_default(&self.default_config, config),
        ))
    }

    async fn get_rate_limit_config(&self, api_key: &str) -> Option<BarnacleConfig> {
        let mut conn = self.backend.get_connection().await.ok()?;
        // Same read-and-migrate path as validate_key, so a key provisioned by 0.3
        // doesn't lose its per-key configuration
        let (_, config) = self.lookup(&mut conn, api_key).await.ok()?;
        drop(conn);

        config.and_then(|config_json| serde_json::from_str::<BarnacleConfig>(&config_json).ok())
    }

    async fn try_cache_key(
        &self,
        api_key: &str,
        config: &BarnacleConfig,
        ttl_seconds: Option<u64>,
    ) -> Result<(), BarnacleError> {
        self.save_key(api_key, Some(config), ttl_seconds).await
    }
}

#[cfg(feature = "fred")]
struct FredApiKeyStoreInner {
    pool: FredPool,
    default_config: BarnacleConfig,
    key_prefix: String,
    lookup_script: FredScript,
    save_key_script: FredScript,
}

/// [`ApiKeyStore`] backed by a [fred](https://docs.rs/fred) connection pool, with the same
/// Redis key layout, hashing, and 0.3 migration path as [`RedisApiKeyStore`].
#[cfg(feature = "fred")]
#[derive(Clone)]
pub struct FredApiKeyStore {
    inner: Arc<FredApiKeyStoreInner>,
}

#[cfg(feature = "fred")]
impl FredApiKeyStore {
    /// Shares `pool`, which the caller connects (`Pool::init`) and configures.
    pub fn new(pool: FredPool) -> Self {
        Self::new_with_config(pool, BarnacleConfig::default())
    }

    /// Shares `pool` with `config` as the default per-key rate-limit config.
    pub fn new_with_config(pool: FredPool, config: BarnacleConfig) -> Self {
        Self {
            inner: Arc::new(FredApiKeyStoreInner {
                pool,
                default_config: config,
                key_prefix: "barnacle:api_keys".to_string(),
                lookup_script: FredScript::new(LOOKUP_SCRIPT),
                save_key_script: FredScript::new(SAVE_KEY_WITH_CONFIG_SCRIPT),
            }),
        }
    }

    /// Opens a pool on `url` with the default [`FredPoolOptions`] and connects it.
    pub async fn from_url(url: &str) -> Result<Self, fred::error::Error> {
        Self::from_url_with_options(url, FredPoolOptions::default()).await
    }

    /// Opens a pool on `url` with `options` and connects it.
    pub async fn from_url_with_options(
        url: &str,
        options: FredPoolOptions,
    ) -> Result<Self, fred::error::Error> {
        let pool = FredBuilder::from_config(FredConfig::from_url(url)?)
            .with_connection_config(|config| {
                config.connection_timeout = options.connection_timeout;
            })
            .with_performance_config(|config| {
                config.default_command_timeout = options.command_timeout;
            })
            .set_policy(ReconnectPolicy::new_exponential(0, 100, 30_000, 2))
            .build_pool(options.size)?;
        pool.init().await?;
        Ok(Self::new(pool))
    }

    pub fn with_key_prefix(self, prefix: String) -> Self {
        Self {
            inner: Arc::new(FredApiKeyStoreInner {
                pool: self.inner.pool.clone(),
                default_config: self.inner.default_config.clone(),
                key_prefix: prefix,
                lookup_script: FredScript::new(LOOKUP_SCRIPT),
                save_key_script: FredScript::new(SAVE_KEY_WITH_CONFIG_SCRIPT),
            }),
        }
    }

    /// The pool the store runs on.
    pub fn pool(&self) -> &FredPool {
        &self.inner.pool
    }

    async fn lookup(&self, api_key: &str) -> Result<(bool, Option<String>), BarnacleError> {
        let hex = sha256_hex_bytes(api_key);
        let hash = std::str::from_utf8(&hex).expect("hex digits are valid UTF-8");
        let keys = MultipleKeys::from(vec![
            format_key(&self.inner.key_prefix, None, hash),
            format_key(&self.inner.key_prefix, Some("config"), hash),
            format_key(&self.inner.key_prefix, None, api_key),
            format_key(&self.inner.key_prefix, Some("config"), api_key),
        ]);
        let client = self.inner.pool.next_connected();
        let (exists, config): (i64, String) = self
            .inner
            .lookup_script
            .run(client, keys, FredValue::Null)
            .await
            .map_err(|e| {
                BarnacleError::store_error_with_source("Failed to look up API key", Box::new(e))
            })?;

        Ok((exists == 1, (!config.is_empty()).then_some(config)))
    }

    pub async fn save_key(
        &self,
        api_key: &str,
        config: Option<&BarnacleConfig>,
        ttl_seconds: Option<u64>,
    ) -> Result<(), BarnacleError> {
        let hex = sha256_hex_bytes(api_key);
        let hash = std::str::from_utf8(&hex).expect("hex digits are valid UTF-8");
        let redis_key = format_key(&self.inner.key_prefix, None, hash);
        let default_ttl: u64 = 24 * 60 * 60;
        let ttl_secs = i64::try_from(ttl_seconds.unwrap_or(default_ttl)).unwrap_or(i64::MAX);

        tracing::debug!("Saving API key: {}", redact_api_key(api_key));

        let client = self.inner.pool.next_connected();
        if let Some(cfg) = config {
            let config_json = serde_json::to_string(cfg)
                .map_err(|e| BarnacleError::json_error("Failed to serialize config", e))?;
            let config_key = format_key(&self.inner.key_prefix, Some("config"), hash);
            let keys = MultipleKeys::from(vec![redis_key, config_key]);
            let args = FredValue::Array(vec![
                FredValue::Integer(ttl_secs),
                FredValue::String(config_json.into()),
            ]);
            let _: i64 = self
                .inner
                .save_key_script
                .run(client, keys, args)
                .await
                .map_err(|e| {
                    BarnacleError::store_error_with_source("Failed to save API key", Box::new(e))
                })?;
        } else {
            client
                .set::<(), _, _>(redis_key, 1, Some(Expiration::EX(ttl_secs)), None, false)
                .await
                .map_err(|e| {
                    BarnacleError::store_error_with_source("Failed to save API key", Box::new(e))
                })?;
        }

        Ok(())
    }

    /// Removes one API key from the Redis cache, including any entry 0.3 wrote in clear text.
    pub async fn invalidate_key(&self, api_key: &str) -> Result<u32, BarnacleError> {
        tracing::debug!("Invalidating API key: {}", redact_api_key(api_key));

        let hex = sha256_hex_bytes(api_key);
        let hash = std::str::from_utf8(&hex).expect("hex digits are valid UTF-8");
        let keys = MultipleKeys::from(vec![
            format_key(&self.inner.key_prefix, None, hash),
            format_key(&self.inner.key_prefix, Some("config"), hash),
            format_key(&self.inner.key_prefix, None, api_key),
            format_key(&self.inner.key_prefix, Some("config"), api_key),
        ]);
        let deleted: u64 = self
            .inner
            .pool
            .next_connected()
            .del(keys)
            .await
            .map_err(|e| {
                BarnacleError::store_error_with_source("Failed to delete API key", Box::new(e))
            })?;
        Ok(u32::try_from(deleted).unwrap_or(u32::MAX))
    }

    /// Invalidates all API keys from the Redis cache using `SCAN` + `UNLINK`, preserving
    /// rate-limit counters sharing the `barnacle:api_keys` prefix.
    pub async fn invalidate_all_keys(&self) -> Result<u32, BarnacleError> {
        tracing::trace!("Invalidating all API keys from Redis cache");

        let client = self.inner.pool.next_connected();
        let pattern = scan_match_pattern(&self.inner.key_prefix);
        let mut cursor = "0".to_string();
        let mut deleted_total: u32 = 0;

        loop {
            let (next_cursor, batch): (String, Vec<String>) = client
                .custom(
                    CustomCommand::new_static("SCAN", None, false),
                    vec![
                        FredValue::String(cursor.into()),
                        FredValue::from_static_str("MATCH"),
                        FredValue::String(pattern.clone().into()),
                        FredValue::from_static_str("COUNT"),
                        FredValue::Integer(SCAN_BATCH_COUNT as i64),
                    ],
                )
                .await
                .map_err(|e| {
                    BarnacleError::store_error_with_source("Failed to scan API keys", Box::new(e))
                })?;

            let to_delete: Vec<String> = batch
                .into_iter()
                .filter(|key| is_deletable_cache_key(&self.inner.key_prefix, key))
                .collect();

            if !to_delete.is_empty() {
                let deleted: u64 =
                    client
                        .unlink(MultipleKeys::from(to_delete))
                        .await
                        .map_err(|e| {
                            BarnacleError::store_error_with_source(
                                "Failed to delete keys",
                                Box::new(e),
                            )
                        })?;
                deleted_total =
                    deleted_total.saturating_add(u32::try_from(deleted).unwrap_or(u32::MAX));
            }

            if next_cursor == "0" {
                break;
            }
            cursor = next_cursor;
        }

        tracing::debug!("Invalidated {} API key cache entries", deleted_total);
        Ok(deleted_total)
    }
}

#[cfg(feature = "fred")]
#[async_trait]
impl ApiKeyStore for FredApiKeyStore {
    async fn validate_key(&self, api_key: &str) -> Result<ApiKeyValidationResult, BarnacleError> {
        tracing::debug!("Validating API key: {}", redact_api_key(api_key));

        let (key_exists, config) = self.lookup(api_key).await?;
        if !key_exists {
            tracing::debug!("API key not found: {}", redact_api_key(api_key));
            return Ok(ApiKeyValidationResult::invalid());
        }

        Ok(ApiKeyValidationResult::valid_with_config(
            api_key.to_string(),
            parse_config_or_default(&self.inner.default_config, config),
        ))
    }

    async fn get_rate_limit_config(&self, api_key: &str) -> Option<BarnacleConfig> {
        let (_, config) = self.lookup(api_key).await.ok()?;
        config.and_then(|config_json| serde_json::from_str::<BarnacleConfig>(&config_json).ok())
    }

    async fn try_cache_key(
        &self,
        api_key: &str,
        config: &BarnacleConfig,
        ttl_seconds: Option<u64>,
    ) -> Result<(), BarnacleError> {
        self.save_key(api_key, Some(config), ttl_seconds).await
    }
}

/// Static API key store that uses a predefined set of keys
/// Useful for simple configurations where keys are known at compile time
pub struct StaticApiKeyStore {
    config: StaticApiKeyConfig,
}

impl StaticApiKeyStore {
    pub fn new(config: StaticApiKeyConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl ApiKeyStore for StaticApiKeyStore {
    async fn validate_key(&self, api_key: &str) -> Result<ApiKeyValidationResult, BarnacleError> {
        // Keys are known up front, so a lookup can never fail for infrastructure reasons
        if let Some(config) = self.config.key_configs.get(api_key) {
            Ok(ApiKeyValidationResult::valid_with_config(
                api_key.to_string(),
                config.clone(),
            ))
        } else {
            Ok(ApiKeyValidationResult::invalid())
        }
    }

    async fn get_rate_limit_config(&self, api_key: &str) -> Option<BarnacleConfig> {
        self.config.key_configs.get(api_key).cloned()
    }
}

#[cfg(all(test, any(feature = "redis", feature = "fred")))]
mod tests {
    use super::*;
    use crate::types::hash_api_key;

    #[test]
    fn scan_match_pattern_escapes_glob_metacharacters() {
        assert_eq!(scan_match_pattern("tenant[1]*?\\"), r"tenant\[1\]\*\?\\:*");
        assert_eq!(
            scan_match_pattern("barnacle:api_keys"),
            "barnacle:api_keys:*"
        );
    }

    #[test]
    fn deletable_cache_key_preserves_fixed_counters_even_with_broad_prefix() {
        let h = hash_api_key("sk_test");
        // Broad prefix "barnacle" must still preserve all fixed counter namespaces
        assert!(!is_deletable_cache_key(
            "barnacle",
            &format!("barnacle:api_keys:{h}:GET:/data")
        ));
        assert!(!is_deletable_cache_key(
            "barnacle",
            &format!("barnacle:email:{h}:POST:/login")
        ));
        assert!(!is_deletable_cache_key(
            "barnacle",
            "barnacle:ip:1.2.3.4:GET:/data"
        ));
        assert!(!is_deletable_cache_key(
            "barnacle",
            "barnacle:custom:org1:*:api"
        ));
        // Actual cache entries under "barnacle" and default prefix are deletable
        assert!(is_deletable_cache_key("barnacle", &format!("barnacle:{h}")));
        assert!(is_deletable_cache_key(
            "barnacle:api_keys",
            &format!("barnacle:api_keys:{h}")
        ));
        assert!(is_deletable_cache_key(
            "barnacle:api_keys",
            &format!("barnacle:api_keys:config:{h}")
        ));
        // Descendant prefixes under barnacle:custom or barnacle:ip must remain deletable
        assert!(is_deletable_cache_key(
            "barnacle:custom:cache",
            &format!("barnacle:custom:cache:{h}")
        ));
        assert!(is_deletable_cache_key(
            "barnacle:custom:cache",
            &format!("barnacle:custom:cache:config:{h}")
        ));
        assert!(is_deletable_cache_key(
            "barnacle:ip:cache",
            &format!("barnacle:ip:cache:{h}")
        ));
        assert!(is_deletable_cache_key(
            "barnacle:ip:cache",
            &format!("barnacle:ip:cache:config:{h}")
        ));
        // Literal prefix boundary prevents deleting sibling namespaces matched by unescaped globs
        assert!(!is_deletable_cache_key(
            "tenant[1]",
            &format!("tenant1:{h}")
        ));
        assert!(is_deletable_cache_key(
            "tenant[1]",
            &format!("tenant[1]:{h}")
        ));
    }
}
