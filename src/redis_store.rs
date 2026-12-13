#[cfg(feature = "redis")]
use std::sync::Arc;
#[cfg(feature = "redis")]
use std::time::Duration;

#[cfg(feature = "redis")]
use async_trait::async_trait;
#[cfg(feature = "redis")]
use deadpool_redis::redis::Script;
#[cfg(feature = "redis")]
use deadpool_redis::{Connection, Pool};
#[cfg(feature = "redis")]
use redis::aio::{ConnectionLike, ConnectionManager, ConnectionManagerConfig};

#[cfg(feature = "redis")]
use crate::{
    counters::{
        bucket_states, counter_key, counter_keys, increment_result, peek_result, reset_after,
        window_seconds, INCREMENT_ALL_SCRIPT, PEEK_SCRIPT,
    },
    error::BarnacleError,
    limits::{Bucket, BucketState},
    types::{BarnacleConfig, BarnacleContext, BarnacleResult},
    BarnacleStore,
};

/// Redis connection backend shared by [`RedisBarnacleStore`] and [`crate::RedisApiKeyStore`].
#[cfg(feature = "redis")]
#[derive(Clone)]
pub(crate) enum RedisBackend {
    Pool(Pool),
    Manager(ConnectionManager),
}

/// Checked-out pool connection or cloned multiplexed [`ConnectionManager`] handle.
#[cfg(feature = "redis")]
pub(crate) enum RedisConn {
    Pool(Connection),
    Manager(ConnectionManager),
}

#[cfg(feature = "redis")]
impl ConnectionLike for RedisConn {
    fn req_packed_command<'a>(
        &'a mut self,
        cmd: &'a redis::Cmd,
    ) -> redis::RedisFuture<'a, redis::Value> {
        match self {
            RedisConn::Pool(conn) => conn.req_packed_command(cmd),
            RedisConn::Manager(mgr) => mgr.req_packed_command(cmd),
        }
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        cmd: &'a redis::Pipeline,
        offset: usize,
        count: usize,
    ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
        match self {
            RedisConn::Pool(conn) => conn.req_packed_commands(cmd, offset, count),
            RedisConn::Manager(mgr) => mgr.req_packed_commands(cmd, offset, count),
        }
    }

    fn get_db(&self) -> i64 {
        match self {
            RedisConn::Pool(conn) => conn.get_db(),
            RedisConn::Manager(mgr) => mgr.get_db(),
        }
    }
}

#[cfg(feature = "redis")]
impl RedisBackend {
    pub(crate) async fn get_connection(&self) -> Result<RedisConn, BarnacleError> {
        match self {
            RedisBackend::Pool(pool) => pool.get().await.map(RedisConn::Pool).map_err(|e| {
                BarnacleError::connection_pool_error("Failed to get Redis connection", Box::new(e))
            }),
            RedisBackend::Manager(mgr) => Ok(RedisConn::Manager(mgr.clone())),
        }
    }
}

/// Default [`ConnectionManagerConfig`] with bounded connection (5s) and response (2s) timeouts.
#[cfg(feature = "redis")]
pub(crate) fn default_connection_manager_config() -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_connection_timeout(Duration::from_secs(5))
        .set_response_timeout(Duration::from_secs(2))
}

/// Connects a multiplexed [`ConnectionManager`] to `url` with `config`.
#[cfg(feature = "redis")]
pub(crate) async fn connect_manager(
    url: &str,
    config: ConnectionManagerConfig,
) -> Result<ConnectionManager, redis::RedisError> {
    let client = redis::Client::open(url)?;
    ConnectionManager::new_with_config(client, config).await
}

#[cfg(feature = "redis")]
struct RedisBarnacleStoreInner {
    backend: RedisBackend,
    increment_all_script: Script,
    peek_script: Script,
}

#[cfg(feature = "redis")]
impl RedisBarnacleStoreInner {
    fn new(backend: RedisBackend) -> Self {
        Self {
            backend,
            increment_all_script: Script::new(INCREMENT_ALL_SCRIPT),
            peek_script: Script::new(PEEK_SCRIPT),
        }
    }
}

/// Connection pool settings for [`RedisBarnacleStore::from_url_with_options`] and
/// [`crate::RedisApiKeyStore::from_url_with_options`].
///
/// Without timeouts a slow or unreachable Redis makes every rate limited request
/// wait indefinitely for a connection. The defaults are meant to survive a slow TLS
/// handshake or a cross-AZ connect: use [`crate::StoreFailurePolicy::FailOpen`] or
/// `with_store_timeout` to bound the wait a request is willing to accept, rather than
/// timeouts so short that opening a connection normally fails.
///
/// For higher throughput and single-RTT operations (avoiding deadpool's per-checkout
/// `UNWATCH`+`PING` recycle round trip and exclusive pool checkout), prefer
/// [`RedisBarnacleStore::connect`] or [`RedisBarnacleStore::from_connection_manager`].
#[cfg(feature = "redis")]
#[derive(Clone, Debug)]
pub struct RedisPoolOptions {
    /// Maximum number of connections (deadpool default: 2 × CPU cores)
    pub max_size: Option<usize>,
    /// Maximum time to wait for a free connection (default: 2s)
    pub wait_timeout: Option<Duration>,
    /// Maximum time to open a new connection (default: 5s)
    pub create_timeout: Option<Duration>,
    /// Maximum time to check a connection before reusing it (default: 2s)
    pub recycle_timeout: Option<Duration>,
}

#[cfg(feature = "redis")]
impl Default for RedisPoolOptions {
    fn default() -> Self {
        Self {
            max_size: None,
            wait_timeout: Some(Duration::from_secs(2)),
            // Opening a connection is the slowest step (DNS, TCP, TLS, AUTH): a short
            // timeout here turns a healthy but distant Redis into a 503
            create_timeout: Some(Duration::from_secs(5)),
            recycle_timeout: Some(Duration::from_secs(2)),
        }
    }
}

/// Builds a pool with the given options, shared by both Redis-backed stores.
#[cfg(feature = "redis")]
pub(crate) fn create_pool(
    url: &str,
    options: &RedisPoolOptions,
) -> Result<Pool, deadpool_redis::PoolError> {
    let mut pool_config = deadpool_redis::PoolConfig::default();
    if let Some(max_size) = options.max_size {
        pool_config.max_size = max_size;
    }
    pool_config.timeouts = deadpool_redis::Timeouts {
        wait: options.wait_timeout,
        create: options.create_timeout,
        recycle: options.recycle_timeout,
    };

    let mut cfg = deadpool_redis::Config::from_url(url);
    cfg.pool = Some(pool_config);
    cfg.create_pool(Some(deadpool_redis::Runtime::Tokio1))
        .map_err(|e| {
            deadpool_redis::PoolError::Backend(deadpool_redis::redis::RedisError::from(
                std::io::Error::other(e),
            ))
        })
}

/// Implementation of [`BarnacleStore`] using Redis.
///
/// Supports both [`deadpool_redis::Pool`] (via [`Self::new`] / [`Self::from_url`]) and a
/// multiplexed [`redis::aio::ConnectionManager`] (via [`Self::from_connection_manager`] /
/// [`Self::connect`]). Prefer the `ConnectionManager` constructors for higher throughput:
/// they multiplex concurrent requests on a shared connection without deadpool's per-checkout
/// `UNWATCH`+`PING` recycle round trip or pool-slot contention.
///
/// This struct encapsulates `Arc` internally, so consumers don't need to wrap it.
#[cfg(feature = "redis")]
#[derive(Clone)]
pub struct RedisBarnacleStore {
    inner: Arc<RedisBarnacleStoreInner>,
}

#[cfg(feature = "redis")]
impl RedisBarnacleStore {
    /// Create a new Redis store with connection pooling
    pub fn new(pool: Pool) -> Self {
        Self {
            inner: Arc::new(RedisBarnacleStoreInner::new(RedisBackend::Pool(pool))),
        }
    }

    /// Create a new Redis store backed by a multiplexed [`ConnectionManager`].
    ///
    /// Unlike a deadpool pool, `ConnectionManager` shares a multiplexed connection across
    /// concurrent tasks with no per-request recycle `PING` and no pool checkout contention.
    pub fn from_connection_manager(manager: ConnectionManager) -> Self {
        Self {
            inner: Arc::new(RedisBarnacleStoreInner::new(RedisBackend::Manager(manager))),
        }
    }

    /// Connect a multiplexed [`ConnectionManager`] to `url` with default timeouts
    /// (5s connect timeout, 2s response timeout).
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

    /// Create a new Redis store from a Redis URL, with the default [`RedisPoolOptions`]
    pub fn from_url(url: &str) -> Result<Self, deadpool_redis::PoolError> {
        Self::from_url_with_options(url, RedisPoolOptions::default())
    }

    /// Create a new Redis store with the given pool size and the default timeouts
    pub fn with_pool_config(url: &str, max_size: usize) -> Result<Self, deadpool_redis::PoolError> {
        Self::from_url_with_options(
            url,
            RedisPoolOptions {
                max_size: Some(max_size),
                ..Default::default()
            },
        )
    }

    /// Create a new Redis store with pool size and timeouts
    pub fn from_url_with_options(
        url: &str,
        options: RedisPoolOptions,
    ) -> Result<Self, deadpool_redis::PoolError> {
        Ok(Self::new(create_pool(url, &options)?))
    }
}

#[cfg(feature = "redis")]
#[async_trait]
impl BarnacleStore for RedisBarnacleStore {
    async fn increment(
        &self,
        context: &BarnacleContext,
        config: &BarnacleConfig,
    ) -> Result<BarnacleResult, BarnacleError> {
        let redis_key = counter_key(context);
        let mut conn = self.inner.backend.get_connection().await?;
        let (_allowed, exceeded, count, ttl): (i64, i64, i64, i64) = self
            .inner
            .increment_all_script
            .key(&redis_key)
            .arg(config.max_requests)
            .arg(window_seconds(config.window))
            .invoke_async(&mut conn)
            .await
            .map_err(|e| {
                BarnacleError::store_error_with_source("Redis increment script failed", Box::new(e))
            })?;
        drop(conn);

        let exceeded = exceeded == 1;
        let state = BucketState {
            exceeded,
            remaining: if exceeded {
                0
            } else {
                config
                    .max_requests
                    .saturating_sub(u32::try_from(count).unwrap_or(u32::MAX))
            },
            reset_after: reset_after(ttl, config.window),
        };
        increment_result(state, context, config)
    }

    async fn increment_all(&self, buckets: &[Bucket]) -> Result<Vec<BucketState>, BarnacleError> {
        if buckets.is_empty() {
            return Ok(Vec::new());
        }
        let keys = counter_keys(buckets.iter().map(|b| &b.context), buckets.len());
        let mut invocation = self.inner.increment_all_script.prepare_invoke();
        for (key, bucket) in keys.iter().zip(buckets) {
            invocation
                .key(key)
                .arg(bucket.max_requests)
                .arg(window_seconds(bucket.window));
        }
        let mut conn = self.inner.backend.get_connection().await?;
        let reply: Vec<i64> = invocation.invoke_async(&mut conn).await.map_err(|e| {
            BarnacleError::store_error_with_source("Redis increment script failed", Box::new(e))
        })?;
        drop(conn);

        bucket_states(buckets, &reply)
    }

    async fn reset(&self, context: &BarnacleContext) -> Result<(), BarnacleError> {
        let redis_key = counter_key(context);
        let mut conn = self.inner.backend.get_connection().await?;

        let _: () = deadpool_redis::redis::cmd("DEL")
            .arg(&redis_key)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                BarnacleError::store_error_with_source(
                    "Failed to delete key from Redis",
                    Box::new(e),
                )
            })?;

        Ok(())
    }

    async fn reset_all(&self, contexts: &[BarnacleContext]) -> Result<(), BarnacleError> {
        match contexts {
            [] => Ok(()),
            [single] => self.reset(single).await,
            _ => {
                let keys = counter_keys(contexts.iter(), contexts.len());
                let mut conn = self.inner.backend.get_connection().await?;
                let mut cmd = deadpool_redis::redis::cmd("DEL");
                for key in &keys {
                    cmd.arg(key);
                }
                let _: () = cmd.query_async(&mut conn).await.map_err(|e| {
                    BarnacleError::store_error_with_source(
                        "Failed to delete keys from Redis",
                        Box::new(e),
                    )
                })?;
                Ok(())
            }
        }
    }

    async fn peek(
        &self,
        context: &BarnacleContext,
        config: &BarnacleConfig,
    ) -> Result<BarnacleResult, BarnacleError> {
        let redis_key = counter_key(context);
        let mut conn = self.inner.backend.get_connection().await?;

        let (count, ttl): (i64, i64) = self
            .inner
            .peek_script
            .key(&redis_key)
            .arg(window_seconds(config.window))
            .invoke_async(&mut conn)
            .await
            .map_err(|e| {
                BarnacleError::store_error_with_source("Redis peek script failed", Box::new(e))
            })?;
        drop(conn);

        peek_result(u32::try_from(count).unwrap_or(u32::MAX), ttl, config)
    }
}
