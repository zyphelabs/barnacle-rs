use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use fred::{
    bytes_utils::Str,
    clients::{Client, Pool},
    interfaces::{ClientLike, KeysInterface, LuaInterface},
    types::{
        config::{Config, ReconnectPolicy},
        Builder, FromValue, MultipleKeys, Value,
    },
};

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

/// Default per-connection command queue bound for [`FredBarnacleStore::from_url_with_options`],
/// preventing unbounded memory growth if Redis becomes unreachable under load.
const DEFAULT_MAX_COMMAND_BUFFER_LEN: usize = 4096;

/// Settings for the pool [`FredBarnacleStore::from_url_with_options`] opens.
///
/// A store built with [`FredBarnacleStore::new`] uses the pool it is given as configured.
#[derive(Clone, Debug)]
pub struct FredPoolOptions {
    /// Number of connections (default: 4)
    pub size: usize,
    /// Maximum time to open a connection (default: 5s)
    pub connection_timeout: Duration,
    /// Maximum time a command may take, waiting for a reconnection included (default: 2s).
    /// Without it a command sent while Redis is unreachable waits for the reconnection.
    pub command_timeout: Duration,
}

impl Default for FredPoolOptions {
    fn default() -> Self {
        Self {
            size: 4,
            // Opening a connection is the slowest step (DNS, TCP, TLS, AUTH): a short
            // timeout here turns a healthy but distant Redis into a 503
            connection_timeout: Duration::from_secs(5),
            command_timeout: Duration::from_secs(2),
        }
    }
}

/// A Lua script run by its hash, so a request does not send the whole script.
///
/// Stores the SHA-1 hash as a refcounted [`Str`] so `EVALSHA` does not allocate a copy of
/// the 40-byte hash on every request.
pub(crate) struct Script {
    lua: &'static str,
    hash: Str,
}

impl Script {
    pub(crate) fn new(lua: &'static str) -> Self {
        Self {
            lua,
            hash: Str::from(fred::util::sha1_hash(lua)),
        }
    }

    /// `EVALSHA`, falling back to `EVAL` when Redis does not know the script (after a restart,
    /// a failover or a `SCRIPT FLUSH`). `EVAL` caches it again, and unlike `SCRIPT LOAD`
    /// followed by `EVALSHA` it cannot lose the script to a flush in between.
    ///
    /// Runs on a single selected [`Client`] (picked once via `pool.next_connected()`) rather
    /// than on `Pool` directly: calling `evalsha` on `Pool` calls `Pool::inner()` four times
    /// per command, which on a default pool of size 4 advances the round-robin index by 4 and
    /// can pin sequential requests to a single connection.
    pub(crate) async fn run<R: FromValue>(
        &self,
        client: &Client,
        keys: MultipleKeys,
        args: Value,
    ) -> Result<R, fred::error::Error> {
        match client
            .evalsha(self.hash.clone(), keys.clone(), args.clone())
            .await
        {
            Err(error) if error.details().starts_with("NOSCRIPT") => {
                client.eval(self.lua, keys, args).await
            }
            result => result,
        }
    }
}

struct FredBarnacleStoreInner {
    pool: Pool,
    increment_all_script: Script,
    peek_script: Script,
}

/// [`BarnacleStore`] on a [fred](https://docs.rs/fred) connection pool, with the same counters,
/// keys and scripts as [`crate::RedisBarnacleStore`]: the two can share a Redis.
///
/// Clones share the pool.
#[derive(Clone)]
pub struct FredBarnacleStore {
    inner: Arc<FredBarnacleStoreInner>,
}

impl FredBarnacleStore {
    /// Shares `pool`, which the caller connects (`Pool::init`) and configures.
    pub fn new(pool: Pool) -> Self {
        Self {
            inner: Arc::new(FredBarnacleStoreInner {
                pool,
                increment_all_script: Script::new(INCREMENT_ALL_SCRIPT),
                peek_script: Script::new(PEEK_SCRIPT),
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
        let pool = Builder::from_config(Config::from_url(url)?)
            .with_connection_config(|config| {
                config.connection_timeout = options.connection_timeout;
                // Rate-limit increment scripts are non-idempotent: avoid silent retries after
                // an in-flight disconnect that could double-count a request.
                config.max_command_attempts = 1;
                config.max_command_buffer_len = DEFAULT_MAX_COMMAND_BUFFER_LEN;
            })
            .with_performance_config(|config| {
                config.default_command_timeout = options.command_timeout;
            })
            // Exponential backoff from 100ms to 30s, with no limit on the attempts
            .set_policy(ReconnectPolicy::new_exponential(0, 100, 30_000, 2))
            .build_pool(options.size)?;
        pool.init().await?;
        Ok(Self::new(pool))
    }

    /// The pool the store runs on.
    pub fn pool(&self) -> &Pool {
        &self.inner.pool
    }
}

fn store_error(message: &'static str) -> impl FnOnce(fred::error::Error) -> BarnacleError {
    move |e| BarnacleError::store_error_with_source(message, Box::new(e))
}

fn window_arg(window: Duration) -> Value {
    Value::Integer(i64::try_from(window_seconds(window)).unwrap_or(i64::MAX))
}

#[async_trait]
impl BarnacleStore for FredBarnacleStore {
    async fn increment(
        &self,
        context: &BarnacleContext,
        config: &BarnacleConfig,
    ) -> Result<BarnacleResult, BarnacleError> {
        let client = self.inner.pool.next_connected();
        let keys = MultipleKeys::from(counter_key(context));
        let args = Value::Array(vec![
            Value::Integer(i64::from(config.max_requests)),
            window_arg(config.window),
        ]);
        let (_allowed, exceeded, count, ttl): (i64, i64, i64, i64) = self
            .inner
            .increment_all_script
            .run(client, keys, args)
            .await
            .map_err(store_error("Redis increment script failed"))?;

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
        let keys = MultipleKeys::from(counter_keys(
            buckets.iter().map(|b| &b.context),
            buckets.len(),
        ));
        let mut args = Vec::with_capacity(buckets.len() * 2);
        for bucket in buckets {
            args.push(Value::Integer(i64::from(bucket.max_requests)));
            args.push(window_arg(bucket.window));
        }
        let client = self.inner.pool.next_connected();
        let reply: Vec<i64> = self
            .inner
            .increment_all_script
            .run(client, keys, Value::Array(args))
            .await
            .map_err(store_error("Redis increment script failed"))?;
        bucket_states(buckets, &reply)
    }

    async fn reset(&self, context: &BarnacleContext) -> Result<(), BarnacleError> {
        self.inner
            .pool
            .next_connected()
            .del::<(), _>(counter_key(context))
            .await
            .map_err(store_error("Failed to delete key from Redis"))
    }

    async fn reset_all(&self, contexts: &[BarnacleContext]) -> Result<(), BarnacleError> {
        match contexts {
            [] => Ok(()),
            [single] => self.reset(single).await,
            _ => {
                let keys = MultipleKeys::from(counter_keys(contexts.iter(), contexts.len()));
                self.inner
                    .pool
                    .next_connected()
                    .del::<(), _>(keys)
                    .await
                    .map_err(store_error("Failed to delete keys from Redis"))
            }
        }
    }

    async fn peek(
        &self,
        context: &BarnacleContext,
        config: &BarnacleConfig,
    ) -> Result<BarnacleResult, BarnacleError> {
        let client = self.inner.pool.next_connected();
        let (count, ttl): (i64, i64) = self
            .inner
            .peek_script
            .run(
                client,
                MultipleKeys::from(counter_key(context)),
                window_arg(config.window),
            )
            .await
            .map_err(store_error("Redis peek script failed"))?;
        peek_result(u32::try_from(count).unwrap_or(u32::MAX), ttl, config)
    }
}
