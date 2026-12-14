## 0.5.4 (2026-12-14)

### Features

#### Add multiplexed Redis stores, batch counter resets, and hot-path performance optimizations

- **Multiplexed Redis & Fred API key stores**: `RedisBarnacleStore` and `RedisApiKeyStore` now
  support `redis::aio::ConnectionManager` via `connect`, `connect_with_config`, and
  `from_connection_manager`, eliminating deadpool's per-checkout `UNWATCH`+`PING` round trip and
  pool-slot contention (1.8x–3.1x faster under concurrency). Behind the `fred` feature,
  `FredApiKeyStore` shares a `fred::clients::Pool` with the same key layout and 0.3 migration path.
- **Batch counter resets**: `BarnacleStore::reset_all` resets multiple buckets in a single multi-key
  `DEL` on Redis and Fred stores instead of sequential per-bucket round trips.
- **Correctness & resiliency fixes**:
  - `RedisApiKeyStore::invalidate_all_keys` and `FredApiKeyStore::invalidate_all_keys` now use
    non-blocking `SCAN` + batched `UNLINK` instead of `KEYS` + `DEL`, and preserve
    `BarnacleKey::ApiKey` rate-limit counters sharing the `barnacle:api_keys` prefix.
  - `BarnacleMiddleware` preserves Tower `poll_ready` readiness via `std::mem::replace` before
    calling the inner service.
  - `FredBarnacleStore` selects a single `Client` per operation (`pool.next_connected()`) to prevent
    round-robin skew on size-4 pools, sets `max_command_attempts = 1` to avoid double-counting
    non-idempotent increment scripts on reconnect, and bounds the per-connection command queue.
- **Lua, hashing, and middleware hot-path optimizations**:
  - Fast-path single-bucket `INCREMENT_ALL_SCRIPT` (`SET ... EX` on cold keys, skipped `TTL` on
    missing keys), single-command miss path in `PEEK_SCRIPT`, and single `EXISTS` in `LOOKUP_SCRIPT`.
  - Atomic pipelined `save_key`, early connection release before JSON parsing, and single-lookup
    `StaticApiKeyStore`.
  - Stack hex SHA-256 encoding, deduplicated hashing across multi-bucket keys, refcounted `Str`
    script hashes and integer args in `FredBarnacleStore`, unboxed synchronous `with_identifier`,
    single-pass `strictest` with early drop before `inner.call`, zero-alloc `TrustedProxies`
    header walk, static `HeaderName` constants, and direct `Serialize` 429 responses without
    duplicate `HeaderMap` allocations.
  - Moved test/example-only dependencies (`chrono`, `uuid`, `futures`, `tracing-subscriber`) to
    `[dev-dependencies]` and added Criterion benchmarks (`benches/hot_path.rs` and
    `benches/redis_stores.rs`).

## 0.5.3 (2026-10-07)

### Fixes

#### Hash email addresses in counter keys and redact them in logs

`BarnacleKey::Email` counters are now stored under the SHA-256 of the address
(`barnacle:email:<sha256>:<method>:<path>`), as API keys already were, and `BarnacleKey`'s `Debug`
output redacts the address. Upgrading resets the email counters once: their old clear-text keys are
no longer read and expire with their window.

## 0.5.2 (2026-10-07)

### Features

#### Add `FredBarnacleStore`, a rate limit store on the fred Redis client

Behind the new `fred` feature, `FredBarnacleStore` counts on a `fred::clients::Pool` with the same
keys and Lua scripts as `RedisBarnacleStore`, so an application already on fred can share its pool
instead of opening a deadpool-redis one, and switching store keeps the counters.
`FredBarnacleStore::new(pool)` shares a connected pool; `from_url` / `from_url_with_options` open
one with `FredPoolOptions`. A script Redis no longer knows (restart, failover, `SCRIPT FLUSH`) is
run with `EVAL`, which caches it again.

Building with `default-features = false` no longer fails: `BarnacleLayer` defaults to the fred store
without the `redis` feature.

## 0.5.1 (2026-09-27)

### Fixes

#### Update locked dependencies to address security advisories.

Update `bytes` to 1.12.1, `openssl` to 0.10.81 (with `openssl-sys` 0.9.117),
and `rustls-webpki` to 0.103.15.

## 0.5.0 (2026-09-27)

### Breaking Changes

#### Identify requests by principal, check several limits atomically, and add a shadow mode.

An identifier (`with_identifier`, `with_identity_resolver`) reads the principal the
application's authentication middleware stored in the request, and returns its key and
the limits of its tier. `with_limits` checks several `Limit`s per request (burst and
sustained, global and per route) in a single Lua script, all or nothing: a rejected
request consumes no counter. The rate limit headers report the strictest limit.
`with_mode(Mode::Shadow)` counts and reports without ever rejecting, and `on_decision`
reports every decision with a hash of the key, for metrics, including the failed
validation limit's counts, rejections and store failures.

**Breaking**: `BarnacleLayer` takes `<Store, State>` instead of six type parameters: use
`with_payload_key::<T>()` and `with_error::<E>()` for the payload and error types. A
missing validator state is a build error, `ApiKeyConfig.cache_ttl_seconds` is removed,
and `RequestModifier` is no longer exported. See "Upgrading from 0.4" in the README.

## 0.4.0 (2026-09-22)

### Breaking Changes

#### Harden rate limiting against key spoofing, stuck counters, and Redis outages.

Hash API keys in Redis keys and move 0.3 entries on first lookup. Count requests with a
single atomic Lua script and repair counters left without expiry. Apply pool timeouts to
every Redis constructor, and let `StoreFailurePolicy` decide whether a store outage fails
open or closed. Parse `X-Forwarded-For` and `X-Real-IP` as addresses, and ignore the
`x-api-key` header unless a validator is configured.

**Breaking**: `ApiKeyStore::validate_key` returns `Result<ApiKeyValidationResult, BarnacleError>`,
and custom `BarnacleStore` implementations must implement `peek` to use
`with_failed_validation_limit`. See "Upgrading from 0.3" in the README.
