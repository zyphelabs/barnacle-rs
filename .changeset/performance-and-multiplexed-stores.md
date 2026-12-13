---
default: minor
---

Add multiplexed Redis stores, batch counter resets, and hot-path performance optimizations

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
