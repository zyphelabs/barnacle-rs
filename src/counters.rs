//! What the Redis-backed stores share, whichever client runs them: the counter scripts, the
//! counter key layout, and how a script reply becomes a [`BucketState`] or a [`BarnacleResult`].

use std::time::Duration;

use crate::{
    error::BarnacleError,
    limits::{Bucket, BucketState},
    types::{sha256_hex_bytes, BarnacleConfig, BarnacleContext, BarnacleKey, BarnacleResult},
    BARNACLE_API_KEY_PREFIX, BARNACLE_CUSTOM_PREFIX, BARNACLE_EMAIL_KEY_PREFIX, BARNACLE_IP_PREFIX,
};

/// Checks fixed-window counters and increments them all in a single atomic step, only
/// when every one of them has room: a full counter blocks the others from being counted.
///
/// KEYS[i] = counter key, ARGV[2i - 1] = max requests, ARGV[2i] = window in seconds.
/// Returns `{allowed (0/1), then per key: exceeded (0/1), count, ttl}`, where count is
/// the value after the increment when the request was allowed.
///
/// A counter left without expiry (TTL -1, e.g. by a failed `EXPIRE` in older versions)
/// gets its expiry restored, so it can never block a key forever.
///
/// Every key must live in the same hash slot, so this is not supported on Redis Cluster.
pub(crate) const INCREMENT_ALL_SCRIPT: &str = r#"
local n = #KEYS
if n == 1 then
  local max = tonumber(ARGV[1])
  local window = tonumber(ARGV[2])
  local raw = redis.call('GET', KEYS[1])
  if not raw then
    if max == 0 then
      return {0, 1, 0, window}
    end
    redis.call('SET', KEYS[1], 1, 'EX', window)
    return {1, 0, 1, window}
  end
  local current = tonumber(raw)
  local ttl = redis.call('TTL', KEYS[1])
  if ttl == -1 then
    redis.call('EXPIRE', KEYS[1], window)
    ttl = window
  end
  if current >= max then
    if ttl < 0 then
      ttl = window
    end
    return {0, 1, current, ttl}
  end
  local next_count = redis.call('INCR', KEYS[1])
  if ttl < 0 then
    redis.call('EXPIRE', KEYS[1], window)
    ttl = window
  end
  return {1, 0, next_count, ttl}
end
local allowed = 1
local counts, ttls, windows, exceeded = {}, {}, {}, {}
for i = 1, n do
  local max = tonumber(ARGV[2 * i - 1])
  local window = tonumber(ARGV[2 * i])
  local raw = redis.call('GET', KEYS[i])
  local current, ttl
  if not raw then
    current = 0
    ttl = -2
  else
    current = tonumber(raw)
    ttl = redis.call('TTL', KEYS[i])
    if ttl == -1 then
      redis.call('EXPIRE', KEYS[i], window)
      ttl = window
    end
  end
  if current >= max then
    exceeded[i] = 1
    allowed = 0
  else
    exceeded[i] = 0
  end
  counts[i] = current
  ttls[i] = ttl
  windows[i] = window
end
local reply = {allowed}
local idx = 2
for i = 1, n do
  local c = counts[i]
  local t = ttls[i]
  if allowed == 1 then
    if t == -2 then
      redis.call('SET', KEYS[i], 1, 'EX', windows[i])
      c = 1
      t = windows[i]
    else
      c = redis.call('INCR', KEYS[i])
      if t < 0 then
        redis.call('EXPIRE', KEYS[i], windows[i])
        t = windows[i]
      end
    end
  elseif t < 0 then
    t = windows[i]
  end
  reply[idx] = exceeded[i]
  reply[idx + 1] = c
  reply[idx + 2] = t
  idx = idx + 3
end
return reply
"#;

/// Reads a counter without incrementing it, restoring a missing expiry like
/// [`INCREMENT_ALL_SCRIPT`] so a counter over the limit can't be stuck by `peek` alone.
///
/// KEYS[1] = counter key, ARGV[1] = window in seconds. Returns `{count, ttl}`.
pub(crate) const PEEK_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {0, -2}
end
local current = tonumber(raw)
local ttl = redis.call('TTL', KEYS[1])
if ttl == -1 then
  local window = tonumber(ARGV[1])
  redis.call('EXPIRE', KEYS[1], window)
  ttl = window
end
return {current, ttl}
"#;

/// Pre-encoded key prefix and identifier so multiple buckets sharing a [`BarnacleKey`]
/// hash email addresses and API keys only once.
enum KeyPart<'a> {
    Hashed {
        prefix: &'static str,
        hex: [u8; 64],
    },
    Plain {
        prefix: &'static str,
        value: &'a str,
    },
}

impl<'a> KeyPart<'a> {
    fn from_key(key: &'a BarnacleKey) -> Self {
        match key {
            // Email addresses and API keys are hashed so they are never stored in clear text
            BarnacleKey::Email(email) => Self::Hashed {
                prefix: BARNACLE_EMAIL_KEY_PREFIX,
                hex: sha256_hex_bytes(email),
            },
            BarnacleKey::ApiKey(api_key) => Self::Hashed {
                prefix: BARNACLE_API_KEY_PREFIX,
                hex: sha256_hex_bytes(api_key),
            },
            BarnacleKey::Ip(ip) => Self::Plain {
                prefix: BARNACLE_IP_PREFIX,
                value: ip,
            },
            BarnacleKey::Custom(custom_data) => Self::Plain {
                prefix: BARNACLE_CUSTOM_PREFIX,
                value: custom_data,
            },
        }
    }

    fn format_with(&self, method: &str, path: &str) -> String {
        let (prefix, value) = match self {
            Self::Hashed { prefix, hex } => (
                *prefix,
                std::str::from_utf8(hex).expect("hex digits are valid UTF-8"),
            ),
            Self::Plain { prefix, value } => (*prefix, *value),
        };
        let mut out = String::with_capacity(
            prefix.len() + 1 + value.len() + 1 + method.len() + 1 + path.len(),
        );
        out.push_str(prefix);
        out.push(':');
        out.push_str(value);
        out.push(':');
        out.push_str(method);
        out.push(':');
        out.push_str(path);
        out
    }
}

/// The Redis key of the counter for `context`.
pub(crate) fn counter_key(context: &BarnacleContext) -> String {
    KeyPart::from_key(&context.key).format_with(&context.method, &context.path)
}

/// Counter keys for `contexts`, computing SHA-256 only once per run of identical keys.
pub(crate) fn counter_keys<'a>(
    contexts: impl IntoIterator<Item = &'a BarnacleContext>,
    capacity: usize,
) -> Vec<String> {
    let mut keys = Vec::with_capacity(capacity);
    let mut cached: Option<(&'a BarnacleKey, KeyPart<'a>)> = None;
    for context in contexts {
        let part = match &cached {
            Some((prev_key, part)) if *prev_key == &context.key => part,
            _ => {
                cached = Some((&context.key, KeyPart::from_key(&context.key)));
                &cached.as_ref().unwrap().1
            }
        };
        keys.push(part.format_with(&context.method, &context.path));
    }
    keys
}

/// Window length in seconds, at least 1 (`EXPIRE 0` would delete the counter).
pub(crate) fn window_seconds(window: Duration) -> u64 {
    window.as_secs().max(1)
}

/// Seconds until the window resets (at least 1, as Redis reports 0 in the last second),
/// falling back to the full window when Redis reports no expiry.
pub(crate) fn reset_after(ttl: i64, window: Duration) -> Duration {
    if ttl >= 0 {
        Duration::from_secs(ttl.max(1) as u64)
    } else {
        Duration::from_secs(window_seconds(window))
    }
}

/// The [`INCREMENT_ALL_SCRIPT`] reply for `buckets`, one state per bucket in their order.
pub(crate) fn bucket_states(
    buckets: &[Bucket],
    reply: &[i64],
) -> Result<Vec<BucketState>, BarnacleError> {
    // The leading `allowed` flag is implied by the per-key `exceeded` flags
    let counters = reply
        .get(1..)
        .filter(|counters| counters.len() == buckets.len() * 3)
        .ok_or_else(|| BarnacleError::store_error("Unexpected Redis increment script reply"))?;
    Ok(buckets
        .iter()
        .zip(counters.chunks_exact(3))
        .map(|(bucket, counter)| {
            let (exceeded, count, ttl) = (counter[0] == 1, counter[1], counter[2]);
            BucketState {
                exceeded,
                // When another limit rejected the request, `count` was not incremented
                remaining: if exceeded {
                    0
                } else {
                    bucket
                        .max_requests
                        .saturating_sub(u32::try_from(count).unwrap_or(u32::MAX))
                },
                reset_after: reset_after(ttl, bucket.window),
            }
        })
        .collect())
}

/// The [`crate::BarnacleStore::increment`] answer for the single bucket the script counted.
pub(crate) fn increment_result(
    state: BucketState,
    context: &BarnacleContext,
    config: &BarnacleConfig,
) -> Result<BarnacleResult, BarnacleError> {
    if state.exceeded {
        tracing::debug!(
            "Rate limit exceeded for key: {:?}, max: {}, retry_after: {}s",
            context.key,
            config.max_requests,
            state.reset_after.as_secs()
        );
        return Err(BarnacleError::rate_limit_exceeded(
            0,
            state.reset_after.as_secs(),
            config.max_requests,
        ));
    }

    Ok(BarnacleResult {
        allowed: true,
        remaining: state.remaining,
        retry_after: Some(state.reset_after),
    })
}

/// The [`crate::BarnacleStore::peek`] answer for the [`PEEK_SCRIPT`] reply `{count, ttl}`.
pub(crate) fn peek_result(
    count: u32,
    ttl: i64,
    config: &BarnacleConfig,
) -> Result<BarnacleResult, BarnacleError> {
    let reset_after = reset_after(ttl, config.window);
    if count >= config.max_requests {
        return Err(BarnacleError::rate_limit_exceeded(
            0,
            reset_after.as_secs(),
            config.max_requests,
        ));
    }

    Ok(BarnacleResult {
        allowed: true,
        remaining: config.max_requests - count,
        retry_after: Some(reset_after),
    })
}
