use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use barnacle_rs::{
    hash_api_key, redact_api_key, BarnacleConfig, BarnacleContext, BarnacleError, BarnacleKey,
    BarnacleLayer, BarnacleResult, BarnacleStore, Bucket, BucketState, ClientIpStrategy, Identity,
    Limit, RateLimitScope,
};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use tower::ServiceExt;

/// Zero-I/O store to isolate middleware CPU and allocation overhead.
#[derive(Clone)]
struct BenchStore {
    exceeded: bool,
}

#[async_trait]
impl BarnacleStore for BenchStore {
    async fn increment(
        &self,
        _context: &BarnacleContext,
        config: &BarnacleConfig,
    ) -> Result<BarnacleResult, BarnacleError> {
        if self.exceeded {
            return Err(BarnacleError::rate_limit_exceeded(
                0,
                config.window.as_secs(),
                config.max_requests,
            ));
        }
        Ok(BarnacleResult {
            allowed: true,
            remaining: config.max_requests.saturating_sub(1),
            retry_after: Some(config.window),
        })
    }

    async fn increment_all(&self, buckets: &[Bucket]) -> Result<Vec<BucketState>, BarnacleError> {
        Ok(buckets
            .iter()
            .map(|b| BucketState {
                exceeded: self.exceeded,
                remaining: if self.exceeded {
                    0
                } else {
                    b.max_requests.saturating_sub(1)
                },
                reset_after: b.window,
            })
            .collect())
    }

    async fn reset(&self, _context: &BarnacleContext) -> Result<(), BarnacleError> {
        Ok(())
    }

    async fn reset_all(&self, _contexts: &[BarnacleContext]) -> Result<(), BarnacleError> {
        Ok(())
    }
}

fn bench_hashing(c: &mut Criterion) {
    let mut group = c.benchmark_group("hashing");
    let key = "zp_live_0123456789abcdef0123456789abcdef";
    group.bench_function("hash_api_key", |b| b.iter(|| hash_api_key(black_box(key))));
    group.bench_function("redact_api_key", |b| {
        b.iter(|| redact_api_key(black_box(key)))
    });
    group.finish();
}

fn bench_429_response(c: &mut Criterion) {
    c.bench_function("error_429_into_response", |b| {
        b.iter(|| {
            let err =
                BarnacleError::rate_limit_exceeded(black_box(0), black_box(42), black_box(100));
            err.into_response()
        })
    });
}

fn bench_middleware(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let mut group = c.benchmark_group("middleware");

    // 1. Default IP layer (allowed)
    let ip_layer: BarnacleLayer<BenchStore> = BarnacleLayer::builder()
        .with_store(BenchStore { exceeded: false })
        .with_config(BarnacleConfig::new(100, Duration::from_secs(60)))
        .build()
        .unwrap();
    let ip_app = Router::new()
        .route("/api/data", get(|| async { "ok" }))
        .layer(ip_layer);

    group.bench_function("allowed_single_limit_ip", |b| {
        b.to_async(&rt).iter(|| {
            let app = ip_app.clone();
            async move {
                let mut req = Request::builder()
                    .uri("/api/data")
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut().insert(ConnectInfo(
                    "203.0.113.10:12345".parse::<SocketAddr>().unwrap(),
                ));
                app.oneshot(req).await.unwrap()
            }
        })
    });

    // 2. TrustedProxies XFF parsing (allowed)
    let proxy_layer: BarnacleLayer<BenchStore> = BarnacleLayer::builder()
        .with_store(BenchStore { exceeded: false })
        .with_config(BarnacleConfig::new(100, Duration::from_secs(60)))
        .with_client_ip_strategy(
            ClientIpStrategy::trusted_proxies(["10.0.0.0/8", "172.16.0.0/12"]).unwrap(),
        )
        .build()
        .unwrap();
    let proxy_app = Router::new()
        .route("/api/data", get(|| async { "ok" }))
        .layer(proxy_layer);

    group.bench_function("allowed_trusted_proxies_xff", |b| {
        b.to_async(&rt).iter(|| {
            let app = proxy_app.clone();
            async move {
                let mut req = Request::builder()
                    .uri("/api/data")
                    .header("x-forwarded-for", "198.51.100.42, 10.0.1.5, 172.16.0.9")
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut()
                    .insert(ConnectInfo("10.0.0.1:443".parse::<SocketAddr>().unwrap()));
                app.oneshot(req).await.unwrap()
            }
        })
    });

    // 3. Sync identifier + 3 limits (burst, sustained, route)
    let multi_layer: BarnacleLayer<BenchStore> = BarnacleLayer::builder()
        .with_store(BenchStore { exceeded: false })
        .with_limits([
            Limit::new(10, Duration::from_secs(1))
                .with_scope(RateLimitScope::Named("burst".into())),
            Limit::new(100, Duration::from_secs(60))
                .with_scope(RateLimitScope::Named("sustained".into())),
            Limit::new(50, Duration::from_secs(60)).with_scope(RateLimitScope::Route),
        ])
        .with_identifier(|_parts, _state| {
            Some(Identity::new(BarnacleKey::Custom("org_12345".into())))
        })
        .build()
        .unwrap();
    let multi_app = Router::new()
        .route("/api/items/{id}", get(|| async { "ok" }))
        .layer(multi_layer);

    group.bench_function("allowed_sync_identifier_3_limits", |b| {
        b.to_async(&rt).iter(|| {
            let app = multi_app.clone();
            async move {
                let req = Request::builder()
                    .uri("/api/items/42")
                    .body(Body::empty())
                    .unwrap();
                app.oneshot(req).await.unwrap()
            }
        })
    });

    // 4. Rejected 429 path
    let reject_layer: BarnacleLayer<BenchStore> = BarnacleLayer::builder()
        .with_store(BenchStore { exceeded: true })
        .with_config(BarnacleConfig::new(100, Duration::from_secs(60)))
        .build()
        .unwrap();
    let reject_app = Router::new()
        .route("/api/data", get(|| async { "ok" }))
        .layer(reject_layer);

    group.bench_function("rejected_429_default_error", |b| {
        b.to_async(&rt).iter(|| {
            let app = reject_app.clone();
            async move {
                let mut req = Request::builder()
                    .uri("/api/data")
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut().insert(ConnectInfo(
                    "203.0.113.10:12345".parse::<SocketAddr>().unwrap(),
                ));
                app.oneshot(req).await.unwrap()
            }
        })
    });

    group.finish();
}

criterion_group!(benches, bench_hashing, bench_429_response, bench_middleware);
criterion_main!(benches);
