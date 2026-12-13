//! Comparative benchmark of `RedisBarnacleStore` (deadpool), `RedisBarnacleStore`
//! (`ConnectionManager`), and `FredBarnacleStore` against a live Redis instance.
//!
//! Run with: `cargo bench --bench redis_stores --all-features`
//! Set `REDIS_URL` to override `redis://127.0.0.1:6379`.

use std::time::Duration;

use barnacle_rs::{
    BarnacleContext, BarnacleKey, BarnacleStore, Bucket, FredBarnacleStore, RedisBarnacleStore,
};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use futures::future::join_all;

fn redis_url() -> String {
    std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string())
}

fn make_buckets(tag: &str, count: usize) -> Vec<Bucket> {
    let key = BarnacleKey::ApiKey(format!("bench-key-{tag}"));
    (0..count)
        .map(|i| Bucket {
            context: BarnacleContext::named(key.clone(), format!("bench:{tag}:{i}")),
            max_requests: u32::MAX,
            window: Duration::from_secs(60),
        })
        .collect()
}

fn bench_redis_stores(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let url = redis_url();
    let deadpool = RedisBarnacleStore::from_url(&url).expect("deadpool store");
    let conn_mgr = rt
        .block_on(RedisBarnacleStore::connect(&url))
        .expect("ConnectionManager store (is Redis running?)");
    let fred = rt
        .block_on(FredBarnacleStore::from_url(&url))
        .expect("FredBarnacleStore (is Redis running?)");

    // Warm up Lua scripts and pool connections
    let warm = make_buckets("warmup", 1);
    rt.block_on(async {
        let _ = deadpool.increment_all(&warm).await.unwrap();
        let _ = conn_mgr.increment_all(&warm).await.unwrap();
        let _ = fred.increment_all(&warm).await.unwrap();
        let _ = fred.reset(&warm[0].context).await;
    });

    for &bucket_count in &[1usize, 4usize] {
        let mut group = c.benchmark_group(format!("increment_all_{bucket_count}_buckets"));
        group.sample_size(40);
        let buckets = make_buckets(&format!("b{bucket_count}"), bucket_count);

        for &concurrency in &[1usize, 16usize, 128usize] {
            group.bench_with_input(
                BenchmarkId::new("deadpool", concurrency),
                &concurrency,
                |b, &conc| {
                    b.to_async(&rt).iter(|| {
                        let store = deadpool.clone();
                        let buckets = buckets.clone();
                        async move {
                            if conc == 1 {
                                store.increment_all(&buckets).await.unwrap();
                            } else {
                                let futs = (0..conc).map(|_| store.increment_all(&buckets));
                                for result in join_all(futs).await {
                                    result.unwrap();
                                }
                            }
                        }
                    })
                },
            );

            group.bench_with_input(
                BenchmarkId::new("conn_manager", concurrency),
                &concurrency,
                |b, &conc| {
                    b.to_async(&rt).iter(|| {
                        let store = conn_mgr.clone();
                        let buckets = buckets.clone();
                        async move {
                            if conc == 1 {
                                store.increment_all(&buckets).await.unwrap();
                            } else {
                                let futs = (0..conc).map(|_| store.increment_all(&buckets));
                                for result in join_all(futs).await {
                                    result.unwrap();
                                }
                            }
                        }
                    })
                },
            );

            group.bench_with_input(
                BenchmarkId::new("fred", concurrency),
                &concurrency,
                |b, &conc| {
                    b.to_async(&rt).iter(|| {
                        let store = fred.clone();
                        let buckets = buckets.clone();
                        async move {
                            if conc == 1 {
                                store.increment_all(&buckets).await.unwrap();
                            } else {
                                let futs = (0..conc).map(|_| store.increment_all(&buckets));
                                for result in join_all(futs).await {
                                    result.unwrap();
                                }
                            }
                        }
                    })
                },
            );
        }

        rt.block_on(async {
            let contexts: Vec<_> = buckets.iter().map(|b| b.context.clone()).collect();
            let _ = fred.reset_all(&contexts).await;
        });
        group.finish();
    }

    // Batch reset_all (4 buckets)
    let mut reset_group = c.benchmark_group("reset_all_4_buckets");
    reset_group.sample_size(40);
    let contexts: Vec<_> = make_buckets("reset", 4)
        .into_iter()
        .map(|b| b.context)
        .collect();

    reset_group.bench_function("deadpool", |b| {
        b.to_async(&rt)
            .iter(|| async { deadpool.reset_all(&contexts).await.unwrap() })
    });
    reset_group.bench_function("conn_manager", |b| {
        b.to_async(&rt)
            .iter(|| async { conn_mgr.reset_all(&contexts).await.unwrap() })
    });
    reset_group.bench_function("fred", |b| {
        b.to_async(&rt)
            .iter(|| async { fred.reset_all(&contexts).await.unwrap() })
    });
    reset_group.finish();
}

criterion_group!(benches, bench_redis_stores);
criterion_main!(benches);
