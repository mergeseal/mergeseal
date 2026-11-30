//! Release-mode latency of issue, delegate, and offline verification.
//! No network. Prints integer-rounded microseconds from `Instant` samples.

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static MARK: AtomicU64 = AtomicU64::new(1);

use mergeseal::{
    delegate_token, issue_token, release_chain, release_single, verify_action_proof, verify_token,
    BenchKeys,
};

const WARMUP: usize = 200;
const SAMPLES: usize = 2_000;

fn main() {
    let keys = BenchKeys::generate();
    let single = release_single(&keys);
    let chain = release_chain(&keys);
    let single_ok = verify_token(&single.token, &single.opts);
    let single_proof = verify_action_proof(&single.proof, &single.public_key, &single.cert_id);
    let chain_ok = verify_token(&chain.token, &chain.opts);
    let chain_proof = verify_action_proof(&chain.proof, &chain.public_key, &chain.cert_id);
    if !single_ok.ok || !single_proof.ok || !chain_ok.ok || !chain_proof.ok {
        eprintln!("mergeseal-bench: fixture did not verify");
        std::process::exit(1);
    }

    let issue = time(|| {
        black_box(issue_token(&keys, next_mark()));
    });
    let delegate = time(|| {
        black_box(delegate_token(&keys, next_mark()));
    });
    let single_verify = time(|| {
        let outcome = verify_token(black_box(&single.token), black_box(&single.opts));
        let proof = verify_action_proof(
            black_box(&single.proof),
            black_box(&single.public_key),
            black_box(&single.cert_id),
        );
        black_box((outcome.ok, proof.ok));
    });
    let chain_verify = time(|| {
        let outcome = verify_token(black_box(&chain.token), black_box(&chain.opts));
        let proof = verify_action_proof(
            black_box(&chain.proof),
            black_box(&chain.public_key),
            black_box(&chain.cert_id),
        );
        black_box((outcome.ok, proof.ok));
    });

    println!("samples {SAMPLES} warmup {WARMUP} network none");
    report("issue", issue, 500);
    report("delegate", delegate, 500);
    report("single_cert_pop", single_verify, 250);
    report("chain4_pop_revocation", chain_verify, 800);
}

fn next_mark() -> u64 {
    MARK.fetch_add(1, Ordering::Relaxed)
}

struct Sample {
    p50: u128,
    p95: u128,
}

fn time(mut body: impl FnMut()) -> Sample {
    for _ in 0..WARMUP {
        body();
    }
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        body();
        samples.push(start.elapsed().as_nanos());
    }
    samples.sort_unstable();
    Sample {
        p50: percentile(&samples, 50),
        p95: percentile(&samples, 95),
    }
}

fn percentile(sorted: &[u128], percent: u128) -> u128 {
    let rank = (percent * sorted.len() as u128 + 99) / 100;
    sorted[rank.saturating_sub(1) as usize]
}

fn report(name: &str, sample: Sample, target_us: u128) {
    let status = if sample.p95 / 1000 < target_us {
        "ok"
    } else {
        "MISS"
    };
    println!(
        "{name} p50_us={} p95_us={} target_us={target_us} {status}",
        fmt_us(sample.p50),
        fmt_us(sample.p95)
    );
}

fn fmt_us(nanos: u128) -> String {
    format!("{}.{:03}", nanos / 1000, nanos % 1000)
}
