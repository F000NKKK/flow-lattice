//! Run with cargo run --release -p flow-lattice --example policy_bench.
//! Timings are observational, not pass/fail performance thresholds.

use flow_lattice::{
    Action, CompileOptions, DomainMatch, Flow, IpPrefix, PolicyPlan, PolicyStore, Rule,
};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

fn measure(iterations: u32, mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..iterations {
        operation();
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations)
}

fn run(count: u32, shared_application: bool) {
    let rules = (0..count)
        .map(|index| {
            let (destination, domain, application) = if shared_application {
                (
                    IpPrefix::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index)), 32),
                    None,
                    Some("shared".into()),
                )
            } else {
                (
                    None,
                    Some(DomainMatch::Exact(
                        format!("host-{index}.example.test").into(),
                    )),
                    None,
                )
            };
            Rule {
                destination,
                domain,
                application,
                action: Action::Block,
            }
        })
        .collect();

    let start = Instant::now();
    let plan = PolicyPlan::compile(
        rules,
        Action::Direct,
        CompileOptions { max_comparisons: 0 },
    );
    let build_ms = start.elapsed().as_secs_f64() * 1e3;
    let store = PolicyStore::new(plan);
    let snapshot = store.snapshot();
    let policy = snapshot.plan().policy();
    let last_domain = format!("host-{}.example.test", count - 1);
    let hit = if shared_application {
        Flow {
            destination: Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + count - 1))),
            application: Some("shared"),
            ..Flow::default()
        }
    } else {
        Flow {
            domain: Some(&last_domain),
            ..Flow::default()
        }
    };
    let miss = if shared_application {
        Flow {
            destination: Some(IpAddr::V4(Ipv4Addr::from(0x0b00_0000))),
            application: Some("shared"),
            ..Flow::default()
        }
    } else {
        Flow {
            domain: Some("absent.example.test"),
            ..Flow::default()
        }
    };
    let scenario = if shared_application {
        "shared-app"
    } else {
        "unique-domain"
    };

    for (case, flow) in [("last-hit", hit), ("miss", miss)] {
        let expected = policy.rules().iter().position(|rule| rule.matches(&flow));
        assert_eq!(policy.evaluate(&flow).rule_index, expected);

        let indexed = measure(1_000, || {
            black_box(policy.evaluate(black_box(&flow)));
        });
        let linear = measure(1_000, || {
            black_box(
                policy
                    .rules()
                    .iter()
                    .position(|rule| rule.matches(black_box(&flow))),
            );
        });
        let snapshot_lookup = measure(1_000, || {
            let current = store.snapshot();
            black_box(current.plan().policy().evaluate(black_box(&flow)));
        });

        println!(
            "{count},{scenario},{case},{build_ms:.3},{indexed:.1},{linear:.1},{snapshot_lookup:.1}"
        );
    }
}

fn main() {
    println!("rules,scenario,case,build_ms,indexed_ns,linear_ns,snapshot_lookup_ns");
    for count in [1_000, 10_000, 100_000] {
        run(count, false);
        run(count, true);
    }
}
