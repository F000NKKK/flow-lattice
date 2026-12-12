# flow-lattice

Rust policy compiler that turns domain, IP, and application rules into platform-neutral network plans for the Lattice networking stack.

## Status

Early development: the workspace contains an initial ordered policy evaluator.
Rules support IP prefixes, domain selectors, and application identifiers.
Evaluation borrows input and action data and uses prebuilt candidate indexes.
The first matching rule wins, even across different selector types.
`PolicyPlan::compile` adds a bounded analysis of shadowed rules and classifier
requirements without changing evaluation semantics. OS network configuration
and integration are not implemented yet.

`PolicyStore` supports atomic publication of complete compiled plans with
versioned snapshots and stale-writer protection. For observational performance
measurements, run `cargo run --release -p flow-lattice --example policy_bench`
from the workspace root.

The development workspace requires Rust 1.100 or newer.

## License

Licensed under the [Mozilla Public License 2.0](../../LICENSE).
