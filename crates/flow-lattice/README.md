# flow-lattice

Rust policy compiler that turns domain, IP, and application rules into platform-neutral network plans for the Lattice networking stack.

## Status

Early development: the workspace contains an initial ordered policy evaluator.
Rules support IP prefixes, domain selectors, and application identifiers.
Evaluation borrows input and action data; matching currently uses a linear scan.
Full network plan compilation and integration are not implemented yet.

The development workspace requires Rust 1.100 or newer.

## License

Licensed under the [Mozilla Public License 2.0](../../LICENSE).
