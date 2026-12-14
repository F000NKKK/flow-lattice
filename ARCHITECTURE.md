# Flow Lattice architecture

Flow owns pure network policy compilation and evaluation. It does not configure
the operating system, execute DNS requests or own sockets. Keep selectors,
ordered rule semantics and actions independent of runtime and infrastructure.

Policy construction builds the selector index once. Evaluation borrows
metadata and actions, verifies complete candidate rules, and preserves
first-match order. The immutable snapshot store publishes precompiled plans;
a reader acquires a snapshot and evaluates without a held store lock.
Diagnostics have independent resource limits and must not change decisions.

The SDK adapts validated IP views into borrowed flow metadata. Applications
and provider layers own actual route application and trusted metadata.
The current single-crate layout is intentional; introduce additional layers
only when responsibility and dependency boundaries justify them.

See [RULES.md](RULES.md) for shared architecture and performance policy.
