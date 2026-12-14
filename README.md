<div align="center">

<a id="top"></a>

# 🧭 Flow Lattice

### Allocation-free policy evaluation and immutable snapshots

[![CI](https://github.com/F000NKKK/flow-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/flow-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-lightgrey.svg)](Cargo.toml)

🇺🇸 **English** | 🇷🇺 [Русский](README.ru.md)

[Architecture](ARCHITECTURE.md) • [Source](crates/) • [Development](#-development)

</div>

---

## 📖 Overview

Rust policy compiler that turns domain, IP, and application rules into platform-neutral network plans for the Lattice networking stack.

## Status

**Early development.** The workspace now includes an initial platform-neutral
policy evaluator for IPv4/IPv6 prefixes, exact or suffix domain selectors,
and application identifiers. Rules are ordered, conjunctive, and use an explicit
fallback action. Policy construction transfers ownership; evaluation borrows
inputs and selected actions without heap allocation.

Rules are indexed by one necessary selector: application, domain, or IP prefix.
Evaluation hashes domain suffixes in one reverse pass and probes only configured
prefix lengths. Every candidate is verified against the complete rule; the
lowest matching rule index wins. Hash collisions cannot change decisions.
Index storage is allocated at construction; lookup does not allocate.

`PolicyPlan::compile` builds an indexed classifier and reports conservative
metadata/action requirements and unreachable rules. Optional single-rule
coverage checks have a configurable comparison budget (100,000 by default).
Empty domains and rules following a catch-all are detected even with a zero
budget. Diagnostics never change classification semantics. The analysis does
not detect coverage by a union of several rules.

`PolicyStore` publishes complete precompiled plans using a generation check.
Readers acquire immutable `PolicySnapshot` handles and can evaluate them
without holding a lock. Existing snapshots remain valid after publication.
Stale writers are rejected; generation numbers never wrap. Publication is
atomic replacement, not incremental compilation.

Run the observational benchmark from the workspace root:

```sh
cargo run --release -p flow-lattice --example policy_bench
```

It prints CSV for 1,000, 10,000, and 100,000 rules, with late hits and misses,
unique domain keys and shared application keys. It compares indexed and linear
lookup, snapshot acquisition plus lookup, and records compilation time with
optional diagnostics disabled. No speedup is assumed or enforced.

OS route/firewall installation, DNS integration and incremental compilation remain future work. SDK Lattice provides a borrowed IP-to-Flow adapter.

The development workspace requires Rust 1.100 or newer.

## The Lattice ecosystem

Net Lattice and DNS Lattice have stable 1.x releases; Tunnel Lattice has
published pre-1.0 releases. Flow Lattice and SDK Lattice are in active development. See each repository for its current release and development status.

| Crate | Purpose |
| --- | --- |
| [net-lattice](https://github.com/F000NKKK/net-lattice) | OS networking inspection and configuration (routes, DNS, interfaces) |
| [tunnel-lattice](https://github.com/F000NKKK/tunnel-lattice) | TUN/TAP tunnel interfaces |
| [dns-lattice](https://github.com/F000NKKK/dns-lattice) | Programmable DNS control plane |
| [flow-lattice](https://github.com/F000NKKK/flow-lattice) | Policy compiler: rules -> platform-neutral network plans |
| [sdk-lattice](https://github.com/F000NKKK/sdk-lattice) | Application-facing SDK composing the crates above |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Feedback on scope and API direction is
the most valuable contribution at this stage.

## License

Licensed under the [Mozilla Public License 2.0](LICENSE).

## 🛠️ Development

```sh
cargo check --workspace
cargo test --workspace
```

See the architecture and repository CI for the supported feature matrix.
