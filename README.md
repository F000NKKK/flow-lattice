# Flow Lattice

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

OS route/firewall installation, DNS integration, SDK integration, and
performance benchmarks remain future work.

The development workspace requires Rust 1.100 or newer.

## The Lattice ecosystem

Net Lattice and DNS Lattice have stable 1.x releases; Tunnel Lattice has
published pre-1.0 releases. Flow Lattice is in early development; SDK Lattice remains a bootstrap
project. See each repository for its current release and development status.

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
