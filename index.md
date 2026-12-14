# Flow Lattice project index

Rust policy compiler that turns domain, IP, and application rules into platform-neutral network plans for the Lattice networking stack.

The development workspace implements ordered policy evaluation, bounded
compilation diagnostics and immutable versioned snapshot publication. The
single dependency-free crate is intentional.

See [ARCHITECTURE.md](ARCHITECTURE.md) / [ARCHITECTURE.ru.md](ARCHITECTURE.ru.md)
and [RULES.md](RULES.md) for boundaries and ownership rules.

## Workspace map

```text
flow-lattice/
├── crates/
│   └── flow-lattice/                Policy model, compiler, classifier and snapshot store
├── .ai/<task-name>/            Ignored task plans, audits, and ADRs
├── .github/workflows/          CI
├── .codex/                     Reusable Codex rules, roles, and templates
├── README.md                   English user documentation
├── README.ru.md                Russian user documentation
├── CHANGELOG.md                Release history
├── SECURITY.md                 Vulnerability reporting policy
├── SUPPORT.md                  Support and project status
├── CONTRIBUTING.md             Contribution workflow
├── AGENTS.md                   Repository agent entry point
└── index.md                    This project map
```

## Lattice ecosystem

Flow Lattice is one crate in the Lattice networking ecosystem:

```text
net-lattice      OS networking inspection/configuration (routes, DNS, interfaces)
tunnel-lattice   TUN/TAP tunnel interfaces
dns-lattice      Programmable DNS control plane
flow-lattice     Policy compiler: rules -> platform-neutral network plans
sdk-lattice      Application-facing SDK composing the crates above
```

Flow owns pure policy semantics; the SDK composes it with other components.
Net owns OS mutation, DNS owns resolution and Tunnel owns virtual interfaces.

## Current status

Version 0.1.0 is in early development. OS enforcement, DNS integration and
incremental compilation are not implemented in this crate.

## Useful commands

```text
cargo fmt --all -- --check
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo doc --workspace --all-features --no-deps
git diff --check
```
