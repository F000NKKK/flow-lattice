# Flow Lattice architecture

[Русский](ARCHITECTURE.ru.md)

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

## Compilation and evaluation contracts

Configured selectors form a conjunction; missing metadata cannot satisfy
a configured selector. The first matching rule wins; fallback is explicit.
Domain matching is ASCII case-insensitive, ignores one trailing root dot,
and respects label boundaries for suffix matching; no IDNA conversion.

Policy construction moves owned rules and builds the index once. Each rule
is indexed by one necessary selector; candidates are fully checked including
hash collisions, and the lowest matching index wins. A catch-all makes
following rules unreachable. Evaluation traverses borrowed candidate buckets
without temporary collections.

PolicyPlan::compile owns the policy and produces conservative requirements
and diagnostics. The comparison budget limits optional pairwise coverage
analysis, not classification. Empty domain selectors and rules after a
catch-all are detected independently of the budget. Coverage by multiple
rules in union is not analyzed. Requirements are not an OS mutation plan.

## Ownership and publication

- Policy::rules returns an ordered borrowed slice. Arbitrary mutable
  traversal is not exposed because it could invalidate the compiled index.
- Policy::into_parts consumes the policy and returns owned rules and
  fallback, discarding the index. Recompile to change rule order or contents.
- Flow borrows caller metadata; Decision borrows the selected policy action,
  not the input. Compile-time allocation and snapshot acquisition are
  distinct from allocation-free evaluation.
- PolicyStore uses a short RwLock around an Arc-backed immutable generation.
  Readers retain snapshots and evaluate without holding the store lock.
  Cloning a snapshot shares one generation; old generations survive until
  their final reader releases them.
- Publication checks the expected generation and rejects stale or exhausted
  counters. Rejected publication consumes the proposed plan; successful
  publication drops the retired store reference outside the lock. This is
  whole-plan replacement, not incremental compilation.

## Open boundaries and verification

Flow currently has a local IpPrefix implementation. Canonical IP ownership
belongs to IP Lattice; replacing the existing public type requires a
compatibility decision and migration, not an implicit re-export.
Protocol-neutral domain-name ownership is also an open design question.

Keep the domain and compiled index in cohesive modules; store.rs isolates
snapshot publication. The single dependency-free crate is sufficient today.
OS enforcement and DNS integration remain outside the implementation.

Verify indexed evaluation against linear first-match semantics, missing
metadata, label and prefix boundaries, bounded diagnostics, snapshot lifetime,
stale writers and generation exhaustion. Record benchmark methodology and
results separately; no speedup is implied.

## Executable workspace boundary

The [architecture checker](scripts/check_architecture.py) verifies the
intentional single-crate workspace, absence of normal, build and development
dependencies, empty defaults and empty platform composition selectors. A new
crate or dependency requires a documented boundary decision. This preserves
the pure policy evaluation layer; it does not prove evaluation correctness,
allocation behavior or snapshot concurrency safety.

The independent workflow runs at MSRV Rust 1.100. Local commands:

```sh
python3 scripts/check_architecture.py --self-test
python3 scripts/check_architecture.py
```
