//! Versioned, immutable policy snapshots for concurrent readers.

use crate::PolicyPlan;
use std::fmt;
use std::sync::{Arc, RwLock};

#[derive(Debug)]
struct VersionedPlan {
    generation: u64,
    plan: PolicyPlan,
}

/// A stable reference to one generation of a compiled policy.
///
/// Cloning the snapshot shares the allocation rather than cloning rules.
/// A reader can retain it across publications without holding a lock.
#[derive(Clone, Debug)]
pub struct PolicySnapshot(Arc<VersionedPlan>);

impl PolicySnapshot {
    /// Monotonically increasing publication generation within one store.
    pub fn generation(&self) -> u64 {
        self.0.generation
    }

    /// The immutable compiled plan.
    pub fn plan(&self) -> &PolicyPlan {
        &self.0.plan
    }
}

/// A rejected conditional publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    /// Another writer has published a newer generation.
    Stale {
        /// Generation expected by the caller.
        expected: u64,
        /// Generation observed by the store.
        actual: u64,
    },
    /// The generation counter cannot advance without wrapping.
    GenerationExhausted,
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stale { expected, actual } => {
                write!(
                    f,
                    "stale policy generation: expected {expected}, found {actual}"
                )
            }
            Self::GenerationExhausted => f.write_str("policy generation exhausted"),
        }
    }
}

impl std::error::Error for PublishError {}

/// Concurrent publication of precompiled policy plans.
///
/// Compilation happens outside the store. A short lock protects only the
/// current snapshot pointer. Evaluation through a snapshot takes no lock.
/// Previously acquired snapshots remain valid until their readers drop them.
///
/// This is atomic publication of entire plans, not incremental compilation.
#[derive(Debug)]
pub struct PolicyStore {
    current: RwLock<PolicySnapshot>,
}

impl PolicyStore {
    /// Creates a store at generation zero.
    pub fn new(plan: PolicyPlan) -> Self {
        Self {
            current: RwLock::new(PolicySnapshot(Arc::new(VersionedPlan {
                generation: 0,
                plan,
            }))),
        }
    }

    /// Acquires a consistent generation and plan together.
    ///
    /// Lock poisoning is recovered: publication performs no caller code
    /// under the lock and replaces only complete immutable snapshots.
    pub fn snapshot(&self) -> PolicySnapshot {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Publishes a fully compiled plan if the expected generation is current.
    ///
    /// A rejected publication consumes and drops the proposed plan. Compile
    /// outside this method and retry from a fresh snapshot when appropriate.
    /// The retired plan is dropped after releasing the write lock.
    pub fn publish(&self, expected: u64, plan: PolicyPlan) -> Result<PolicySnapshot, PublishError> {
        let retired;
        let published;
        {
            let mut current = self
                .current
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let actual = current.generation();
            if actual != expected {
                return Err(PublishError::Stale { expected, actual });
            }
            let generation = actual
                .checked_add(1)
                .ok_or(PublishError::GenerationExhausted)?;
            published = PolicySnapshot(Arc::new(VersionedPlan { generation, plan }));
            retired = std::mem::replace(&mut *current, published.clone());
        }
        drop(retired);
        Ok(published)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, CompileOptions, Flow};
    use std::sync::Barrier;

    fn plan(action: Action) -> PolicyPlan {
        PolicyPlan::compile(Vec::new(), action, CompileOptions::default())
    }

    #[test]
    fn publication_preserves_old_snapshots_and_rejects_stale_writers() {
        let store = PolicyStore::new(plan(Action::Direct));
        let old = store.snapshot();
        let new = store.publish(0, plan(Action::Block)).unwrap();

        assert_eq!(old.generation(), 0);
        assert_eq!(new.generation(), 1);
        assert_eq!(
            old.plan().policy().evaluate(&Flow::default()).action,
            &Action::Direct
        );
        assert_eq!(
            new.plan().policy().evaluate(&Flow::default()).action,
            &Action::Block
        );
        assert!(Arc::ptr_eq(&new.0, &store.snapshot().0));
        assert_eq!(
            store.publish(0, plan(Action::Direct)).unwrap_err(),
            PublishError::Stale {
                expected: 0,
                actual: 1,
            }
        );
        assert_eq!(store.snapshot().generation(), 1);
    }

    #[test]
    fn concurrent_writers_cannot_overwrite_the_same_generation() {
        let store = PolicyStore::new(plan(Action::Direct));
        let barrier = Barrier::new(3);
        std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                store.publish(0, plan(Action::Block))
            });
            let b = scope.spawn(|| {
                barrier.wait();
                store.publish(0, plan(Action::Route("other".into())))
            });
            barrier.wait();
            let a = a.join().unwrap();
            let b = b.join().unwrap();
            assert_ne!(a.is_ok(), b.is_ok());
            let winner = a.or(b).unwrap();
            assert!(Arc::ptr_eq(&winner.0, &store.snapshot().0));
        });
        assert_eq!(store.snapshot().generation(), 1);
    }

    #[test]
    fn generation_never_wraps() {
        let store = PolicyStore {
            current: RwLock::new(PolicySnapshot(Arc::new(VersionedPlan {
                generation: u64::MAX,
                plan: plan(Action::Direct),
            }))),
        };
        assert_eq!(
            store.publish(u64::MAX, plan(Action::Block)).unwrap_err(),
            PublishError::GenerationExhausted
        );
        assert_eq!(store.snapshot().generation(), u64::MAX);
    }
}
