//! Platform-neutral, ordered network policy evaluation.
//!
//! Policies own their rules; flow inputs and decisions borrow existing data.
//! Evaluating a policy does not allocate or copy owned rule data.

#![forbid(unsafe_code)]

mod store;

pub use store::{PolicySnapshot, PolicyStore, PublishError};

use std::collections::{HashMap, hash_map::RandomState};
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn mask_v4(length: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
}

fn mask_v6(length: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0)
}

/// A canonical IPv4 or IPv6 network prefix.
#[derive(Debug, PartialEq, Eq)]
pub struct IpPrefix {
    network: IpAddr,
    length: u8,
}

impl IpPrefix {
    /// Returns None when the prefix length exceeds the address width.
    /// Host bits are cleared before storing the network.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        let network = match address {
            IpAddr::V4(address) if length <= 32 => {
                let mask = mask_v4(length);
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) if length <= 128 => {
                let mask = mask_v6(length);
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
            _ => return None,
        };
        Some(Self { network, length })
    }

    /// The canonical network address.
    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// The number of significant network bits.
    pub fn length(&self) -> u8 {
        self.length
    }

    /// Tests membership without allocating or converting between IP families.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = mask_v4(self.length);
                u32::from(address) & mask == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = mask_v6(self.length);
                u128::from(address) & mask == u128::from(network)
            }
            _ => false,
        }
    }
}

/// Domain selectors use ASCII case-insensitive comparison and ignore one
/// terminal DNS root dot. Internationalized names should be supplied as
/// ASCII A-labels (Punycode); this type does not perform IDNA conversion.
#[derive(Debug, PartialEq, Eq)]
pub enum DomainMatch {
    /// Matches only the specified name.
    Exact(Box<str>),
    /// Matches the specified name and its subdomains on label boundaries.
    Suffix(Box<str>),
}

impl DomainMatch {
    /// Evaluates a domain selector without allocating a normalized string.
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.strip_suffix('.').unwrap_or(domain).as_bytes();
        let name = match self {
            Self::Exact(name) | Self::Suffix(name) => name.as_ref(),
        };
        let name = name.strip_suffix('.').unwrap_or(name).as_bytes();
        if name.is_empty() || domain.is_empty() {
            return false;
        }

        if domain.eq_ignore_ascii_case(name) {
            return true;
        }

        match self {
            Self::Exact(_) => false,
            Self::Suffix(_) => domain
                .len()
                .checked_sub(name.len())
                .filter(|&start| start > 0)
                .is_some_and(|start| {
                    domain[start - 1] == b'.' && domain[start..].eq_ignore_ascii_case(name)
                }),
        }
    }
}

/// Platform-neutral action selected by a rule.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Use the normal network path.
    Direct,
    /// Deny the flow.
    Block,
    /// Select a named route or outbound managed by the caller.
    Route(Box<str>),
}

/// Borrowed information available when classifying a flow.
#[derive(Debug, Default)]
pub struct Flow<'a> {
    /// Destination IP address, if known.
    pub destination: Option<IpAddr>,
    /// Destination domain, if known.
    pub domain: Option<&'a str>,
    /// Caller-provided, case-sensitive application identifier.
    pub application: Option<&'a str>,
}

/// A conjunction of optional selectors.
///
/// Every configured selector must match. A missing input does not match a
/// configured selector. A rule with no selectors matches every flow.
#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    /// Destination network selector.
    pub destination: Option<IpPrefix>,
    /// Destination domain selector.
    pub domain: Option<DomainMatch>,
    /// Exact application identifier.
    pub application: Option<Box<str>>,
    /// Action selected when every configured selector matches.
    pub action: Action,
}

impl Rule {
    /// Evaluates selectors against a borrowed flow.
    pub fn matches(&self, flow: &Flow<'_>) -> bool {
        self.destination
            .as_ref()
            .is_none_or(|prefix| flow.destination.is_some_and(|ip| prefix.contains(ip)))
            && self
                .domain
                .as_ref()
                .is_none_or(|selector| flow.domain.is_some_and(|name| selector.matches(name)))
            && self
                .application
                .as_deref()
                .is_none_or(|name| flow.application == Some(name))
    }
}

/// A decision borrows the selected action from its policy.
#[derive(Debug, PartialEq, Eq)]
pub struct Decision<'a> {
    /// Zero-based index of the first matching rule, or None for the fallback.
    pub rule_index: Option<usize>,
    /// The selected action.
    pub action: &'a Action,
}

/// Each rule is indexed under exactly one necessary selector. Hash hits
/// are candidates only: Rule::matches is authoritative, including collisions.
#[derive(Debug, Default)]
struct RuleIndex {
    hash_state: RandomState,
    applications: HashMap<u64, Vec<usize>>,
    exact_domains: HashMap<u64, Vec<usize>>,
    suffix_domains: HashMap<u64, Vec<usize>>,
    prefixes: HashMap<(IpAddr, u8), Vec<usize>>,
    v4_lengths: Vec<u8>,
    v6_lengths: Vec<u8>,
    catch_all: Option<usize>,
}

fn normalized_domain(domain: &str) -> &str {
    domain.strip_suffix('.').unwrap_or(domain)
}

fn domain_hash(state: &RandomState, name: &str) -> u64 {
    let mut hasher = state.build_hasher();
    for byte in name.bytes().rev() {
        hasher.write_u8(byte.to_ascii_lowercase());
    }
    hasher.finish()
}

impl RuleIndex {
    fn new(rules: &[Rule]) -> Self {
        let mut result = Self::default();
        for (index, rule) in rules.iter().enumerate() {
            if let Some(name) = rule.application.as_deref() {
                let key = result.hash_state.hash_one(name);
                result.applications.entry(key).or_default().push(index);
            } else if let Some(domain) = &rule.domain {
                let (name, buckets) = match domain {
                    DomainMatch::Exact(name) => (name, &mut result.exact_domains),
                    DomainMatch::Suffix(name) => (name, &mut result.suffix_domains),
                };
                let name = normalized_domain(name);
                if !name.is_empty() {
                    let key = domain_hash(&result.hash_state, name);
                    buckets.entry(key).or_default().push(index);
                }
            } else if let Some(prefix) = &rule.destination {
                let lengths = match prefix.network() {
                    IpAddr::V4(_) => &mut result.v4_lengths,
                    IpAddr::V6(_) => &mut result.v6_lengths,
                };
                if !lengths.contains(&prefix.length()) {
                    lengths.push(prefix.length());
                }
                result
                    .prefixes
                    .entry((prefix.network(), prefix.length()))
                    .or_default()
                    .push(index);
            } else {
                // All subsequent rules are unreachable.
                result.catch_all = Some(index);
                break;
            }
        }
        result
    }

    fn first_match(&self, rules: &[Rule], flow: &Flow<'_>) -> Option<usize> {
        let mut best = self.catch_all;
        let mut consider = |bucket: Option<&Vec<usize>>| {
            if let Some(bucket) = bucket {
                for &index in bucket {
                    // Insertion order makes every bucket ascending.
                    if best.is_some_and(|current| index >= current) {
                        break;
                    }
                    if rules[index].matches(flow) {
                        best = Some(index);
                        break;
                    }
                }
            }
        };

        if let Some(name) = flow.application {
            consider(self.applications.get(&self.hash_state.hash_one(name)));
        }
        if let Some(name) = flow.domain {
            let name = normalized_domain(name);
            if !name.is_empty() {
                // Hash reversed bytes once; every label boundary exposes the
                // same hash as an independently indexed suffix.
                let mut hasher = self.hash_state.build_hasher();
                for (offset, byte) in name.bytes().rev().enumerate() {
                    if byte == b'.' && offset > 0 {
                        consider(self.suffix_domains.get(&hasher.finish()));
                    }
                    hasher.write_u8(byte.to_ascii_lowercase());
                }
                let key = hasher.finish();
                consider(self.suffix_domains.get(&key));
                consider(self.exact_domains.get(&key));
            }
        }
        if let Some(address) = flow.destination {
            let lengths = match address {
                IpAddr::V4(_) => &self.v4_lengths,
                IpAddr::V6(_) => &self.v6_lengths,
            };
            for &length in lengths {
                if let Some(prefix) = IpPrefix::new(address, length) {
                    consider(self.prefixes.get(&(prefix.network(), length)));
                }
            }
        }
        best
    }
}

/// An immutable, ordered policy with an explicit fallback.
///
/// Rule order is preserved and the first matching rule wins. An index is
/// built once; evaluation visits candidate buckets without temporary storage.
#[derive(Debug)]
pub struct Policy {
    rules: Vec<Rule>,
    fallback: Action,
    index: RuleIndex,
}

impl Policy {
    /// Takes ownership of rules and fallback without cloning either.
    pub fn new(rules: Vec<Rule>, fallback: Action) -> Self {
        let index = RuleIndex::new(&rules);
        Self {
            rules,
            fallback,
            index,
        }
    }

    /// Borrows the ordered rules.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Recovers owned rules and fallback, discarding the compiled index.
    pub fn into_parts(self) -> (Vec<Rule>, Action) {
        (self.rules, self.fallback)
    }

    /// Borrows the fallback action.
    pub fn fallback(&self) -> &Action {
        &self.fallback
    }

    /// Selects the first matching rule or the fallback without allocation.
    pub fn evaluate(&self, flow: &Flow<'_>) -> Decision<'_> {
        if let Some(index) = self.index.first_match(&self.rules, flow) {
            return Decision {
                rule_index: Some(index),
                action: &self.rules[index].action,
            };
        }
        Decision {
            rule_index: None,
            action: &self.fallback,
        }
    }
}

/// Resource requirements inferred from potentially reachable rules.
///
/// These are conservative: partially overlapping rules can contribute
/// requirements even when their action is never selected in practice.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PlanRequirements {
    /// Destination IP metadata may affect the decision.
    pub destination_ip: bool,
    /// Destination domain metadata may affect the decision.
    pub domain: bool,
    /// Application identity may affect the decision.
    pub application: bool,
    /// A potentially reachable action denies traffic.
    pub blocking: bool,
    /// A potentially reachable action selects a named outbound.
    pub named_routes: bool,
}

impl PlanRequirements {
    fn include_action(&mut self, action: &Action) {
        match action {
            Action::Direct => {}
            Action::Block => self.blocking = true,
            Action::Route(_) => self.named_routes = true,
        }
    }

    fn include_rule(&mut self, rule: &Rule) {
        self.destination_ip |= rule.destination.is_some();
        self.domain |= rule.domain.is_some();
        self.application |= rule.application.is_some();
        self.include_action(&rule.action);
    }
}

/// A finding produced while compiling a policy.
#[derive(Debug, PartialEq, Eq)]
pub enum PolicyDiagnostic {
    /// An empty domain selector can never match.
    EmptyDomain {
        /// Index of the impossible rule.
        rule_index: usize,
    },
    /// A single earlier rule covers every input matched by this rule.
    Shadowed {
        /// Index of the unreachable rule.
        rule_index: usize,
        /// Index of a covering earlier rule.
        by_rule: usize,
        /// Whether the two rules select different actions.
        different_action: bool,
    },
}

/// Limits optional pairwise shadowing checks during plan compilation.
///
/// Empty selectors and rules after a catch-all are detected independently
/// of the limit. A limit of zero disables optional pairwise checks.
#[derive(Debug, PartialEq, Eq)]
pub struct CompileOptions {
    /// Maximum number of earlier-rule comparisons.
    pub max_comparisons: usize,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            max_comparisons: 100_000,
        }
    }
}

/// A platform-neutral policy plan with bounded static analysis.
///
/// The policy and its index are owned once. Diagnostics do not change rule
/// order or actions. This plan describes classifier requirements; it does not
/// install OS routes, firewall rules, DNS configuration, or tunnels.
#[derive(Debug)]
pub struct PolicyPlan {
    policy: Policy,
    requirements: PlanRequirements,
    diagnostics: Vec<PolicyDiagnostic>,
    comparisons: usize,
    analysis_complete: bool,
}

fn domain_name(selector: &DomainMatch) -> &str {
    match selector {
        DomainMatch::Exact(name) | DomainMatch::Suffix(name) => normalized_domain(name),
    }
}

fn impossible(rule: &Rule) -> bool {
    rule.domain
        .as_ref()
        .is_some_and(|selector| domain_name(selector).is_empty())
}

fn catch_all(rule: &Rule) -> bool {
    rule.destination.is_none() && rule.domain.is_none() && rule.application.is_none()
}

fn domain_covers(earlier: &DomainMatch, later: &DomainMatch) -> bool {
    let a = domain_name(earlier).as_bytes();
    let b = domain_name(later).as_bytes();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    match earlier {
        DomainMatch::Exact(_) => {
            matches!(later, DomainMatch::Exact(_)) && a.eq_ignore_ascii_case(b)
        }
        DomainMatch::Suffix(_) => {
            a.eq_ignore_ascii_case(b)
                || b.len().checked_sub(a.len()).is_some_and(|start| {
                    start > 0 && b[start - 1] == b'.' && b[start..].eq_ignore_ascii_case(a)
                })
        }
    }
}

fn covers(earlier: &Rule, later: &Rule) -> bool {
    !impossible(earlier)
        && earlier.destination.as_ref().is_none_or(|a| {
            later
                .destination
                .as_ref()
                .is_some_and(|b| a.length() <= b.length() && a.contains(b.network()))
        })
        && earlier
            .domain
            .as_ref()
            .is_none_or(|a| later.domain.as_ref().is_some_and(|b| domain_covers(a, b)))
        && earlier
            .application
            .as_deref()
            .is_none_or(|a| later.application.as_deref() == Some(a))
}

impl PolicyPlan {
    /// Builds the classifier and analyzes provably unreachable rules.
    ///
    /// The comparison budget only limits diagnostics, not classification.
    /// Coverage by a union of several earlier rules is not analyzed.
    pub fn compile(rules: Vec<Rule>, fallback: Action, options: CompileOptions) -> Self {
        let mut diagnostics = Vec::new();
        let mut requirements = PlanRequirements::default();
        let mut comparisons = 0;
        let mut analysis_complete = true;
        let mut unconditional: Option<usize> = None;

        for (rule_index, rule) in rules.iter().enumerate() {
            if impossible(rule) {
                diagnostics.push(PolicyDiagnostic::EmptyDomain { rule_index });
                continue;
            }

            let mut covering_rule = unconditional;
            if covering_rule.is_none() {
                for (earlier_index, earlier) in rules[..rule_index].iter().enumerate() {
                    if comparisons == options.max_comparisons {
                        analysis_complete = false;
                        break;
                    }
                    comparisons += 1;
                    if covers(earlier, rule) {
                        covering_rule = Some(earlier_index);
                        break;
                    }
                }
            }

            if let Some(by_rule) = covering_rule {
                diagnostics.push(PolicyDiagnostic::Shadowed {
                    rule_index,
                    by_rule,
                    different_action: rules[by_rule].action != rule.action,
                });
            } else {
                requirements.include_rule(rule);
            }

            if unconditional.is_none() && catch_all(rule) {
                unconditional = Some(rule_index);
            }
        }

        if unconditional.is_none() {
            requirements.include_action(&fallback);
        }

        Self {
            policy: Policy::new(rules, fallback),
            requirements,
            diagnostics,
            comparisons,
            analysis_complete,
        }
    }

    /// The compiled classifier.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Metadata and action requirements.
    pub fn requirements(&self) -> &PlanRequirements {
        &self.requirements
    }

    /// Static findings in original rule order.
    pub fn diagnostics(&self) -> &[PolicyDiagnostic] {
        &self.diagnostics
    }

    /// Number of pairwise comparisons actually performed.
    pub fn comparisons(&self) -> usize {
        self.comparisons
    }

    /// Whether all required single-rule coverage checks fit the budget.
    pub fn analysis_complete(&self) -> bool {
        self.analysis_complete
    }

    /// Transfers ownership of the classifier without cloning.
    pub fn into_policy(self) -> Policy {
        self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn ipv4_prefix_is_canonical_and_family_specific() {
        let prefix = IpPrefix::new(ip("192.0.2.123"), 24).unwrap();
        assert_eq!(prefix.network(), ip("192.0.2.0"));
        assert_eq!(prefix.length(), 24);
        assert!(prefix.contains(ip("192.0.2.255")));
        assert!(!prefix.contains(ip("192.0.3.0")));
        assert!(!prefix.contains(ip("::ffff:192.0.2.1")));
    }

    #[test]
    fn ipv6_prefix_is_canonical() {
        let prefix = IpPrefix::new(ip("2001:db8:1::1234"), 48).unwrap();
        assert_eq!(prefix.network(), ip("2001:db8:1::"));
        assert!(prefix.contains(ip("2001:db8:1:abcd::1")));
        assert!(!prefix.contains(ip("2001:db8:2::1")));
    }

    #[test]
    fn prefix_width_boundaries() {
        let any_v4 = IpPrefix::new(ip("192.0.2.1"), 0).unwrap();
        let any_v6 = IpPrefix::new(ip("2001:db8::1"), 0).unwrap();
        assert!(any_v4.contains(ip("255.255.255.255")));
        assert!(any_v6.contains(ip("ffff::1")));
        assert!(!any_v4.contains(ip("::1")));
        assert!(!any_v6.contains(ip("127.0.0.1")));

        for (address, other, width) in [
            ("192.0.2.1", "192.0.2.2", 32),
            ("2001:db8::1", "2001:db8::2", 128),
        ] {
            let prefix = IpPrefix::new(ip(address), width).unwrap();
            assert!(prefix.contains(ip(address)));
            assert!(!prefix.contains(ip(other)));
            assert!(IpPrefix::new(ip(address), width + 1).is_none());
        }
    }

    #[test]
    fn domain_matching_respects_labels_and_case() {
        let suffix = DomainMatch::Suffix("Example.COM.".into());
        assert!(suffix.matches("example.com"));
        assert!(suffix.matches("a.EXAMPLE.com."));
        assert!(!suffix.matches("notexample.com"));
        assert!(!suffix.matches("example.com.evil"));
        assert!(!suffix.matches("com"));
        assert!(!suffix.matches(""));
        let exact = DomainMatch::Exact("example.com".into());
        assert!(exact.matches("EXAMPLE.COM."));
        assert!(!exact.matches("a.example.com"));
        assert!(!DomainMatch::Suffix("".into()).matches("example.com"));
    }

    #[test]
    fn selectors_are_conjunctive_and_missing_inputs_fail() {
        let rule = Rule {
            destination: IpPrefix::new(ip("192.0.2.0"), 24),
            domain: Some(DomainMatch::Suffix("example.com".into())),
            application: Some("browser".into()),
            action: Action::Block,
        };
        let mut flow = Flow {
            destination: Some(ip("192.0.2.1")),
            domain: Some("www.example.com"),
            application: Some("browser"),
        };
        assert!(rule.matches(&flow));
        flow.application = Some("Browser");
        assert!(!rule.matches(&flow));
        flow.application = None;
        assert!(!rule.matches(&flow));
        flow.application = Some("browser");
        flow.domain = None;
        assert!(!rule.matches(&flow));
        flow.domain = Some("example.com");
        flow.destination = None;
        assert!(!rule.matches(&flow));
    }

    #[test]
    fn policy_preserves_priority_and_borrows_action() {
        let rules = vec![
            Rule {
                destination: None,
                domain: Some(DomainMatch::Exact("example.com".into())),
                application: None,
                action: Action::Route("private".into()),
            },
            Rule {
                destination: None,
                domain: Some(DomainMatch::Suffix("example.com".into())),
                application: None,
                action: Action::Block,
            },
        ];
        let policy = Policy::new(rules, Action::Direct);
        let mut flow = Flow {
            domain: Some("example.com"),
            ..Flow::default()
        };
        let decision = policy.evaluate(&flow);
        assert_eq!(decision.rule_index, Some(0));
        assert!(std::ptr::eq(decision.action, &policy.rules()[0].action));
        flow.domain = Some("www.example.com");
        assert_eq!(policy.evaluate(&flow).action, &Action::Block);
        flow.domain = None;
        let decision = policy.evaluate(&flow);
        assert_eq!(decision.rule_index, None);
        assert!(std::ptr::eq(decision.action, policy.fallback()));
    }

    #[test]
    fn first_rule_short_circuit_still_requires_all_selectors() {
        let policy = Policy::new(
            vec![
                Rule {
                    application: Some("writer".into()),
                    domain: Some(DomainMatch::Suffix("example.test".into())),
                    destination: IpPrefix::new(ip("192.0.2.0"), 24),
                    action: Action::Block,
                },
                Rule {
                    application: None,
                    domain: Some(DomainMatch::Exact("a.example.test".into())),
                    destination: None,
                    action: Action::Direct,
                },
            ],
            Action::Route("fallback".into()),
        );
        let flow = Flow {
            application: Some("writer"),
            domain: Some("a.example.test"),
            destination: Some(ip("192.0.2.1")),
        };
        assert_eq!(policy.evaluate(&flow).rule_index, Some(0));
        for other in [
            Flow {
                application: None,
                ..flow
            },
            Flow {
                destination: Some(ip("2001:db8::1")),
                ..flow
            },
        ] {
            assert_eq!(policy.evaluate(&other).rule_index, Some(1));
        }
        let other = Flow {
            domain: Some("b.invalid"),
            ..flow
        };
        assert_eq!(policy.evaluate(&other).rule_index, None);
    }

    #[test]
    fn empty_policy_and_catch_all_are_distinct() {
        let flow = Flow::default();
        let empty = Policy::new(Vec::new(), Action::Direct);
        assert_eq!(empty.evaluate(&flow).rule_index, None);

        let policy = Policy::new(
            vec![Rule {
                destination: None,
                domain: None,
                application: None,
                action: Action::Block,
            }],
            Action::Direct,
        );
        assert_eq!(policy.evaluate(&flow).rule_index, Some(0));
        assert_eq!(policy.evaluate(&flow).action, &Action::Block);
    }

    #[test]
    fn indexed_policy_agrees_with_linear_reference() {
        let domains = [
            None,
            Some("example.com"),
            Some("EXAMPLE.COM."),
            Some("a.example.com"),
            Some("notexample.com"),
            Some("example.com.evil"),
            Some(""),
            Some("."),
            Some("..example.com"),
            Some("example.com.."),
            Some("é.example.com"),
        ];
        let addresses = [
            None,
            Some(ip("192.0.2.1")),
            Some(ip("192.0.2.128")),
            Some(ip("198.51.100.1")),
            Some(ip("2001:db8::1")),
            Some(ip("2001:db9::1")),
        ];
        let apps = [
            None,
            Some("browser"),
            Some("Browser"),
            Some("mail"),
            Some(""),
        ];

        // Rotate the rules so each selector can outrank the others.
        for rotation in 0..10 {
            let mut rules = vec![
                Rule {
                    destination: IpPrefix::new(ip("192.0.2.0"), 24),
                    domain: Some(DomainMatch::Suffix("example.com".into())),
                    application: Some("browser".into()),
                    action: Action::Block,
                },
                Rule {
                    destination: None,
                    domain: Some(DomainMatch::Exact("EXAMPLE.COM.".into())),
                    application: None,
                    action: Action::Route("exact".into()),
                },
                Rule {
                    destination: IpPrefix::new(ip("192.0.2.128"), 25),
                    domain: None,
                    application: None,
                    action: Action::Route("subnet".into()),
                },
                Rule {
                    destination: None,
                    domain: Some(DomainMatch::Suffix("example.com".into())),
                    application: None,
                    action: Action::Route("suffix".into()),
                },
                Rule {
                    destination: IpPrefix::new(ip("2001:db8::"), 32),
                    domain: None,
                    application: None,
                    action: Action::Block,
                },
                Rule {
                    destination: None,
                    domain: None,
                    application: Some("mail".into()),
                    action: Action::Direct,
                },
                Rule {
                    destination: IpPrefix::new(ip("0.0.0.0"), 0),
                    domain: None,
                    application: None,
                    action: Action::Route("ipv4".into()),
                },
                Rule {
                    destination: None,
                    domain: Some(DomainMatch::Suffix(".".into())),
                    application: None,
                    action: Action::Block,
                },
                Rule {
                    destination: None,
                    domain: Some(DomainMatch::Suffix(".example.com".into())),
                    application: None,
                    action: Action::Block,
                },
                Rule {
                    destination: None,
                    domain: Some(DomainMatch::Exact("example.com..".into())),
                    application: None,
                    action: Action::Block,
                },
            ];
            rules.rotate_left(rotation);
            let policy = Policy::new(rules, Action::Direct);

            for domain in domains {
                for destination in addresses {
                    for application in apps {
                        let flow = Flow {
                            destination,
                            domain,
                            application,
                        };
                        let expected = policy.rules().iter().position(|rule| rule.matches(&flow));
                        let decision = policy.evaluate(&flow);
                        assert_eq!(decision.rule_index, expected, "{flow:?}");
                        let action = expected
                            .map(|index| &policy.rules()[index].action)
                            .unwrap_or(policy.fallback());
                        assert!(std::ptr::eq(action, decision.action));
                    }
                }
            }
        }
    }

    #[test]
    fn hash_candidates_are_verified_and_catch_all_caps_the_index() {
        let rule = |application: Option<&str>, action| Rule {
            destination: None,
            domain: None,
            application: application.map(Into::into),
            action,
        };
        let mut policy = Policy::new(
            vec![
                rule(Some("wrong"), Action::Block),
                rule(Some("right"), Action::Direct),
                rule(None, Action::Route("fallback-rule".into())),
                rule(Some("unreachable"), Action::Block),
            ],
            Action::Block,
        );
        let key = policy.index.hash_state.hash_one("right");
        // Simulate a collision without relying on a particular hash algorithm.
        policy.index.applications.insert(key, vec![0, 1]);
        let flow = Flow {
            application: Some("right"),
            ..Flow::default()
        };
        assert_eq!(policy.evaluate(&flow).rule_index, Some(1));
        assert_eq!(policy.evaluate(&Flow::default()).rule_index, Some(2));
        let unreachable = policy.index.hash_state.hash_one("unreachable");
        // Even if that hash collides with an earlier entry, index 3 is absent.
        assert!(
            !policy
                .index
                .applications
                .get(&unreachable)
                .is_some_and(|bucket| bucket.contains(&3))
        );
    }

    #[test]
    fn plan_reports_shadowed_rules_without_changing_decisions() {
        let rules = vec![
            Rule {
                destination: IpPrefix::new(ip("192.0.2.0"), 24),
                domain: Some(DomainMatch::Suffix("EXAMPLE.COM.".into())),
                application: None,
                action: Action::Block,
            },
            Rule {
                destination: IpPrefix::new(ip("192.0.2.128"), 25),
                domain: Some(DomainMatch::Exact("a.example.com".into())),
                application: Some("browser".into()),
                action: Action::Route("shadowed".into()),
            },
            Rule {
                destination: IpPrefix::new(ip("198.51.100.0"), 24),
                domain: Some(DomainMatch::Exact("a.example.com".into())),
                application: None,
                action: Action::Direct,
            },
            Rule {
                destination: None,
                domain: Some(DomainMatch::Exact(".".into())),
                application: None,
                action: Action::Route("impossible".into()),
            },
        ];
        let plan = PolicyPlan::compile(rules, Action::Direct, CompileOptions::default());
        assert_eq!(
            plan.diagnostics(),
            &[
                PolicyDiagnostic::Shadowed {
                    rule_index: 1,
                    by_rule: 0,
                    different_action: true,
                },
                PolicyDiagnostic::EmptyDomain { rule_index: 3 },
            ]
        );
        assert_eq!(
            plan.requirements(),
            &PlanRequirements {
                destination_ip: true,
                domain: true,
                blocking: true,
                ..PlanRequirements::default()
            }
        );
        assert!(plan.analysis_complete());
        let flow = Flow {
            destination: Some(ip("192.0.2.129")),
            domain: Some("a.example.com"),
            application: Some("browser"),
        };
        assert_eq!(plan.policy().evaluate(&flow).rule_index, Some(0));
        let (rules, fallback) = plan.into_policy().into_parts();
        assert_eq!(rules.len(), 4);
        assert_eq!(fallback, Action::Direct);
    }

    #[test]
    fn analysis_budget_does_not_limit_evaluation_or_catch_all_detection() {
        let rules = vec![
            Rule {
                destination: None,
                domain: None,
                application: Some("browser".into()),
                action: Action::Direct,
            },
            Rule {
                destination: None,
                domain: None,
                application: Some("browser".into()),
                action: Action::Block,
            },
            Rule {
                destination: None,
                domain: None,
                application: None,
                action: Action::Direct,
            },
            Rule {
                destination: None,
                domain: None,
                application: Some("mail".into()),
                action: Action::Route("unreachable".into()),
            },
        ];
        let plan = PolicyPlan::compile(
            rules,
            Action::Route("unreachable-fallback".into()),
            CompileOptions { max_comparisons: 0 },
        );
        assert!(!plan.analysis_complete());
        assert_eq!(plan.comparisons(), 0);
        assert_eq!(
            plan.diagnostics(),
            &[PolicyDiagnostic::Shadowed {
                rule_index: 3,
                by_rule: 2,
                different_action: true,
            }]
        );
        assert!(plan.requirements().blocking);
        assert!(!plan.requirements().named_routes);
        let flow = Flow {
            application: Some("browser"),
            ..Flow::default()
        };
        assert_eq!(plan.policy().evaluate(&flow).rule_index, Some(0));
        assert_eq!(plan.policy().evaluate(&Flow::default()).rule_index, Some(2));
    }

    #[test]
    fn fallback_requirements_and_prefix_family_are_preserved() {
        let plan = PolicyPlan::compile(
            vec![
                Rule {
                    destination: IpPrefix::new(ip("0.0.0.0"), 0),
                    domain: None,
                    application: None,
                    action: Action::Block,
                },
                Rule {
                    destination: IpPrefix::new(ip("2001:db8::"), 32),
                    domain: None,
                    application: None,
                    action: Action::Direct,
                },
            ],
            Action::Route("default".into()),
            CompileOptions { max_comparisons: 1 },
        );
        assert!(plan.diagnostics().is_empty());
        assert!(plan.analysis_complete());
        assert_eq!(plan.comparisons(), 1);
        assert!(plan.requirements().named_routes);
        assert!(plan.requirements().destination_ip);
    }

    #[test]
    fn domain_coverage_respects_exact_suffix_and_label_boundaries() {
        let exact = DomainMatch::Exact("example.com".into());
        let suffix = DomainMatch::Suffix("EXAMPLE.COM.".into());
        assert!(domain_covers(&suffix, &exact));
        assert!(!domain_covers(&exact, &suffix));
        assert!(domain_covers(
            &suffix,
            &DomainMatch::Suffix("a.example.com".into())
        ));
        assert!(!domain_covers(
            &suffix,
            &DomainMatch::Exact("notexample.com".into())
        ));
        assert!(!domain_covers(&suffix, &DomainMatch::Suffix(".".into())));
    }
}
