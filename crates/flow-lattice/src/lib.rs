//! Platform-neutral, ordered network policy evaluation.
//!
//! Policies own their rules; flow inputs and decisions borrow existing data.
//! Evaluating a policy does not allocate or copy owned rule data.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
                let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) if length <= 128 => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(length))
                    .unwrap_or(0);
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
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.length))
                    .unwrap_or(0);
                u32::from(address) & mask == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.length))
                    .unwrap_or(0);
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

/// An immutable, ordered policy with an explicit fallback.
///
/// Rule order is preserved and the first matching rule wins. This initial
/// evaluator scans rules linearly and uses no temporary heap storage.
#[derive(Debug)]
pub struct Policy {
    rules: Vec<Rule>,
    fallback: Action,
}

impl Policy {
    /// Takes ownership of rules and fallback without cloning either.
    pub fn new(rules: Vec<Rule>, fallback: Action) -> Self {
        Self { rules, fallback }
    }

    /// Borrows the ordered rules.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Borrows the fallback action.
    pub fn fallback(&self) -> &Action {
        &self.fallback
    }

    /// Selects the first matching rule or the fallback without allocation.
    pub fn evaluate(&self, flow: &Flow<'_>) -> Decision<'_> {
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.matches(flow) {
                return Decision {
                    rule_index: Some(index),
                    action: &rule.action,
                };
            }
        }
        Decision {
            rule_index: None,
            action: &self.fallback,
        }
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
}
