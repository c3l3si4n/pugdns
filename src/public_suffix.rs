//! Public suffix lookups backed by the embedded ICANN section of the Public
//! Suffix List.
//!
//! Iterative resolution walks the root and TLD authorities on the way to every
//! answer, so it observes the nameservers for `com.`, `co.uk.` and friends on
//! essentially every batch. Those delegations are static, tiny in number and
//! carry no subdomain intelligence, so they are dropped before they reach the
//! discovered-NS set.
//!
//! Only the ICANN section is parsed. The private section lists registrable
//! domains that opted into suffix treatment (`blogspot.com`, `s3.amazonaws.com`
//! and so on); their delegations are ordinary zone cuts worth keeping.

use std::collections::HashSet;
use std::sync::OnceLock;

const PUBLIC_SUFFIX_LIST: &str = include_str!("../public_suffix_list.dat");
const ICANN_SECTION_END: &str = "// ===END ICANN DOMAINS===";

/// Parsed rules from the ICANN section of the Public Suffix List.
#[derive(Debug)]
struct PublicSuffixList {
    /// Literal rules such as `com` or `co.uk`.
    rules: HashSet<String, ahash::RandomState>,
    /// Parents of wildcard rules: `*.ck` is stored as `ck`.
    wildcards: HashSet<String, ahash::RandomState>,
    /// Exception rules such as `!www.ck`, stored without the marker.
    exceptions: HashSet<String, ahash::RandomState>,
}

impl PublicSuffixList {
    fn parse(list: &str) -> Self {
        let mut rules = HashSet::with_hasher(ahash::RandomState::new());
        let mut wildcards = HashSet::with_hasher(ahash::RandomState::new());
        let mut exceptions = HashSet::with_hasher(ahash::RandomState::new());

        for line in list.lines() {
            let line = line.trim();
            if line == ICANN_SECTION_END {
                break;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let line = line.to_ascii_lowercase();
            if let Some(exception) = line.strip_prefix('!') {
                exceptions.insert(exception.to_owned());
            } else if let Some(wildcard) = line.strip_prefix("*.") {
                wildcards.insert(wildcard.to_owned());
            } else {
                rules.insert(line);
            }
        }

        Self {
            rules,
            wildcards,
            exceptions,
        }
    }

    /// Match one lower-case name without a trailing dot against the rules.
    fn is_public_suffix(&self, name: &str) -> bool {
        // An exception rule marks the name as registrable despite a covering
        // wildcard, so it has to be consulted before anything else.
        if self.exceptions.contains(name) {
            return false;
        }
        if self.rules.contains(name) {
            return true;
        }
        match name.split_once('.') {
            Some((_, parent)) => self.wildcards.contains(parent),
            // An unlisted single label is a TLD the embedded snapshot predates.
            None => true,
        }
    }
}

fn list() -> &'static PublicSuffixList {
    static LIST: OnceLock<PublicSuffixList> = OnceLock::new();
    LIST.get_or_init(|| PublicSuffixList::parse(PUBLIC_SUFFIX_LIST))
}

/// Report whether a name is itself a public suffix, and therefore sits at or
/// above the registrable-domain boundary.
///
/// # Arguments
///
/// * `name` - Domain name, with or without a trailing dot.
///
/// # Returns
///
/// `true` when the name is the root, a listed suffix, or an unlisted
/// single-label TLD; `false` for registrable domains and anything below them.
pub fn is_public_suffix(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return true;
    }
    list().is_public_suffix(&name)
}

/// Return the registrable domain (public suffix plus one label) containing a
/// normalized name.
///
/// # Arguments
///
/// * `name` - Lower-case FQDN with a trailing dot, as produced by
///   `normalize_dns_name`.
///
/// # Returns
///
/// The registrable-domain suffix of `name`, trailing dot included, or `None`
/// when `name` is itself a public suffix or the root.
pub fn registrable_domain(name: &str) -> Option<&str> {
    let list = list();
    let mut registrable = None;
    let mut start = 0usize;
    while start < name.len() {
        let suffix = &name[start..];
        let bare = suffix.strip_suffix('.').unwrap_or(suffix);
        if bare.is_empty() {
            break;
        }
        // Suffixes are visited longest first, so the first public suffix is
        // the longest matching rule and the previous suffix is registrable.
        if list.is_public_suffix(bare) {
            return registrable;
        }
        registrable = Some(suffix);
        start += suffix.find('.')? + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_multi_label_suffixes_are_public() {
        for name in ["com", "com.", "NET", "co.uk", "org.br", "ac.jp"] {
            assert!(is_public_suffix(name), "{name} should be a public suffix");
        }
    }

    #[test]
    fn registrable_domains_and_subdomains_are_not_public() {
        for name in [
            "example.com",
            "example.com.",
            "bbc.co.uk",
            "www.example.com",
            "internal.corp.example.com",
        ] {
            assert!(
                !is_public_suffix(name),
                "{name} should not be a public suffix"
            );
        }
    }

    #[test]
    fn root_is_treated_as_a_public_suffix() {
        assert!(is_public_suffix("."));
        assert!(is_public_suffix(""));
    }

    #[test]
    fn unlisted_single_labels_are_treated_as_tlds() {
        // Guards against an aging embedded snapshot silently admitting new-TLD
        // delegations once ICANN adds one.
        assert!(is_public_suffix("thistldwillneverexist"));
    }

    #[test]
    fn wildcard_and_exception_rules_are_honored() {
        // `*.ck` with `!www.ck` is the canonical pair in the ICANN section.
        assert!(is_public_suffix("anything.ck"));
        assert!(!is_public_suffix("www.ck"));
    }

    #[test]
    fn private_section_suffixes_stay_registrable() {
        // Parsing stops at the ICANN boundary, so opt-in private suffixes are
        // still ordinary zone cuts whose delegations we want.
        assert!(!is_public_suffix("blogspot.com"));
    }

    #[test]
    fn registrable_domain_is_the_longest_public_suffix_plus_one_label() {
        for (name, expected) in [
            ("a.b.example.com.", Some("example.com.")),
            ("example.com.", Some("example.com.")),
            ("www.bbc.co.uk.", Some("bbc.co.uk.")),
            ("x.y.anything.ck.", Some("y.anything.ck.")),
            ("a.www.ck.", Some("www.ck.")),
            ("4.3.2.1.in-addr.arpa.", Some("1.in-addr.arpa.")),
            ("com.", None),
            ("co.uk.", None),
            (".", None),
        ] {
            assert_eq!(registrable_domain(name), expected, "{name}");
        }
    }
}
