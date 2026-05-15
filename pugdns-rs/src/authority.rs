use std::cmp::Ordering;

use smallvec::SmallVec;

/// IPv4 authoritative nameserver metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    name: String,
    ip: [u8; 4],
}

impl NameServer {
    /// Create a nameserver descriptor.
    ///
    /// # Arguments
    ///
    /// * `name` - Normalized nameserver owner name.
    /// * `ip` - IPv4 address bytes.
    ///
    /// # Returns
    ///
    /// A nameserver value suitable for authority selection.
    pub fn new(name: impl Into<String>, ip: [u8; 4]) -> Self {
        Self {
            name: name.into(),
            ip,
        }
    }

    /// Return the nameserver name.
    ///
    /// # Returns
    ///
    /// Nameserver owner name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the nameserver IPv4 address.
    ///
    /// # Returns
    ///
    /// IPv4 address bytes.
    pub const fn ip(&self) -> [u8; 4] {
        self.ip
    }
}

#[derive(Debug, Clone, Copy)]
struct ScoredAuthority<'a> {
    server: &'a NameServer,
    score: f64,
    rank: usize,
}

/// Reusable selector for bounded authority fanout.
///
/// The selector owns one scratch buffer so repeated zone-cut lookups do not
/// allocate temporary top-K storage.
#[derive(Debug, Default)]
pub struct AuthoritySelector<'a> {
    scratch: SmallVec<[ScoredAuthority<'a>; 16]>,
}

impl<'a> AuthoritySelector<'a> {
    /// Create an empty reusable selector.
    ///
    /// # Returns
    ///
    /// Selector with no allocated scratch space.
    pub fn new() -> Self {
        Self {
            scratch: SmallVec::new(),
        }
    }

    /// Select the highest-scored authority servers for one query.
    ///
    /// # Arguments
    ///
    /// * `servers` - Candidate authoritative servers.
    /// * `fanout` - Maximum servers to return; `0` means all servers.
    /// * `qname` - Query name used to rotate equal-score tie-breaking.
    /// * `score` - Callback returning a score for each server.
    /// * `out` - Caller-owned output buffer cleared and filled with winners.
    ///
    /// # Returns
    ///
    /// Number of selected servers.
    pub fn select<F>(
        &mut self,
        servers: &'a [NameServer],
        fanout: usize,
        qname: &str,
        score: F,
        out: &mut Vec<&'a NameServer>,
    ) -> usize
    where
        F: FnMut(&NameServer) -> f64,
    {
        let mut selected = SmallVec::<[&NameServer; 16]>::new();
        let count = self.select_small(servers, fanout, qname, score, &mut selected);
        out.clear();
        out.extend(selected);
        count
    }

    /// Select the highest-scored authority servers into inline scratch storage.
    ///
    /// # Arguments
    ///
    /// * `servers` - Candidate authoritative servers.
    /// * `fanout` - Maximum servers to return; `0` means all servers.
    /// * `qname` - Query name used to rotate equal-score tie-breaking.
    /// * `score` - Callback returning a score for each server.
    /// * `out` - Caller-owned output buffer cleared and filled with winners.
    ///
    /// # Returns
    ///
    /// Number of selected servers.
    pub fn select_small<F>(
        &mut self,
        servers: &'a [NameServer],
        fanout: usize,
        qname: &str,
        mut score: F,
        out: &mut SmallVec<[&'a NameServer; 16]>,
    ) -> usize
    where
        F: FnMut(&NameServer) -> f64,
    {
        out.clear();
        if servers.is_empty() {
            return 0;
        }
        let limit = if fanout == 0 || fanout > servers.len() {
            servers.len()
        } else {
            fanout
        };
        let tie_offset = authority_tie_offset(qname, servers.len());

        self.scratch.clear();
        for (index, server) in servers.iter().enumerate() {
            let entry = ScoredAuthority {
                server,
                score: score(server),
                rank: rotated_authority_rank(index, tie_offset, servers.len()),
            };
            if self.scratch.len() < limit {
                self.scratch.push(entry);
                bubble_last_up(&mut self.scratch);
                continue;
            }
            let last = self.scratch.len() - 1;
            if !authority_better(entry, self.scratch[last]) {
                continue;
            }
            self.scratch[last] = entry;
            bubble_last_up(&mut self.scratch);
        }

        out.extend(self.scratch.iter().map(|entry| entry.server));
        out.len()
    }
}

/// Compute query-name rotation offset for equal-scored authority servers.
///
/// # Arguments
///
/// * `qname` - Query name.
/// * `server_count` - Number of available authority servers.
///
/// # Returns
///
/// A deterministic offset, or zero when rotation is intentionally disabled.
pub fn authority_tie_offset(qname: &str, server_count: usize) -> usize {
    if qname.is_empty() || server_count <= 2 {
        return 0;
    }
    let mut hash = 2_166_136_261u32;
    for byte in qname.bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16_777_619);
    }
    hash as usize % server_count
}

/// Convert an original server index to a rotated tie-break rank.
///
/// # Arguments
///
/// * `index` - Original server index.
/// * `offset` - Rotation offset.
/// * `server_count` - Total server count.
///
/// # Returns
///
/// Rotated rank used only when authority scores tie.
pub const fn rotated_authority_rank(index: usize, offset: usize, server_count: usize) -> usize {
    if offset == 0 || server_count <= 1 {
        return index;
    }
    (index + server_count - offset) % server_count
}

fn bubble_last_up(entries: &mut [ScoredAuthority<'_>]) {
    let mut index = entries.len().saturating_sub(1);
    while index > 0 && authority_better(entries[index], entries[index - 1]) {
        entries.swap(index, index - 1);
        index -= 1;
    }
}

fn authority_better(left: ScoredAuthority<'_>, right: ScoredAuthority<'_>) -> bool {
    match left
        .score
        .partial_cmp(&right.score)
        .unwrap_or(Ordering::Equal)
    {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => left.rank < right.rank,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_honors_fanout_limit_and_scores() {
        let servers = vec![
            NameServer::new("ns1.example.", [192, 0, 2, 1]),
            NameServer::new("ns2.example.", [192, 0, 2, 2]),
            NameServer::new("ns3.example.", [192, 0, 2, 3]),
            NameServer::new("ns4.example.", [192, 0, 2, 4]),
        ];
        let mut selector = AuthoritySelector::new();
        let mut out = Vec::new();
        let count = selector.select(
            &servers,
            2,
            "www.example.",
            |server| f64::from(server.ip()[3]),
            &mut out,
        );

        assert_eq!(count, 2);
        assert_eq!(out[0].ip(), [192, 0, 2, 4]);
        assert_eq!(out[1].ip(), [192, 0, 2, 3]);
    }

    #[test]
    fn selector_rotates_equal_score_ties_by_name() {
        let servers = vec![
            NameServer::new("ns1.example.", [192, 0, 2, 1]),
            NameServer::new("ns2.example.", [192, 0, 2, 2]),
            NameServer::new("ns3.example.", [192, 0, 2, 3]),
            NameServer::new("ns4.example.", [192, 0, 2, 4]),
        ];
        let qname = "api.customer.example.";
        let offset = authority_tie_offset(qname, servers.len());
        let mut selector = AuthoritySelector::new();
        let mut out = Vec::new();
        selector.select(&servers, 2, qname, |_| 10.0, &mut out);

        assert_eq!(out[0].ip(), servers[offset].ip());
        assert_eq!(out[1].ip(), servers[(offset + 1) % servers.len()].ip());
    }
}
