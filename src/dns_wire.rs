use thiserror::Error;

const DNS_HEADER_LEN: usize = 12;
const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_OPT: u16 = 41;
const DNS_FLAG_RECURSION_DESIRED: u16 = 0x0100;
const DNS_FLAG_CHECKING_DISABLED: u16 = 0x0010;

/// Options for writing a DNS question payload.
///
/// The iterative resolver uses non-recursive queries with EDNS0 and the CD bit
/// set. Recursive mode can reuse the same encoder by enabling recursion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    dns_id: u16,
    qtype: u16,
    recursion_desired: bool,
    udp_payload_size: u16,
    edns_enabled: bool,
}

impl QueryOptions {
    /// Create query options for one DNS question.
    ///
    /// # Arguments
    ///
    /// * `dns_id` - DNS transaction ID to write into the header.
    /// * `qtype` - DNS record type such as `1` for A or `2` for NS.
    /// * `recursion_desired` - Whether the RD bit should be set.
    /// * `udp_payload_size` - EDNS0 UDP payload size.
    ///
    /// # Returns
    ///
    /// A compact query configuration for `write_query_payload`.
    pub const fn new(
        dns_id: u16,
        qtype: u16,
        recursion_desired: bool,
        udp_payload_size: u16,
    ) -> Self {
        Self {
            dns_id,
            qtype,
            recursion_desired,
            udp_payload_size,
            edns_enabled: true,
        }
    }

    /// Create query options without an EDNS0 OPT record.
    ///
    /// # Arguments
    ///
    /// * `dns_id` - DNS transaction ID to write into the header.
    /// * `qtype` - DNS record type such as `1` for A or `2` for NS.
    /// * `recursion_desired` - Whether the RD bit should be set.
    ///
    /// # Returns
    ///
    /// Query configuration that emits only the DNS header and question.
    pub const fn without_edns(dns_id: u16, qtype: u16, recursion_desired: bool) -> Self {
        Self {
            dns_id,
            qtype,
            recursion_desired,
            udp_payload_size: 0,
            edns_enabled: false,
        }
    }

    /// Return default iterative A-query options for the supplied DNS ID.
    ///
    /// # Arguments
    ///
    /// * `dns_id` - DNS transaction ID to write into the header.
    ///
    /// # Returns
    ///
    /// Non-recursive A-query options with a 1232-byte EDNS0 payload size.
    pub const fn iterative_a(dns_id: u16) -> Self {
        Self::new(dns_id, 1, false, 1232)
    }

    /// Return the DNS transaction ID.
    ///
    /// # Returns
    ///
    /// The configured DNS ID.
    pub const fn dns_id(self) -> u16 {
        self.dns_id
    }

    /// Return the DNS query type.
    ///
    /// # Returns
    ///
    /// The configured DNS qtype.
    pub const fn qtype(self) -> u16 {
        self.qtype
    }
}

/// Errors returned by DNS wire encoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    /// The destination buffer is too small.
    #[error("buffer too small: need {needed} bytes, have {available}")]
    BufferTooSmall {
        /// Minimum bytes needed for the write.
        needed: usize,
        /// Bytes available in the destination buffer.
        available: usize,
    },
    /// The DNS name was empty.
    #[error("domain name cannot be empty")]
    EmptyName,
    /// The DNS name contains an empty non-terminal label.
    #[error("domain {name:?} contains an empty label")]
    EmptyLabel {
        /// Domain that failed validation.
        name: String,
    },
    /// One DNS label exceeded the 63-byte DNS limit.
    #[error("domain {name:?} contains a label longer than 63 bytes")]
    LabelTooLong {
        /// Domain that failed validation.
        name: String,
    },
    /// The full wire-format name exceeded 255 bytes.
    #[error("domain {name:?} exceeds the 255-byte DNS wire limit")]
    NameTooLong {
        /// Domain that failed validation.
        name: String,
    },
    /// The name did not contain a usable label.
    #[error("domain {name:?} does not contain a valid label")]
    InvalidName {
        /// Domain that failed validation.
        name: String,
    },
}

/// Compute the maximum DNS query payload length needed for a name.
///
/// # Arguments
///
/// * `fqdn` - Domain name in presentation form.
///
/// # Returns
///
/// Maximum payload bytes needed for one question and one EDNS0 OPT record.
pub fn query_payload_capacity(fqdn: &str) -> usize {
    DNS_HEADER_LEN + fqdn.len() + 2 + 4 + 11
}

/// Write a complete DNS query payload into a caller-provided buffer.
///
/// # Arguments
///
/// * `dst` - Destination buffer to receive the DNS payload.
/// * `fqdn` - Domain name in presentation form.
/// * `options` - DNS ID, qtype, recursion, and EDNS0 settings.
///
/// # Returns
///
/// Number of bytes written.
///
/// # Errors
///
/// Returns `WireError` when the name is invalid or `dst` is too small.
///
/// # Examples
///
/// ```
/// use pugdns::dns_wire::{write_query_payload, QueryOptions};
///
/// let mut buf = [0u8; 128];
/// let len = write_query_payload(&mut buf, "example.com.", QueryOptions::iterative_a(7))?;
/// assert_eq!(&buf[0..2], &[0, 7]);
/// assert!(len > 0);
/// # Ok::<(), pugdns::dns_wire::WireError>(())
/// ```
pub fn write_query_payload(
    dst: &mut [u8],
    fqdn: &str,
    options: QueryOptions,
) -> Result<usize, WireError> {
    let minimum = query_payload_capacity(fqdn);
    ensure_capacity(dst, minimum)?;
    write_query_header(dst, options);

    let qname_end = write_dns_name(dst, DNS_HEADER_LEN, fqdn)?;
    finish_query_payload(dst, qname_end, options)
}

/// Encoder for high-volume `*.same-apex.` query streams.
///
/// Recursive scans against one authoritative zone repeatedly encode the same
/// DNS suffix (for example `celes.in.`). This helper keeps that suffix in wire
/// form and only writes the leftmost label for matching one-label subdomains.
#[derive(Debug, Clone)]
pub struct SameApexQueryEncoder {
    suffix: String,
    suffix_wire: Vec<u8>,
    recursive_a_tail: Vec<u8>,
}

impl SameApexQueryEncoder {
    /// Build an encoder for a normalized DNS suffix such as `celes.in.`.
    pub fn new(suffix: &str) -> Result<Self, WireError> {
        let mut suffix_wire = vec![0u8; suffix.len() + 2];
        let suffix_len = write_dns_name(&mut suffix_wire, 0, suffix)?;
        suffix_wire.truncate(suffix_len);
        let mut recursive_a_tail = suffix_wire.clone();
        recursive_a_tail.extend_from_slice(&[
            0x00, 0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
            0x00, // OPT root name
            0x00, 0x29, // OPT type
            0x04, 0xd0, // UDP payload size 1232
            0x00, 0x00, 0x00, 0x00, // extended rcode/version/flags
            0x00, 0x00, // rdlen
        ]);
        Ok(Self {
            suffix: suffix.to_owned(),
            suffix_wire,
            recursive_a_tail,
        })
    }

    /// Return the cached presentation suffix.
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// Write the hot recursive A/IN/EDNS query shape for a direct child.
    ///
    /// Returns `Ok(None)` when `fqdn` does not match the cached shape so callers
    /// can fall back to the general encoder.
    pub fn try_write_recursive_a_payload(
        &self,
        dst: &mut [u8],
        fqdn: &str,
        dns_id: u16,
        recursion_desired: bool,
        edns_enabled: bool,
    ) -> Result<Option<usize>, WireError> {
        let Some(label) = self.direct_child_label(fqdn)? else {
            return Ok(None);
        };
        let payload_len = DNS_HEADER_LEN + 1 + label.len() + self.recursive_a_tail.len();
        ensure_capacity(dst, payload_len)?;
        dst[0..2].copy_from_slice(&dns_id.to_be_bytes());
        let flags = if recursion_desired {
            DNS_FLAG_RECURSION_DESIRED
        } else {
            DNS_FLAG_CHECKING_DISABLED
        };
        dst[2..4].copy_from_slice(&flags.to_be_bytes());
        dst[4..12].copy_from_slice(&[
            0x00,
            0x01, // qdcount
            0x00,
            0x00, // ancount
            0x00,
            0x00, // nscount
            0x00,
            u8::from(edns_enabled), // arcount
        ]);
        let mut offset = DNS_HEADER_LEN;
        dst[offset] = label.len() as u8;
        offset += 1;
        dst[offset..offset + label.len()].copy_from_slice(label.as_bytes());
        offset += label.len();
        let tail_len = self.recursive_a_tail.len() - if edns_enabled { 0 } else { 11 };
        dst[offset..offset + tail_len].copy_from_slice(&self.recursive_a_tail[..tail_len]);
        Ok(Some(DNS_HEADER_LEN + 1 + label.len() + tail_len))
    }

    /// Match the DNS question for the hot recursive A/IN shape.
    ///
    /// A reply matches only when it echoes exactly one question with the queried
    /// name, type A and class IN. Replies without a question section (RRL slips,
    /// FORMERR-style replies) or with several questions are mismatches: they
    /// cannot prove which query they answer, so a stale reply that reuses a live
    /// `(port, id)` key is never attributed to the wrong name.
    ///
    /// Returns `None` when `fqdn` is not a direct child of this suffix, or when
    /// the packet is too malformed for this specialized matcher to decide.
    pub fn recursive_a_question_matches(&self, payload: &[u8], fqdn: &str) -> Option<bool> {
        let label = self.direct_child_label(fqdn).ok().flatten()?;
        if payload.len() < DNS_HEADER_LEN {
            return None;
        }
        let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
        if qdcount != 1 {
            return Some(false);
        }
        let mut offset = DNS_HEADER_LEN;
        let label_len = *payload.get(offset)?;
        if label_len & 0xc0 != 0 {
            return None;
        }
        if usize::from(label_len) != label.len() {
            return Some(false);
        }
        offset += 1;
        let label_end = offset + label.len();
        let packet_label = payload.get(offset..label_end)?;
        if !packet_label.eq_ignore_ascii_case(label.as_bytes()) {
            return Some(false);
        }
        offset = label_end;
        let tail_len = self.suffix_wire.len() + 4;
        let packet_tail = payload.get(offset..offset + tail_len)?;
        Some(wire_eq_ignore_ascii_case(
            packet_tail,
            &self.recursive_a_tail[..tail_len],
        ))
    }

    /// Return the byte offset immediately after a matching recursive A/IN question.
    ///
    /// Callers use the returned offset to decode response records, so this
    /// applies the same exactly-one-question rule as
    /// [`Self::recursive_a_question_matches`].
    pub fn recursive_a_question_end(&self, payload: &[u8], fqdn: &str) -> Option<usize> {
        let label = self.direct_child_label(fqdn).ok().flatten()?;
        if payload.len() < DNS_HEADER_LEN || u16::from_be_bytes([payload[4], payload[5]]) != 1 {
            return None;
        }
        let mut offset = DNS_HEADER_LEN;
        let label_len = *payload.get(offset)?;
        if label_len & 0xc0 != 0 || usize::from(label_len) != label.len() {
            return None;
        }
        offset += 1;
        let label_end = offset + label.len();
        if !payload
            .get(offset..label_end)?
            .eq_ignore_ascii_case(label.as_bytes())
        {
            return None;
        }
        offset = label_end;
        let tail_len = self.suffix_wire.len() + 4;
        let packet_tail = payload.get(offset..offset + tail_len)?;
        if !wire_eq_ignore_ascii_case(packet_tail, &self.recursive_a_tail[..tail_len]) {
            return None;
        }
        Some(offset + tail_len)
    }

    /// Write a query using the cached suffix when `fqdn` is a direct child.
    ///
    /// Returns `Ok(None)` when `fqdn` does not match the cached shape so callers
    /// can fall back to the general encoder.
    pub fn try_write_query_payload(
        &self,
        dst: &mut [u8],
        fqdn: &str,
        options: QueryOptions,
    ) -> Result<Option<usize>, WireError> {
        let Some(label) = self.direct_child_label(fqdn)? else {
            return Ok(None);
        };
        let qname_len = 1 + label.len() + self.suffix_wire.len();
        let minimum = DNS_HEADER_LEN + qname_len + 4 + if options.edns_enabled { 11 } else { 0 };
        ensure_capacity(dst, minimum)?;
        write_query_header(dst, options);
        let mut offset = DNS_HEADER_LEN;
        dst[offset] = label.len() as u8;
        offset += 1;
        dst[offset..offset + label.len()].copy_from_slice(label.as_bytes());
        offset += label.len();
        dst[offset..offset + self.suffix_wire.len()].copy_from_slice(&self.suffix_wire);
        offset += self.suffix_wire.len();
        finish_query_payload(dst, offset, options).map(Some)
    }

    fn direct_child_label<'a>(&self, fqdn: &'a str) -> Result<Option<&'a str>, WireError> {
        let Some(prefix_with_dot) = fqdn.strip_suffix(&self.suffix) else {
            return Ok(None);
        };
        let Some(label) = prefix_with_dot.strip_suffix('.') else {
            return Ok(None);
        };
        if label.is_empty() || label.as_bytes().contains(&b'.') {
            return Ok(None);
        }
        if label.len() > 63 {
            return Err(WireError::LabelTooLong {
                name: fqdn.to_owned(),
            });
        }
        let qname_len = 1 + label.len() + self.suffix_wire.len();
        if qname_len > 255 {
            return Err(WireError::NameTooLong {
                name: fqdn.to_owned(),
            });
        }
        Ok(Some(label))
    }
}

fn wire_eq_ignore_ascii_case(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn write_query_header(dst: &mut [u8], options: QueryOptions) {
    dst[0..2].copy_from_slice(&options.dns_id.to_be_bytes());
    let flags = if options.recursion_desired {
        DNS_FLAG_RECURSION_DESIRED
    } else {
        DNS_FLAG_CHECKING_DISABLED
    };
    dst[2..4].copy_from_slice(&flags.to_be_bytes());
    dst[4..6].copy_from_slice(&1u16.to_be_bytes());
    dst[6..8].fill(0);
    dst[8..10].fill(0);
    let additional_count = if options.edns_enabled { 1u16 } else { 0u16 };
    dst[10..12].copy_from_slice(&additional_count.to_be_bytes());
}

fn finish_query_payload(
    dst: &mut [u8],
    qname_end: usize,
    options: QueryOptions,
) -> Result<usize, WireError> {
    ensure_capacity(&dst[qname_end..], 4)?;
    dst[qname_end..qname_end + 2].copy_from_slice(&options.qtype.to_be_bytes());
    dst[qname_end + 2..qname_end + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    if !options.edns_enabled {
        return Ok(qname_end + 4);
    }

    let opt_offset = qname_end + 4;
    ensure_capacity(&dst[opt_offset..], 11)?;
    dst[opt_offset] = 0;
    dst[opt_offset + 1..opt_offset + 3].copy_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    dst[opt_offset + 3..opt_offset + 5].copy_from_slice(&options.udp_payload_size.to_be_bytes());
    dst[opt_offset + 5..opt_offset + 9].fill(0);
    dst[opt_offset + 9..opt_offset + 11].fill(0);

    Ok(opt_offset + 11)
}

/// Write one DNS name in label-length wire format.
///
/// # Arguments
///
/// * `dst` - Destination buffer.
/// * `offset` - Offset at which the name should be written.
/// * `fqdn` - Domain name in presentation form.
///
/// # Returns
///
/// Offset immediately after the terminating root label.
///
/// # Errors
///
/// Returns `WireError` when `fqdn` is invalid or `dst` cannot hold the encoded
/// name.
pub fn write_dns_name(dst: &mut [u8], offset: usize, fqdn: &str) -> Result<usize, WireError> {
    if fqdn.is_empty() {
        return Err(WireError::EmptyName);
    }
    ensure_capacity(&dst[offset..], 1)?;
    if fqdn == "." {
        dst[offset] = 0;
        return Ok(offset + 1);
    }

    let start_offset = offset;
    let mut write_offset = offset;
    let mut label_start = 0usize;
    let mut wrote_label = false;

    for (i, byte) in fqdn.bytes().enumerate() {
        if byte != b'.' {
            continue;
        }
        let label_len = i - label_start;
        if label_len == 0 {
            if i == fqdn.len() - 1 && wrote_label {
                label_start = i + 1;
                break;
            }
            return Err(WireError::EmptyLabel {
                name: fqdn.to_owned(),
            });
        }
        if label_len > 63 {
            return Err(WireError::LabelTooLong {
                name: fqdn.to_owned(),
            });
        }
        ensure_capacity(&dst[write_offset..], label_len + 1)?;
        dst[write_offset] = label_len as u8;
        write_offset += 1;
        dst[write_offset..write_offset + label_len]
            .copy_from_slice(&fqdn.as_bytes()[label_start..i]);
        write_offset += label_len;
        label_start = i + 1;
        wrote_label = true;
    }

    if label_start < fqdn.len() {
        let label_len = fqdn.len() - label_start;
        if label_len > 63 {
            return Err(WireError::LabelTooLong {
                name: fqdn.to_owned(),
            });
        }
        ensure_capacity(&dst[write_offset..], label_len + 1)?;
        dst[write_offset] = label_len as u8;
        write_offset += 1;
        dst[write_offset..write_offset + label_len]
            .copy_from_slice(&fqdn.as_bytes()[label_start..]);
        write_offset += label_len;
        wrote_label = true;
    }

    if !wrote_label {
        return Err(WireError::InvalidName {
            name: fqdn.to_owned(),
        });
    }
    if write_offset - start_offset + 1 > 255 {
        return Err(WireError::NameTooLong {
            name: fqdn.to_owned(),
        });
    }

    ensure_capacity(&dst[write_offset..], 1)?;
    dst[write_offset] = 0;
    Ok(write_offset + 1)
}

fn ensure_capacity(dst: &[u8], needed: usize) -> Result<(), WireError> {
    if dst.len() < needed {
        return Err(WireError::BufferTooSmall {
            needed,
            available: dst.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_iterative_ns_query_with_edns0() {
        let mut buf = [0u8; 128];
        let len = write_query_payload(&mut buf, "com.", QueryOptions::new(0x1234, 2, false, 1232))
            .expect("query payload should encode");

        let expected = [
            0x12, 0x34, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, b'c',
            b'o', b'm', 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(&buf[..len], expected);
    }

    #[test]
    fn same_apex_encoder_matches_general_payload() {
        let encoder = SameApexQueryEncoder::new("celes.in.").expect("suffix should encode");
        let options = QueryOptions::new(0x4321, 1, true, 1232);
        let mut fast = [0u8; 128];
        let mut general = [0u8; 128];

        let fast_len = encoder
            .try_write_query_payload(&mut fast, "www.celes.in.", options)
            .expect("fast encode should succeed")
            .expect("direct child should match cached suffix");
        let general_len = write_query_payload(&mut general, "www.celes.in.", options)
            .expect("general encode should succeed");

        assert_eq!(fast_len, general_len);
        assert_eq!(&fast[..fast_len], &general[..general_len]);

        let recursive_fast_len = encoder
            .try_write_recursive_a_payload(&mut fast, "www.celes.in.", 0x4321, true, true)
            .expect("recursive fast encode should succeed")
            .expect("direct child should match cached suffix");
        assert_eq!(recursive_fast_len, general_len);
        assert_eq!(&fast[..recursive_fast_len], &general[..general_len]);

        let no_edns_options = QueryOptions::without_edns(0x4321, 1, true);
        let recursive_no_edns_fast_len = encoder
            .try_write_recursive_a_payload(&mut fast, "www.celes.in.", 0x4321, true, false)
            .expect("recursive no-edns fast encode should succeed")
            .expect("direct child should match cached suffix");
        let general_no_edns_len =
            write_query_payload(&mut general, "www.celes.in.", no_edns_options)
                .expect("general no-edns encode should succeed");
        assert_eq!(recursive_no_edns_fast_len, general_no_edns_len);
        assert_eq!(
            &fast[..recursive_no_edns_fast_len],
            &general[..general_no_edns_len]
        );
        assert_eq!(encoder.suffix(), "celes.in.");
    }

    #[test]
    fn same_apex_encoder_falls_back_for_other_shapes() {
        let encoder = SameApexQueryEncoder::new("celes.in.").expect("suffix should encode");
        let mut buf = [0u8; 128];
        let options = QueryOptions::new(1, 1, true, 1232);

        assert_eq!(
            encoder
                .try_write_query_payload(&mut buf, "deep.www.celes.in.", options)
                .expect("fallback should not be an error"),
            None
        );
        assert_eq!(
            encoder
                .try_write_query_payload(&mut buf, "www.example.", options)
                .expect("fallback should not be an error"),
            None
        );
    }

    #[test]
    fn same_apex_question_matcher_detects_stale_questions() {
        let encoder = SameApexQueryEncoder::new("celes.in.").expect("suffix should encode");
        let mut payload = [0u8; 128];
        let len = write_query_payload(
            &mut payload,
            "www.celes.in.",
            QueryOptions::new(0x4321, 1, true, 1232),
        )
        .expect("query should encode");

        assert_eq!(
            encoder.recursive_a_question_matches(&payload[..len], "www.celes.in."),
            Some(true)
        );
        assert_eq!(
            encoder.recursive_a_question_matches(&payload[..len], "old.celes.in."),
            Some(false)
        );
        assert_eq!(
            encoder.recursive_a_question_matches(&payload[..len], "deep.www.celes.in."),
            None
        );
        assert_eq!(
            encoder.recursive_a_question_matches(&payload[..len], "www.example."),
            None
        );

        let qtype_offset = DNS_HEADER_LEN + 1 + "www".len() + encoder.suffix_wire.len();
        assert_eq!(
            encoder.recursive_a_question_end(&payload[..len], "www.celes.in."),
            Some(qtype_offset + 4)
        );
        assert_eq!(
            encoder.recursive_a_question_end(&payload[..len], "old.celes.in."),
            None
        );
        let mut wrong_qtype = payload;
        wrong_qtype[qtype_offset..qtype_offset + 2].copy_from_slice(&28u16.to_be_bytes());
        assert_eq!(
            encoder.recursive_a_question_matches(&wrong_qtype[..len], "www.celes.in."),
            Some(false)
        );
        assert_eq!(
            encoder.recursive_a_question_end(&wrong_qtype[..len], "www.celes.in."),
            None
        );

        let mut wrong_qclass = payload;
        wrong_qclass[qtype_offset + 2..qtype_offset + 4].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(
            encoder.recursive_a_question_matches(&wrong_qclass[..len], "www.celes.in."),
            Some(false)
        );
        assert_eq!(
            encoder.recursive_a_question_matches(&payload[..qtype_offset + 3], "www.celes.in."),
            None
        );

        // RRL slips and other question-less replies cannot prove which query
        // they answer; neither can a reply carrying extra questions.
        for qdcount in [0u16, 2] {
            let mut questionless = payload;
            questionless[4..6].copy_from_slice(&qdcount.to_be_bytes());
            assert_eq!(
                encoder.recursive_a_question_matches(&questionless[..len], "www.celes.in."),
                Some(false),
                "qdcount {qdcount} must not match"
            );
            assert_eq!(
                encoder.recursive_a_question_matches(&questionless[..DNS_HEADER_LEN], "www.celes.in."),
                Some(false),
                "header-only reply with qdcount {qdcount} must not match"
            );
        }

        let mut compressed = payload;
        compressed[DNS_HEADER_LEN] = 0xc0;
        compressed[DNS_HEADER_LEN + 1] = DNS_HEADER_LEN as u8;
        assert_eq!(
            encoder.recursive_a_question_matches(&compressed[..len], "www.celes.in."),
            None
        );
        assert_eq!(
            encoder.recursive_a_question_end(&compressed[..len], "www.celes.in."),
            None
        );
    }

    #[test]
    fn validates_dns_names() {
        let mut buf = [0u8; 300];
        assert_eq!(
            write_dns_name(&mut buf, 0, ".").expect("root should encode"),
            1
        );
        assert_eq!(buf[0], 0);
        assert!(matches!(
            write_dns_name(&mut buf, 0, "bad..example."),
            Err(WireError::EmptyLabel { .. })
        ));
        assert!(matches!(
            write_dns_name(
                &mut buf,
                0,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example."
            ),
            Err(WireError::LabelTooLong { .. })
        ));
    }
}
