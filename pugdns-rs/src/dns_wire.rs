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
/// use pugdns_rs::dns_wire::{write_query_payload, QueryOptions};
///
/// let mut buf = [0u8; 128];
/// let len = write_query_payload(&mut buf, "example.com.", QueryOptions::iterative_a(7))?;
/// assert_eq!(&buf[0..2], &[0, 7]);
/// assert!(len > 0);
/// # Ok::<(), pugdns_rs::dns_wire::WireError>(())
/// ```
pub fn write_query_payload(
    dst: &mut [u8],
    fqdn: &str,
    options: QueryOptions,
) -> Result<usize, WireError> {
    let minimum = query_payload_capacity(fqdn);
    ensure_capacity(dst, minimum)?;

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

    let qname_end = write_dns_name(dst, DNS_HEADER_LEN, fqdn)?;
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
