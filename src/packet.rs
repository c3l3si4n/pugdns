use thiserror::Error;

const ETHERNET_HEADER_LEN: usize = 14;
const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const PACKET_TEMPLATE_LEN: usize = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPV4_VERSION_IHL: u8 = 0x45;
const IPV4_TTL: u8 = 64;
const IPPROTO_UDP: u8 = 17;
const IPV4_DONT_FRAGMENT: u16 = 0x4000;
const DNS_PORT: u16 = 53;

/// Errors returned while creating or writing packet frames.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    /// A caller-provided buffer was too small.
    #[error("buffer too small: need {needed} bytes, have {available}")]
    BufferTooSmall {
        /// Minimum bytes needed for the operation.
        needed: usize,
        /// Available bytes in the destination buffer.
        available: usize,
    },
    /// A layer length exceeded the IPv4 or UDP 16-bit length field.
    #[error("packet too large: {length} bytes exceeds IPv4/UDP limits")]
    PacketTooLarge {
        /// Computed packet length.
        length: usize,
    },
}

/// Ethernet + IPv4 + UDP packet template for DNS queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketTemplate {
    bytes: [u8; PACKET_TEMPLATE_LEN],
}

impl PacketTemplate {
    /// Build a reusable packet template.
    ///
    /// # Arguments
    ///
    /// * `src_ip` - Source IPv4 address.
    /// * `src_mac` - Source Ethernet MAC address.
    /// * `dst_mac` - Destination Ethernet MAC address.
    ///
    /// # Returns
    ///
    /// A packet template with immutable Ethernet/IP/UDP fields prefilled.
    pub fn new(src_ip: [u8; 4], src_mac: [u8; 6], dst_mac: [u8; 6]) -> Self {
        let mut bytes = [0u8; PACKET_TEMPLATE_LEN];
        bytes[0..6].copy_from_slice(&dst_mac);
        bytes[6..12].copy_from_slice(&src_mac);
        bytes[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

        let ip = &mut bytes[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + IPV4_HEADER_LEN];
        ip[0] = IPV4_VERSION_IHL;
        ip[8] = IPV4_TTL;
        ip[9] = IPPROTO_UDP;
        ip[6..8].copy_from_slice(&IPV4_DONT_FRAGMENT.to_be_bytes());
        ip[12..16].copy_from_slice(&src_ip);

        let udp_start = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
        bytes[udp_start + 2..udp_start + 4].copy_from_slice(&DNS_PORT.to_be_bytes());

        Self { bytes }
    }

    /// Return the immutable template bytes.
    ///
    /// # Returns
    ///
    /// The Ethernet + IPv4 + UDP template.
    pub const fn bytes(&self) -> &[u8; PACKET_TEMPLATE_LEN] {
        &self.bytes
    }

    /// Return the full packet length for a DNS payload.
    ///
    /// # Arguments
    ///
    /// * `dns_payload_len` - DNS payload length in bytes.
    ///
    /// # Returns
    ///
    /// Full Ethernet frame length excluding FCS.
    pub const fn packet_len(dns_payload_len: usize) -> usize {
        PACKET_TEMPLATE_LEN + dns_payload_len
    }

    /// Write a DNS UDP/IPv4 packet into a caller-owned frame buffer.
    ///
    /// # Arguments
    ///
    /// * `dst` - Destination frame buffer.
    /// * `dns_payload` - DNS payload bytes.
    /// * `fields` - Per-packet IP/UDP/DNS fields.
    ///
    /// # Returns
    ///
    /// Number of frame bytes written.
    ///
    /// # Errors
    ///
    /// Returns `PacketError` if the frame would exceed IPv4/UDP limits or `dst`
    /// is too small.
    pub fn write_dns_packet(
        &self,
        dst: &mut [u8],
        dns_payload: &[u8],
        fields: PacketFields,
    ) -> Result<usize, PacketError> {
        let packet_len = Self::packet_len(dns_payload.len());
        if packet_len > dst.len() {
            return Err(PacketError::BufferTooSmall {
                needed: packet_len,
                available: dst.len(),
            });
        }
        let ip_total_len = IPV4_HEADER_LEN + UDP_HEADER_LEN + dns_payload.len();
        let udp_total_len = UDP_HEADER_LEN + dns_payload.len();
        if ip_total_len > u16::MAX as usize || udp_total_len > u16::MAX as usize {
            return Err(PacketError::PacketTooLarge { length: packet_len });
        }

        dst[..PACKET_TEMPLATE_LEN].copy_from_slice(&self.bytes);
        dst[PACKET_TEMPLATE_LEN..packet_len].copy_from_slice(dns_payload);
        if fields.rewrite_dns_id {
            dst[PACKET_TEMPLATE_LEN..PACKET_TEMPLATE_LEN + 2]
                .copy_from_slice(&fields.dns_id.to_be_bytes());
        }

        let ip_range = ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
        let udp_start = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
        let udp_range = udp_start..packet_len;

        dst[ip_range.start + 2..ip_range.start + 4]
            .copy_from_slice(&(ip_total_len as u16).to_be_bytes());
        dst[ip_range.start + 4..ip_range.start + 6].copy_from_slice(&fields.ip_id.to_be_bytes());
        dst[ip_range.start + 10..ip_range.start + 12].fill(0);
        dst[ip_range.start + 16..ip_range.start + 20].copy_from_slice(&fields.dst_ip);

        dst[udp_start..udp_start + 2].copy_from_slice(&fields.src_port.to_be_bytes());
        dst[udp_start + 4..udp_start + 6].copy_from_slice(&(udp_total_len as u16).to_be_bytes());
        dst[udp_start + 6..udp_start + 8].fill(0);

        let ip_checksum = checksum(&dst[ip_range.clone()]);
        dst[ip_range.start + 10..ip_range.start + 12].copy_from_slice(&ip_checksum.to_be_bytes());
        let udp_checksum = udp_ipv4_checksum(&dst[ip_range], &dst[udp_range], udp_total_len as u16);
        dst[udp_start + 6..udp_start + 8].copy_from_slice(&udp_checksum.to_be_bytes());

        Ok(packet_len)
    }
}

/// Per-packet values patched into a DNS UDP/IPv4 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketFields {
    /// Destination authoritative server IPv4 address.
    pub dst_ip: [u8; 4],
    /// UDP source port.
    pub src_port: u16,
    /// IPv4 ID.
    pub ip_id: u16,
    /// DNS transaction ID.
    pub dns_id: u16,
    /// Whether to rewrite the first two DNS payload bytes with `dns_id`.
    pub rewrite_dns_id: bool,
}

/// Compute the IPv4 one's-complement checksum for a byte slice.
///
/// # Arguments
///
/// * `buf` - Header or checksum-covered bytes.
///
/// # Returns
///
/// One's-complement checksum.
pub fn checksum(buf: &[u8]) -> u16 {
    checksum_from_sum(add_checksum_bytes(0, buf))
}

/// Add big-endian 16-bit words to an existing checksum accumulator.
///
/// # Arguments
///
/// * `sum` - Existing 32-bit accumulator.
/// * `buf` - Bytes to add.
///
/// # Returns
///
/// Updated accumulator before folding.
pub fn add_checksum_bytes(mut sum: u32, mut buf: &[u8]) -> u32 {
    while buf.len() >= 8 {
        let chunk = u64::from_be_bytes(buf[..8].try_into().expect("length checked above"));
        sum += ((chunk >> 48) & 0xffff) as u32;
        sum += ((chunk >> 32) & 0xffff) as u32;
        sum += ((chunk >> 16) & 0xffff) as u32;
        sum += (chunk & 0xffff) as u32;
        buf = &buf[8..];
    }
    while buf.len() >= 2 {
        sum += ((buf[0] as u32) << 8) | buf[1] as u32;
        buf = &buf[2..];
    }
    if let Some(byte) = buf.first() {
        sum += (*byte as u32) << 8;
    }
    sum
}

/// Fold a checksum accumulator into a one's-complement checksum.
///
/// # Arguments
///
/// * `sum` - Unfolded checksum accumulator.
///
/// # Returns
///
/// Folded one's-complement checksum.
pub fn checksum_from_sum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    !(sum as u16)
}

/// Compute the UDP checksum for an IPv4 UDP packet.
///
/// # Arguments
///
/// * `ip_header` - IPv4 header bytes.
/// * `udp_packet` - UDP header and payload bytes.
/// * `udp_len` - UDP length field value.
///
/// # Returns
///
/// UDP checksum, with zero represented as `0xffff` for IPv4 UDP.
pub fn udp_ipv4_checksum(ip_header: &[u8], udp_packet: &[u8], udp_len: u16) -> u16 {
    let mut sum = 0u32;
    sum = add_checksum_bytes(sum, &ip_header[12..20]);
    sum += IPPROTO_UDP as u32;
    sum += udp_len as u32;
    sum = add_checksum_bytes(sum, udp_packet);

    let checksum = checksum_from_sum(sum);
    if checksum == 0 { 0xffff } else { checksum }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_wire::{QueryOptions, write_query_payload};

    #[test]
    fn writes_valid_iterative_dns_packet() {
        let template = PacketTemplate::new(
            [192, 0, 2, 10],
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
        );
        let mut payload = [0u8; 128];
        let payload_len = write_query_payload(
            &mut payload,
            "com.",
            QueryOptions::new(0x1234, 2, false, 1232),
        )
        .expect("payload should encode");
        let mut frame = [0u8; 256];
        let frame_len = template
            .write_dns_packet(
                &mut frame,
                &payload[..payload_len],
                PacketFields {
                    dst_ip: [198, 41, 0, 4],
                    src_port: 53000,
                    ip_id: 0x4567,
                    dns_id: 0x1234,
                    rewrite_dns_id: false,
                },
            )
            .expect("packet should encode");

        assert_eq!(
            u16::from_be_bytes([frame[16], frame[17]]),
            (frame_len - 14) as u16
        );
        assert_eq!(
            u16::from_be_bytes([frame[38], frame[39]]),
            (frame_len - 34) as u16
        );
        assert_eq!(u16::from_be_bytes([frame[34], frame[35]]), 53000);
        assert_eq!(u16::from_be_bytes([frame[18], frame[19]]), 0x4567);
        assert_eq!(u16::from_be_bytes([frame[42], frame[43]]), 0x1234);
        assert_eq!(checksum(&frame[14..34]), 0);
        assert_eq!(
            udp_checksum_residue(&frame[14..34], &frame[34..frame_len]),
            0
        );
    }

    fn reference_add_checksum_bytes(mut sum: u32, bytes: &[u8]) -> u32 {
        let mut pairs = bytes.chunks_exact(2);
        for pair in &mut pairs {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let Some(byte) = pairs.remainder().first() {
            sum += u32::from(*byte) << 8;
        }
        sum
    }

    fn reference_checksum_from_sum(mut sum: u32) -> u16 {
        while sum > 0xffff {
            sum = (sum >> 16) + (sum & 0xffff);
        }
        !(sum as u16)
    }

    fn reference_checksum(bytes: &[u8]) -> u16 {
        reference_checksum_from_sum(reference_add_checksum_bytes(0, bytes))
    }

    fn reference_udp_checksum_residue(ip_header: &[u8], udp_packet: &[u8]) -> u16 {
        let udp_len = u16::from_be_bytes([udp_packet[4], udp_packet[5]]);
        let mut sum = reference_add_checksum_bytes(0, &ip_header[12..20]);
        sum += u32::from(IPPROTO_UDP);
        sum += u32::from(udp_len);
        sum = reference_add_checksum_bytes(sum, udp_packet);
        reference_checksum_from_sum(sum)
    }

    #[test]
    fn checksum_wide_loop_matches_independent_reference_at_boundaries() {
        let lengths = [0, 1, 2, 3, 7, 8, 9, 10, 15, 16, 17, 40, 41, 59, 60];
        let initial_sums = [0, 0x1234, 0xffff];
        for length in lengths {
            let patterns = [
                (0..length).map(|value| value as u8).collect::<Vec<_>>(),
                (0..length)
                    .map(|value| if value % 2 == 0 { 0xff } else { 0x00 })
                    .collect::<Vec<_>>(),
                vec![0xff; length],
            ];
            for bytes in patterns {
                for initial_sum in initial_sums {
                    let expected = reference_add_checksum_bytes(initial_sum, &bytes);
                    let actual = add_checksum_bytes(initial_sum, &bytes);
                    assert_eq!(
                        actual, expected,
                        "unfolded checksum differs for length {length}, initial {initial_sum:#x}"
                    );
                    assert_eq!(
                        checksum_from_sum(actual),
                        reference_checksum_from_sum(expected),
                        "folded checksum differs for length {length}, initial {initial_sum:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn checksum_wide_loop_matches_fixed_vectors_and_udp_zero_encoding() {
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        assert_eq!(
            checksum(&[
                0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x42,
            ]),
            0xe00c
        );
        assert_eq!(
            add_checksum_bytes(0, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            0x0003_fffc
        );
        assert_eq!(
            checksum(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            0
        );
        assert_eq!(add_checksum_bytes(0xffff, &[0x00, 0x01]), 0x0001_0000);
        assert_eq!(checksum_from_sum(0x0001_0000), 0xfffe);

        let ip_header = [0u8; IPV4_HEADER_LEN];
        let udp_packet = [0xff, 0xde, 0, 0, 0, 8, 0, 0];
        assert_eq!(
            reference_checksum_from_sum(
                reference_add_checksum_bytes(
                    u32::from(IPPROTO_UDP) + 8,
                    &udp_packet
                )
            ),
            0
        );
        assert_eq!(udp_ipv4_checksum(&ip_header, &udp_packet, 8), 0xffff);
    }

    #[test]
    fn emitted_even_and_odd_payload_packets_pass_independent_checksums() {
        let template = PacketTemplate::new(
            [192, 0, 2, 10],
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
        );
        for payload in [&[0x11; 8][..], &[0x22; 9][..]] {
            let mut frame = [0u8; 128];
            let frame_len = template
                .write_dns_packet(
                    &mut frame,
                    payload,
                    PacketFields {
                        dst_ip: [198, 51, 100, 53],
                        src_port: 61_234,
                        ip_id: 0xabcd,
                        dns_id: 0x1234,
                        rewrite_dns_id: false,
                    },
                )
                .expect("packet should encode");
            assert_eq!(reference_checksum(&frame[14..34]), 0);
            assert_eq!(
                reference_udp_checksum_residue(&frame[14..34], &frame[34..frame_len]),
                0
            );
        }
    }

    fn udp_checksum_residue(ip_header: &[u8], udp_packet: &[u8]) -> u16 {
        let udp_len = u16::from_be_bytes([udp_packet[4], udp_packet[5]]);
        let mut sum = 0u32;
        sum = add_checksum_bytes(sum, &ip_header[12..20]);
        sum += IPPROTO_UDP as u32;
        sum += udp_len as u32;
        sum = add_checksum_bytes(sum, udp_packet);
        checksum_from_sum(sum)
    }
}
