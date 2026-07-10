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
