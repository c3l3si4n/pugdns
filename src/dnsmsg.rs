use std::net::Ipv4Addr;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde::Serialize;
use thiserror::Error;

/// DNS message helper errors.
#[derive(Debug, Error)]
pub enum DnsMessageError {
    /// Domain name could not be parsed.
    #[error("invalid DNS name {name}: {message}")]
    InvalidName {
        /// Name that failed parsing.
        name: String,
        /// Parser message.
        message: String,
    },
    /// DNS message could not be encoded.
    #[error("encoding DNS message: {0}")]
    Encode(String),
    /// DNS message could not be decoded.
    #[error("decoding DNS message: {0}")]
    Decode(String),
    /// Packet was not an IPv4 UDP DNS frame.
    #[error("packet is not an IPv4 UDP DNS response")]
    NotDnsUdp,
}

/// JSONL output for one DNS response.
#[derive(Debug, Clone, Serialize)]
pub struct JsonDnsResult {
    /// Requested input name.
    pub name: String,
    /// Numeric response code.
    pub rcode: u16,
    /// Response code text.
    pub rcode_text: String,
    /// Whether the response was truncated.
    pub truncated: bool,
    /// Answer-section records rendered in presentation format.
    pub answers: Vec<String>,
    /// Authority-section records rendered in presentation format.
    pub authorities: Vec<String>,
    /// Additional-section records rendered in presentation format.
    pub additionals: Vec<String>,
    /// Structured answer records for downstream ingestion.
    pub records: Vec<JsonDnsRecord>,
    /// Structured NS records discovered in answer or authority sections.
    pub ns_records: Vec<JsonDnsRecord>,
}

/// Structured DNS record emitted in JSONL output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonDnsRecord {
    /// Owner name.
    pub name: String,
    /// DNS record type.
    pub rtype: String,
    /// Record TTL when the response carried one.
    pub ttl: Option<u32>,
    /// Record data in presentation format.
    pub data: String,
}

impl JsonDnsResult {
    /// Build a JSON-friendly result for a discovered NS record.
    pub fn from_discovered_ns(record: JsonDnsRecord) -> Self {
        Self {
            name: record.name.clone(),
            rcode: 0,
            rcode_text: "NOERROR".to_owned(),
            truncated: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            records: Vec::new(),
            ns_records: vec![record],
        }
    }

    /// Build a JSON-friendly result from a DNS response.
    ///
    /// # Arguments
    ///
    /// * `fallback_name` - Original requested input name.
    /// * `message` - Parsed DNS message.
    ///
    /// # Returns
    ///
    /// JSON-serializable response summary.
    pub fn from_message(fallback_name: &str, message: &Message) -> Self {
        let name = normalize_dns_name(fallback_name);
        let rcode = response_code_u16(message.metadata.response_code);
        Self {
            name,
            rcode,
            rcode_text: message.metadata.response_code.to_string(),
            truncated: message.metadata.truncation,
            answers: message.answers.iter().map(record_to_string).collect(),
            authorities: message.authorities.iter().map(record_to_string).collect(),
            additionals: message.additionals.iter().map(record_to_string).collect(),
            records: message.answers.iter().map(json_record).collect(),
            ns_records: json_ns_records(message),
        }
    }
}

impl JsonDnsRecord {
    /// Create an NS record.
    ///
    /// # Arguments
    ///
    /// * `zone` - Owner zone name.
    /// * `ns_name` - Nameserver target.
    ///
    /// # Returns
    ///
    /// Structured NS record with normalized names.
    pub fn ns(zone: impl AsRef<str>, ns_name: impl AsRef<str>) -> Self {
        Self {
            name: normalize_dns_name(zone.as_ref()),
            rtype: "NS".to_owned(),
            ttl: None,
            data: normalize_dns_name(ns_name.as_ref()),
        }
    }
}

/// Normalize a presentation-format DNS name.
///
/// # Arguments
///
/// * `name` - Input name.
///
/// # Returns
///
/// Lower-cased FQDN with trailing dot, or `.` for an empty/root input.
pub fn normalize_dns_name(name: &str) -> String {
    normalize_dns_name_owned(name.to_owned())
}

/// Normalize a possibly-owned DNS name, reusing the allocation when it is
/// already a lower-case FQDN with no surrounding whitespace.
pub fn normalize_dns_name_owned(name: String) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "." {
        return ".".to_owned();
    }
    let already_trimmed = trimmed.len() == name.len();
    let has_trailing_dot = trimmed.ends_with('.');
    let has_uppercase = trimmed.bytes().any(|byte| byte.is_ascii_uppercase());
    if already_trimmed && has_trailing_dot && !has_uppercase {
        return name;
    }
    let mut normalized = if has_uppercase {
        trimmed.to_ascii_lowercase()
    } else if already_trimmed {
        name
    } else {
        trimmed.to_owned()
    };
    if !has_trailing_dot {
        normalized.push('.');
    }
    normalized
}

/// Return the first question name in a DNS message.
///
/// # Arguments
///
/// * `message` - Parsed DNS message.
///
/// # Returns
///
/// Normalized question name when present.
pub fn question_name(message: &Message) -> Option<String> {
    message
        .queries
        .first()
        .map(|query| normalize_hickory_name(query.name()))
}

/// Return whether a parsed DNS name matches a normalized request name.
///
/// # Arguments
///
/// * `name` - Parsed DNS name from a response.
/// * `normalized_qname` - Request name after `normalize_dns_name`.
///
/// # Returns
///
/// True when both names have the same DNS wire identity. The fast path compares
/// raw DNS label bytes, while fallbacks preserve Hickory presentation forms
/// such as escaped semicolons.
pub fn hickory_name_matches(name: &Name, normalized_qname: &str) -> bool {
    if name_labels_match_normalized(name, normalized_qname.as_bytes()) {
        return true;
    }
    if normalize_hickory_name(name) == normalized_qname {
        return true;
    }
    Name::from_ascii(normalized_qname).is_ok_and(|expected| name == &expected)
}

/// Convert a Hickory response code to its numeric value.
///
/// # Arguments
///
/// * `code` - DNS response code.
///
/// # Returns
///
/// Numeric response code.
pub fn response_code_u16(code: ResponseCode) -> u16 {
    code.into()
}

/// Build a DNS query message.
///
/// # Arguments
///
/// * `dns_id` - DNS transaction ID.
/// * `qname` - Query name.
/// * `qtype` - DNS record type.
/// * `recursion_desired` - Whether the RD bit should be set.
///
/// # Returns
///
/// Encoded DNS query bytes.
///
/// # Errors
///
/// Returns `DnsMessageError` if the name is invalid or encoding fails.
pub fn build_query_message(
    dns_id: u16,
    qname: &str,
    qtype: RecordType,
    recursion_desired: bool,
) -> Result<Vec<u8>, DnsMessageError> {
    let normalized = normalize_dns_name(qname);
    let name = Name::from_ascii(&normalized).map_err(|source| DnsMessageError::InvalidName {
        name: normalized.clone(),
        message: source.to_string(),
    })?;
    let mut message = Message::new(dns_id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = recursion_desired;
    message.metadata.checking_disabled = true;
    message.add_query(Query::query(name, qtype));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    message.set_edns(edns);
    message
        .to_vec()
        .map_err(|source| DnsMessageError::Encode(source.to_string()))
}

/// Decode a DNS payload into a message.
///
/// # Arguments
///
/// * `payload` - DNS payload bytes.
///
/// # Returns
///
/// Parsed DNS message.
///
/// # Errors
///
/// Returns `DnsMessageError` if decoding fails.
pub fn parse_message(payload: &[u8]) -> Result<Message, DnsMessageError> {
    Message::from_vec(payload).map_err(|source| DnsMessageError::Decode(source.to_string()))
}

/// Extract a DNS UDP payload from an Ethernet/IPv4 frame.
///
/// # Arguments
///
/// * `frame` - Ethernet frame bytes.
///
/// # Returns
///
/// DNS payload slice when the frame is IPv4 UDP with source port 53.
///
/// # Errors
///
/// Returns `DnsMessageError::NotDnsUdp` for non-DNS frames.
pub fn extract_dns_udp_payload(frame: &[u8]) -> Result<&[u8], DnsMessageError> {
    const ETHERNET_LEN: usize = 14;
    const IPV4_MIN_LEN: usize = 20;
    const UDP_LEN: usize = 8;
    if frame.len() < ETHERNET_LEN + IPV4_MIN_LEN + UDP_LEN {
        return Err(DnsMessageError::NotDnsUdp);
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return Err(DnsMessageError::NotDnsUdp);
    }
    let ip = &frame[ETHERNET_LEN..];
    if ip[0] >> 4 != 4 || ip[9] != 17 {
        return Err(DnsMessageError::NotDnsUdp);
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_LEN || frame.len() < ETHERNET_LEN + ihl + UDP_LEN {
        return Err(DnsMessageError::NotDnsUdp);
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl + UDP_LEN || frame.len() < ETHERNET_LEN + total_len {
        return Err(DnsMessageError::NotDnsUdp);
    }
    let udp_start = ETHERNET_LEN + ihl;
    let udp = &frame[udp_start..ETHERNET_LEN + total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    if src_port != 53 {
        return Err(DnsMessageError::NotDnsUdp);
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < UDP_LEN || udp_len > udp.len() {
        return Err(DnsMessageError::NotDnsUdp);
    }
    Ok(&udp[UDP_LEN..udp_len])
}

/// Return IPv4 glue records from a message's additional section.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Pairs of normalized owner name and IPv4 address.
pub fn additional_a_records(message: &Message) -> Vec<(String, Ipv4Addr)> {
    message
        .additionals
        .iter()
        .filter_map(record_a)
        .map(|(name, ip)| (normalize_dns_name(&name), ip))
        .collect()
}

/// Return authority NS records from a response.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Pairs of normalized zone and NS target names.
pub fn authority_ns_records(message: &Message) -> Vec<(String, String)> {
    message
        .authorities
        .iter()
        .filter_map(record_ns)
        .map(|(zone, ns)| (normalize_dns_name(&zone), normalize_dns_name(&ns)))
        .collect()
}

/// Return answer NS records from a response.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Pairs of normalized zone and NS target names from the answer section.
pub fn answer_ns_records(message: &Message) -> Vec<(String, String)> {
    message
        .answers
        .iter()
        .filter_map(record_ns)
        .map(|(zone, ns)| (normalize_dns_name(&zone), normalize_dns_name(&ns)))
        .collect()
}

/// Return structured NS records from answer and authority sections.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Deduplicated structured NS records.
pub fn json_ns_records(message: &Message) -> Vec<JsonDnsRecord> {
    let mut seen = std::collections::HashSet::new();
    message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .map(json_record)
        .filter(|record| record.rtype == "NS")
        .filter(|record| seen.insert((record.name.clone(), record.data.clone())))
        .collect()
}

/// Return answer CNAME targets.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Pairs of normalized owner and CNAME target.
pub fn answer_cname_records(message: &Message) -> Vec<(String, String)> {
    message
        .answers
        .iter()
        .filter_map(record_cname)
        .map(|(owner, target)| (normalize_dns_name(&owner), normalize_dns_name(&target)))
        .collect()
}

/// Return the first answer-section CNAME target.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Normalized CNAME target from the first answer CNAME record.
pub(crate) fn first_answer_cname_target(message: &Message) -> Option<String> {
    message
        .answers
        .iter()
        .find_map(|record| match &record.data {
            RData::CNAME(cname) => Some(normalize_dns_name(&cname.to_ascii())),
            _ => None,
        })
}

/// Return IPv4 A records from the answer section.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// Pairs of normalized owner name and IPv4 address.
pub fn answer_a_records(message: &Message) -> Vec<(String, Ipv4Addr)> {
    message
        .answers
        .iter()
        .filter_map(record_a)
        .map(|(name, ip)| (normalize_dns_name(&name), ip))
        .collect()
}

/// Return answer-section IPv4 addresses for one normalized owner name.
///
/// # Arguments
///
/// * `message` - DNS response.
/// * `normalized_qname` - Owner name after `normalize_dns_name`.
///
/// # Returns
///
/// Iterator of IPv4 answers whose owner matches `normalized_qname`.
pub(crate) fn answer_a_ips_for_name<'a>(
    message: &'a Message,
    normalized_qname: &'a str,
) -> impl Iterator<Item = Ipv4Addr> + 'a {
    message
        .answers
        .iter()
        .filter_map(move |record| match &record.data {
            RData::A(ip) if hickory_name_matches(&record.name, normalized_qname) => Some(ip.0),
            _ => None,
        })
}

/// Return whether the answer section contains the requested record type.
///
/// # Arguments
///
/// * `message` - DNS response.
/// * `qname` - Queried name.
/// * `qtype` - Requested record type.
///
/// # Returns
///
/// True when a matching answer exists.
pub fn has_answer(message: &Message, qname: &str, qtype: RecordType) -> bool {
    let qname = normalize_dns_name(qname);
    has_answer_normalized(message, &qname, qtype)
}

/// Return whether the answer section contains the requested record type.
///
/// # Arguments
///
/// * `message` - DNS response.
/// * `normalized_qname` - Queried name after `normalize_dns_name`.
/// * `qtype` - Requested record type.
///
/// # Returns
///
/// True when a matching answer exists.
pub(crate) fn has_answer_normalized(
    message: &Message,
    normalized_qname: &str,
    qtype: RecordType,
) -> bool {
    message.answers.iter().any(|record| {
        hickory_name_matches(&record.name, normalized_qname) && record.record_type() == qtype
    })
}

/// Return whether the answer section contains a CNAME record.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// True when at least one answer CNAME exists.
pub fn has_answer_cname(message: &Message) -> bool {
    message
        .answers
        .iter()
        .any(|record| matches!(&record.data, RData::CNAME(_)))
}

/// Return whether the authority section contains an NS record.
///
/// # Arguments
///
/// * `message` - DNS response.
///
/// # Returns
///
/// True when at least one authority NS exists.
pub fn has_authority_ns(message: &Message) -> bool {
    message
        .authorities
        .iter()
        .any(|record| matches!(&record.data, RData::NS(_)))
}

fn record_a(record: &Record) -> Option<(String, Ipv4Addr)> {
    match &record.data {
        RData::A(ip) => Some((record.name.to_ascii(), ip.0)),
        _ => None,
    }
}

fn record_ns(record: &Record) -> Option<(String, String)> {
    match &record.data {
        RData::NS(ns) => Some((record.name.to_ascii(), ns.to_ascii())),
        _ => None,
    }
}

fn record_cname(record: &Record) -> Option<(String, String)> {
    match &record.data {
        RData::CNAME(cname) => Some((record.name.to_ascii(), cname.to_ascii())),
        _ => None,
    }
}

fn normalize_hickory_name(name: &Name) -> String {
    normalize_dns_name(&name.to_ascii())
}

fn name_labels_match_normalized(name: &Name, normalized_qname: &[u8]) -> bool {
    let mut offset = 0usize;
    for label in name.iter() {
        let Some(label_end) = next_label_end(normalized_qname, offset) else {
            return false;
        };
        if label.len() != label_end - offset {
            return false;
        }
        if !label.eq_ignore_ascii_case(&normalized_qname[offset..label_end]) {
            return false;
        }
        offset = if label_end < normalized_qname.len() {
            label_end + 1
        } else {
            label_end
        };
    }
    normalized_name_consumed(normalized_qname, offset)
}

fn next_label_end(name: &[u8], offset: usize) -> Option<usize> {
    if offset >= name.len() {
        return None;
    }
    name[offset..]
        .iter()
        .position(|byte| *byte == b'.')
        .map(|index| offset + index)
        .or(Some(name.len()))
}

fn normalized_name_consumed(name: &[u8], offset: usize) -> bool {
    offset == name.len() || (offset + 1 == name.len() && name[offset] == b'.')
}

fn record_to_string(record: &Record) -> String {
    record.to_string()
}

fn json_record(record: &Record) -> JsonDnsRecord {
    let data = record.data.to_string();
    JsonDnsRecord {
        name: normalize_hickory_name(&record.name),
        rtype: record.record_type().to_string(),
        ttl: Some(record.ttl),
        data: normalize_record_data(record.record_type(), &data),
    }
}

fn normalize_record_data(rtype: RecordType, data: &str) -> String {
    if matches!(rtype, RecordType::NS | RecordType::CNAME | RecordType::PTR) {
        normalize_dns_name(data)
    } else {
        data.trim().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hickory_proto::rr::rdata::{A, AAAA, CNAME};

    use super::*;

    #[test]
    fn normalizes_names() {
        assert_eq!(normalize_dns_name("Example.COM"), "example.com.");
        assert_eq!(normalize_dns_name("."), ".");
        assert_eq!(normalize_dns_name(""), ".");
    }

    #[test]
    fn builds_and_parses_query() {
        let payload = build_query_message(7, "example.com", RecordType::A, false)
            .expect("query should encode");
        let parsed = parse_message(&payload).expect("query should parse");
        assert_eq!(parsed.metadata.id, 7);
        assert_eq!(question_name(&parsed), Some("example.com.".to_owned()));
    }

    #[test]
    fn question_name_uses_ascii_for_idna() {
        let payload = build_query_message(9, "0.xn--fjq720a.", RecordType::A, false)
            .expect("query should encode");
        let parsed = parse_message(&payload).expect("query should parse");
        assert_eq!(question_name(&parsed), Some("0.xn--fjq720a.".to_owned()));
    }

    #[test]
    fn hickory_name_match_handles_escaped_labels() {
        let mut payload = [0u8; 128];
        let len = crate::dns_wire::write_query_payload(
            &mut payload,
            ";.",
            crate::dns_wire::QueryOptions::iterative_a(10),
        )
        .expect("raw-label query should encode");
        let parsed = parse_message(&payload[..len]).expect("query should parse");
        let query = parsed.queries.first().expect("query should exist");
        assert!(hickory_name_matches(
            query.name(),
            &normalize_dns_name(";.")
        ));
        assert!(hickory_name_matches(query.name(), "\\;."));
        assert_eq!(question_name(&parsed), Some("\\;.".to_owned()));
    }

    #[test]
    fn hickory_name_match_handles_case_and_root() {
        let name = Name::from_ascii("Example.COM.").expect("test name should parse");

        assert!(hickory_name_matches(&name, "example.com."));
        assert!(hickory_name_matches(&Name::root(), "."));
        assert!(!hickory_name_matches(&name, "example.net."));
    }

    #[test]
    fn has_answer_normalized_matches_normalized_qname() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("Example.COM.").expect("test name should parse"),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));

        assert!(has_answer_normalized(
            &message,
            "example.com.",
            RecordType::A
        ));
    }

    #[test]
    fn answer_a_ips_for_name_filters_by_normalized_owner() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("Example.COM.").expect("test name should parse"),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("other.example.").expect("test name should parse"),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 2))),
        ));

        let ips = answer_a_ips_for_name(&message, "example.com.").collect::<Vec<_>>();

        assert_eq!(ips, vec![Ipv4Addr::new(192, 0, 2, 1)]);
    }

    #[test]
    fn first_answer_cname_target_returns_normalized_target() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("alias.example.").expect("test name should parse"),
            60,
            RData::CNAME(CNAME(
                Name::from_ascii("Target.EXAMPLE.").expect("test name should parse"),
            )),
        ));

        assert_eq!(
            first_answer_cname_target(&message),
            Some("target.example.".to_owned())
        );
    }
    #[test]
    fn json_result_preserves_aaaa_record_type_and_address() {
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 53);
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("Host.EXAMPLE.").expect("test name should parse"),
            60,
            RData::AAAA(AAAA(address)),
        ));

        let result = JsonDnsResult::from_message("host.example.", &message);

        assert_eq!(result.records.len(), 1);
        assert_eq!(result.records[0].name, "host.example.");
        assert_eq!(result.records[0].rtype, "AAAA");
        assert_eq!(result.records[0].data, address.to_string());
    }
}
