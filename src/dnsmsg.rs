use std::fmt::Write as _;
use std::net::Ipv4Addr;

use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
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

/// Decode the canonical direct-authoritative NXDOMAIN-with-SOA response shape
/// after its question has already been matched against the pending query.
///
/// Returns `None` for every other response shape so the caller can fall back to
/// the general Hickory message decoder.
pub(crate) fn parse_canonical_nxdomain_soa(payload: &[u8], question_end: usize) -> Option<Message> {
    if payload.len() < 12 || question_end < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 == 0
        || flags & 0x7800 != 0
        || flags & 0x000f != 3
        || u16::from_be_bytes([payload[4], payload[5]]) != 1
        || u16::from_be_bytes([payload[6], payload[7]]) != 0
        || u16::from_be_bytes([payload[8], payload[9]]) != 1
        || u16::from_be_bytes([payload[10], payload[11]]) != 0
    {
        return None;
    }

    let mut decoder = BinDecoder::new(payload);
    let header = Header::read(&mut decoder).ok()?;
    decoder
        .read_slice(question_end.checked_sub(decoder.index())?)
        .ok()?;
    let (authorities, edns, signature) =
        Message::read_records(&mut decoder, 1, false, OpCode::Query).ok()?;
    if !decoder.is_empty() || authorities.len() != 1 || edns.is_some() || signature.is_some() {
        return None;
    }
    let authority = &authorities[0];
    if authority.record_type() != RecordType::SOA || authority.dns_class != DNSClass::IN {
        return None;
    }

    let mut message = Message::new(
        header.metadata.id,
        header.metadata.message_type,
        header.metadata.op_code,
    );
    message.metadata = header.metadata;
    message.authorities = authorities;
    Some(message)
}

/// JSONL output for one DNS response.
#[derive(Debug, Clone, Serialize)]
pub struct JsonDnsResult {
    /// Requested input name.
    pub name: String,
    /// Numeric response code.
    pub rcode: u16,
    /// Response code text.
    pub rcode_text: &'static str,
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
            // Not a response to a queried name: downstream ingest keys on this
            // marker to take the records without counting the zone as resolved.
            rcode_text: "DISCOVERED",
            truncated: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            records: vec![record.clone()],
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
        Self::from_message_with_name(normalize_dns_name(fallback_name), message)
    }

    /// Build a JSON result when the fallback name is already a normalized FQDN.
    #[cfg(test)]
    pub(crate) fn from_normalized_message(fallback_name: &str, message: &Message) -> Self {
        debug_assert!(
            !fallback_name.is_empty()
                && fallback_name == fallback_name.trim()
                && fallback_name.ends_with('.')
                && !fallback_name.bytes().any(|byte| byte.is_ascii_uppercase()),
            "normalized fallback name must be a lowercase FQDN"
        );
        Self::from_message_with_name(fallback_name.to_owned(), message)
    }

    fn from_message_with_name(name: String, message: &Message) -> Self {
        let rcode = response_code_u16(message.metadata.response_code);
        let (answers, authorities, additionals, records, ns_records) = if message.answers.is_empty()
            && message.authorities.is_empty()
            && message.additionals.is_empty()
        {
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
        } else {
            (
                message.answers.iter().map(record_to_string).collect(),
                message.authorities.iter().map(record_to_string).collect(),
                message.additionals.iter().map(record_to_string).collect(),
                message.answers.iter().map(json_record).collect(),
                json_ns_records(message),
            )
        };
        Self {
            name,
            rcode,
            rcode_text: message.metadata.response_code.to_str(),
            truncated: message.metadata.truncation,
            answers,
            authorities,
            additionals,
            records,
            ns_records,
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
        .filter(|record| record.record_type() == RecordType::NS)
        .map(json_record)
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

/// CNAME chain followed from one name through a response's answer section.
#[derive(Debug)]
pub(crate) struct AnswerCnameChain {
    /// CNAME records owned by the start name and each later link, in chain order.
    pub records: Vec<Record>,
    /// Normalized name the chain ends at; the start name when no CNAME applies.
    pub target: String,
    /// True when the last link points back at a name already on the chain.
    pub looped: bool,
}

/// Follow answer-section CNAME records from `normalized_start`, link by link.
///
/// Only a CNAME owned by the current chain name extends the chain, so unrelated
/// answer records never redirect the walk.
///
/// # Arguments
///
/// * `message` - DNS response.
/// * `normalized_start` - Name the chain starts at, after `normalize_dns_name`.
/// * `prior` - CNAME records already followed in earlier responses; a link back
///   to any of their owners is a loop.
///
/// # Returns
///
/// Records followed in this response, the name the chain ends at, and whether
/// the chain looped.
pub(crate) fn follow_answer_cname_chain(
    message: &Message,
    normalized_start: &str,
    prior: &[Record],
) -> AnswerCnameChain {
    let mut chain = AnswerCnameChain {
        records: Vec::new(),
        target: normalized_start.to_owned(),
        looped: false,
    };
    // Each answer record extends the chain at most once, which bounds the walk.
    for _ in 0..message.answers.len() {
        let Some((record, next)) = message.answers.iter().find_map(|record| match &record.data {
            RData::CNAME(cname) if hickory_name_matches(&record.name, &chain.target) => {
                Some((record, normalize_dns_name(&cname.to_ascii())))
            }
            _ => None,
        }) else {
            break;
        };
        chain.records.push(record.clone());
        chain.looped = prior
            .iter()
            .chain(chain.records.iter())
            .any(|seen| hickory_name_matches(&seen.name, &next));
        chain.target = next;
        if chain.looped {
            break;
        }
    }
    chain
}

/// Put CNAME records followed in earlier responses ahead of a final response's answers.
///
/// # Arguments
///
/// * `message` - Final DNS response for the last chain target.
/// * `chain` - CNAME records followed before `message`, in chain order.
///
/// # Returns
///
/// The response whose answer section starts at the originally queried name.
pub(crate) fn prepend_cname_chain(mut message: Message, mut chain: Vec<Record>) -> Message {
    if !chain.is_empty() {
        chain.append(&mut message.answers);
        message.answers = chain;
    }
    message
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
    let mut rendered = String::with_capacity(128);
    write!(&mut rendered, "{record}")
        .expect("formatting a DNS record into a String should not fail");
    rendered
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

    use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, SOA, TXT};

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
    fn cname_chain_follows_owned_links_and_ignores_unrelated_cnames() {
        let cname = |owner: &str, target: &str| {
            Record::from_rdata(
                Name::from_ascii(owner).expect("test owner should parse"),
                60,
                RData::CNAME(CNAME(
                    Name::from_ascii(target).expect("test target should parse"),
                )),
            )
        };
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_answer(cname("unrelated.example.", "elsewhere.example."));
        message.add_answer(cname("edge.example.", "Host.CDN.example."));
        message.add_answer(cname("Alias.example.", "edge.example."));

        let chain = follow_answer_cname_chain(&message, "alias.example.", &[]);

        assert_eq!(chain.target, "host.cdn.example.");
        assert!(!chain.looped);
        let owners = chain
            .records
            .iter()
            .map(|record| normalize_dns_name(&record.name.to_ascii()))
            .collect::<Vec<_>>();
        assert_eq!(owners, ["alias.example.", "edge.example."]);

        let mut looping = Message::new(8, MessageType::Response, OpCode::Query);
        looping.add_answer(cname("b.example.", "a.example."));
        let prior = [cname("a.example.", "b.example.")];
        let chain = follow_answer_cname_chain(&looping, "b.example.", &prior);
        assert!(chain.looped);
        assert_eq!(chain.target, "a.example.");
        assert_eq!(chain.records.len(), 1);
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

    #[test]
    fn json_response_code_text_matches_display_without_ownership() {
        let response_codes = [
            ResponseCode::NoError,
            ResponseCode::FormErr,
            ResponseCode::ServFail,
            ResponseCode::NXDomain,
            ResponseCode::NotImp,
            ResponseCode::Refused,
            ResponseCode::YXDomain,
            ResponseCode::YXRRSet,
            ResponseCode::NXRRSet,
            ResponseCode::NotAuth,
            ResponseCode::NotZone,
            ResponseCode::BADVERS,
            ResponseCode::BADSIG,
            ResponseCode::BADKEY,
            ResponseCode::BADTIME,
            ResponseCode::BADMODE,
            ResponseCode::BADNAME,
            ResponseCode::BADALG,
            ResponseCode::BADTRUNC,
            ResponseCode::BADCOOKIE,
            ResponseCode::Unknown(4_095),
        ];

        for response_code in response_codes {
            let mut message = Message::new(7, MessageType::Response, OpCode::Query);
            message.metadata.response_code = response_code;
            let result = JsonDnsResult::from_message("example.com", &message);
            let expected = response_code.to_string();

            assert_eq!(result.rcode_text, expected);
            assert_eq!(
                serde_json::to_value(&result).expect("result should serialize")["rcode_text"],
                expected
            );
        }

        let discovered =
            JsonDnsResult::from_discovered_ns(JsonDnsRecord::ns("example.com", "ns1.example.com"));
        assert_eq!(discovered.rcode_text, "DISCOVERED");
        assert_eq!(
            serde_json::to_value(&discovered).expect("discovered NS should serialize")["rcode_text"],
            "DISCOVERED"
        );
    }

    #[test]
    fn normalized_message_constructor_matches_general_json_and_owns_name() {
        let mut source = "00abcdef.google.com.".to_owned();
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.metadata.response_code = ResponseCode::NXDomain;

        let general = JsonDnsResult::from_message(&source, &message);
        let normalized = JsonDnsResult::from_normalized_message(&source, &message);
        assert_eq!(
            serde_json::to_vec(&normalized).expect("normalized result should serialize"),
            serde_json::to_vec(&general).expect("general result should serialize")
        );

        source.clear();
        drop(source);
        assert_eq!(normalized.name, "00abcdef.google.com.");
    }

    #[test]
    fn message_constructor_preserves_individually_nonempty_sections() {
        let answer = Record::from_rdata(
            Name::from_ascii("answer.example.").expect("answer name should parse"),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 10))),
        );
        let answer_text = answer.to_string();
        let mut answer_message = Message::new(7, MessageType::Response, OpCode::Query);
        answer_message.add_answer(answer);
        let answer_result = JsonDnsResult::from_message("answer.example.", &answer_message);
        assert_eq!(answer_result.answers, vec![answer_text]);
        assert!(answer_result.authorities.is_empty());
        assert!(answer_result.additionals.is_empty());
        assert_eq!(
            answer_result.records,
            vec![JsonDnsRecord {
                name: "answer.example.".to_owned(),
                rtype: "A".to_owned(),
                ttl: Some(60),
                data: "192.0.2.10".to_owned(),
            }]
        );
        assert!(answer_result.ns_records.is_empty());

        let additional = Record::from_rdata(
            Name::from_ascii("additional.example.").expect("additional name should parse"),
            30,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 11))),
        );
        let additional_text = additional.to_string();
        let mut additional_message = Message::new(7, MessageType::Response, OpCode::Query);
        additional_message.add_additional(additional);
        let additional_result =
            JsonDnsResult::from_message("additional.example.", &additional_message);
        assert!(additional_result.answers.is_empty());
        assert!(additional_result.authorities.is_empty());
        assert_eq!(additional_result.additionals, vec![additional_text]);
        assert!(additional_result.records.is_empty());
        assert!(additional_result.ns_records.is_empty());
    }

    #[test]
    fn mixed_sections_preserve_output_and_ordered_ns_deduplication() {
        let answer_a = Record::from_rdata(
            Name::from_ascii("A.Example.").expect("answer owner should parse"),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 20))),
        );
        let answer_ns = Record::from_rdata(
            Name::from_ascii("Zone.Example.").expect("NS owner should parse"),
            60,
            RData::NS(NS(
                Name::from_ascii("NS1.Example.").expect("NS target should parse")
            )),
        );
        let authority_a = Record::from_rdata(
            Name::from_ascii("Other.Example.").expect("authority owner should parse"),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 21))),
        );
        let duplicate_ns = Record::from_rdata(
            Name::from_ascii("zone.example.").expect("duplicate owner should parse"),
            300,
            RData::NS(NS(
                Name::from_ascii("ns1.example.").expect("duplicate target should parse")
            )),
        );
        let distinct_ns = Record::from_rdata(
            Name::from_ascii("ZONE.EXAMPLE.").expect("distinct owner should parse"),
            300,
            RData::NS(NS(
                Name::from_ascii("NS2.Example.").expect("distinct target should parse")
            )),
        );
        let answer_strings = vec![answer_a.to_string(), answer_ns.to_string()];
        let authority_strings = vec![
            authority_a.to_string(),
            duplicate_ns.to_string(),
            distinct_ns.to_string(),
        ];

        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_answer(answer_a);
        message.add_answer(answer_ns);
        message.add_authority(authority_a);
        message.add_authority(duplicate_ns);
        message.add_authority(distinct_ns);

        let result = JsonDnsResult::from_message("zone.example.", &message);
        assert_eq!(result.answers, answer_strings);
        assert_eq!(result.authorities, authority_strings);
        assert!(result.additionals.is_empty());
        assert_eq!(
            result.records,
            vec![
                JsonDnsRecord {
                    name: "a.example.".to_owned(),
                    rtype: "A".to_owned(),
                    ttl: Some(60),
                    data: "192.0.2.20".to_owned(),
                },
                JsonDnsRecord {
                    name: "zone.example.".to_owned(),
                    rtype: "NS".to_owned(),
                    ttl: Some(60),
                    data: "ns1.example.".to_owned(),
                },
            ]
        );
        assert_eq!(
            result.ns_records,
            vec![
                JsonDnsRecord {
                    name: "zone.example.".to_owned(),
                    rtype: "NS".to_owned(),
                    ttl: Some(60),
                    data: "ns1.example.".to_owned(),
                },
                JsonDnsRecord {
                    name: "zone.example.".to_owned(),
                    rtype: "NS".to_owned(),
                    ttl: Some(300),
                    data: "ns2.example.".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn record_to_string_matches_display_with_and_without_capacity_growth() {
        let soa = Record::from_rdata(
            Name::from_ascii("google.com.").expect("SOA owner should parse"),
            60,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.google.com.").expect("SOA primary should parse"),
                Name::from_ascii("dns-admin.google.com.").expect("SOA contact should parse"),
                945_616_074,
                900,
                900,
                1_800,
                60,
            )),
        );
        let soa_expected = soa.to_string();
        assert!(soa_expected.len() <= 128);
        assert_eq!(record_to_string(&soa).as_bytes(), soa_expected.as_bytes());

        let txt = Record::from_rdata(
            Name::from_ascii("text.example.").expect("TXT owner should parse"),
            300,
            RData::TXT(TXT::new(vec!["x".repeat(256)])),
        );
        let txt_expected = txt.to_string();
        assert!(txt_expected.len() > 128);
        assert_eq!(record_to_string(&txt).as_bytes(), txt_expected.as_bytes());
    }

    fn direct_child_nxdomain_with_authority(authority: RData) -> Vec<u8> {
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);
        message.metadata.response_code = ResponseCode::NXDomain;
        message.metadata.authoritative = true;
        message.add_query(Query::query(
            Name::from_ascii("WwW.Google.COM.").expect("mixed-case question should parse"),
            RecordType::A,
        ));
        message.add_authority(Record::from_rdata(
            Name::from_ascii("Google.COM.").expect("authority owner should parse"),
            60,
            authority,
        ));
        message.to_vec().expect("response should encode")
    }

    fn canonical_soa_rdata() -> RData {
        RData::SOA(SOA::new(
            Name::from_ascii("ns1.google.com.").expect("SOA primary should parse"),
            Name::from_ascii("dns-admin.google.com.").expect("SOA contact should parse"),
            945_616_074,
            900,
            900,
            1_800,
            60,
        ))
    }

    #[test]
    fn canonical_nxdomain_soa_fast_parse_matches_general_json_semantics() {
        let payload = direct_child_nxdomain_with_authority(canonical_soa_rdata());
        let encoder =
            crate::dns_wire::SameApexQueryEncoder::new("google.com.").expect("valid suffix");
        let question_end = encoder
            .recursive_a_question_end(&payload, "www.google.com.")
            .expect("mixed-case wire question should match");

        let fast = parse_canonical_nxdomain_soa(&payload, question_end)
            .expect("canonical response should use fast parser");
        let general = parse_message(&payload).expect("canonical response should generally parse");
        let fast_json = serde_json::to_vec(&JsonDnsResult::from_normalized_message(
            "www.google.com.",
            &fast,
        ))
        .expect("fast result should serialize");
        let general_json = serde_json::to_vec(&JsonDnsResult::from_normalized_message(
            "www.google.com.",
            &general,
        ))
        .expect("general result should serialize");

        assert_eq!(fast_json, general_json);
        assert_eq!(fast.authorities.len(), 1);
        assert_eq!(fast.authorities[0].record_type(), RecordType::SOA);
        assert_eq!(fast.authorities, general.authorities);
        assert!(fast.queries.is_empty());
        assert!(fast.answers.is_empty());
        assert!(fast.additionals.is_empty());
    }

    #[test]
    fn canonical_nxdomain_soa_fast_parse_rejects_other_or_malformed_shapes() {
        let payload = direct_child_nxdomain_with_authority(canonical_soa_rdata());
        let encoder =
            crate::dns_wire::SameApexQueryEncoder::new("google.com.").expect("valid suffix");
        let question_end = encoder
            .recursive_a_question_end(&payload, "www.google.com.")
            .expect("canonical question should match");

        let mut noerror = payload.clone();
        noerror[3] &= 0xf0;
        assert!(parse_canonical_nxdomain_soa(&noerror, question_end).is_none());

        let mut answer_count = payload.clone();
        answer_count[7] = 1;
        assert!(parse_canonical_nxdomain_soa(&answer_count, question_end).is_none());

        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(parse_canonical_nxdomain_soa(&trailing, question_end).is_none());
        assert!(
            parse_canonical_nxdomain_soa(&payload[..payload.len() - 1], question_end).is_none()
        );

        let wrong_type =
            direct_child_nxdomain_with_authority(RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));
        let wrong_type_question_end = encoder
            .recursive_a_question_end(&wrong_type, "www.google.com.")
            .expect("wrong-type response question should still match");
        assert!(parse_canonical_nxdomain_soa(&wrong_type, wrong_type_question_end).is_none());
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "normalized fallback name must be a lowercase FQDN")]
    fn normalized_message_constructor_rejects_unnormalized_name() {
        let message = Message::new(7, MessageType::Response, OpCode::Query);
        let _ = JsonDnsResult::from_normalized_message("Example.COM.", &message);
    }
}
