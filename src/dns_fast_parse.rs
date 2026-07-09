use std::net::Ipv4Addr;

use thiserror::Error;

/// Allocation-light DNS response subset used by the iterative hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimalDnsResponse {
    /// DNS message ID.
    pub id: u16,
    /// Low 4-bit DNS response code.
    pub rcode: u8,
    /// Whether the TC bit is set.
    pub truncated: bool,
    /// First question name, when present.
    pub question_name: Option<String>,
    /// First question type, when present.
    pub question_type: Option<u16>,
    /// A/CNAME answers.
    pub answers: Vec<MinimalRecord>,
    /// NS authority records.
    pub authorities: Vec<MinimalRecord>,
    /// Additional A records.
    pub additionals: Vec<MinimalRecord>,
}

/// Minimal DNS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimalRecord {
    /// Owner name.
    pub name: String,
    /// Record TTL in seconds.
    pub ttl: u32,
    /// Parsed record data.
    pub data: MinimalRecordData,
}

/// Minimal DNS record data needed by iterative resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinimalRecordData {
    /// IPv4 address record.
    A(Ipv4Addr),
    /// Canonical name target.
    Cname(String),
    /// Nameserver target.
    Ns(String),
}

/// Minimal DNS parsing errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MinimalDnsError {
    /// Packet ended before the requested field.
    #[error("truncated DNS response")]
    Truncated,
    /// A compressed name pointer was invalid.
    #[error("invalid DNS name compression pointer")]
    InvalidPointer,
    /// A DNS name used too many compression jumps.
    #[error("DNS name compression loop")]
    CompressionLoop,
    /// A DNS label could not be represented as UTF-8.
    #[error("invalid DNS label")]
    InvalidLabel,
    /// DNS response question did not match the pending query.
    #[error("DNS response question mismatch")]
    QuestionMismatch,
}

/// Parse just enough of a recursive response for `output-mode names`.
///
/// The recursive names-mode writer only needs the response code for skip-code
/// filtering; the output name is the pending input domain. This avoids building
/// a Hickory `Message` for the high-QPS same-apex path while still rejecting
/// stale DNS-ID reuse where the question does not match the pending query.
pub fn parse_recursive_names_response(
    payload: &[u8],
    expected_qname: &str,
    expected_qtype: u16,
) -> Result<u8, MinimalDnsError> {
    if payload.len() < 12 {
        return Err(MinimalDnsError::Truncated);
    }
    let flags = read_u16(payload, 2)?;
    let qdcount = read_u16(payload, 4)? as usize;
    if qdcount == 0 {
        return Err(MinimalDnsError::QuestionMismatch);
    }
    let mut offset = 12usize;
    let question_name = read_name(payload, &mut offset)?;
    let question_type = read_u16(payload, offset)?;
    if question_type != expected_qtype || question_name != expected_qname {
        return Err(MinimalDnsError::QuestionMismatch);
    }
    Ok((flags & 0x000f) as u8)
}

/// Parse the DNS fields needed by iterative resolution.
///
/// # Arguments
///
/// * `payload` - DNS response payload.
///
/// # Returns
///
/// Minimal response containing rcode, flags, question, A/CNAME, NS, and glue A.
///
/// # Errors
///
/// Returns `MinimalDnsError` if the packet is structurally invalid.
pub fn parse_minimal_response(payload: &[u8]) -> Result<MinimalDnsResponse, MinimalDnsError> {
    if payload.len() < 12 {
        return Err(MinimalDnsError::Truncated);
    }
    let id = read_u16(payload, 0)?;
    let flags = read_u16(payload, 2)?;
    let qdcount = read_u16(payload, 4)? as usize;
    let ancount = read_u16(payload, 6)? as usize;
    let nscount = read_u16(payload, 8)? as usize;
    let arcount = read_u16(payload, 10)? as usize;
    let mut offset = 12usize;

    let mut question_name = None;
    let mut question_type = None;
    for index in 0..qdcount {
        let name = read_name(payload, &mut offset)?;
        let qtype = read_u16(payload, offset)?;
        offset += 4;
        if index == 0 {
            question_name = Some(name);
            question_type = Some(qtype);
        }
    }

    let answers = parse_records(payload, &mut offset, ancount, SectionKind::Answer)?;
    let authorities = parse_records(payload, &mut offset, nscount, SectionKind::Authority)?;
    let additionals = parse_records(payload, &mut offset, arcount, SectionKind::Additional)?;

    Ok(MinimalDnsResponse {
        id,
        rcode: (flags & 0x000f) as u8,
        truncated: flags & 0x0200 != 0,
        question_name,
        question_type,
        answers,
        authorities,
        additionals,
    })
}

#[derive(Debug, Clone, Copy)]
enum SectionKind {
    Answer,
    Authority,
    Additional,
}

fn parse_records(
    payload: &[u8],
    offset: &mut usize,
    count: usize,
    section: SectionKind,
) -> Result<Vec<MinimalRecord>, MinimalDnsError> {
    let mut records = Vec::new();
    for _ in 0..count {
        let name = read_name(payload, offset)?;
        let record_type = read_u16(payload, *offset)?;
        let class = read_u16(payload, *offset + 2)?;
        let ttl = read_u32(payload, *offset + 4)?;
        let rdlen = read_u16(payload, *offset + 8)? as usize;
        *offset += 10;
        let rdata_start = *offset;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .filter(|end| *end <= payload.len())
            .ok_or(MinimalDnsError::Truncated)?;
        if class == 1
            && let Some(data) = parse_record_data(payload, rdata_start, record_type, section)?
        {
            records.push(MinimalRecord { name, ttl, data });
        }
        *offset = rdata_end;
    }
    Ok(records)
}

fn parse_record_data(
    payload: &[u8],
    rdata_start: usize,
    record_type: u16,
    section: SectionKind,
) -> Result<Option<MinimalRecordData>, MinimalDnsError> {
    match (record_type, section) {
        (1, SectionKind::Answer | SectionKind::Additional) => {
            let octets = payload
                .get(rdata_start..rdata_start + 4)
                .ok_or(MinimalDnsError::Truncated)?;
            Ok(Some(MinimalRecordData::A(Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            ))))
        }
        (5, SectionKind::Answer) => {
            let mut target_offset = rdata_start;
            Ok(Some(MinimalRecordData::Cname(read_name(
                payload,
                &mut target_offset,
            )?)))
        }
        (2, SectionKind::Authority) => {
            let mut target_offset = rdata_start;
            Ok(Some(MinimalRecordData::Ns(read_name(
                payload,
                &mut target_offset,
            )?)))
        }
        _ => Ok(None),
    }
}

fn read_name(payload: &[u8], offset: &mut usize) -> Result<String, MinimalDnsError> {
    let mut labels = Vec::<String>::new();
    let mut cursor = *offset;
    let mut consumed = None;
    for _ in 0..16 {
        let len = *payload.get(cursor).ok_or(MinimalDnsError::Truncated)?;
        if len & 0xc0 == 0xc0 {
            let next = *payload.get(cursor + 1).ok_or(MinimalDnsError::Truncated)?;
            let pointer = (((len & 0x3f) as usize) << 8) | next as usize;
            if pointer >= payload.len() {
                return Err(MinimalDnsError::InvalidPointer);
            }
            consumed.get_or_insert(cursor + 2);
            cursor = pointer;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(MinimalDnsError::InvalidPointer);
        }
        cursor += 1;
        if len == 0 {
            *offset = consumed.unwrap_or(cursor);
            if labels.is_empty() {
                return Ok(".".to_owned());
            }
            let mut name = labels.join(".");
            name.push('.');
            return Ok(name);
        }
        let end = cursor
            .checked_add(len as usize)
            .filter(|end| *end <= payload.len())
            .ok_or(MinimalDnsError::Truncated)?;
        let label = payload[cursor..end]
            .iter()
            .map(u8::to_ascii_lowercase)
            .collect::<Vec<u8>>();
        labels.push(String::from_utf8(label).map_err(|_| MinimalDnsError::InvalidLabel)?);
        cursor = end;
    }
    Err(MinimalDnsError::CompressionLoop)
}

fn read_u16(payload: &[u8], offset: usize) -> Result<u16, MinimalDnsError> {
    let bytes = payload
        .get(offset..offset + 2)
        .ok_or(MinimalDnsError::Truncated)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(payload: &[u8], offset: usize) -> Result<u32, MinimalDnsError> {
    let bytes = payload
        .get(offset..offset + 4)
        .ok_or(MinimalDnsError::Truncated)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{A, CNAME, NS};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;

    #[test]
    fn parses_recursive_names_response_rcode_and_question() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.celes.in."), RecordType::A));
        let payload = message.to_vec().expect("test message should encode");

        assert_eq!(
            parse_recursive_names_response(&payload, "www.celes.in.", 1)
                .expect("minimal recursive parse should succeed"),
            0
        );
        assert!(matches!(
            parse_recursive_names_response(&payload, "old.celes.in.", 1),
            Err(MinimalDnsError::QuestionMismatch)
        ));
        assert!(matches!(
            parse_recursive_names_response(&payload, "www.celes.in.", 28),
            Err(MinimalDnsError::QuestionMismatch)
        ));
    }

    #[test]
    fn parses_a_and_cname_answers_without_heap_heavy_message_decode() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.example."), RecordType::A));
        message.add_answer(Record::from_rdata(
            test_name("www.example."),
            60,
            RData::CNAME(CNAME(test_name("target.example."))),
        ));
        message.add_answer(Record::from_rdata(
            test_name("target.example."),
            30,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 10))),
        ));
        let payload = message.to_vec().expect("response should encode");

        let parsed = parse_minimal_response(&payload).expect("response should parse");

        assert_eq!(parsed.id, 7);
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.question_name.as_deref(), Some("www.example."));
        assert_eq!(parsed.question_type, Some(1));
        assert!(parsed.answers.contains(&MinimalRecord {
            name: "www.example.".to_owned(),
            ttl: 60,
            data: MinimalRecordData::Cname("target.example.".to_owned()),
        }));
        assert!(parsed.answers.contains(&MinimalRecord {
            name: "target.example.".to_owned(),
            ttl: 30,
            data: MinimalRecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
        }));
    }

    #[test]
    fn parses_referral_ns_and_glue_records() {
        let mut message = Message::new(9, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("www.child.example."), RecordType::A));
        message.add_authority(Record::from_rdata(
            test_name("child.example."),
            300,
            RData::NS(NS(test_name("ns1.child.example."))),
        ));
        message.add_additional(Record::from_rdata(
            test_name("ns1.child.example."),
            120,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 53))),
        ));
        let payload = message.to_vec().expect("response should encode");

        let parsed = parse_minimal_response(&payload).expect("response should parse");

        assert!(parsed.authorities.contains(&MinimalRecord {
            name: "child.example.".to_owned(),
            ttl: 300,
            data: MinimalRecordData::Ns("ns1.child.example.".to_owned()),
        }));
        assert!(parsed.additionals.contains(&MinimalRecord {
            name: "ns1.child.example.".to_owned(),
            ttl: 120,
            data: MinimalRecordData::A(Ipv4Addr::new(192, 0, 2, 53)),
        }));
    }

    #[test]
    fn parses_negative_rcode_and_truncation_flags() {
        let mut message = Message::new(11, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(test_name("missing.example."), RecordType::A));
        let mut payload = message.to_vec().expect("response should encode");
        payload[2] |= 0x02;
        payload[3] = (payload[3] & 0xf0) | 3;

        let parsed = parse_minimal_response(&payload).expect("response should parse");

        assert_eq!(parsed.rcode, 3);
        assert!(parsed.truncated);
        assert!(parsed.answers.is_empty());
    }

    fn test_name(value: &str) -> Name {
        Name::from_ascii(value).expect("test name should parse")
    }
}
