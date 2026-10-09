//! Blocking DNS-over-TCP fallback for truncated authoritative responses.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::MessageType;
use hickory_proto::rr::RecordType;
use thiserror::Error;

use crate::dns_wire::{QueryOptions, WireError, write_query_payload};
use crate::dnsmsg::{DnsMessageError, hickory_name_matches, normalize_dns_name, parse_message};
use crate::report::NetworkCounters;
use crate::resolver::ResolveOutcome;

const DNS_PORT: u16 = 53;
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
static NEXT_DNS_ID: AtomicU16 = AtomicU16::new(1);

/// DNS-over-TCP query failure.
#[derive(Debug, Error)]
pub enum TcpQueryError {
    /// DNS question encoding failed.
    #[error("encoding DNS-over-TCP query: {0}")]
    Encode(#[from] WireError),
    /// TCP connection or framed I/O failed.
    #[error("DNS-over-TCP I/O with {server}: {source}")]
    Io {
        /// Authority socket.
        server: SocketAddrV4,
        /// Underlying socket error.
        source: std::io::Error,
    },
    /// Response frame was empty or exceeded the DNS TCP length limit.
    #[error("invalid DNS-over-TCP frame length {0}")]
    InvalidLength(usize),
    /// DNS response decoding failed.
    #[error("decoding DNS-over-TCP response: {0}")]
    Decode(#[from] DnsMessageError),
    /// Response transaction ID, message kind, or question did not match.
    #[error("DNS-over-TCP response did not match the request")]
    ResponseMismatch,
    /// A TCP reply remained truncated.
    #[error("DNS-over-TCP response was truncated")]
    Truncated,
}

/// Blocking DNS-over-TCP transport used by the iterative resolver.
pub trait TcpDnsQueryClient: Send + Sync {
    /// Query one authority directly with RD clear.
    fn query(
        &self,
        server: Ipv4Addr,
        qname: &str,
        qtype: RecordType,
        timeout: Duration,
    ) -> Result<ResolveOutcome, TcpQueryError>;
}

/// Operating-system TCP socket transport.
#[derive(Debug, Default)]
pub struct SystemTcpDnsQueryClient;

impl TcpDnsQueryClient for SystemTcpDnsQueryClient {
    fn query(
        &self,
        server: Ipv4Addr,
        qname: &str,
        qtype: RecordType,
        timeout: Duration,
    ) -> Result<ResolveOutcome, TcpQueryError> {
        query_authority(server, qname, qtype, timeout)
    }
}

/// Query one authoritative IPv4 server over DNS-over-TCP.
///
/// The query keeps RD clear. Callers use this only after the same authority
/// returned a truncated direct UDP response.
pub fn query_authority(
    server: Ipv4Addr,
    qname: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<ResolveOutcome, TcpQueryError> {
    query_authority_at(SocketAddrV4::new(server, DNS_PORT), qname, qtype, timeout)
}

fn query_authority_at(
    server: SocketAddrV4,
    qname: &str,
    qtype: RecordType,
    timeout: Duration,
) -> Result<ResolveOutcome, TcpQueryError> {
    let dns_id = NEXT_DNS_ID.fetch_add(1, Ordering::Relaxed);
    let mut query = [0u8; 512];
    let options = QueryOptions::without_edns(dns_id, qtype.into(), false);
    let query_len = write_query_payload(&mut query, qname, options)?;
    let frame_len =
        u16::try_from(query_len).map_err(|_| TcpQueryError::InvalidLength(query_len))?;

    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&server.into(), timeout)
        .map_err(|source| TcpQueryError::Io { server, source })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|source| TcpQueryError::Io { server, source })?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|source| TcpQueryError::Io { server, source })?;
    stream
        .write_all(&frame_len.to_be_bytes())
        .and_then(|()| stream.write_all(&query[..query_len]))
        .map_err(|source| TcpQueryError::Io { server, source })?;

    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .map_err(|source| TcpQueryError::Io { server, source })?;
    let response_len = usize::from(u16::from_be_bytes(length));
    if response_len == 0 || response_len > MAX_DNS_MESSAGE {
        return Err(TcpQueryError::InvalidLength(response_len));
    }
    let mut response = vec![0u8; response_len];
    stream
        .read_exact(&mut response)
        .map_err(|source| TcpQueryError::Io { server, source })?;

    let message = parse_message(&response)?;
    let normalized_qname = normalize_dns_name(qname);
    let question_matches = message.queries.len() == 1
        && message.queries.first().is_some_and(|query| {
            hickory_name_matches(query.name(), &normalized_qname) && query.query_type() == qtype
        });
    if message.metadata.id != dns_id
        || message.metadata.message_type != MessageType::Response
        || !question_matches
    {
        return Err(TcpQueryError::ResponseMismatch);
    }
    if message.metadata.truncation {
        return Err(TcpQueryError::Truncated);
    }

    Ok(ResolveOutcome {
        message,
        network: NetworkCounters {
            tx_packets: 1,
            rx_packets: 1,
            tx_bytes: (query_len + 2) as u64,
            rx_bytes: (response_len + 2) as u64,
            tx_drops: 0,
        },
        responder: Some(*server.ip()),
        rtt: Some(started.elapsed()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    use hickory_proto::op::Message;
    use hickory_proto::rr::rdata::PTR;
    use hickory_proto::rr::{Name, RData, Record};

    #[test]
    fn tcp_query_uses_framing_and_validates_ptr_response() {
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("test TCP listener should bind");
        let server = match listener
            .local_addr()
            .expect("listener should have an address")
        {
            std::net::SocketAddr::V4(server) => server,
            std::net::SocketAddr::V6(_) => panic!("test listener should be IPv4"),
        };
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("test connection should arrive");
            let mut length = [0u8; 2];
            stream
                .read_exact(&mut length)
                .expect("query length should arrive");
            let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
            stream
                .read_exact(&mut payload)
                .expect("query should arrive");
            let query = parse_message(&payload).expect("query should decode");
            assert!(!query.metadata.recursion_desired);
            assert_eq!(query.queries[0].query_type(), RecordType::PTR);

            let mut response = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            response.add_query(query.queries[0].clone());
            response.metadata.authoritative = true;
            response.add_answer(Record::from_rdata(
                Name::from_ascii("1.0.0.127.in-addr.arpa.").expect("owner should parse"),
                300,
                RData::PTR(PTR(
                    Name::from_ascii("localhost.").expect("target should parse")
                )),
            ));
            let payload = response.to_vec().expect("response should encode");
            stream
                .write_all(&(payload.len() as u16).to_be_bytes())
                .and_then(|()| stream.write_all(&payload))
                .expect("response should write");
        });

        let outcome = query_authority_at(
            server,
            "1.0.0.127.in-addr.arpa.",
            RecordType::PTR,
            Duration::from_secs(1),
        )
        .expect("TCP PTR query should succeed");

        assert_eq!(outcome.message.answers.len(), 1);
        assert_eq!(outcome.responder, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(outcome.network.tx_packets, 1);
        assert_eq!(outcome.network.rx_packets, 1);
        handle.join().expect("test server should finish");
    }
}
