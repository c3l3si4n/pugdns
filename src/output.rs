use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::thread;

use crossbeam_channel::{Sender, bounded};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use serde::Serialize;
use thiserror::Error;

use crate::config::Config;
use crate::dnsmsg::{JsonDnsRecord, JsonDnsResult, response_code_u16};

const WRITER_QUEUE_CAPACITY: usize = 65_536;
const WRITER_BUFFER_BYTES: usize = 16 * 1024;

/// Result writer statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WriterStats {
    /// Results written to output.
    pub saved: u64,
    /// Discovered NS records written to output.
    pub ns_saved: u64,
    /// Results skipped because of configured response codes.
    pub skipped: u64,
    /// Serialization or write errors.
    pub errors: u64,
}

/// Output writer errors.
#[derive(Debug, Error)]
pub enum OutputError {
    /// Output file could not be created.
    #[error("creating output file {path}: {source}")]
    CreateFile {
        /// Output path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Result could not be queued.
    #[error("result writer is closed")]
    Closed,
    /// Writer thread panicked.
    #[error("result writer thread panicked")]
    ThreadPanic,
}

/// One DNS result queued to the output writer.
#[derive(Debug)]
pub struct WriterResult {
    fallback_name: String,
    message: Message,
}

#[derive(Debug)]
struct WriterNameResult {
    name: String,
    rcode: u16,
}

impl WriterResult {
    /// Create a writer result.
    ///
    /// # Arguments
    ///
    /// * `fallback_name` - Name used if the response omits the question.
    /// * `message` - Parsed DNS response.
    ///
    /// # Returns
    ///
    /// Queueable writer result.
    pub fn new(fallback_name: impl Into<String>, message: Message) -> Self {
        Self {
            fallback_name: fallback_name.into(),
            message,
        }
    }
}

#[derive(Debug)]
enum WriterEntry {
    Result(WriterResult),
    Name(WriterNameResult),
    DiscoveredNs(JsonDnsRecord),
}

/// Asynchronous result writer for pugdns output files.
#[derive(Debug)]
pub struct ResultWriter {
    sender: Option<Sender<WriterEntry>>,
    handle: Option<thread::JoinHandle<WriterStats>>,
}

/// Cloneable sender for worker threads.
#[derive(Debug, Clone)]
pub struct ResultWriterSender {
    sender: Sender<WriterEntry>,
}

impl ResultWriterSender {
    /// Queue one parsed DNS result.
    ///
    /// # Arguments
    ///
    /// * `result` - Result to write.
    ///
    /// # Errors
    ///
    /// Returns `OutputError::Closed` if the writer has shut down.
    pub fn send(&self, result: WriterResult) -> Result<(), OutputError> {
        self.sender
            .send(WriterEntry::Result(result))
            .map_err(|_| OutputError::Closed)
    }

    /// Queue one names-mode result without a full DNS message decode.
    pub fn send_name(&self, name: String, rcode: u16) -> Result<(), OutputError> {
        self.sender
            .send(WriterEntry::Name(WriterNameResult { name, rcode }))
            .map_err(|_| OutputError::Closed)
    }

    /// Queue one discovered NS record.
    pub fn send_discovered_ns(&self, record: JsonDnsRecord) -> Result<(), OutputError> {
        self.sender
            .send(WriterEntry::DiscoveredNs(record))
            .map_err(|_| OutputError::Closed)
    }
}

impl ResultWriter {
    /// Start a result writer using `Config` output settings.
    ///
    /// # Arguments
    ///
    /// * `config` - Output settings.
    ///
    /// # Returns
    ///
    /// A writer that accepts parsed DNS messages.
    ///
    /// # Errors
    ///
    /// Returns `OutputError` if the output file cannot be created.
    pub fn start(config: &Config) -> Result<Self, OutputError> {
        let (sender, receiver) = bounded::<WriterEntry>(WRITER_QUEUE_CAPACITY);
        let skip_codes: HashSet<u16> = config.skip_codes.iter().copied().collect();
        let answers_only = config.answers_only;
        let requested_type = RecordType::from(config.query_type);
        if config.output_file.is_empty() {
            let handle = thread::spawn(move || {
                let mut stats = WriterStats::default();
                for entry in receiver {
                    let rcode = match &entry {
                        WriterEntry::Result(result) => {
                            response_code_u16(result.message.metadata.response_code)
                        }
                        WriterEntry::Name(result) => result.rcode,
                        WriterEntry::DiscoveredNs(_) => continue,
                    };
                    if answers_only {
                        match &entry {
                            WriterEntry::Result(result)
                                if result_has_requested_answer(result, requested_type) => {}
                            _ => {
                                stats.skipped += 1;
                                continue;
                            }
                        }
                    }
                    if skip_codes.contains(&rcode) {
                        stats.skipped += 1;
                        continue;
                    }
                    stats.saved += 1;
                }
                stats
            });
            return Ok(Self {
                sender: Some(sender),
                handle: Some(handle),
            });
        }

        let path = config.output_file.clone();
        let mode = config.output_mode.clone();
        let file = File::create(&path).map_err(|source| OutputError::CreateFile {
            path: path.clone(),
            source,
        })?;
        let handle = thread::spawn(move || {
            let mut stats = WriterStats::default();
            let mut writer = BufWriter::with_capacity(WRITER_BUFFER_BYTES, file);
            for entry in receiver {
                let write_result = match entry {
                    WriterEntry::Result(result) => {
                        let rcode = response_code_u16(result.message.metadata.response_code);
                        if skip_codes.contains(&rcode) {
                            stats.skipped += 1;
                            continue;
                        }
                        if answers_only && !result_has_requested_answer(&result, requested_type) {
                            stats.skipped += 1;
                            continue;
                        }
                        if mode == "names" {
                            write_name_result(&mut writer, &result.fallback_name)
                        } else {
                            write_json_result(&mut writer, &result)
                        }
                        .map(|()| {
                            stats.saved += 1;
                        })
                    }
                    WriterEntry::Name(result) => {
                        if skip_codes.contains(&result.rcode) {
                            stats.skipped += 1;
                            continue;
                        }
                        write_name_result(&mut writer, &result.name).map(|()| {
                            stats.saved += 1;
                        })
                    }
                    WriterEntry::DiscoveredNs(record) => {
                        if mode == "names" {
                            Ok(())
                        } else {
                            write_json_ns_record(&mut writer, record).map(|()| {
                                stats.ns_saved += 1;
                            })
                        }
                    }
                };
                match write_result {
                    Ok(()) => {}
                    Err(_) => stats.errors += 1,
                }
            }
            if writer.flush().is_err() {
                stats.errors += 1;
            }
            stats
        });

        Ok(Self {
            sender: Some(sender),
            handle: Some(handle),
        })
    }

    /// Queue one parsed DNS result.
    ///
    /// # Arguments
    ///
    /// * `result` - Result to write.
    ///
    /// # Errors
    ///
    /// Returns `OutputError::Closed` if the writer has already shut down.
    pub fn send(&self, result: WriterResult) -> Result<(), OutputError> {
        let Some(sender) = &self.sender else {
            return Err(OutputError::Closed);
        };
        sender
            .send(WriterEntry::Result(result))
            .map_err(|_| OutputError::Closed)
    }

    /// Return a cloneable sender for worker threads.
    ///
    /// # Returns
    ///
    /// Sender handle when the writer is open.
    pub fn sender(&self) -> Option<ResultWriterSender> {
        self.sender.as_ref().map(|sender| ResultWriterSender {
            sender: sender.clone(),
        })
    }

    /// Close the writer and return final write counters.
    ///
    /// # Errors
    ///
    /// Returns `OutputError` if the writer thread panicked.
    pub fn finish(mut self) -> Result<WriterStats, OutputError> {
        self.sender.take();
        match self.handle.take() {
            Some(handle) => handle.join().map_err(|_| OutputError::ThreadPanic),
            None => Ok(WriterStats::default()),
        }
    }
}

fn write_name_result<W: Write>(writer: &mut W, name: &str) -> std::io::Result<()> {
    writer.write_all(name.as_bytes())?;
    writer.write_all(b"\n")
}

fn write_json_result<W: Write>(writer: &mut W, result: &WriterResult) -> std::io::Result<()> {
    let json = JsonDnsResult::from_message(&result.fallback_name, &result.message);
    serde_json::to_writer(&mut *writer, &json).map_err(std::io::Error::other)?;
    writer.write_all(b"\n")
}

fn result_has_requested_answer(result: &WriterResult, requested_type: RecordType) -> bool {
    result
        .message
        .answers
        .iter()
        .any(|record| record.record_type() == requested_type)
}

fn write_json_ns_record<W: Write>(writer: &mut W, record: JsonDnsRecord) -> std::io::Result<()> {
    let json = JsonDnsResult::from_discovered_ns(record);
    serde_json::to_writer(&mut *writer, &json).map_err(std::io::Error::other)?;
    writer.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::PTR;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;

    #[test]
    fn names_mode_writes_requested_name_not_response_question() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("example.com.").expect("test name should parse"),
            RecordType::NS,
        ));
        let result = WriterResult::new("www.example.com.", message);
        let mut output = Vec::new();

        write_name_result(&mut output, &result.fallback_name).expect("name result should write");

        assert_eq!(
            String::from_utf8(output).expect("output should be UTF-8"),
            "www.example.com.\n"
        );
    }

    #[test]
    fn json_mode_writes_structured_ns_records_from_authority_section() {
        use hickory_proto::rr::RData;
        use hickory_proto::rr::rdata::NS;

        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("child.example.").expect("test name should parse"),
            RecordType::NS,
        ));
        message.add_authority(hickory_proto::rr::Record::from_rdata(
            Name::from_ascii("child.example.").expect("test name should parse"),
            300,
            RData::NS(NS(
                Name::from_ascii("NS1.Child.Example.").expect("test name should parse")
            )),
        ));
        let result = WriterResult::new("www.child.example.", message);
        let mut output = Vec::new();

        write_json_result(&mut output, &result).expect("json result should write");

        let value: serde_json::Value =
            serde_json::from_slice(&output).expect("output should be JSON");
        assert_eq!(value["name"], "www.child.example.");
        assert_eq!(value["ns_records"][0]["name"], "child.example.");
        assert_eq!(value["ns_records"][0]["rtype"], "NS");
        assert_eq!(value["ns_records"][0]["data"], "ns1.child.example.");
    }


    #[test]
    fn answers_only_keeps_terminal_ptr_after_cname_owner_change() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("1.0.0.127.in-addr.arpa.").expect("test name should parse"),
            RecordType::PTR,
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("1.0-28.0.0.127.in-addr.arpa.").expect("classless owner should parse"),
            300,
            RData::PTR(PTR(
                Name::from_ascii("Host.Example.").expect("PTR target should parse")
            )),
        ));
        let result = WriterResult::new("1.0.0.127.in-addr.arpa.", message);

        assert!(result_has_requested_answer(&result, RecordType::PTR));
    }

    #[test]
    fn answers_only_rejects_nodata_and_other_answer_types() {
        let empty = WriterResult::new(
            "1.0.0.127.in-addr.arpa.",
            Message::new(7, MessageType::Response, OpCode::Query),
        );
        assert!(!result_has_requested_answer(&empty, RecordType::PTR));

        let mut message = Message::new(8, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.").expect("owner should parse"),
            300,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        let other = WriterResult::new("example.", message);
        assert!(!result_has_requested_answer(&other, RecordType::PTR));
    }
}
