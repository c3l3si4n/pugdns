use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::thread;

use crossbeam_channel::{Sender, bounded};
use hickory_proto::op::Message;
use serde::Serialize;
use thiserror::Error;

use crate::config::Config;
use crate::dnsmsg::{JsonDnsResult, response_code_u16};

const WRITER_QUEUE_CAPACITY: usize = 16_384;
const WRITER_BUFFER_BYTES: usize = 64 * 1024;

/// Result writer statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WriterStats {
    /// Results written to output.
    pub saved: u64,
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

/// Asynchronous result writer for pugdns output files.
#[derive(Debug)]
pub struct ResultWriter {
    sender: Option<Sender<WriterResult>>,
    handle: Option<thread::JoinHandle<WriterStats>>,
}

/// Cloneable sender for worker threads.
#[derive(Debug, Clone)]
pub struct ResultWriterSender {
    sender: Sender<WriterResult>,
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
        self.sender.send(result).map_err(|_| OutputError::Closed)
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
        let (sender, receiver) = bounded::<WriterResult>(WRITER_QUEUE_CAPACITY);
        let skip_codes: HashSet<u16> = config.skip_codes.iter().copied().collect();
        if config.output_file.is_empty() {
            let handle = thread::spawn(move || {
                let mut stats = WriterStats::default();
                for result in receiver {
                    let rcode = response_code_u16(result.message.metadata.response_code);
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
            for result in receiver {
                let rcode = response_code_u16(result.message.metadata.response_code);
                if skip_codes.contains(&rcode) {
                    stats.skipped += 1;
                    continue;
                }
                let write_result = if mode == "names" {
                    write_name_result(&mut writer, &result)
                } else {
                    write_json_result(&mut writer, &result)
                };
                match write_result {
                    Ok(()) => stats.saved += 1,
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
        sender.send(result).map_err(|_| OutputError::Closed)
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

fn write_name_result<W: Write>(writer: &mut W, result: &WriterResult) -> std::io::Result<()> {
    writer.write_all(result.fallback_name.as_bytes())?;
    writer.write_all(b"\n")
}

fn write_json_result<W: Write>(writer: &mut W, result: &WriterResult) -> std::io::Result<()> {
    let json = JsonDnsResult::from_message(&result.fallback_name, &result.message);
    serde_json::to_writer(&mut *writer, &json).map_err(std::io::Error::other)?;
    writer.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};

    #[test]
    fn names_mode_writes_requested_name_not_response_question() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("example.com.").expect("test name should parse"),
            RecordType::NS,
        ));
        let result = WriterResult::new("www.example.com.", message);
        let mut output = Vec::new();

        write_name_result(&mut output, &result).expect("name result should write");

        assert_eq!(
            String::from_utf8(output).expect("output should be UTF-8"),
            "www.example.com.\n"
        );
    }
}
