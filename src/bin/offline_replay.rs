//! Explicit, network-free fixture route through the real input, wire and output APIs.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Parser;
use hickory_proto::op::{MessageType, OpCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use pugdns::config::Config;
use pugdns::dns_wire::{QueryOptions, query_payload_capacity, write_query_payload};
use pugdns::dnsmsg::{
    JsonDnsRecord, hickory_name_matches, normalize_dns_name_owned, parse_message,
    response_code_u16,
};
use pugdns::input::{DomainSource, normalize_domain_line};
use pugdns::output::{ResultWriter, WriterResult};
use serde::Deserialize;
use serde_json::json;

#[derive(Parser)]
#[command(name = "pugdns-offline", about = "Replay explicit DNS wire fixtures without networking")]
struct Cli {
    #[arg(long)]
    domains: PathBuf,
    #[arg(long)]
    output: String,
    #[arg(long, default_value = "json", value_parser = ["json"])]
    output_mode: String,
    #[arg(long)]
    interface: Option<String>,
    #[arg(long)]
    nameservers: Option<PathBuf>,
    #[arg(long, default_value = "iterative", value_parser = ["iterative", "recursive"])]
    resolve_mode: String,
    #[arg(long, value_parser = ["stop", "chase"])]
    iterative_cname: Option<String>,
    #[arg(long)]
    max_retries: Option<usize>,
    #[arg(long, value_parser = humantime::parse_duration)]
    retry_timeout: Option<std::time::Duration>,
    #[arg(long)]
    quiet: bool,
    #[arg(long, default_value = "json", value_parser = ["json", "text", "none"])]
    summary: String,
    #[arg(long, value_parser = ["auto", "plain", "none"])]
    progress: Option<String>,
    #[arg(long, value_parser = ["auto", "always", "never"])]
    color: Option<String>,
    #[arg(long)]
    metrics_file: Option<PathBuf>,
    #[arg(long)]
    no_warm_cache: bool,
    #[arg(long)]
    blacklist_cidrs: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureRow {
    name: String,
    // Unlike a plain Option field, this must be present, even when null.
    #[serde(deserialize_with = "required_nullable_wire")]
    wire_base64: Option<String>,
    #[serde(default)]
    discovered_ns: Vec<FixtureNs>,
}

fn required_nullable_wire<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureNs {
    name: String,
    rtype: String,
    data: String,
    ttl: u32,
}

struct Fixture {
    wire: Option<Vec<u8>>,
    discovered_ns: Vec<JsonDnsRecord>,
    requested: bool,
}

#[derive(Default)]
struct Counts {
    input_count: u64,
    responded: u64,
    nonresponses: u64,
    rejected: u64,
    query_bytes: u64,
}

fn main() -> Result<()> {
    let total_start = Instant::now();
    // Match the normal binary's Go-style long-option compatibility. No config
    // files, environment tuning, resolver discovery or scan routines are used.
    let cli = Cli::parse_from(std::env::args().map(|arg| {
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
            format!("-{arg}")
        } else {
            arg
        }
    }));
    ensure!(!cli.output.is_empty(), "--output must name an output file");
    ensure!(!cli.domains.as_os_str().is_empty(), "--domains must name an input file");
    if let Some(path) = &cli.metrics_file {
        ensure!(!path.as_os_str().is_empty(), "--metrics-file must not be empty");
        ensure!(path != &PathBuf::from(&cli.output), "metrics and DNS output paths must differ");
    }
    let fixture_path = std::env::var_os("PUGDNS_OFFLINE_RESPONSES")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .context("PUGDNS_OFFLINE_RESPONSES must explicitly name a JSONL wire fixture")?;

    let fixture_start = Instant::now();
    let mut fixtures = load_fixtures(&fixture_path)?;
    let fixture_setup_seconds = fixture_start.elapsed().as_secs_f64();
    let input_start = Instant::now();
    let mut domains = Vec::new();
    DomainSource::file(&cli.domains).for_each(|name| {
        domains.push(normalize_dns_name_owned(name));
        Ok(())
    })?;
    let input_setup_seconds = input_start.elapsed().as_secs_f64();

    // Only output settings are overridden. In particular, response-code filters
    // remain empty and answers-only remains false, preserving every fixed reply.
    let mut config = Config::default();
    config.output_file = cli.output;
    config.output_mode = cli.output_mode;
    let processing_start = Instant::now();
    let writer = ResultWriter::start(&config)?;
    let processed = process_inputs(
        domains,
        &mut fixtures,
        &writer,
        cli.resolve_mode == "recursive",
    );
    let processing_seconds = processing_start.elapsed().as_secs_f64();
    // The producer and writer overlap above. Only the remaining join/flush time
    // is another stage; it must not be presented as the writer's total work.
    let drain_start = Instant::now();
    let finished = writer.finish();
    let writer_drain_seconds = drain_start.elapsed().as_secs_f64();
    let stats = finished?;
    let counts = processed?;
    let summary = json!({"offline": {
        "input_count": counts.input_count,
        "responded": counts.responded,
        "nonresponses": counts.nonresponses,
        "rejected": counts.rejected,
        "saved": stats.saved,
        "ns_saved": stats.ns_saved,
        "writer_errors": stats.errors,
        "writer_skipped": stats.skipped,
        "query_bytes": counts.query_bytes,
        "elapsed_seconds": total_start.elapsed().as_secs_f64(),
        "timings": {
            "fixture_setup_seconds": fixture_setup_seconds,
            "input_setup_seconds": input_setup_seconds,
            "processing_seconds": processing_seconds,
            "writer_drain_seconds": writer_drain_seconds
        }
    }});
    let summary_json = serde_json::to_vec(&summary)?;
    if let Some(path) = cli.metrics_file {
        fs::write(&path, &summary_json)
            .with_context(|| format!("writing offline metrics {}", path.display()))?;
    }
    // Offline summaries are always JSON, even if a compatibility caller passes
    // --summary none or --quiet. DNS results are only written by ResultWriter.
    println!("{}", std::str::from_utf8(&summary_json)?);
    ensure!(stats.errors == 0, "result writer reported {} errors", stats.errors);
    ensure!(stats.skipped == 0, "result writer unexpectedly skipped results");
    ensure!(stats.saved == counts.responded, "result writer did not save every response");
    Ok(())
}

fn load_fixtures(path: &PathBuf) -> Result<HashMap<String, Fixture>> {
    let file = File::open(path)
        .with_context(|| format!("opening offline fixture {}", path.display()))?;
    let mut fixtures = HashMap::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("reading fixture row {}", index + 1))?;
        let row: FixtureRow = serde_json::from_str(&line)
            .with_context(|| format!("decoding fixture row {}", index + 1))?;
        let name = normalize_domain_line(&row.name)
            .map(normalize_dns_name_owned)
            .with_context(|| format!("fixture row {} has no input name", index + 1))?;
        ensure!(!fixtures.contains_key(&name), "duplicate fixture name {name:?}");
        let wire = row.wire_base64.map(|encoded| {
            let wire = STANDARD.decode(encoded)
                .with_context(|| format!("invalid base64 for {name:?}"))?;
            ensure!((12..=65_535).contains(&wire.len()), "invalid DNS wire length for {name:?}");
            Ok::<_, anyhow::Error>(wire)
        }).transpose()?;
        let mut discovered_ns = Vec::with_capacity(row.discovered_ns.len());
        for record in row.discovered_ns {
            ensure!(record.rtype == "NS", "non-NS discovered record for {name:?}");
            let owner = normalize_dns_name_owned(record.name);
            let target = normalize_dns_name_owned(record.data);
            Name::from_ascii(&owner).with_context(|| format!("invalid NS owner for {name:?}"))?;
            Name::from_ascii(&target).with_context(|| format!("invalid NS target for {name:?}"))?;
            discovered_ns.push(JsonDnsRecord {
                name: owner,
                rtype: record.rtype,
                data: target,
                ttl: Some(record.ttl),
            });
        }
        fixtures.insert(name, Fixture { wire, discovered_ns, requested: false });
    }
    Ok(fixtures)
}

fn process_inputs(
    domains: Vec<String>,
    fixtures: &mut HashMap<String, Fixture>,
    writer: &ResultWriter,
    recursive: bool,
) -> Result<Counts> {
    let mut counts = Counts::default();
    let mut query = vec![0u8; 512];
    // This clone is scoped to processing and dropped before finish joins the
    // writer. Retaining it across finish would keep the channel open forever.
    let sender = writer.sender().context("result writer is closed")?;
    for name in domains {
        counts.input_count += 1;
        let fixture = fixtures.get_mut(&name)
            .with_context(|| format!("missing fixture for {name:?}"))?;
        fixture.requested = true;
        let dns_id = fixture.wire.as_ref()
            .map_or(0, |wire| u16::from_be_bytes([wire[0], wire[1]]));
        let capacity = query_payload_capacity(&name);
        if query.len() < capacity {
            query.resize(capacity, 0);
        }
        let encoded = write_query_payload(
            &mut query,
            &name,
            QueryOptions::new(dns_id, 1, recursive, 1232),
        );
        let query_len = match encoded {
            Ok(len) => len,
            Err(_) => {
                ensure!(fixture.wire.is_none() && fixture.discovered_ns.is_empty(),
                    "wire-rejected name {name:?} must have a null reply and no discovered records");
                counts.rejected += 1;
                continue;
            }
        };
        counts.query_bytes += query_len as u64;
        if let Some(wire) = &fixture.wire {
            let message = parse_message(wire)
                .with_context(|| format!("decoding DNS wire for {name:?}"))?;
            ensure!(message.metadata.message_type == MessageType::Response
                && message.metadata.op_code == OpCode::Query,
                "fixture is not a query response for {name:?}");
            ensure!(message.metadata.id == u16::from_be_bytes([query[0], query[1]]),
                "fixture transaction ID mismatch for {name:?}");
            ensure!(message.queries.len() == 1 && u16::from_be_bytes([wire[4], wire[5]]) == 1,
                "fixture must have exactly one question for {name:?}");
            let question = &message.queries[0];
            ensure!(hickory_name_matches(question.name(), &name)
                && question.query_type() == RecordType::A
                && question.query_class() == DNSClass::IN,
                "fixture question name/type/class mismatch for {name:?}");
            ensure!(response_code_u16(message.metadata.response_code) & 0x0f == u16::from(wire[3] & 0x0f),
                "decoded response code differs from wire for {name:?}");
            sender.send(WriterResult::new(name, message))?;
            counts.responded += 1;
        } else {
            counts.nonresponses += 1;
        }
        for record in &fixture.discovered_ns {
            sender.send_discovered_ns(record.clone())?;
        }
    }
    let unused = fixtures.values().filter(|fixture| !fixture.requested).count();
    if unused != 0 {
        bail!("fixture contains {unused} names absent from the input");
    }
    Ok(counts)
}
