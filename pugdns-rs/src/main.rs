use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;

use anyhow::{Context, Result};
use clap::Parser;
use pugdns_rs::config::{Config, generate_example_config};
use pugdns_rs::doctor::{render_doctor, run_doctor};
use pugdns_rs::input::{DomainSource, read_items_from_file};
use pugdns_rs::report::{build_report, render_summary, write_metrics};
use pugdns_rs::xdp_scan::{run_iterative_xdp_scan, run_recursive_xdp_scan};
use tracing_subscriber::EnvFilter;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BUILD_TIME: &str = "unknown";
const GIT_COMMIT: &str = "unknown";

#[derive(Debug, Parser)]
#[command(name = "pugdns-rs", version, about = "Rust DNS scanner for pugdns")]
struct Cli {
    #[arg(long)]
    domains: Option<PathBuf>,
    #[arg(long)]
    nameservers: Option<PathBuf>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long = "generate-config")]
    generate_config: Option<PathBuf>,
    #[arg(long)]
    doctor: bool,
    #[arg(long = "show-effective-config")]
    show_effective_config: bool,
    #[arg(long = "dry-run")]
    dry_run: bool,
    #[arg(long)]
    verbose: bool,
    #[arg(long)]
    quiet: bool,
    #[arg(long = "loglevel")]
    log_level: Option<String>,
    #[arg(long = "stats-interval")]
    stats_interval: Option<String>,
    #[arg(long)]
    progress: Option<String>,
    #[arg(long)]
    summary: Option<String>,
    #[arg(long)]
    color: Option<String>,
    #[arg(long = "interface")]
    nic: Option<String>,
    #[arg(long = "queue")]
    queue_id: Option<u32>,
    #[arg(long = "srcmac")]
    src_mac: Option<String>,
    #[arg(long = "dstmac")]
    dst_mac: Option<String>,
    #[arg(long = "srcip")]
    src_ip: Option<String>,
    #[arg(long = "xdp-mode")]
    xdp_mode: Option<String>,
    #[arg(long = "resolve-mode")]
    resolve_mode: Option<String>,
    #[arg(long = "retry-timeout", value_parser = parse_duration)]
    retry_timeout: Option<std::time::Duration>,
    #[arg(long = "retries")]
    retries: Option<usize>,
    #[arg(long = "max-retries")]
    max_retries: Option<usize>,
    #[arg(long = "iterative-cname")]
    iterative_cname: Option<String>,
    #[arg(long = "output")]
    output_file: Option<String>,
    #[arg(long = "output-mode")]
    output_mode: Option<String>,
    #[arg(long = "metrics-file")]
    metrics_file: Option<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(source) => {
            eprintln!("{source:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<u8> {
    let cli = Cli::parse_from(normalize_go_style_flags(std::env::args()));
    if let Some(path) = &cli.generate_config {
        generate_example_config(path).with_context(|| {
            format!("generating example config at {}", path.display())
        })?;
        println!("Example configuration written to {}", path.display());
        return Ok(0);
    }

    let mut config = if let Some(path) = &cli.config {
        Config::load_file(path).with_context(|| format!("loading config {}", path.display()))?
    } else {
        Config::default()
    };
    apply_environment(&mut config);
    apply_cli(&mut config, &cli)?;
    configure_logging(&config, cli.log_level.as_deref());

    if config.nic.is_empty() && let Some(interface) = default_interface()? {
        config.nic = interface;
    }
    config.validate()?;

    let source = build_source(&config, cli.domains.clone());
    if cli.show_effective_config {
        println!("{}", serde_json::to_string_pretty(&config)?);
        return Ok(0);
    }
    if cli.doctor || config.dry_run {
        let checks = run_doctor(&config, source.as_ref());
        return Ok(render_doctor(&checks) as u8);
    }
    let source = source.context("must provide a domain via -domain or a list via -domains")?;
    let total_domains = source.count()?;
    let started_at = SystemTime::now();

    let scan = match config.resolve_mode.as_str() {
        "recursive" => run_recursive_xdp_scan(&mut config, source, total_domains)?,
        "iterative" => run_iterative_xdp_scan(&mut config, source, total_domains)?,
        _ => unreachable!("config validation restricts resolve_mode"),
    };
    let finished_at = SystemTime::now();
    let report = build_report(
        &config,
        started_at,
        finished_at,
        scan.counters,
        scan.network,
        scan.writer,
        scan.iterative,
        VERSION,
        BUILD_TIME,
        GIT_COMMIT,
    );
    if !config.metrics_file.is_empty() {
        write_metrics(&config.metrics_file, &report)
            .with_context(|| format!("writing metrics {}", config.metrics_file))?;
    }
    render_summary(&config, &report);
    Ok(0)
}

fn apply_environment(config: &mut Config) {
    if let Ok(interface) = std::env::var("PUGDNS_INTERFACE")
        && !interface.trim().is_empty()
    {
        config.nic = interface;
    }
    if let Ok(nameservers) = std::env::var("PUGDNS_NAMESERVERS") {
        let parsed = nameservers
            .split([',', ' ', '\n', '\t'])
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect::<Vec<String>>();
        if !parsed.is_empty() {
            config.nameservers = parsed;
        }
    }
    if let Ok(value) = std::env::var("PUGDNS_AUTHORITY_COOLDOWN_TIMEOUTS")
        && let Ok(parsed) = value.parse::<u32>()
        && parsed > 0
    {
        config.iterative_authority_cooldown_timeouts = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ADDRESS_TIMEOUT_FALLBACK") {
        config.iterative_referral_address_timeout_fallback =
            matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
    }
}

fn apply_cli(config: &mut Config, cli: &Cli) -> Result<()> {
    if let Some(path) = &cli.nameservers {
        config.nameservers = read_items_from_file(path)
            .with_context(|| format!("reading nameservers {}", path.display()))?;
    }
    if let Some(value) = &cli.domain {
        config.domain = value.clone();
    }
    assign_string(&mut config.nic, &cli.nic);
    assign_copy(&mut config.queue_id, cli.queue_id);
    assign_string(&mut config.src_mac, &cli.src_mac);
    assign_string(&mut config.dst_mac, &cli.dst_mac);
    assign_string(&mut config.src_ip, &cli.src_ip);
    assign_string(&mut config.xdp_mode, &cli.xdp_mode);
    assign_string(&mut config.resolve_mode, &cli.resolve_mode);
    assign_copy(&mut config.retry_timeout, cli.retry_timeout);
    assign_copy(&mut config.retries, cli.max_retries.or(cli.retries));
    assign_string(&mut config.iterative_cname, &cli.iterative_cname);
    assign_string(&mut config.output_file, &cli.output_file);
    assign_string(&mut config.output_mode, &cli.output_mode);
    assign_string(&mut config.metrics_file, &cli.metrics_file);
    assign_string(&mut config.stats_interval, &cli.stats_interval);
    assign_string(&mut config.progress, &cli.progress);
    assign_string(&mut config.summary, &cli.summary);
    assign_string(&mut config.color, &cli.color);
    if cli.verbose {
        config.verbose = true;
    }
    if cli.quiet {
        config.quiet = true;
        config.progress = "none".to_owned();
        config.summary = "none".to_owned();
    }
    if cli.dry_run {
        config.dry_run = true;
    }
    Ok(())
}

fn build_source(config: &Config, domains_file: Option<PathBuf>) -> Option<DomainSource> {
    if let Some(path) = domains_file {
        return Some(DomainSource::file(path));
    }
    if !config.domain.trim().is_empty() {
        return Some(DomainSource::inline(vec![config.domain.clone()]));
    }
    None
}

fn configure_logging(config: &Config, log_level: Option<&str>) {
    let level = if config.quiet {
        "error"
    } else if config.verbose {
        "debug"
    } else {
        log_level.unwrap_or("info")
    };
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn parse_duration(value: &str) -> std::result::Result<std::time::Duration, String> {
    humantime::parse_duration(value).map_err(|source| source.to_string())
}

fn normalize_go_style_flags(args: impl IntoIterator<Item = String>) -> Vec<String> {
    args.into_iter()
        .map(|arg| {
            if arg.starts_with("--") || !arg.starts_with('-') || arg == "-" || arg.len() == 2 {
                arg
            } else {
                format!("-{arg}")
            }
        })
        .collect()
}

fn assign_string(target: &mut String, value: &Option<String>) {
    if let Some(value) = value {
        *target = value.clone();
    }
}

fn assign_copy<T: Copy>(target: &mut T, value: Option<T>) {
    if let Some(value) = value {
        *target = value;
    }
}

fn default_interface() -> Result<Option<String>> {
    let route = fs::read_to_string("/proc/net/route").context("reading /proc/net/route")?;
    for line in route.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<&str>>();
        if fields.len() > 1 && fields[1] == "00000000" {
            return Ok(Some(fields[0].to_owned()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn cli_keeps_common_scan_controls() {
        let cli = Cli::try_parse_from([
            "pugdns-rs",
            "--domains",
            "domains.txt",
            "--nameservers",
            "resolvers.txt",
            "--interface",
            "eth0",
            "--resolve-mode",
            "iterative",
            "--iterative-cname",
            "chase",
            "--retry-timeout",
            "500ms",
            "--max-retries",
            "3",
            "--output",
            "results.jsonl",
            "--output-mode",
            "names",
            "--metrics-file",
            "metrics.json",
            "--summary",
            "json",
            "--progress",
            "none",
            "--quiet",
        ])
        .expect("common scan flags should parse");

        assert_eq!(cli.domains, Some(PathBuf::from("domains.txt")));
        assert_eq!(cli.nameservers, Some(PathBuf::from("resolvers.txt")));
        assert_eq!(cli.nic, Some("eth0".to_owned()));
        assert_eq!(cli.resolve_mode, Some("iterative".to_owned()));
        assert_eq!(cli.iterative_cname, Some("chase".to_owned()));
        assert_eq!(cli.max_retries, Some(3));
        assert_eq!(cli.output_mode, Some("names".to_owned()));
        assert!(cli.quiet);
    }

    #[test]
    fn cli_rejects_internal_tuning_flags() {
        for flag in [
            "--advanced-help",
            "--perf-timings",
            "--iterative-workers",
            "--iterative-hedge-delay",
            "--maxbatch",
            "--inflight",
            "--poll",
            "--tx-batch-max",
            "--adaptive-min-inflight",
            "--adaptive-trace-file",
        ] {
            let error = Cli::try_parse_from(["pugdns-rs", flag, "1"])
                .expect_err("internal tuning flag should not be exposed");
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
    }
}
