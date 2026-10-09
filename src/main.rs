use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;

use anyhow::{Context, Result};
use clap::Parser;
use pugdns::config::{Config, QueryType, generate_example_config};
use pugdns::doctor::{render_doctor, run_doctor};
use pugdns::input::{DomainSource, read_items_from_file};
use pugdns::report::{build_report, render_summary, write_metrics};
use pugdns::udp_transport::run_iterative_udp_scan;
use pugdns::xdp_scan::{run_iterative_xdp_scan, run_recursive_xdp_scan};
use tracing_subscriber::EnvFilter;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BUILD_TIME: &str = "unknown";
const GIT_COMMIT: &str = "unknown";
const HELP_TEMPLATE: &str =
    "{name} {version}\n{about}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}";
const AFTER_HELP: &str = "Examples:\n  sudo pugdns --domains domains.txt --nameservers resolvers.txt\n  sudo pugdns --domain example.com --nameservers resolvers.txt\n  sudo pugdns --doctor --interface eth0 --domains domains.txt\n  sudo pugdns --domains domains.txt --summary json --quiet\n\nTip: start with --doctor if AF_XDP setup fails or no results are written.";

#[derive(Debug, Parser)]
#[command(
    name = "pugdns",
    version,
    about = "Fast DNS scanner with AF_XDP packet I/O",
    long_about = "pugdns scans domains quickly using AF_XDP. Provide a domain list and resolver list, or run --doctor to check the host setup before scanning.",
    help_template = HELP_TEMPLATE,
    after_help = AFTER_HELP,
    disable_help_subcommand = true,
    next_line_help = false
)]
struct Cli {
    #[arg(
        short = 'd',
        long,
        value_name = "FILE",
        help_heading = "Input",
        help = "Domain list, one name per line"
    )]
    domains: Option<PathBuf>,
    #[arg(
        short = 'n',
        long,
        value_name = "FILE",
        help_heading = "Input",
        help = "Resolver list, one IPv4 address per line"
    )]
    nameservers: Option<PathBuf>,
    #[arg(
        short = 'c',
        long,
        value_name = "FILE",
        help_heading = "Input",
        help = "Load YAML or JSON configuration"
    )]
    config: Option<PathBuf>,
    #[arg(
        long,
        value_name = "NAME",
        help_heading = "Input",
        help = "Scan one domain instead of a file"
    )]
    domain: Option<String>,
    #[arg(
        long = "generate-config",
        value_name = "FILE",
        help_heading = "Setup",
        help = "Write an example configuration file"
    )]
    generate_config: Option<PathBuf>,
    #[arg(
        long,
        help_heading = "Setup",
        help = "Check inputs, network, AF_XDP, and BPF setup without scanning"
    )]
    doctor: bool,
    #[arg(long = "show-effective-config", hide = true)]
    show_effective_config: bool,
    #[arg(
        long = "dry-run",
        help_heading = "Setup",
        help = "Validate setup without sending packets"
    )]
    dry_run: bool,
    #[arg(
        short = 'v',
        long,
        help_heading = "Output",
        help = "Show detailed logs and debug counters"
    )]
    verbose: bool,
    #[arg(
        short = 'q',
        long,
        help_heading = "Output",
        help = "Suppress progress, routine logs, and text summary"
    )]
    quiet: bool,
    #[arg(long = "loglevel", value_name = "LEVEL", hide = true)]
    log_level: Option<String>,
    #[arg(long = "stats-interval", value_name = "DURATION", hide = true)]
    stats_interval: Option<String>,
    #[arg(
        long,
        value_name = "MODE",
        help_heading = "Output",
        help = "Progress display: auto, plain, or none"
    )]
    progress: Option<String>,
    #[arg(
        long,
        value_name = "MODE",
        help_heading = "Output",
        help = "Final summary: text, json, or none"
    )]
    summary: Option<String>,
    #[arg(long, value_name = "WHEN", hide = true)]
    color: Option<String>,
    #[arg(
        short = 'i',
        long = "interface",
        value_name = "NAME",
        help_heading = "Network",
        help = "Network interface; auto-detected when omitted"
    )]
    nic: Option<String>,
    #[arg(long = "queue", value_name = "ID", hide = true)]
    queue_id: Option<u32>,
    #[arg(long = "srcmac", value_name = "MAC", hide = true)]
    src_mac: Option<String>,
    #[arg(long = "dstmac", value_name = "MAC", hide = true)]
    dst_mac: Option<String>,
    #[arg(long = "srcip", value_name = "IP", hide = true)]
    src_ip: Option<String>,
    #[arg(
        long = "xdp-mode",
        value_name = "MODE",
        help_heading = "Network",
        help = "XDP attach mode: generic, driver, or auto"
    )]
    xdp_mode: Option<String>,
    #[arg(
        long = "transport",
        value_name = "MODE",
        help_heading = "Network",
        help = "Packet transport: xdp (AF_XDP) or udp (kernel sockets, iterative only)"
    )]
    transport: Option<String>,
    #[arg(
        long = "resolve-mode",
        value_name = "MODE",
        help_heading = "Scan",
        help = "Resolver mode: recursive or iterative"
    )]
    resolve_mode: Option<String>,
    #[arg(
        long = "query-type",
        value_name = "TYPE",
        help_heading = "Scan",
        help = "DNS query type: A, AAAA, or PTR"
    )]
    query_type: Option<QueryType>,
    #[arg(
        long = "authority-profile",
        value_name = "PROFILE",
        help_heading = "Scan",
        help = "Authority limits: fast-bounded, respectful, or lab"
    )]
    authority_profile: Option<String>,
    #[arg(long = "retry-timeout", value_name = "DURATION", value_parser = parse_duration, help_heading = "Scan", help = "Retry timeout, such as 1s or 500ms")]
    retry_timeout: Option<std::time::Duration>,
    #[arg(long = "retries", value_name = "N", hide = true)]
    retries: Option<usize>,
    #[arg(
        long = "max-retries",
        value_name = "N",
        help_heading = "Scan",
        help = "Retries per domain"
    )]
    max_retries: Option<usize>,
    #[arg(
        long = "iterative-cname",
        value_name = "MODE",
        help_heading = "Scan",
        help = "Iterative CNAME handling: stop or chase"
    )]
    iterative_cname: Option<String>,
    #[arg(
        long = "iterative-zone-breaker-min-timeouts",
        value_name = "N",
        help_heading = "Scan",
        help = "Unanswered batches before a dead zone's breaker may open; 0 disables"
    )]
    iterative_zone_breaker_min_timeouts: Option<u32>,
    #[arg(
        long = "iterative-zone-breaker-max-success-ratio",
        value_name = "RATIO",
        help_heading = "Scan",
        help = "Highest answered-batch ratio at which a zone breaker opens"
    )]
    iterative_zone_breaker_max_success_ratio: Option<f64>,
    #[arg(
        long = "iterative-zone-breaker-probes",
        value_name = "N",
        help_heading = "Scan",
        help = "Probe batches in flight for a zone whose breaker is open"
    )]
    iterative_zone_breaker_probes: Option<u32>,
    #[arg(long = "iterative-zone-escalation-window", value_name = "DURATION", value_parser = parse_duration, help_heading = "Scan", help = "Stop escalating to more servers of a zone unanswered for this long")]
    iterative_zone_escalation_window: Option<std::time::Duration>,
    #[arg(
        long = "iterative-zone-escalation-min-timeouts",
        value_name = "N",
        help_heading = "Scan",
        help = "Unanswered batches since a zone's last answer before escalation stops; 0 disables"
    )]
    iterative_zone_escalation_min_timeouts: Option<u32>,
    #[arg(long = "iterative-dead-zone-ttl", value_name = "DURATION", value_parser = parse_duration, help_heading = "Scan", help = "Lifetime of dead zones in the warm-cache health sidecar")]
    iterative_dead_zone_ttl: Option<std::time::Duration>,
    #[arg(
        long = "warm-cache-file",
        value_name = "FILE",
        help_heading = "Scan",
        help = "Persistent iterative resolver cache file"
    )]
    warm_cache_file: Option<String>,
    #[arg(
        long = "no-warm-cache",
        help_heading = "Scan",
        help = "Disable persistent iterative resolver cache"
    )]
    no_warm_cache: bool,
    #[arg(
        long = "blacklist-cidrs",
        value_name = "FILE",
        help_heading = "Scan",
        help = "CIDR denylist for iterative authority IPs"
    )]
    blacklist_cidrs: Option<PathBuf>,
    #[arg(
        short = 'o',
        long = "output",
        value_name = "FILE",
        help_heading = "Output",
        help = "Result file; empty value disables output"
    )]
    output_file: Option<String>,
    #[arg(
        long = "output-mode",
        value_name = "MODE",
        help_heading = "Output",
        help = "Result format: json or names"
    )]
    output_mode: Option<String>,
    #[arg(
        long = "answers-only",
        help_heading = "Output",
        help = "Write JSON only when the requested type is answered"
    )]
    answers_only: bool,
    #[arg(
        long = "metrics-file",
        value_name = "FILE",
        help_heading = "Output",
        help = "Write detailed metrics JSON to a file"
    )]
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
        generate_example_config(path)
            .with_context(|| format!("generating example config at {}", path.display()))?;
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

    // The UDP transport sends through kernel sockets and never touches the NIC.
    if config.nic.is_empty()
        && !config.transport.trim().eq_ignore_ascii_case("udp")
        && let Some(interface) = default_interface()?
    {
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
        "iterative" if config.transport == "udp" => {
            run_iterative_udp_scan(&mut config, source, total_domains)?
        }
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
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_AUTH_TIMEOUT")
        && let Ok(parsed) = parse_duration(&value)
    {
        config.iterative_auth_timeout = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ZONE_BREAKER_MIN_TIMEOUTS")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.iterative_zone_breaker_min_timeouts = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ZONE_BREAKER_MAX_SUCCESS_RATIO")
        && let Ok(parsed) = value.parse::<f64>()
    {
        config.iterative_zone_breaker_max_success_ratio = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ZONE_BREAKER_PROBES")
        && let Ok(parsed) = value.parse::<u32>()
        && parsed > 0
    {
        config.iterative_zone_breaker_probes = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ZONE_ESCALATION_WINDOW")
        && let Ok(parsed) = parse_duration(&value)
    {
        config.iterative_zone_escalation_window = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ZONE_ESCALATION_MIN_TIMEOUTS")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.iterative_zone_escalation_min_timeouts = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_DEAD_ZONE_TTL")
        && let Ok(parsed) = parse_duration(&value)
    {
        config.iterative_dead_zone_ttl = parsed;
    }
    // Iterative throughput is concurrency/latency bound: the worker count caps how
    // many domains are in flight at once. Overridable so it can be tuned per host
    // without a rebuild.
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_WORKERS")
        && let Ok(parsed) = value.parse::<usize>()
        && parsed > 0
    {
        config.iterative_workers = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_FANOUT")
        && let Ok(parsed) = value.parse::<usize>()
    {
        config.iterative_authority_fanout = parsed;
    }
    // The evented/fused engines cap in-flight domains at `inflight_limit`. It is
    // deliberately not a CLI flag, but the deployment needs it tunable because the
    // fused admission window is derived from it.
    if let Ok(value) = std::env::var("PUGDNS_INFLIGHT_LIMIT")
        && let Ok(parsed) = value.parse::<usize>()
        && parsed > 0
    {
        config.inflight_limit = parsed;
    }
    // Authority budgets are what actually bound iterative throughput once the
    // window is large enough: measured runs peg `authority_ip_in_flight_high_water`
    // at the per-IP cap. Expose the three key spaces so they can be tuned and
    // A/B-tested without a rebuild. Zero keeps the `authority_profile` default.
    if let Ok(value) = std::env::var("PUGDNS_AUTHORITY_IP_QPS")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.authority_ip_qps = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_AUTHORITY_IP_BURST")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.authority_ip_burst = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_AUTHORITY_IP_INFLIGHT")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.authority_ip_inflight = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_AUTHORITY_PREFIX_QPS")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.authority_prefix_qps = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_AUTHORITY_PREFIX_INFLIGHT")
        && let Ok(parsed) = value.parse::<u32>()
    {
        config.authority_prefix_inflight = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_TLD_FANOUT")
        && let Ok(parsed) = value.parse::<usize>()
    {
        config.iterative_tld_authority_fanout = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_DYNAMIC_AUTH_TIMEOUT")
        && let Some(parsed) = parse_env_bool(&value)
    {
        config.iterative_dynamic_auth_timeout = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ADDR_COALESCE")
        && let Some(parsed) = parse_env_bool(&value)
    {
        config.iterative_addr_coalesce = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_NXDOMAIN_CUT")
        && let Some(parsed) = parse_env_bool(&value)
    {
        config.iterative_nxdomain_cut = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ADDR_COALESCE_WAIT")
        && let Ok(parsed) = parse_duration(&value)
    {
        config.iterative_addr_coalesce_wait = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_REFERRAL_IMMEDIATE_SERVERS")
        && let Ok(parsed) = value.parse::<usize>()
    {
        config.iterative_referral_immediate_servers = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_AUTH_FANOUT")
        && let Ok(parsed) = value.parse::<usize>()
    {
        config.iterative_auth_authority_fanout = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_HEDGE_DELAY")
        && let Ok(parsed) = parse_duration(&value)
    {
        config.iterative_hedge_delay = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_REFERRAL_ADDRESS_TIMEOUT")
        && let Ok(parsed) = parse_duration(&value)
    {
        config.iterative_referral_address_timeout = parsed;
    }
    if let Ok(value) = std::env::var("PUGDNS_ITERATIVE_ADDRESS_TIMEOUT_FALLBACK") {
        config.iterative_referral_address_timeout_fallback =
            matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
    }
    if let Ok(value) = std::env::var("PUGDNS_TRANSPORT")
        && !value.trim().is_empty()
    {
        config.transport = value;
    }
    if let Ok(value) = std::env::var("PUGDNS_UDP_SOCKETS")
        && let Ok(parsed) = value.parse::<usize>()
    {
        config.udp_sockets = parsed;
    }
}

fn apply_cli(config: &mut Config, cli: &Cli) -> Result<()> {
    if let Some(path) = &cli.nameservers {
        config.nameservers = read_items_from_file(path)
            .with_context(|| format!("reading nameservers {}", path.display()))?;
    }
    if let Some(path) = &cli.blacklist_cidrs {
        config.authority_deny_ips.extend(
            read_items_from_file(path)
                .with_context(|| format!("reading CIDR blacklist {}", path.display()))?,
        );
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
    assign_string(&mut config.transport, &cli.transport);
    assign_string(&mut config.resolve_mode, &cli.resolve_mode);
    assign_copy(&mut config.query_type, cli.query_type);
    if cli.authority_profile.is_some() {
        clear_authority_limit_overrides(config);
        assign_string(&mut config.authority_profile, &cli.authority_profile);
    }
    assign_copy(&mut config.retry_timeout, cli.retry_timeout);
    assign_copy(&mut config.retries, cli.max_retries.or(cli.retries));
    assign_string(&mut config.iterative_cname, &cli.iterative_cname);
    assign_copy(
        &mut config.iterative_zone_breaker_min_timeouts,
        cli.iterative_zone_breaker_min_timeouts,
    );
    assign_copy(
        &mut config.iterative_zone_breaker_max_success_ratio,
        cli.iterative_zone_breaker_max_success_ratio,
    );
    assign_copy(
        &mut config.iterative_zone_breaker_probes,
        cli.iterative_zone_breaker_probes,
    );
    assign_copy(
        &mut config.iterative_zone_escalation_window,
        cli.iterative_zone_escalation_window,
    );
    assign_copy(
        &mut config.iterative_zone_escalation_min_timeouts,
        cli.iterative_zone_escalation_min_timeouts,
    );
    assign_copy(&mut config.iterative_dead_zone_ttl, cli.iterative_dead_zone_ttl);
    assign_string(&mut config.warm_cache_file, &cli.warm_cache_file);
    assign_string(&mut config.output_file, &cli.output_file);
    assign_string(&mut config.output_mode, &cli.output_mode);
    assign_string(&mut config.metrics_file, &cli.metrics_file);
    assign_string(&mut config.stats_interval, &cli.stats_interval);
    assign_string(&mut config.progress, &cli.progress);
    assign_string(&mut config.summary, &cli.summary);
    assign_string(&mut config.color, &cli.color);
    if cli.answers_only {
        config.answers_only = true;
    }
    if cli.verbose {
        config.verbose = true;
    }
    if cli.quiet {
        config.quiet = true;
        config.progress = "none".to_owned();
        if cli.summary.is_none() {
            config.summary = "none".to_owned();
        }
    }
    if cli.no_warm_cache {
        config.warm_cache_enabled = false;
    }
    if cli.dry_run {
        config.dry_run = true;
    }
    Ok(())
}

fn clear_authority_limit_overrides(config: &mut Config) {
    config.authority_ip_qps = 0;
    config.authority_ip_burst = 0;
    config.authority_ip_inflight = 0;
    config.authority_prefix_qps = 0;
    config.authority_prefix_burst = 0;
    config.authority_prefix_inflight = 0;
    config.authority_zone_qps = 0;
    config.authority_zone_burst = 0;
    config.authority_zone_inflight = 0;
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

fn parse_env_bool(value: &str) -> Option<bool> {
    match value.trim() {
        "1" | "true" | "TRUE" | "yes" | "on" => Some(true),
        "0" | "false" | "FALSE" | "no" | "off" => Some(false),
        _ => None,
    }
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
            "pugdns",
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
            "--warm-cache-file",
            "cache.json",
            "--no-warm-cache",
            "--blacklist-cidrs",
            "blacklist.txt",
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
        assert_eq!(cli.warm_cache_file, Some("cache.json".to_owned()));
        assert!(cli.no_warm_cache);
        assert_eq!(cli.blacklist_cidrs, Some(PathBuf::from("blacklist.txt")));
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
            let error = Cli::try_parse_from(["pugdns", flag, "1"])
                .expect_err("internal tuning flag should not be exposed");
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
    }
    #[test]
    fn cli_accepts_supported_query_types_and_rejects_unknown_types() {
        for (value, expected) in [
            ("A", QueryType::A),
            ("AAAA", QueryType::Aaaa),
            ("PTR", QueryType::Ptr),
        ] {
            let cli = Cli::try_parse_from(["pugdns", "--query-type", value])
                .expect("supported query type should parse");
            assert_eq!(cli.query_type, Some(expected));
        }

        let error = Cli::try_parse_from(["pugdns", "--query-type", "MX"])
            .expect_err("unsupported query type should be rejected");
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn explicit_authority_profile_replaces_environment_overrides() {
        let cli = Cli::try_parse_from([
            "pugdns",
            "--authority-profile",
            "respectful",
            "--answers-only",
        ])
        .expect("worker-facing flags should parse");
        let mut config = Config::default();

        apply_cli(&mut config, &cli).expect("CLI should apply");
        config
            .validate()
            .expect("respectful config should validate");

        assert_eq!(config.authority_profile, "respectful");
        assert_eq!(config.authority_ip_qps, 50);
        assert_eq!(config.authority_ip_burst, 100);
        assert_eq!(config.authority_ip_inflight, 32);
        assert_eq!(config.authority_prefix_qps, 200);
        assert_eq!(config.authority_prefix_burst, 400);
        assert_eq!(config.authority_prefix_inflight, 128);
        assert_eq!(config.authority_zone_qps, 100);
        assert_eq!(config.authority_zone_burst, 200);
        assert_eq!(config.authority_zone_inflight, 64);
        assert!(config.answers_only);
    }
}
