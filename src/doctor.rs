use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::config::Config;
use crate::input::DomainSource;

/// Doctor check status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DoctorStatus {
    /// Check passed.
    Pass,
    /// Check warns but does not necessarily block a run.
    Warn,
    /// Check failed.
    Fail,
    /// Check was skipped.
    Skip,
}

/// One doctor check result.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    /// Check name.
    pub name: String,
    /// Check status.
    pub status: DoctorStatus,
    /// Human-readable detail.
    pub detail: String,
}

/// Run setup and input checks.
///
/// # Arguments
///
/// * `config` - Runtime config.
/// * `source` - Optional domain source.
///
/// # Returns
///
/// Check results.
pub fn run_doctor(config: &Config, source: Option<&DomainSource>) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    add_privilege_check(&mut checks);
    add_interface_check(config, &mut checks);
    add_resolver_check(config, &mut checks);
    add_domain_check(source, &mut checks);
    add_output_check(&config.output_file, "output", &mut checks);
    add_output_check(&config.metrics_file, "metrics", &mut checks);
    checks
}

/// Render doctor checks and return an exit code.
///
/// # Arguments
///
/// * `checks` - Checks to render.
///
/// # Returns
///
/// Exit code compatible with process termination.
pub fn render_doctor(checks: &[DoctorCheck]) -> i32 {
    eprintln!("Setup check");
    let mut failed = false;
    for check in checks {
        if check.status == DoctorStatus::Fail {
            failed = true;
        }
        eprintln!(
            "[{}] {}: {}",
            status_text(check.status),
            check.name,
            check.detail
        );
    }
    if failed { 1 } else { 0 }
}

fn add_privilege_check(checks: &mut Vec<DoctorCheck>) {
    if effective_uid_is_root() {
        checks.push(check("privileges", DoctorStatus::Pass, "running as root"));
    } else {
        checks.push(check(
            "privileges",
            DoctorStatus::Fail,
            "AF_XDP/eBPF requires root or equivalent capabilities",
        ));
    }
}

fn add_interface_check(config: &Config, checks: &mut Vec<DoctorCheck>) {
    if config.nic.is_empty() {
        checks.push(check(
            "interface",
            DoctorStatus::Fail,
            "set --interface, or let pugdns auto-detect one from the default route",
        ));
        return;
    }
    let path = Path::new("/sys/class/net").join(&config.nic);
    if path.exists() {
        checks.push(check(
            "interface",
            DoctorStatus::Pass,
            format!("{} exists", config.nic),
        ));
    } else {
        checks.push(check(
            "interface",
            DoctorStatus::Fail,
            format!("{} not found", config.nic),
        ));
    }
}

fn add_resolver_check(config: &Config, checks: &mut Vec<DoctorCheck>) {
    if config.resolve_mode == "iterative" {
        checks.push(check(
            "root-hints",
            DoctorStatus::Pass,
            "13 built-in IPv4 root hints available",
        ));
        return;
    }
    if config.nameservers.is_empty() {
        checks.push(check(
            "resolvers",
            DoctorStatus::Fail,
            "no resolvers configured",
        ));
    } else {
        checks.push(check(
            "resolvers",
            DoctorStatus::Pass,
            format!("{} resolver entries configured", config.nameservers.len()),
        ));
    }
}

fn add_domain_check(source: Option<&DomainSource>, checks: &mut Vec<DoctorCheck>) {
    let Some(source) = source else {
        checks.push(check(
            "domain-input",
            DoctorStatus::Fail,
            "provide -domains or -domain",
        ));
        return;
    };
    match source.count() {
        Ok(0) => checks.push(check(
            "domain-input",
            DoctorStatus::Fail,
            "no domains found",
        )),
        Ok(count) => checks.push(check(
            "domain-input",
            DoctorStatus::Pass,
            format!("{count} domain entries available"),
        )),
        Err(source) => checks.push(check(
            "domain-input",
            DoctorStatus::Fail,
            source.to_string(),
        )),
    }
}

fn add_output_check(path: &str, label: &str, checks: &mut Vec<DoctorCheck>) {
    if path.is_empty() || path == "/dev/null" {
        checks.push(check(
            format!("{label}-path"),
            DoctorStatus::Pass,
            "disabled or /dev/null",
        ));
        return;
    }
    let dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
    match fs::metadata(dir) {
        Ok(metadata) if metadata.is_dir() => checks.push(check(
            format!("{label}-path"),
            DoctorStatus::Pass,
            format!("directory {} is available", dir.display()),
        )),
        Ok(_) => checks.push(check(
            format!("{label}-path"),
            DoctorStatus::Fail,
            format!("{} is not a directory", dir.display()),
        )),
        Err(source) => checks.push(check(
            format!("{label}-path"),
            DoctorStatus::Fail,
            format!("directory {} is not accessible: {source}", dir.display()),
        )),
    }
}

fn effective_uid_is_root() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status.lines().any(|line| line == "Uid:\t0\t0\t0\t0")
}

fn check(name: impl Into<String>, status: DoctorStatus, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.into(),
        status,
        detail: detail.into(),
    }
}

fn status_text(status: DoctorStatus) -> &'static str {
    match status {
        DoctorStatus::Pass => "PASS",
        DoctorStatus::Warn => "WARN",
        DoctorStatus::Fail => "FAIL",
        DoctorStatus::Skip => "SKIP",
    }
}
