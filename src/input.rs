use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use thiserror::Error;

const STREAM_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Source of domains to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainSource {
    /// Domains are read from a file.
    File(PathBuf),
    /// Domains are provided directly.
    Inline(Vec<String>),
}

impl DomainSource {
    /// Create a file-backed domain source.
    ///
    /// # Arguments
    ///
    /// * `path` - Domain-list path.
    ///
    /// # Returns
    ///
    /// A file-backed domain source.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self::File(path.into())
    }

    /// Create an inline domain source.
    ///
    /// # Arguments
    ///
    /// * `domains` - Domain names to scan.
    ///
    /// # Returns
    ///
    /// An inline domain source.
    pub fn inline(domains: Vec<String>) -> Self {
        Self::Inline(domains)
    }

    /// Stream normalized domain lines to a callback.
    ///
    /// # Arguments
    ///
    /// * `visit` - Callback invoked once per non-empty non-comment domain.
    ///
    /// # Errors
    ///
    /// Returns `InputError` if file I/O fails.
    pub fn for_each<F>(&self, mut visit: F) -> Result<(), InputError>
    where
        F: FnMut(String) -> Result<(), InputError>,
    {
        match self {
            Self::File(path) => stream_file(path, visit),
            Self::Inline(domains) => {
                for domain in domains {
                    if let Some(clean) = normalize_domain_line(domain) {
                        visit(clean)?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Count non-empty non-comment domains.
    ///
    /// # Errors
    ///
    /// Returns `InputError` if file I/O fails.
    pub fn count(&self) -> Result<usize, InputError> {
        match self {
            Self::File(path) => count_file(path),
            Self::Inline(domains) => Ok(domains
                .iter()
                .filter(|domain| domain_line_has_value(domain))
                .count()),
        }
    }
}

/// Input loading errors.
#[derive(Debug, Error)]
pub enum InputError {
    /// Domain file could not be opened.
    #[error("opening {path}: {source}")]
    OpenFile {
        /// File path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Domain file could not be read.
    #[error("reading {path}: {source}")]
    ReadFile {
        /// File path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
}

/// Read a small file of newline-delimited items, ignoring comments.
///
/// # Arguments
///
/// * `path` - Path to read.
///
/// # Returns
///
/// Normalized non-empty lines.
///
/// # Errors
///
/// Returns `InputError` if the file cannot be opened or read.
pub fn read_items_from_file(path: impl AsRef<Path>) -> Result<Vec<String>, InputError> {
    let path = path.as_ref();
    let mut items = Vec::new();
    stream_file(path, |line| {
        items.push(line);
        Ok(())
    })?;
    Ok(items)
}

/// Normalize a domain-list line.
///
/// # Arguments
///
/// * `line` - Raw line.
///
/// # Returns
///
/// Cleaned domain, or `None` for blanks/comments.
pub fn normalize_domain_line(line: &str) -> Option<String> {
    normalized_domain_slice(line).map(str::to_owned)
}

fn domain_line_has_value(line: &str) -> bool {
    normalized_domain_slice(line).is_some()
}

fn normalized_domain_slice(line: &str) -> Option<&str> {
    let mut value = line.trim();
    if value.is_empty() || value.starts_with('#') {
        return None;
    }
    if let Some((before, _)) = value.split_once('#') {
        value = before.trim();
    }
    if value.is_empty() { None } else { Some(value) }
}

fn count_file(path: &Path) -> Result<usize, InputError> {
    let path_text = path.display().to_string();
    let file = File::open(path).map_err(|source| InputError::OpenFile {
        path: path_text.clone(),
        source,
    })?;
    let mut reader = BufReader::with_capacity(STREAM_BUFFER_BYTES, file);
    let mut line = String::new();
    let mut count = 0usize;
    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .map_err(|source| InputError::ReadFile {
                path: path_text.clone(),
                source,
            })?;
        if read == 0 {
            break;
        }
        if domain_line_has_value(&line) {
            count += 1;
        }
    }
    Ok(count)
}

fn stream_file<F>(path: &Path, mut visit: F) -> Result<(), InputError>
where
    F: FnMut(String) -> Result<(), InputError>,
{
    let path_text = path.display().to_string();
    let file = File::open(path).map_err(|source| InputError::OpenFile {
        path: path_text.clone(),
        source,
    })?;
    let reader = BufReader::with_capacity(STREAM_BUFFER_BYTES, file);
    for line in reader.lines() {
        let line = line.map_err(|source| InputError::ReadFile {
            path: path_text.clone(),
            source,
        })?;
        if let Some(domain) = normalize_domain_line(&line) {
            visit(domain)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_domain_lines() {
        assert_eq!(
            normalize_domain_line(" example.com # x "),
            Some("example.com".to_owned())
        );
        assert_eq!(normalize_domain_line("# x"), None);
        assert_eq!(normalize_domain_line("   "), None);
    }
}
