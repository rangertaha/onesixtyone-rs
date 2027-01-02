//! Output in onesixtyone's text format and as JSON. A `Sink` writes result
//! lines to stdout (unless quiet) and, when `--output` is given, appends them
//! to a log file as well, as onesixtyone's `-o` does.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::Ipv4Addr;

use anyhow::{Context, Result};

/// Writes result lines to stdout and/or a log file.
pub struct Sink {
    quiet: bool,
    log: Option<std::fs::File>,
}

impl Sink {
    pub fn new(output: Option<&str>, quiet: bool) -> Result<Sink> {
        let log = match output {
            Some(path) => {
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .with_context(|| format!("can't open log file {path}"))?;
                Some(file)
            }
            None => None,
        };
        Ok(Sink { quiet, log })
    }

    /// A line of status shown to the user: stdout only, never the log.
    pub fn status(&self, line: &str) {
        if !self.quiet {
            println!("{line}");
        }
    }

    /// A result line: stdout (unless quiet) and the log file.
    pub fn result(&mut self, line: &str) -> Result<()> {
        if !self.quiet {
            let mut out = io::stdout().lock();
            writeln!(out, "{line}").and_then(|_| out.flush())?;
        }
        if let Some(log) = &mut self.log {
            writeln!(log, "{line}").context("can't write to the log file")?;
        }
        Ok(())
    }
}

/// A host that answered a community, as onesixtyone prints it:
/// `IP [community] sysDescr`.
pub fn hit_line(ip: Ipv4Addr, community: &str, descr: &str) -> String {
    format!("{ip} [{community}] {descr}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_format() {
        assert_eq!(
            hit_line(Ipv4Addr::new(192, 0, 2, 1), "public", "Linux box"),
            "192.0.2.1 [public] Linux box"
        );
    }
}
