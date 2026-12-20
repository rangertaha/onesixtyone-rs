//! The command line, with onesixtyone's option letters and meaning, plus an
//! `info` subcommand for snmpcheck-style device details.

use clap::{ArgAction, Parser, Subcommand, ValueEnum};

const ABOUT: &str = "Find SNMP devices by community string, and read their system information";

const AFTER: &str = "\
The default mode scans hosts for an SNMP community, like onesixtyone: give a \
host (an IPv4 address or a CIDR block like 192.0.2.0/24) on the command line \
or with --input, and a community on the command line or with --communities. \
Without either, the communities \"public\" and \"private\" are tried. A host \
is printed when it answers, with the community and its sysDescr.

The `info` subcommand reads a device's system and interface details for one \
community, like snmpcheck.

Only use it on networks and systems you own or have permission to test. \
Exit status is 0 when the run completed and 1 on errors.";

/// Which SNMP version to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Proto {
    /// SNMPv1 (the default, as onesixtyone uses).
    V1,
    /// SNMPv2c.
    V2c,
}

#[derive(Debug, Parser)]
#[command(
    name = "onesixtyone-rs",
    version,
    about = ABOUT,
    after_help = AFTER,
    max_term_width = 100
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Positional HOST and COMMUNITY. With --input the positional is taken as
    /// the community; with --communities it is taken as the host; with
    /// neither it is HOST then COMMUNITY, as onesixtyone reads them.
    #[arg(value_name = "HOST COMMUNITY")]
    pub args: Vec<String>,

    /// Read community strings to try from FILE, one per line
    #[arg(short = 'c', long, value_name = "FILE")]
    pub communities: Option<String>,

    /// Read target hosts from FILE, one per line ("-" for stdin)
    #[arg(short = 'i', long, value_name = "FILE")]
    pub input: Option<String>,

    /// Append the results to FILE as well as printing them
    #[arg(short = 'o', long, value_name = "FILE")]
    pub output: Option<String>,

    /// Wait this many milliseconds between sending packets
    #[arg(short = 'w', long, value_name = "MS", default_value_t = 10)]
    pub wait: u64,

    /// SNMP port to send to
    #[arg(short = 'p', long, value_name = "PORT", default_value_t = 161)]
    pub port: u16,

    /// SNMP version to use
    #[arg(long, value_enum, default_value_t = Proto::V1)]
    pub proto: Proto,

    /// Only print the IP addresses that answer
    #[arg(short = 's', long)]
    pub short: bool,

    /// Debug mode; use twice for more detail
    #[arg(short = 'd', long, action = ArgAction::Count)]
    pub debug: u8,

    /// Quiet mode: don't print to stdout (use with --output)
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Print the results as JSON
    #[arg(long)]
    pub json: bool,

    /// Write the man page to stdout and exit
    #[arg(long, hide = true)]
    pub man: bool,

    /// Write shell completions to stdout and exit
    #[arg(long, value_name = "SHELL", hide = true)]
    pub completions: Option<clap_complete::Shell>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Read a device's system and interface information for one community
    Info(InfoArgs),
}

#[derive(Debug, Parser)]
pub struct InfoArgs {
    /// Host to query: a single IPv4 address
    #[arg(value_name = "HOST")]
    pub host: String,

    /// Community string to use
    #[arg(value_name = "COMMUNITY", default_value = "public")]
    pub community: String,

    /// SNMP port to send to
    #[arg(short = 'p', long, value_name = "PORT", default_value_t = 161)]
    pub port: u16,

    /// Milliseconds to wait for each reply
    #[arg(short = 'w', long, value_name = "MS", default_value_t = 1000)]
    pub wait: u64,

    /// SNMP version to use
    #[arg(long, value_enum, default_value_t = Proto::V1)]
    pub proto: Proto,

    /// Print the device information as JSON
    #[arg(long)]
    pub json: bool,

    /// Debug mode; use twice for more detail
    #[arg(short = 'd', long, action = ArgAction::Count)]
    pub debug: u8,
}
