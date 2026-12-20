//! onesixtyone-rs: a fast SNMP community scanner with a snmpcheck-style info
//! mode. The scan sends an SNMP GET for sysDescr to each host and community
//! and reports the ones that answer.

mod ber;
mod cli;
mod info;
mod net;
mod output;
mod scan;
mod snmp;
mod targets;

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser};

use cli::{Cli, Command, InfoArgs, Proto};
use snmp::Version;

const NAME: &str = env!("CARGO_PKG_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{NAME}: {e:#}");
            ExitCode::from(1)
        }
    }
}

impl From<Proto> for Version {
    fn from(p: Proto) -> Version {
        match p {
            Proto::V1 => Version::V1,
            Proto::V2c => Version::V2c,
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    if cli.man {
        let mut page = Vec::new();
        clap_mangen::Man::new(Cli::command()).render(&mut page)?;
        io::stdout().write_all(&page)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(shell) = cli.completions {
        clap_complete::generate(shell, &mut Cli::command(), NAME, &mut io::stdout());
        return Ok(ExitCode::SUCCESS);
    }

    match cli.command {
        Some(Command::Info(args)) => run_info(args),
        None => run_scan(cli),
    }
}

fn run_scan(cli: Cli) -> Result<ExitCode> {
    let (host_tokens, community_tokens) = split_positionals(&cli)?;

    // Targets: --input file plus any positional hosts.
    let mut hosts: Vec<Ipv4Addr> = Vec::new();
    if let Some(path) = &cli.input {
        hosts.extend(targets::from_file(path)?);
    }
    for token in &host_tokens {
        hosts.extend(targets::parse_token(token)?);
    }
    if hosts.is_empty() {
        bail!("no hosts: give a host or --input FILE");
    }

    // Communities: --communities file, else positional communities, else the
    // onesixtyone defaults.
    let communities = community_list(&cli, &community_tokens)?;
    if communities.is_empty() {
        bail!("no community strings to try");
    }

    if cli.quiet && cli.output.is_none() {
        eprintln!("{NAME}: quiet mode without --output: the results won't be saved anywhere");
    }

    let mut sink = output::Sink::new(cli.output.as_deref(), cli.quiet)?;
    if let Some(path) = &cli.output {
        sink.status(&format!("Logging to file {path}"));
    }

    if cli.debug > 0 {
        eprintln!("Debug level {}", cli.debug);
        eprintln!("{} hosts, {} communities", hosts.len(), communities.len());
        eprintln!("Waiting for {} milliseconds between packets", cli.wait);
    }

    let cfg = scan::Config {
        port: cli.port,
        wait: Duration::from_millis(cli.wait),
        version: cli.proto.into(),
        debug: cli.debug,
    };

    if cli.json {
        return run_scan_json(&hosts, &communities, &cfg);
    }

    sink.status(&format!(
        "Scanning {} hosts, {} communities",
        hosts.len(),
        communities.len()
    ));

    let short = cli.short;
    scan::run(&hosts, &communities, &cfg, |hit| {
        let line = if short {
            hit.ip.to_string()
        } else {
            output::hit_line(hit.ip, &hit.community, &hit.descr)
        };
        sink.result(&line)
    })?;

    Ok(ExitCode::SUCCESS)
}

fn run_scan_json(
    hosts: &[Ipv4Addr],
    communities: &[String],
    cfg: &scan::Config,
) -> Result<ExitCode> {
    let mut found = Vec::new();
    scan::run(hosts, communities, cfg, |hit| {
        found.push(serde_json::json!({
            "ip": hit.ip.to_string(),
            "community": hit.community,
            "sysdescr": hit.descr,
        }));
        Ok(())
    })?;
    let doc = serde_json::json!({
        "version": VERSION,
        "hosts": hosts.len(),
        "communities": communities.len(),
        "found": found,
    });
    println!("{}", serde_json::to_string_pretty(&doc)?);
    Ok(ExitCode::SUCCESS)
}

fn run_info(args: InfoArgs) -> Result<ExitCode> {
    let host = net::parse_host(&args.host)?;
    let version: Version = args.proto.into();
    let timeout = Duration::from_millis(args.wait);
    if args.debug > 0 {
        eprintln!(
            "Querying {host} as {version} with community {}",
            args.community
        );
    }
    let mut session = net::Session::open(host, args.port, version, timeout)
        .context("can't open the SNMP session")?;
    let report = info::gather(&mut session, args.community.as_bytes())?;

    if args.json {
        let doc = info::to_json(&report, host, &args.community);
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        info::print_text(&report, host, &args.community);
    }

    // Exit 1 when nothing answered, so scripts can tell.
    Ok(if report.reachable {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// Split the positional arguments into host tokens and community tokens,
/// following onesixtyone: `--input` supplies the hosts, so the positional is a
/// community; `--communities` supplies the communities, so the positional is a
/// host; with neither flag it is HOST then COMMUNITY.
fn split_positionals(cli: &Cli) -> Result<(Vec<String>, Vec<String>)> {
    let args = &cli.args;
    match (cli.input.is_some(), cli.communities.is_some()) {
        // Both come from files; a stray positional is a mistake.
        (true, true) => {
            if !args.is_empty() {
                bail!("--input and --communities already give hosts and communities");
            }
            Ok((Vec::new(), Vec::new()))
        }
        // Hosts from file: positionals are communities.
        (true, false) => Ok((Vec::new(), args.clone())),
        // Communities from file: positionals are hosts.
        (false, true) => Ok((args.clone(), Vec::new())),
        // Neither: HOST then COMMUNITY.
        (false, false) => {
            if args.len() > 2 {
                bail!("too many arguments: expected HOST and COMMUNITY");
            }
            let host = args.first().cloned().into_iter().collect();
            let community = args.get(1).cloned().into_iter().collect();
            Ok((host, community))
        }
    }
}

/// The communities to try: from `--communities`, else the positional
/// communities, else onesixtyone's defaults of "public" and "private".
fn community_list(cli: &Cli, positional: &[String]) -> Result<Vec<String>> {
    if let Some(path) = &cli.communities {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("can't read community file {path}"))?;
        let list: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect();
        return Ok(list);
    }
    if !positional.is_empty() {
        return Ok(positional.to_vec());
    }
    Ok(vec!["public".to_string(), "private".to_string()])
}
