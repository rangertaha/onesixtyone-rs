//! Command line checks that don't need an SNMP agent: help, version, the man
//! page, completions, argument errors and file inputs. The scans against a
//! fake agent are in e2e.rs.

use std::io::Write;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_onesixtyone-rs");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn help_lists_options() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let help = out(&o);
    for opt in [
        "--communities",
        "--input",
        "--output",
        "--wait",
        "--port",
        "--proto",
        "--short",
        "--debug",
        "--quiet",
        "--json",
        "info",
        "networks and systems you own",
    ] {
        assert!(help.contains(opt), "{opt} missing from --help");
    }
    // Hidden options should not show in help.
    assert!(!help.contains("--man"));
    assert!(!help.contains("--completions"));
}

#[test]
fn short_flags_accepted() {
    // The onesixtyone letters.
    let help = out(&run(&["--help"]));
    for letter in ["-c", "-i", "-o", "-w", "-p", "-s", "-d", "-q"] {
        assert!(help.contains(letter), "{letter} missing from --help");
    }
}

#[test]
fn info_help() {
    let o = run(&["info", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    let help = out(&o);
    assert!(help.contains("--port"));
    assert!(help.contains("--json"));
    assert!(help.contains("HOST"));
}

#[test]
fn version() {
    let o = run(&["-V"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(out(&o).trim().ends_with(env!("CARGO_PKG_VERSION")));
    assert!(out(&o).contains("onesixtyone-rs"));
}

#[test]
fn man_page() {
    let o = run(&["--man"]);
    assert_eq!(o.status.code(), Some(0));
    let page = out(&o);
    assert!(
        page.contains(".TH onesixtyone-rs"),
        "man page should hold a .TH header"
    );
    assert!(page.contains("SNMP"));
}

#[test]
fn completions_for_each_shell() {
    for shell in ["bash", "zsh", "fish"] {
        let o = run(&["--completions", shell]);
        assert_eq!(o.status.code(), Some(0), "completions for {shell} failed");
        assert!(!out(&o).is_empty(), "no completion output for {shell}");
    }
}

#[test]
fn no_targets_is_an_error() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("no hosts"));
}

#[test]
fn bad_host_is_an_error() {
    let o = run(&["not-an-ip", "public"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).starts_with("onesixtyone-rs:"));
    assert!(err(&o).contains("not an IPv4 address"));
}

#[test]
fn bad_option_exits_nonzero() {
    let o = run(&["--nope"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn missing_community_file() {
    let o = run(&["-c", "/no/such/file", "192.0.2.1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("community file"));
}

#[test]
fn info_rejects_bad_host() {
    let o = run(&["info", "nope"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("not an IPv4 address"));
}

#[test]
fn input_file_with_comments_and_blanks() {
    // A host file the scanner can read, pointed at an address with nothing
    // listening on a high port so the scan returns quickly with no hits.
    let mut file = tempfile();
    writeln!(file.1, "# a comment").unwrap();
    writeln!(file.1).unwrap();
    writeln!(file.1, "127.0.0.1").unwrap();
    file.1.flush().unwrap();
    let o = run(&["-i", &file.0, "-p", "1", "-w", "0", "public"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(out(&o).contains("Scanning 1 hosts, 1 communities"));
}

// A tiny temp-file helper so the test needs no extra crate.
fn tempfile() -> (String, std::fs::File) {
    let mut path = std::env::temp_dir();
    let unique = format!(
        "onesixtyone-rs-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    path.push(unique);
    let file = std::fs::File::create(&path).unwrap();
    (path.to_string_lossy().into_owned(), file)
}
