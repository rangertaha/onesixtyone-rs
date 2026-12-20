# onesixtyone-rs

[![Build](https://github.com/rangertaha/onesixtyone-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/onesixtyone-rs/actions/workflows/release.yml) [![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/onesixtyone-rs/coverage.json)](https://rangertaha.github.io/onesixtyone-rs/) [![Release](https://img.shields.io/github/v/release/rangertaha/onesixtyone-rs)](https://github.com/rangertaha/onesixtyone-rs/releases/latest) [![crates.io](https://img.shields.io/crates/v/onesixtyone-rs.svg)](https://crates.io/crates/onesixtyone-rs) [![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/onesixtyone-rs/) [![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE) [![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org) [![Dependencies](https://deps.rs/repo/github/rangertaha/onesixtyone-rs/status.svg)](https://deps.rs/repo/github/rangertaha/onesixtyone-rs) [![Downloads](https://img.shields.io/github/downloads/rangertaha/onesixtyone-rs/total)](https://github.com/rangertaha/onesixtyone-rs/releases) [![Stars](https://img.shields.io/github/stars/rangertaha/onesixtyone-rs)](https://github.com/rangertaha/onesixtyone-rs/stargazers)

A Rust rewrite of onesixtyone and snmpcheck for Linux. Finds SNMP devices by trying community strings against them, and reads a device's system and interface information.

* Scans a host or a CIDR block for one or many community strings, like onesixtyone
* Sends an SNMP GET for sysDescr and prints every host that answers
* Builds and parses the SNMP messages and their BER encoding itself, no net-snmp
* An `info` mode that reads the system group and walks the interface table, like snmpcheck
* SNMPv1 and SNMPv2c
* onesixtyone's options and output format, and JSON output

Only use it on networks and systems you own or have permission to test. Trying community strings against devices that aren't yours can break their rules or the law.

## Requirements

* Linux (it should build and run on any platform with UDP sockets)
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer to build it

It sends and receives SNMP over ordinary UDP sockets and needs no special privileges.

## Installation

From the [Releases](https://github.com/rangertaha/onesixtyone-rs/releases) page, install the .deb or .rpm for x86_64 or aarch64. Both hold a static binary, so they install on any distribution release.

```bash
sudo apt install ./onesixtyone-rs_0.1.0-1_amd64.deb      # or _arm64.deb
sudo dnf install ./onesixtyone-rs-0.1.0-1.x86_64.rpm     # or .aarch64.rpm
```

The packages install the man page, bash, zsh and fish completions and a default community list in `/usr/share/onesixtyone-rs/community.txt`. There's also a static musl tarball for each architecture with the same files.

With cargo:

```bash
cargo install onesixtyone-rs --locked
```

From source:

```bash
git clone https://github.com/rangertaha/onesixtyone-rs
cd onesixtyone-rs
make build          # target/release/onesixtyone-rs
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```

## Usage

Give a host (an IPv4 address or a CIDR block like `192.0.2.0/24`) and a community string, or read hosts from a file with `-i` and communities from a file with `-c`. With no community, `public` and `private` are tried, as onesixtyone does.

```
$ onesixtyone-rs 192.0.2.1 public
Scanning 1 hosts, 1 communities
192.0.2.1 [public] Linux gateway 6.1.0 #1 SMP x86_64
```

A host is printed once per community it answers, as `IP [community] sysDescr`. `-s` prints only the addresses:

```
$ onesixtyone-rs -s 192.0.2.0/24 public
Scanning 256 hosts, 1 communities
192.0.2.1
192.0.2.20
```

`-c FILE` reads community strings to try, one per line, and `-i FILE` reads target hosts (`-` for stdin). `-w` sets the milliseconds to wait between packets (default 10), `-p` the SNMP port (default 161), and `-o FILE` appends the results to a log file as well as printing them. `--proto v2c` sends SNMPv2c instead of v1.

```
$ onesixtyone-rs -c communities.txt -i hosts.txt -o scan.log -w 50
```

`-q` prints nothing to stdout (use it with `-o`), and `-d` turns on debug messages, twice for more.

`--json` prints one JSON document when the scan is done:

```
$ onesixtyone-rs --json 192.0.2.1 public
{
  "version": "0.1.0",
  "hosts": 1,
  "communities": 1,
  "found": [
    {
      "ip": "192.0.2.1",
      "community": "public",
      "sysdescr": "Linux gateway 6.1.0 #1 SMP x86_64"
    }
  ]
}
```

### Device information

The `info` subcommand reads a device's details for one community, like snmpcheck: the system group (description, object ID, uptime, contact, name, location, services) and a walk of the interface table.

```
$ onesixtyone-rs info 192.0.2.1 public
Device: 192.0.2.1 [public]

System information
  System description: Linux gateway 6.1.0 #1 SMP x86_64
  System name: gateway
  System contact: ops@example.net
  System location: Rack 4

Network interfaces
  Interfaces: 2
  [1] lo
      admin status: up
      oper status: up
  [2] eth0
      physical address: 52:54:00:12:34:56
      admin status: up
      oper status: up
```

`info --json` prints the same information as a JSON document. `info` exits 1 when nothing answered, so scripts can tell a silent or wrong-community host from one that replied.

Results go to stdout, warnings and errors to stderr. The scan exits 0 when it completed and 1 on errors.

## Compared with onesixtyone

onesixtyone-rs takes onesixtyone's option letters with the same meaning (`-c`, `-i`, `-o`, `-w`, `-p`, `-d`, `-q`) and prints the same header and hit lines, so scripts that read onesixtyone's output work with it.

`scripts/compare.sh` (or `make compare`) runs onesixtyone and onesixtyone-rs with the same arguments against the same target (127.0.0.1 by default, which usually has no SNMP agent) and compares stdout, stderr and exit codes. The program name and version in any banner and the log path are masked, and message prefixes are dropped so the text is compared. Last run: 8 cases the same and 3 known differences, listed below. The full list of cases is in the [docs](https://rangertaha.github.io/onesixtyone-rs/comparison.html).

Differences:

* Errors and warnings start with `onesixtyone-rs:` and are worded differently. onesixtyone's quiet-without-logging warning reads differently.
* `-d` debug output is worded differently and is shorter; onesixtyone prints a line per packet sent, onesixtyone-rs only with `-d` twice.
* `-i` reads hosts and `-c` reads communities, skipping blank lines and `#` comments; onesixtyone treats those lines as entries.
* A CIDR block includes the network and broadcast addresses, as onesixtyone does, and is capped at 65536 hosts.
* `-s` short mode prints only the addresses. In the onesixtyone build tested, `-s` behaves inconsistently; onesixtyone-rs's `-s` is a plain "addresses only" flag.
* SNMPv2c (`--proto v2c`), the `info` mode and `--json` are new.
* The hit line prints the sysDescr with newlines folded to spaces so each answer stays on one line.

## Documentation

* `onesixtyone-rs --help` and `man onesixtyone-rs` list every option.
* The [docs site](https://rangertaha.github.io/onesixtyone-rs/) has the install notes, usage, the comparison with onesixtyone and how the tests work.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The tests never touch a real network: they check the parsers against fixed bytes and run the binary against a fake SNMP agent on a loopback socket started inside the test, so `make test` is safe to run anywhere.

## TODO

* GETBULK for faster v2c walks in the info mode
* Test against a wider range of real SNMP agents
* An option to walk and print any OID subtree

## License

onesixtyone-rs is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).

Copyright (C) 2026 Rangertaha
