# Development

```bash
make build        # release build
make test         # unit, CLI and end to end tests
make e2e          # only the end to end tests against the built binary
make check        # fmt, clippy and the tests, like CI
make compare      # comparison with onesixtyone, if it's installed
make cov          # line coverage with cargo-llvm-cov
make assets       # man page and completions in target/dist
make deb rpm      # packages
make docs         # this site, in target/book
```

## How the tests work

Nothing in the tests sends a packet off the machine.

* The unit tests next to the code check the BER encoder and parser, the SNMP
  message builder and response parser, the target parser and the output
  format against fixed bytes. A fuzz-style test feeds short byte patterns to
  every BER decoder to make sure none of them ever panics.
* `tests/cli.rs` runs the binary with arguments that stop before any packet is
  sent: help, version, the man page, completions, argument errors and file
  inputs.
* `tests/e2e.rs` starts a fake SNMP agent on a loopback UDP socket inside the
  test and points the binary at it. The agent answers GET and GETNEXT for a
  small MIB, but only to the community it was started with, so the tests check
  both a hit and a miss, the JSON output, the log file and the `info` mode. The
  agent encodes and decodes SNMP on its own, so it is an independent check of
  the binary's wire format.

## Never panic on bad input

The BER and SNMP parsers take bytes from the network. They bounds-check every
length and index and return an error on truncated, oversized or garbage input,
rather than panicking. When you change a parser, add a case to the
truncated/garbage tests.

## Releases

Releases are built by GitHub Actions when a `vX.Y.Z` tag is pushed. The tag has
to match the version in Cargo.toml, and the release notes come from that
version's section in CHANGELOG.md. The same run compares the output with
onesixtyone, measures line coverage and publishes `coverage.json` with this
site for the coverage badge.

See [CONTRIBUTING.md](https://github.com/rangertaha/onesixtyone-rs/blob/main/CONTRIBUTING.md) for the rest.
