# Contributing

Bug reports and pull requests are welcome. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Build and test

```bash
make build     # release build
make test      # unit, CLI and end to end tests
make e2e       # only the end to end tests against the built binary
make compare   # side by side with onesixtyone, if it's installed
make lint      # clippy
make check     # fmt-check, clippy and tests, like CI
make cov       # line coverage, needs cargo-llvm-cov
make assets    # man page and shell completions in target/dist
```

The tests never touch a real network. The unit tests check the BER encoder and
parser, the SNMP message builder, the target parser and the output format
against fixed bytes. `tests/cli.rs` runs the binary with arguments that stop
before any packet is sent. `tests/e2e.rs` starts a fake SNMP agent on a
loopback UDP socket inside the test and points the binary at it, so no agent
needs to be installed and nothing leaves the machine.

## Rules

* Run `cargo fmt` and `cargo clippy --all-targets -- -D warnings` before you push.
* Keep pull requests small and about one thing.
* Add tests for new behavior. The BER and SNMP code must never panic on bad
  input: add a case to the truncated/garbage tests when you touch a parser.
* Tests only send UDP to 127.0.0.1 and a fake agent started inside the test,
  never to a real host. Use addresses from the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) for examples.
* Clean room: don't copy or translate code from onesixtyone or snmpcheck, and
  don't read their source. Work from their man pages, RFC 1157 (SNMP), RFC 1213
  (MIB-II), the ASN.1/BER rules and the behavior you see by running both tools.

## Releases

1. Bump `version` in Cargo.toml and run `cargo build` to update Cargo.lock.
2. Move the `Unreleased` entries in CHANGELOG.md to a new version section.
3. Commit, then tag and push the tag:

```bash
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

The release workflow checks that the tag matches Cargo.toml, runs the tests
and the comparison with onesixtyone, builds the .deb, .rpm and musl tarball for
x86_64 and aarch64, and publishes the GitHub Release with the CHANGELOG
section as notes and the docs site with the coverage badge.
