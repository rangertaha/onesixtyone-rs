# Install

## Requirements

* Linux (it should build and run on any platform with UDP sockets)
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer to build it

onesixtyone-rs sends and receives SNMP over ordinary UDP sockets and needs no special privileges.

## Packages

From the [Releases](https://github.com/rangertaha/onesixtyone-rs/releases) page, install the .deb or .rpm for x86_64 or aarch64. Both hold a static binary, so they install on any distribution release.

```bash
sudo apt install ./onesixtyone-rs_0.1.0-1_amd64.deb      # or _arm64.deb
sudo dnf install ./onesixtyone-rs-0.1.0-1.x86_64.rpm     # or .aarch64.rpm
```

The packages install the man page, bash, zsh and fish completions and a default community list in `/usr/share/onesixtyone-rs/community.txt`. There's also a static musl tarball for each architecture with the same files.

## cargo

```bash
cargo install onesixtyone-rs --locked
```

## From source

```bash
git clone https://github.com/rangertaha/onesixtyone-rs
cd onesixtyone-rs
make build          # target/release/onesixtyone-rs
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```
