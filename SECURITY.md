# Security

## Reporting a vulnerability

Please don't open a public issue. Use GitHub private vulnerability reporting:
go to the Security tab of this repository and click "Report a vulnerability",
or open https://github.com/rangertaha/onesixtyone-rs/security/advisories/new.

Include the version (`onesixtyone-rs --version`), how it was installed, and the
steps to reproduce. I'll reply as soon as I can and credit you in the release
notes unless you'd rather not be named.

## Supported versions

Only the latest release gets fixes.

## Scope

onesixtyone-rs sends and receives SNMP over ordinary UDP sockets and needs no
special privileges. It parses responses from the network with a hand-written
BER decoder. Bugs that let a crafted SNMP response crash it, read memory it
shouldn't, or otherwise misbehave while parsing are in scope. The BER and SNMP
parsers are written to return an error, never panic, on truncated, oversized or
garbage input; a panic or out-of-bounds read on any input is a bug.

## Use

onesixtyone-rs is for networks and systems you own or are allowed to test.
Scanning other people's networks for SNMP community strings can break their
rules or the law.
