# Compared with onesixtyone

onesixtyone-rs takes onesixtyone's option letters with the same meaning (`-c`, `-i`, `-o`, `-w`, `-p`, `-d`, `-q`) and prints the same header and hit lines, so scripts that read onesixtyone's output work with it.

## The comparison script

`scripts/compare.sh` (or `make compare`) runs onesixtyone and onesixtyone-rs with the same arguments against the same target and compares stdout, stderr and exit codes. The target defaults to 127.0.0.1, which usually has no SNMP agent, so both tools print the scan header and no hits; point it at a host you own that runs snmpd to compare hits too.

```bash
scripts/compare.sh target/release/onesixtyone-rs          # against 127.0.0.1
scripts/compare.sh target/release/onesixtyone-rs 192.0.2.1
```

The program name and version in any banner and the log path are masked, and message prefixes (`onesixtyone-rs:`, `ERROR:`, `Warning:`) are dropped so the text itself is compared. The script exits 1 if a case differs that isn't listed as a known difference.

## Cases

| Case | Result |
|---|---|
| `TARGET public` | same |
| `TARGET` | same |
| `TARGET private` | same |
| `-w 50 TARGET public` | same |
| `-p 161 TARGET public` | same |
| `-c comm TARGET` | same |
| `-i hosts public` | same |
| `-o log TARGET public` | same |
| `-d TARGET public` | known difference |
| `-q TARGET public` | known difference |
| `-i nope comm` | known difference |

Last run: 8 cases the same and 3 known differences.

## Differences

* Errors and warnings start with `onesixtyone-rs:` and are worded differently. onesixtyone's quiet-without-logging warning reads differently.
* `-d` debug output is worded differently and is shorter; onesixtyone prints a line per packet sent, onesixtyone-rs only with `-d` twice.
* `-i` reads hosts and `-c` reads communities, skipping blank lines and `#` comments; onesixtyone treats those lines as entries.
* A CIDR block includes the network and broadcast addresses, as onesixtyone does, and is capped at 65536 hosts.
* `-s` short mode prints only the addresses. In the onesixtyone build tested, `-s` behaves inconsistently; onesixtyone-rs's `-s` is a plain "addresses only" flag.
* SNMPv2c (`--proto v2c`), the `info` mode and `--json` are new.
* The hit line prints the sysDescr with newlines folded to spaces so each answer stays on one line.
