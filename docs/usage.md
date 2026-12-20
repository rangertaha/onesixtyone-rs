# Usage

Give a host (an IPv4 address or a CIDR block like `192.0.2.0/24`) and a community string, or read hosts from a file with `-i` and communities from a file with `-c`. With no community, `public` and `private` are tried, as onesixtyone does.

```
$ onesixtyone-rs 192.0.2.1 public
Scanning 1 hosts, 1 communities
192.0.2.1 [public] Linux gateway 6.1.0 #1 SMP x86_64
```

A host is printed once per community it answers, as `IP [community] sysDescr`.

## Options

| Option | Meaning |
|---|---|
| `-c`, `--communities FILE` | Read community strings to try, one per line |
| `-i`, `--input FILE` | Read target hosts, one per line (`-` for stdin) |
| `-o`, `--output FILE` | Append the results to a log file as well as printing them |
| `-w`, `--wait MS` | Milliseconds to wait between packets (default 10) |
| `-p`, `--port PORT` | SNMP port (default 161) |
| `--proto v1\|v2c` | SNMP version (default v1) |
| `-s`, `--short` | Print only the addresses that answer |
| `-d`, `--debug` | Debug messages; use twice for more |
| `-q`, `--quiet` | Print nothing to stdout (use with `-o`) |
| `--json` | Print the results as JSON |

A CIDR block is expanded to every address in it, the network and broadcast included, as onesixtyone does, and is capped at 65536 hosts. The `-i` and `-c` files skip blank lines and lines starting with `#`.

## Short mode

```
$ onesixtyone-rs -s 192.0.2.0/24 public
Scanning 256 hosts, 1 communities
192.0.2.1
192.0.2.20
```

## Files and logging

```
$ onesixtyone-rs -c communities.txt -i hosts.txt -o scan.log -w 50
```

`-o` appends, so a log keeps the results of several runs.

## JSON

`--json` prints one JSON document when the scan is done:

```json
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

Results go to stdout, warnings and errors to stderr. The scan exits 0 when it completed and 1 on errors.
