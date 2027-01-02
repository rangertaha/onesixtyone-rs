# Device information

The `info` subcommand reads a device's details for one community, like snmpcheck: the system group scalars and a walk of the interface table.

```
$ onesixtyone-rs info 192.0.2.1 public
Device: 192.0.2.1 [public]

System information
  System description: Linux gateway 6.1.0 #1 SMP x86_64
  System object ID: 1.3.6.1.4.1.8072.3.2.10
  System uptime: 1d 02:03:04.00
  System contact: ops@example.net
  System name: gateway
  System location: Rack 4
  System services: 72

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

It reads the system group with SNMP GET, then walks `ifDescr`, `ifPhysAddress`, `ifAdminStatus` and `ifOperStatus` with GETNEXT and joins the rows by interface index.

## Options

| Option | Meaning |
|---|---|
| `-p`, `--port PORT` | SNMP port (default 161) |
| `-w`, `--wait MS` | Milliseconds to wait for each reply (default 1000) |
| `--proto v1\|v2c` | SNMP version (default v1) |
| `--json` | Print the information as a JSON document |
| `-d`, `--debug` | Debug messages |

## JSON

`info --json` prints the system scalars and interfaces as JSON:

```json
{
  "host": "192.0.2.1",
  "community": "public",
  "reachable": true,
  "system": { "System name": "gateway" },
  "if_number": 2,
  "interfaces": [
    { "index": 1, "description": "lo", "admin_status": "up", "oper_status": "up" }
  ]
}
```

`info` exits 1 when nothing answered, so a script can tell a silent or wrong-community host from one that replied.
