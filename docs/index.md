# onesixtyone-rs

A Rust rewrite of onesixtyone and snmpcheck for Linux. Finds SNMP devices by trying community strings against them, and reads a device's system and interface information.

* Scans a host or a CIDR block for one or many community strings, like onesixtyone
* Sends an SNMP GET for sysDescr and prints every host that answers
* Builds and parses the SNMP messages and their BER encoding itself, no net-snmp
* An `info` mode that reads the system group and walks the interface table, like snmpcheck
* SNMPv1 and SNMPv2c
* onesixtyone's options and output format, and JSON output

Only use it on networks and systems you own or have permission to test. Trying community strings against devices that aren't yours can break their rules or the law.

Source, issues and releases: <https://github.com/rangertaha/onesixtyone-rs>
