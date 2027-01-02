//! snmpcheck-style device information: read the system group scalars and walk
//! the interface table for one community, and print it as text or JSON.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::Result;
use serde_json::{Value as Json, json};

use crate::net::Session;
use crate::snmp::{self, Value};

/// One row of the interface table.
#[derive(Debug, Clone)]
pub struct Interface {
    pub index: u64,
    pub descr: Option<String>,
    pub phys: Option<String>,
    pub admin: Option<i64>,
    pub oper: Option<i64>,
}

/// Everything read from a device.
#[derive(Debug, Default)]
pub struct Report {
    /// Labelled system scalars, in display order.
    pub system: Vec<(&'static str, String)>,
    pub if_number: Option<i64>,
    pub interfaces: Vec<Interface>,
    /// True once anything at all answered.
    pub reachable: bool,
}

const SYSTEM: &[(&str, &[u64])] = &[
    ("System description", snmp::SYS_DESCR),
    ("System object ID", snmp::SYS_OBJECT_ID),
    ("System uptime", snmp::SYS_UPTIME),
    ("System contact", snmp::SYS_CONTACT),
    ("System name", snmp::SYS_NAME),
    ("System location", snmp::SYS_LOCATION),
    ("System services", snmp::SYS_SERVICES),
];

/// Query a device and collect its information.
pub fn gather(session: &mut Session, community: &[u8]) -> Result<Report> {
    let mut report = Report::default();

    for &(label, base) in SYSTEM {
        let oid = instance(base);
        if let Some(vb) = session.get(community, &oid)?
            && !vb.value.is_end()
        {
            report.reachable = true;
            report.system.push((label, vb.value.display()));
        }
    }

    if let Some(vb) = session.get(community, &instance(snmp::IF_NUMBER))?
        && let Value::Integer(n) = vb.value
    {
        report.reachable = true;
        report.if_number = Some(n);
    }

    report.interfaces = gather_interfaces(session, community)?;
    if !report.interfaces.is_empty() {
        report.reachable = true;
    }

    Ok(report)
}

fn gather_interfaces(session: &mut Session, community: &[u8]) -> Result<Vec<Interface>> {
    // Walk each column and key rows by the ifIndex (the OID's last arc).
    let mut rows: BTreeMap<u64, Interface> = BTreeMap::new();

    let record = |session: &mut Session, col: &[u64]| -> Result<Vec<(u64, Value)>> {
        Ok(session
            .walk(community, col)?
            .into_iter()
            .filter_map(|vb| vb.oid.last().copied().map(|idx| (idx, vb.value)))
            .collect())
    };

    for (idx, v) in record(session, snmp::IF_DESCR)? {
        rows.entry(idx).or_insert_with(|| Interface::new(idx)).descr = Some(v.display());
    }
    for (idx, v) in record(session, snmp::IF_PHYS_ADDRESS)? {
        rows.entry(idx).or_insert_with(|| Interface::new(idx)).phys = Some(v.display());
    }
    for (idx, v) in record(session, snmp::IF_ADMIN_STATUS)? {
        if let Value::Integer(n) = v {
            rows.entry(idx).or_insert_with(|| Interface::new(idx)).admin = Some(n);
        }
    }
    for (idx, v) in record(session, snmp::IF_OPER_STATUS)? {
        if let Value::Integer(n) = v {
            rows.entry(idx).or_insert_with(|| Interface::new(idx)).oper = Some(n);
        }
    }

    Ok(rows.into_values().collect())
}

impl Interface {
    fn new(index: u64) -> Interface {
        Interface {
            index,
            descr: None,
            phys: None,
            admin: None,
            oper: None,
        }
    }
}

/// Map an ifAdminStatus/ifOperStatus code to its name.
pub fn if_status(code: i64) -> &'static str {
    match code {
        1 => "up",
        2 => "down",
        3 => "testing",
        4 => "unknown",
        5 => "dormant",
        6 => "notPresent",
        7 => "lowerLayerDown",
        _ => "?",
    }
}

/// Append the `.0` instance to a scalar OID.
fn instance(base: &[u64]) -> Vec<u64> {
    let mut oid = base.to_vec();
    oid.push(0);
    oid
}

/// Print the report as text.
pub fn print_text(report: &Report, host: Ipv4Addr, community: &str) {
    println!("Device: {host} [{community}]");
    println!();
    if report.system.is_empty() && report.interfaces.is_empty() {
        println!("No response (wrong community, filtered, or no SNMP agent).");
        return;
    }
    println!("System information");
    for (label, value) in &report.system {
        println!("  {label}: {value}");
    }
    println!();
    println!("Network interfaces");
    if let Some(n) = report.if_number {
        println!("  Interfaces: {n}");
    }
    for iface in &report.interfaces {
        let descr = iface.descr.as_deref().unwrap_or("?");
        println!("  [{}] {}", iface.index, descr);
        if let Some(phys) = &iface.phys
            && !phys.is_empty()
        {
            println!("      physical address: {phys}");
        }
        if let Some(admin) = iface.admin {
            println!("      admin status: {}", if_status(admin));
        }
        if let Some(oper) = iface.oper {
            println!("      oper status: {}", if_status(oper));
        }
    }
}

/// Build the report as a JSON document.
pub fn to_json(report: &Report, host: Ipv4Addr, community: &str) -> Json {
    let mut system = serde_json::Map::new();
    for (label, value) in &report.system {
        system.insert(label.to_string(), Json::from(value.clone()));
    }
    let interfaces: Vec<Json> = report
        .interfaces
        .iter()
        .map(|iface| {
            json!({
                "index": iface.index,
                "description": iface.descr,
                "physical_address": iface.phys,
                "admin_status": iface.admin.map(if_status),
                "oper_status": iface.oper.map(if_status),
            })
        })
        .collect();
    json!({
        "host": host.to_string(),
        "community": community,
        "reachable": report.reachable,
        "system": Json::Object(system),
        "if_number": report.if_number,
        "interfaces": interfaces,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names() {
        assert_eq!(if_status(1), "up");
        assert_eq!(if_status(2), "down");
        assert_eq!(if_status(99), "?");
    }

    #[test]
    fn instance_appends_zero() {
        assert_eq!(
            instance(&[1, 3, 6, 1, 2, 1, 1, 1]),
            [1, 3, 6, 1, 2, 1, 1, 1, 0]
        );
    }

    #[test]
    fn json_shape() {
        let report = Report {
            system: vec![("System name", "router1".to_string())],
            if_number: Some(2),
            interfaces: vec![Interface {
                index: 1,
                descr: Some("lo".to_string()),
                phys: None,
                admin: Some(1),
                oper: Some(1),
            }],
            reachable: true,
        };
        let j = to_json(&report, Ipv4Addr::new(192, 0, 2, 1), "public");
        assert_eq!(j["host"], "192.0.2.1");
        assert_eq!(j["system"]["System name"], "router1");
        assert_eq!(j["interfaces"][0]["oper_status"], "up");
        assert_eq!(j["if_number"], 2);
    }
}
