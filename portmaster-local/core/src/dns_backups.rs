use crate::{
    store::save_json,
    system::{self, DnsConfig},
};
use std::{fs, io::ErrorKind, path::Path};

// Disconnected adapters can disappear before Windows or resolved allows a
// restore. Keep each such backup until its adapter returns.
fn pending(dir: &Path) -> Result<Vec<DnsConfig>, String> {
    match fs::read(dir.join("pending_dns.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn defer(dir: &Path, config: &DnsConfig) -> Result<(), String> {
    let mut entries = pending(dir)?;
    if !entries
        .iter()
        .any(|entry| entry.interface == config.interface)
    {
        entries.push(config.clone());
        save_json(&dir.join("pending_dns.json"), &entries)?;
    }
    Ok(())
}

pub(crate) fn retry(dir: &Path) -> Result<Vec<DnsConfig>, String> {
    let mut entries = pending(dir)?;
    let count = entries.len();
    entries.retain(|entry| system::restore_if_owned(entry).is_err());
    if count != entries.len() {
        save_json(&dir.join("pending_dns.json"), &entries)?;
    }
    Ok(entries)
}
