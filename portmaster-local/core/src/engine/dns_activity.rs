use crate::{config::now_iso, monitor::Connection};
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};

const HISTORY_LIMIT: usize = 200;
const MAX_ADDRESS_TTL: u32 = 3600;
const MAX_ADDRESSES: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct DnsActivity {
    domain: String,
    client: Option<String>,
    timestamp: String,
    result: &'static str,
    #[serde(skip)]
    addresses: Vec<(IpAddr, Instant)>,
}

impl DnsActivity {
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

#[derive(Default)]
pub(super) struct DnsHistory(VecDeque<DnsActivity>);

impl DnsHistory {
    pub(super) fn record(
        &mut self,
        domain: String,
        client: Option<String>,
        result: &'static str,
        addresses: Vec<(IpAddr, u32)>,
    ) {
        let now = Instant::now();
        // Keep A and AAAA answers together when parallel lookups finish in
        // either order. A repeated lookup should consume only one history row.
        let mut cached = self.0.iter().position(|row| row.domain == domain)
            .and_then(|i| self.0.remove(i))
            .map(|row| row.addresses)
            .unwrap_or_default();
        cached.retain(|(_, until)| *until > now);
        for (ip, ttl) in addresses.into_iter().take(MAX_ADDRESSES) {
            cached.retain(|(old, _)| *old != ip);
            if ttl > 0 {
                cached.push((ip, now + Duration::from_secs(ttl.min(MAX_ADDRESS_TTL).into())));
            }
        }
        if cached.len() > MAX_ADDRESSES {
            cached.drain(..cached.len() - MAX_ADDRESSES);
        }
        self.0.push_front(DnsActivity {
            domain,
            client,
            timestamp: now_iso(),
            result,
            addresses: cached,
        });
        self.0.truncate(HISTORY_LIMIT);
    }

    pub(super) fn snapshot(&self, connections: &mut [Connection]) -> Vec<DnsActivity> {
        let mut matches = HashMap::new();
        let now = Instant::now();
        for event in &self.0 {
            for (address, until) in &event.addresses {
                if now < *until {
                    let name = Some(event.domain.as_str());
                    let candidate = matches.entry(address.to_canonical()).or_insert(name);
                    if *candidate != name {
                        *candidate = None;
                    }
                }
            }
        }
        for connection in connections {
            connection.recent_domain = connection.remote_addr
                .parse::<IpAddr>()
                .ok()
                .and_then(|ip| matches.get(&ip.to_canonical()).copied().flatten())
                .map(str::to_owned);
        }
        self.0.iter().cloned().collect()
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_or_expired_dns_addresses_leave_connection_unlabeled() {
        let mut history = DnsHistory::default();
        let mut connections: Vec<Connection> = serde_json::from_value(serde_json::json!([{
            "protocol": "tcp", "local_addr": "192.0.2.1", "local_port": 1234,
            "remote_addr": "192.0.2.2", "remote_port": 443, "pid": 42,
            "process": "brave", "path": "", "state": "ESTABLISHED"
        }])).unwrap();
        let address = "192.0.2.2".parse().unwrap();
        history.record("site.test".into(), None, "Allowed", vec![(address, 120)]);
        history.record("site.test".into(), None, "Allowed", Vec::new());
        let sites = history.snapshot(&mut connections);
        assert_eq!(sites.len(), 1);
        assert_eq!(connections[0].recent_domain.as_deref(), Some("site.test"));

        history.record("another.test".into(), None, "Allowed", vec![(address, 120)]);
        history.snapshot(&mut connections);
        assert_eq!(connections[0].recent_domain, None);

        for event in &mut history.0 {
            for (_, until) in &mut event.addresses {
                *until = Instant::now();
            }
        }
        history.snapshot(&mut connections);
        assert_eq!(connections[0].recent_domain, None);
    }
}
