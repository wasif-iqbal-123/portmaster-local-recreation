use crate::{config::now_iso, monitor::Connection};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};

const HISTORY_LIMIT: usize = 200;
const MATCH_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Serialize)]
pub struct DnsActivity {
    domain: String,
    client: Option<String>,
    timestamp: String,
    result: &'static str,
    #[serde(skip)]
    observed: Instant,
    #[serde(skip)]
    addresses: Vec<IpAddr>,
}

#[derive(Default)]
pub(super) struct DnsHistory(VecDeque<DnsActivity>);

impl DnsHistory {
    pub(super) fn record(
        &mut self,
        domain: String,
        client: Option<String>,
        result: &'static str,
        addresses: Vec<IpAddr>,
    ) {
        self.0.push_front(DnsActivity {
            domain,
            client,
            timestamp: now_iso(),
            result,
            observed: Instant::now(),
            addresses,
        });
        self.0.truncate(HISTORY_LIMIT);
    }

    pub(super) fn snapshot(&self, connections: &mut [Connection]) -> Vec<DnsActivity> {
        let mut matches = HashMap::new();
        let mut seen = HashSet::new();
        let mut sites = Vec::new();
        for event in &self.0 {
            if seen.insert(event.domain.as_str()) {
                sites.push(event.clone());
            }
            if event.observed.elapsed() <= MATCH_WINDOW {
                for address in &event.addresses {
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
        sites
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
        history.record("site.test".into(), None, "Allowed", vec![address]);
        history.record("site.test".into(), None, "Allowed", Vec::new());
        let sites = history.snapshot(&mut connections);
        assert_eq!(sites.len(), 1);
        assert_eq!(connections[0].recent_domain.as_deref(), Some("site.test"));

        history.record("another.test".into(), None, "Allowed", vec![address]);
        history.snapshot(&mut connections);
        assert_eq!(connections[0].recent_domain, None);

        for event in &mut history.0 {
            event.observed -= MATCH_WINDOW + Duration::from_secs(1);
        }
        history.snapshot(&mut connections);
        assert_eq!(connections[0].recent_domain, None);
    }
}
