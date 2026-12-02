use super::*;
use std::net::Ipv4Addr;

pub(super) const CANARY: &str = "listener.portmaster.invalid";

#[derive(Clone, Serialize, Deserialize)]
pub(super) enum DnsTarget {
    DefaultRoute,
    Interface(String),
}

pub(super) fn servers(config: &system::DnsConfig) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for address in config.ipv4.iter().chain(&config.ipv6) {
        if let Ok(ip) = address.parse::<IpAddr>() {
            if !ip.is_loopback() && !ip.is_unspecified() && !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

fn check_listeners(port: u16) -> Result<(), String> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let timeout = Duration::from_secs(1);
    let query = build_query(CANARY, 1, now_unix() as u16)?;
    let expected = blocked_response(&query, query.len(), 0);
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 512];
    let mut check = || -> std::io::Result<bool> {
        udp.connect(address)?;
        udp.set_read_timeout(Some(timeout))?;
        udp.send(&query)?;
        let n = udp.recv(&mut buf)?;
        if buf[..n] != expected {
            return Ok(false);
        }
        let mut tcp = TcpStream::connect_timeout(&address, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        tcp.write_all(&(query.len() as u16).to_be_bytes())?;
        tcp.write_all(&query)?;
        tcp.read_exact(&mut buf[..2])?;
        let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if n != expected.len() {
            return Ok(false);
        }
        tcp.read_exact(&mut buf[..n])?;
        Ok(buf[..n] == expected)
    };
    match (check)() {
        Ok(true) => Ok(()),
        Ok(false) => Err("unexpected local DNS health response".into()),
        Err(err) => Err(format!("local DNS health check failed: {err}")),
    }
}

impl Engine {
    fn saved_dns(&self) -> Option<system::DnsConfig> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .system_dns_state
            .clone()
    }

    fn record_dns(&self, value: Option<system::DnsConfig>) -> Result<(), String> {
        save_json(&self.data_dir.join("system_dns.json"), &value)?;
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .system_dns_state = value;
        Ok(())
    }

    fn restore_locked(&self) -> Result<(), String> {
        if let Some(saved) = self.saved_dns() {
            system::restore_if_owned(&saved)?;
            self.record_dns(None)?;
        }
        Ok(())
    }

    fn require_listener(&self) -> Result<(), String> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.dns_udp_port != 53 || state.dns_tcp_port != 53 {
            return Err("system DNS requires the app to own UDP 53 and TCP 53".into());
        }
        drop(state);
        check_listeners(53)
    }

    // dns_target serializes the journal and OS writes across UI, exit and supervisor.
    fn reconcile(&self, target: &DnsTarget) -> Result<system::DnsConfig, String> {
        self.require_listener()?;
        let interface = match target {
            DnsTarget::DefaultRoute => system::active_interface()?,
            DnsTarget::Interface(id) => id.clone(),
        };
        let pending = crate::dns_backups::retry(&self.data_dir)?;
        if pending.iter().any(|entry| entry.interface == interface) {
            return Err(format!("waiting to restore DNS on interface {interface}"));
        }
        let mut saved = self.saved_dns();
        if saved.as_ref().is_some_and(|s| s.interface != interface) {
            if let Err(err) = self.restore_locked() {
                if let Some(old) = &saved {
                    crate::dns_backups::defer(&self.data_dir, old)?;
                    self.record_dns(None)?;
                    self.log(
                        "warning",
                        format!("will retry DNS restore on {}: {err}", old.interface),
                    );
                }
            }
            saved = None;
        }
        let current = system::capture_system_dns(&interface)?;
        let owned = system::points_to_local(&current);
        let prior = if owned {
            saved.ok_or("local DNS has no recorded restore configuration")?
        } else {
            current
        };
        let upstream = servers(&prior);
        if upstream.is_empty() {
            return Err("no independent upstream DNS server on this interface".into());
        }
        self.probe_with(&upstream)?;
        if !owned {
            self.record_dns(Some(prior.clone()))?;
            system::point_system_dns(&interface)?;
            self.log(
                "info",
                format!("filtering restored on interface {interface}"),
            );
        }
        Ok(prior)
    }

    fn request_dns(&self, requested: DnsTarget, port: u16) -> Result<system::DnsConfig, String> {
        let mut target = self.dns_target.lock().unwrap_or_else(|e| e.into_inner());
        if self.stopping.load(Ordering::Acquire) || port != 53 {
            return Err("system DNS requires an active engine on port 53".into());
        }
        save_json(&self.data_dir.join("dns_target.json"), &Some(&requested))?;
        *target = Some(requested.clone());
        self.dns_requested.store(true, Ordering::Release);
        let result = self.reconcile(&requested);
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .system_dns_error = result.as_ref().err().cloned();
        result
    }

    pub fn apply_system_dns(
        &self,
        interface: &str,
        port: u16,
    ) -> Result<system::DnsConfig, String> {
        self.request_dns(DnsTarget::Interface(interface.trim().to_owned()), port)
    }

    pub fn apply_system_dns_auto(&self) -> Result<system::DnsConfig, String> {
        self.request_dns(DnsTarget::DefaultRoute, 53)
    }

    pub fn enable_default_dns(&self) -> Result<(), String> {
        let mut target = self.dns_target.lock().unwrap_or_else(|e| e.into_inner());
        *target = Some(DnsTarget::DefaultRoute);
        self.dns_requested.store(true, Ordering::Release);
        save_json(&self.data_dir.join("dns_target.json"), &*target)
    }

    pub fn reset_system_dns(&self, interface: &str) -> Result<(), String> {
        let mut target = self.dns_target.lock().unwrap_or_else(|e| e.into_inner());
        let saved = self.saved_dns();
        if saved
            .as_ref()
            .is_some_and(|s| s.interface != interface.trim())
        {
            return Err("the recorded DNS backup belongs to a different interface".into());
        }
        if target.is_none() && saved.is_none() {
            return Err("no recorded DNS state".into());
        }
        save_json(
            &self.data_dir.join("dns_target.json"),
            &Option::<DnsTarget>::None,
        )?;
        *target = None;
        self.dns_requested.store(false, Ordering::Release);
        self.restore_locked()?;
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .system_dns_error = None;
        Ok(())
    }

    pub fn restore_recorded_system_dns(&self) -> Result<(), String> {
        self.stopping.store(true, Ordering::Release);
        let _target = self.dns_target.lock().unwrap_or_else(|e| e.into_inner());
        crate::dns_backups::retry(&self.data_dir)?;
        self.restore_locked()
    }

    pub(super) fn spawn_dns_supervisor(self: &Arc<Self>) {
        let engine = Arc::clone(self);
        thread::spawn(move || {
            let mut failures = 0u8;
            while !engine.stopping.load(Ordering::Acquire) {
                {
                    let target = engine.dns_target.lock().unwrap_or_else(|e| e.into_inner());
                    if engine.stopping.load(Ordering::Acquire) {
                        break;
                    }
                    let result = match target.as_ref() {
                        Some(target) => engine.reconcile(target).map(|_| ()),
                        None => crate::dns_backups::retry(&engine.data_dir)
                            .and_then(|_| engine.restore_locked()),
                    };
                    match result {
                        Ok(()) => {
                            failures = 0;
                            engine
                                .state
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .system_dns_error = None;
                        }
                        Err(err) => {
                            failures = failures.saturating_add(1);
                            let mut state = engine.state.write().unwrap_or_else(|e| e.into_inner());
                            let listener_missing =
                                state.dns_udp_port != 53 || state.dns_tcp_port != 53;
                            if state.system_dns_error.as_ref() != Some(&err) {
                                state.system_dns_error = Some(err.clone());
                                drop(state);
                                engine.log("warning", format!("DNS recovery pending: {err}"));
                            } else {
                                drop(state);
                            }
                            if failures >= 2 || listener_missing {
                                if let Err(err) = engine.restore_locked() {
                                    engine.log(
                                        "error",
                                        format!("could not restore prior DNS: {err}"),
                                    );
                                }
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_secs(5));
            }
        });
    }
}
