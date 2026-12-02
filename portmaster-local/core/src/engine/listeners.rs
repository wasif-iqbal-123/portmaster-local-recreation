use super::*;
use std::io::ErrorKind;
use std::time::Instant;

enum Listener {
    Udp(Arc<UdpSocket>),
    Tcp(TcpListener),
}

impl Listener {
    fn bind(ip: IpAddr, port: u16, udp: bool) -> std::io::Result<Self> {
        if udp {
            let socket = UdpSocket::bind((ip, port))?;
            socket.set_read_timeout(Some(Duration::from_millis(500)))?;
            Ok(Self::Udp(Arc::new(socket)))
        } else {
            let listener = TcpListener::bind((ip, port))?;
            listener.set_nonblocking(true)?;
            Ok(Self::Tcp(listener))
        }
    }

    fn serve(&self, engine: &Arc<Engine>, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            Self::Udp(socket) => {
                let (n, peer) = socket.recv_from(buf)?;
                let query = buf[..n].to_vec();
                let socket = Arc::clone(socket);
                engine.spawn_query(move |engine| {
                    let answer = engine.handle_query(&query, Some(peer), "udp");
                    let _ = socket.send_to(&answer, peer);
                });
            }
            Self::Tcp(listener) => {
                let (client, _) = listener.accept()?;
                engine.spawn_query(move |engine| handle_tcp(engine, client));
            }
        }
        Ok(())
    }
}

impl Engine {
    fn spawn_query(self: &Arc<Self>, job: impl FnOnce(Arc<Engine>) + Send + 'static) {
        if self
            .in_flight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 64).then_some(n + 1)
            })
            .is_err()
        {
            return;
        }
        struct Permit(Arc<Engine>);
        impl Drop for Permit {
            fn drop(&mut self) {
                self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let permit = Permit(Arc::clone(self));
        let _ = thread::Builder::new()
            .name("dns-query".into())
            .spawn(move || {
                job(Arc::clone(&permit.0));
                drop(permit);
            });
    }

    pub(super) fn spawn_dns(self: &Arc<Self>) {
        for udp in [true, false] {
            let engine = Arc::clone(self);
            thread::spawn(move || engine.listen(udp));
        }
    }

    fn listen(self: Arc<Self>, udp: bool) {
        let settings = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .clone();
        let ip = match settings.bind_addr.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                self.state
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .dns_error = Some("invalid bind address".into());
                return;
            }
        };
        let ports = candidate_ports(&settings);
        let protocol = if udp { "udp" } else { "tcp" };
        let mut bound = None;
        let mut port = 0;
        let mut retry = Instant::now();
        let mut buffer = [0; 65535];
        while !self.stopping.load(Ordering::Acquire) {
            if port != settings.dns_port && Instant::now() >= retry {
                let mut conflicts = Vec::new();
                for &candidate in &ports {
                    if candidate == port {
                        break;
                    }
                    match Listener::bind(ip, candidate, udp) {
                        Ok(listener) => {
                            bound = Some(listener);
                            port = candidate;
                            self.log("info", format!("DNS {protocol} listening on {ip}:{port}"));
                            break;
                        }
                        Err(err) => conflicts.push(PortConflict {
                            port: candidate,
                            protocol: protocol.into(),
                            reason: err.to_string(),
                        }),
                    }
                }
                self.publish_listener(udp, port, conflicts);
                retry = Instant::now() + Duration::from_secs(3);
            }
            let Some(listener) = bound.as_ref() else {
                thread::sleep(Duration::from_millis(500));
                continue;
            };
            if let Err(err) = listener.serve(&self, &mut buffer) {
                match err.kind() {
                    ErrorKind::WouldBlock if !udp => thread::sleep(Duration::from_millis(25)),
                    ErrorKind::WouldBlock
                    | ErrorKind::TimedOut
                    | ErrorKind::Interrupted
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted => {}
                    _ => {
                        self.log("warning", format!("DNS {protocol} listener failed: {err}"));
                        bound = None;
                        port = 0;
                        self.publish_listener(udp, 0, Vec::new());
                        retry = Instant::now() + Duration::from_secs(1);
                    }
                }
            }
        }
    }

    fn publish_listener(&self, udp: bool, port: u16, conflicts: Vec<PortConflict>) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let protocol = if udp {
            state.dns_udp_port = port;
            "udp"
        } else {
            state.dns_tcp_port = port;
            "tcp"
        };
        state.port_conflicts.retain(|c| c.protocol != protocol);
        state.port_conflicts.extend(conflicts);
        state.dns_running = state.dns_udp_port != 0 || state.dns_tcp_port != 0;
        state.dns_error =
            (!state.dns_running).then(|| "DNS listeners unavailable; retrying".into());
    }
}
