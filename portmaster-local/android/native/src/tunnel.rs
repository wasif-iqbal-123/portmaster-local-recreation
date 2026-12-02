use portmaster_core::resolver::{blocked_response, parse_question};
use portmaster_core::Engine;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpCidr, IpEndpoint, Ipv4Address},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    sync::{mpsc, Arc, Mutex},
    thread,
};

const MTU: usize = 1500;
const TCP_SLOTS: usize = 8;

struct Tun<'a> {
    fd: &'a File,
    error: Option<io::Error>,
}

struct Packet(Vec<u8>);
impl RxToken for Packet {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Output<'a, 'b>(&'a mut Tun<'b>);
impl TxToken for Output<'_, '_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        if let Err(e) = self.0.fd.write(&bytes) {
            if e.kind() != io::ErrorKind::WouldBlock {
                self.0.error = Some(e);
            }
        }
        result
    }
}

impl<'b> Device for Tun<'b> {
    type RxToken<'a>
        = Packet
    where
        Self: 'a;
    type TxToken<'a>
        = Output<'a, 'b>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Packet, Output<'_, 'b>)> {
        let mut bytes = vec![0; MTU];
        match self.fd.read(&mut bytes) {
            Ok(0) => {
                self.error = Some(io::ErrorKind::UnexpectedEof.into());
                None
            }
            Ok(n) => {
                bytes.truncate(n);
                Some((Packet(bytes), Output(self)))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            Err(e) => {
                self.error = Some(e);
                None
            }
        }
    }

    fn transmit(&mut self, _: Instant) -> Option<Output<'_, 'b>> {
        Some(Output(self))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

#[derive(Clone, Copy)]
enum Peer {
    Udp(IpEndpoint),
    Tcp(usize, u64),
}
type Message = (Peer, Vec<u8>);

#[derive(Default)]
struct Stream {
    generation: u64,
    input: Vec<u8>,
    pending: bool,
    reply: Vec<u8>,
    sent: usize,
}

pub fn serve(fd: File, engine: Arc<Engine>, active: impl Fn() -> bool) -> io::Result<()> {
    let mut device = Tun {
        fd: &fd,
        error: None,
    };
    let clock = std::time::Instant::now();
    let now = || Instant::from_millis(clock.elapsed().as_millis() as i64);
    let mut interface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
    interface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(Ipv4Address::new(198, 18, 0, 2).into(), 30))
            .unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 65536]);
    let mut datagrams = udp::Socket::new(buffer(), buffer());
    datagrams.bind(53).unwrap();
    let udp_handle = sockets.add(datagrams);
    let mut streams: Vec<_> = (0..TCP_SLOTS)
        .map(|_| {
            let buffer = || tcp::SocketBuffer::new(vec![0; 8192]);
            let mut socket = tcp::Socket::new(buffer(), buffer());
            socket.set_timeout(Some(Duration::from_secs(15)));
            (sockets.add(socket), Stream::default())
        })
        .collect();

    let (jobs, rx) = mpsc::sync_channel::<Message>(32);
    let rx = Arc::new(Mutex::new(rx));
    let (answers, ready) = mpsc::sync_channel::<Message>(32);
    for _ in 0..4 {
        let rx = rx.clone();
        let answers = answers.clone();
        let engine = engine.clone();
        thread::Builder::new()
            .name("vpn-dns".into())
            .spawn(move || loop {
                let job = rx.lock().unwrap().recv();
                let Ok((peer, query)) = job else { break };
                let mut answer = engine.handle_query(&query, None, "vpn");
                if matches!(peer, Peer::Udp(_)) && answer.len() > 1232 {
                    if let Some(q) = parse_question(&query) {
                        answer = blocked_response(&query, q.end, 0);
                        answer[2] |= 2;
                    }
                }
                if answers.send((peer, answer)).is_err() {
                    break;
                }
            })?;
    }
    while active() {
        interface.poll(now(), &mut device, &mut sockets);
        if let Some(error) = device.error.take() {
            return Err(error);
        }
        let datagrams = sockets.get_mut::<udp::Socket>(udp_handle);
        while let Ok((query, meta)) = datagrams.recv() {
            let _ = jobs.try_send((Peer::Udp(meta.endpoint), query.to_vec()));
        }
        while let Ok((peer, answer)) = ready.try_recv() {
            match peer {
                Peer::Udp(endpoint) => {
                    let _ = datagrams.send_slice(&answer, endpoint);
                }
                Peer::Tcp(slot, generation) => {
                    let stream = &mut streams[slot].1;
                    if stream.generation == generation && stream.pending {
                        stream
                            .reply
                            .extend_from_slice(&(answer.len() as u16).to_be_bytes());
                        stream.reply.extend_from_slice(&answer);
                    }
                }
            }
        }
        for (slot, (handle, stream)) in streams.iter_mut().enumerate() {
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            if !socket.is_open() {
                *stream = Stream {
                    generation: stream.generation.wrapping_add(1),
                    ..Default::default()
                };
                socket.listen(53).unwrap();
            }
            if socket.can_recv() && !stream.pending {
                let _ = socket.recv(|bytes| {
                    stream.input.extend_from_slice(bytes);
                    (bytes.len(), ())
                });
            }
            if !stream.pending && stream.input.len() >= 2 {
                let len = u16::from_be_bytes([stream.input[0], stream.input[1]]) as usize;
                if len < 12 {
                    socket.abort();
                    continue;
                }
                if stream.input.len() >= len + 2 {
                    let query = stream.input[2..len + 2].to_vec();
                    if jobs
                        .try_send((Peer::Tcp(slot, stream.generation), query))
                        .is_ok()
                    {
                        stream.input.drain(..len + 2);
                        stream.pending = true;
                    }
                }
            }
            if !stream.reply.is_empty() && socket.can_send() {
                stream.sent += socket.send_slice(&stream.reply[stream.sent..]).unwrap_or(0);
                if stream.sent == stream.reply.len() {
                    stream.sent = 0;
                    stream.reply.clear();
                    stream.pending = false;
                }
            }
            if socket.state() == tcp::State::CloseWait && !stream.pending && stream.input.is_empty()
            {
                socket.close();
            }
        }
        interface.poll(now(), &mut device, &mut sockets);
        let mut event = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Answers from workers and stop requests are picked up within 50 ms.
        if unsafe { libc::poll(&mut event, 1, 50) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
    Ok(())
}
