use crate::traffic::{Outcome, Session, CONNECTION_LIMIT};
use ipstack::{
    IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream, TcpConfig,
};
use portmaster_core::resolver::{blocked_response, parse_question};
use portmaster_core::Engine;
use std::{
    fs::File,
    io::{self, Read, Write},
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    io::{self as aio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::{interval, timeout},
};

const MTU: u16 = 1500;
const DNS_WORKERS: usize = 12;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const DNS_IDLE: Duration = Duration::from_secs(20);

struct Tun {
    fd: AsyncFd<File>,
    failed: Arc<AtomicBool>,
}

impl AsyncRead for Tun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut readable = ready!(self.fd.poll_read_ready(cx))?;
            match readable.try_io(|fd| fd.get_ref().read(buf.initialize_unfilled())) {
                Ok(Ok(n)) if n > 0 => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(result) => {
                    self.failed.store(true, Relaxed);
                    return Poll::Ready(Err(result
                        .err()
                        .unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into())));
                }
                Err(_) => continue,
            }
        }
    }
}

impl AsyncWrite for Tun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut writable = ready!(self.fd.poll_write_ready(cx))?;
            if let Ok(result) = writable.try_io(|fd| fd.get_ref().write(bytes)) {
                return Poll::Ready(result);
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub fn serve(
    fd: File,
    engine: Arc<Engine>,
    active: impl Fn() -> bool,
    ready: impl FnOnce(),
) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(DNS_WORKERS)
        .build()?;
    let result = runtime.block_on(async {
        let failed = Arc::new(AtomicBool::new(false));
        // The Android worker transfers ownership of an open, nonblocking TUN fd.
        // File is kept inside AsyncFd and its descriptor is never replaced.
        let device = Tun {
            fd: unsafe { AsyncFd::register(fd)? },
            failed: failed.clone(),
        };
        let mut config = IpStackConfig::default();
        config.mtu(MTU)?;
        config.udp_timeout(Duration::from_secs(120));
        let mut tcp = TcpConfig::default();
        tcp.timeout = Duration::from_secs(300);
        config.with_tcp_config(tcp);
        let mut stack = IpStack::new(config, device);
        let queries = Arc::new(Semaphore::new(DNS_WORKERS));
        let mut running = JoinSet::new();
        let mut check = interval(Duration::from_millis(100));
        if active() {
            ready();
        }
        while active() {
            tokio::select! {
                stream = stack.accept() => {
                    let stream = stream?;
                    if !matches!(stream, IpStackStream::Tcp(_) | IpStackStream::Udp(_)) {
                        continue;
                    }
                    let dns = stream.peer_addr().port() == 53;
                    let limit = CONNECTION_LIMIT + if dns { DNS_WORKERS * 2 } else { 0 };
                    if running.len() < limit {
                        running.spawn(run_connection(stream, engine.clone(), queries.clone()));
                    }
                }
                _ = running.join_next(), if !running.is_empty() => {}
                _ = check.tick() => {
                    if failed.load(Relaxed) { return Err(io::ErrorKind::BrokenPipe.into()); }
                }
            }
        }
        Ok(())
    });
    runtime.shutdown_timeout(Duration::from_millis(250));
    result
}

async fn run_connection(stream: IpStackStream, engine: Arc<Engine>, queries: Arc<Semaphore>) {
    let local = stream.local_addr();
    let remote = stream.peer_addr();
    match (stream, remote.port()) {
        (IpStackStream::Tcp(s), 53) => {
            let _ = dns_tcp(s, engine, queries).await;
        }
        (IpStackStream::Udp(s), 53) => {
            let _ = dns_udp(s, engine, queries).await;
        }
        (IpStackStream::Tcp(s), _) => {
            let row = Session::open("TCP", local, remote, None);
            if relay_tcp(s, remote, &row).await.is_err() {
                row.finish(Outcome::Failed);
            }
        }
        (IpStackStream::Udp(s), _) => {
            let row = Session::open("UDP", local, remote, None);
            if let Err(err) = relay_udp(s, remote, &row).await {
                if err.kind() != io::ErrorKind::TimedOut {
                    row.finish(Outcome::Failed);
                }
            }
        }
        _ => {}
    }
}

async fn dns_tcp(
    mut stream: IpStackTcpStream,
    engine: Arc<Engine>,
    queries: Arc<Semaphore>,
) -> io::Result<()> {
    loop {
        let len = timeout(DNS_IDLE, stream.read_u16()).await?? as usize;
        if len < 12 {
            return Ok(());
        }
        let mut query = vec![0; len];
        timeout(DNS_IDLE, stream.read_exact(&mut query)).await??;
        let (reply, row) = dns_query(
            "DNS/TCP",
            stream.local_addr(),
            stream.peer_addr(),
            &engine,
            &queries,
            query,
        )
        .await;
        if reply.len() < 12 {
            return Ok(());
        }
        stream.write_u16(reply.len() as u16).await?;
        stream.write_all(&reply).await?;
        row.received(reply.len());
    }
}

async fn dns_udp(
    mut stream: IpStackUdpStream,
    engine: Arc<Engine>,
    queries: Arc<Semaphore>,
) -> io::Result<()> {
    let mut packet = vec![0; MTU as usize];
    loop {
        let len = timeout(DNS_IDLE, stream.read(&mut packet)).await??;
        if len < 12 {
            return Ok(());
        }
        let query = &packet[..len];
        let (mut reply, row) = dns_query(
            "DNS/UDP",
            stream.local_addr(),
            stream.peer_addr(),
            &engine,
            &queries,
            query.to_vec(),
        )
        .await;
        if reply.len() > 1232 {
            if let Some(q) = parse_question(query) {
                reply = blocked_response(query, q.end, 0);
                reply[2] |= 2; // Truncated: let the client retry over TCP.
            }
        }
        if reply.len() >= 12 {
            stream.write_all(&reply).await?;
            row.received(reply.len());
        }
    }
}

async fn dns_query(
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    engine: &Arc<Engine>,
    queries: &Arc<Semaphore>,
    query: Vec<u8>,
) -> (Vec<u8>, Session) {
    let question = parse_question(&query);
    let fallback = question
        .as_ref()
        .map(|q| blocked_response(&query, q.end, 2))
        .unwrap_or_default();
    let row = Session::open(protocol, local, remote, question.map(|q| q.name));
    row.sent(query.len());
    let answer = match queries.clone().try_acquire_owned() {
        Ok(permit) => {
            let engine = engine.clone();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                engine.handle_mobile_query(&query)
            })
            .await
            .ok()
        }
        Err(_) => None,
    };
    let (reply, blocked) = answer.unwrap_or((fallback, false));
    let state = if blocked {
        Outcome::Blocked
    } else if reply.len() < 12 || reply[3] & 15 == 2 {
        Outcome::Failed
    } else {
        Outcome::Closed
    };
    row.finish(state);
    (reply, row)
}

async fn relay_tcp(mut app: IpStackTcpStream, remote: SocketAddr, row: &Session) -> io::Result<()> {
    let socket = timeout(CONNECT_TIMEOUT, TcpStream::connect(remote)).await??;
    socket.set_nodelay(true)?;
    aio::copy_bidirectional(&mut app, &mut CountedStream { socket, row }).await?;
    Ok(())
}

async fn relay_udp(mut app: IpStackUdpStream, remote: SocketAddr, row: &Session) -> io::Result<()> {
    let bind = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(remote).await?;
    let mut request = vec![0; MTU as usize];
    let mut response = vec![0; MTU as usize - if remote.is_ipv4() { 28 } else { 48 }];
    loop {
        tokio::select! {
            n = app.read(&mut request) => {
                let n = n?;
                row.sent(socket.send(&request[..n]).await?);
            }
            n = socket.recv(&mut response) => {
                let n = n?;
                app.write_all(&response[..n]).await?;
                row.received(n);
            }
        }
    }
}

struct CountedStream<'a> {
    socket: TcpStream,
    row: &'a Session,
}

impl AsyncRead for CountedStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.socket).poll_read(cx, buf))?;
        self.row.received(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for CountedStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let sent = ready!(Pin::new(&mut self.socket).poll_write(cx, bytes))?;
        self.row.sent(sent);
        Poll::Ready(Ok(sent))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
