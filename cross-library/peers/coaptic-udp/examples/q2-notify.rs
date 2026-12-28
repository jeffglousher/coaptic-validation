//! Step the App clock while retaining real IPv4 loopback sockets.
//! The external driver controls packet delivery and compares both wire views.
#![forbid(unsafe_code)]

use coaptic::storage::{DatagramIo, DatagramTransport, UdpSocketIo};
use coaptic::{get, App, Endpoint, Request, Response};
use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

coaptic::memory_profile! {
    Notification {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (2, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

struct ObserveIo(UdpSocketIo<[u8; 1473]>);

fn event(kind: &str, peer: Endpoint, bytes: &[u8]) {
    let addr = SocketAddr::from(peer);
    assert!(addr.ip().is_loopback());
    if u32::from(addr.port()) == CYCLE_PORT.load(Ordering::Relaxed) {
        return;
    }
    print!("{kind} {} ", addr.port());
    hex(bytes);
}

fn hex(bytes: &[u8]) {
    for b in bytes {
        print!("{b:02x}");
    }
    println!();
}

impl DatagramTransport for ObserveIo {
    type Error = io::Error;
}

impl DatagramIo for ObserveIo {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Endpoint)>> {
        let result = self.0.recv(buf)?;
        if let Some((n, peer)) = result {
            event("RX", peer, &buf[..n]);
        }
        Ok(result)
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        assert!(SocketAddr::from(dest).ip().is_loopback());
        let n = self.0.send(dest, bytes)?;
        assert_eq!(n, bytes.len());
        event("TX", dest, bytes);
        Ok(n)
    }
}

fn commands(limit: u64, mut step: impl FnMut(&str, u64)) {
    let mut last = 0;
    for line in io::stdin().lock().lines().take(64) {
        let line = line.expect("command");
        if line == "quit" {
            return;
        }
        let (action, time) = line.split_once(' ').expect("clock");
        let now: u64 = time.parse().expect("time");
        assert!((last..=limit).contains(&now));
        last = now;
        step(action, now);
        println!("DONE {action} {now}");
        io::stdout().flush().expect("receipt");
    }
    panic!("incomplete command stream");
}

const fn body<const N: usize>() -> [u8; N] {
    let mut data = [0; N];
    let mut i = 0;
    while i < data.len() {
        data[i] = (i % 251) as u8;
        i += 1;
    }
    data
}

fn main() {
    let mut args = std::env::args().skip(1);
    let role = args.next().expect("role");
    let port: u16 = args.next().expect("port").parse().expect("port");
    assert!(port != 0 && args.next().is_none());

    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let local = socket.local_addr().expect("address").port();
    let io = ObserveIo(UdpSocketIo::new(socket, [0; 1473]).expect("UDP"));
    println!("READY {local}");
    io::stdout().flush().expect("ready");

    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || match role.strip_prefix("expiry-") {
            Some(mode) => expiry(io, mode, local),
            None => start(io, &role),
        })
        .unwrap()
        .join()
        .unwrap();
}

static CHANGE: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicU32 = AtomicU32::new(0);
fn snapshot() -> Response<'static> {
    static INITIAL: [u8; 704] = body();
    static UPDATED: [u8; 704] = [0xa5; 704];
    if CHANGE.load(Ordering::Relaxed) {
        Response::content(&UPDATED).etag(b"v1")
    } else {
        Response::content(&INITIAL).etag(b"v0")
    }
}
fn read(req: Request<'_>) -> Response<'static> {
    let n = CALLS.fetch_add(1, Ordering::Relaxed) + 1;
    println!("READ {n}");
    if req.is_observe_register() {
        snapshot().observe(0)
    } else {
        snapshot()
    }
}
fn start(io: ObserveIo, role: &str) {
    let app = App::profile::<Notification>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("series", get(read).observe(snapshot));
    let mut app = if role == "protected" {
        app.oscore(test_context()).bind(io).expect("protected")
    } else {
        assert_eq!(role, "unprotected");
        app.allow_unprotected().bind(io).expect("unprotected")
    };
    commands(60000, |action, now| {
        match action {
            "signal" => {
                assert!(!CHANGE.swap(true, Ordering::Relaxed));
                app.signal(&["series"]);
            }
            "poll" => {}
            _ => panic!("operation"),
        }
        if let Err(error) = app.poll(now) {
            println!("ERROR {error:?}");
        }
        println!("NEXT {:?}", app.next_timeout());
    })
}

fn test_context() -> coaptic::oscore::SecurityContext {
    use coaptic::oscore::{DeriveParams, SecurityContext};
    // RFC 8613 Appendix C.1 public test vector. One isolated loopback trial per process.
    SecurityContext::derive(DeriveParams {
        master_secret: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        master_salt: &[0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40],
        sender_id: &[1],
        recipient_id: &[],
        id_context: &[],
    })
    .expect("test context")
}

// Log aggregate receipts only for the private filler socket. Both observers
// still record every packet for the registration and the reused identifiers.
static CYCLE_PORT: AtomicU32 = AtomicU32::new(0);

fn short_snapshot() -> Response<'static> {
    static INITIAL: [u8; 64] = body();
    static UPDATED: [u8; 64] = [0xa5; 64];
    if CHANGE.load(Ordering::Relaxed) {
        Response::content(&UPDATED).etag(b"v1").max_age(600)
    } else {
        Response::content(&INITIAL).etag(b"v0").max_age(600)
    }
}

fn temp(_: Request<'_>) -> Response<'static> {
    Response::content(b"x")
}

fn expiry(io: ObserveIo, mode: &str, local: u16) {
    let builder = App::profile::<Notification>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .deferred::<1>()
        .deferred_lifetime(494000)
        .route("series", get(read).observe(short_snapshot))
        .route("temp", get(temp));
    let mut app = match mode {
        "protected" => builder.oscore(test_context()).bind(io).expect("protected"),
        "unprotected" => builder.allow_unprotected().bind(io).expect("unprotected"),
        _ => panic!("mode"),
    };
    let mut pending = None;
    let mut cycle = None;
    commands(494000, |action, now| {
        match action {
            "register" => app
                .poll_with(now, |req, handle| {
                    assert!(req.is_observe_register() && req.path() == ["series"]);
                    pending = handle;
                    println!("OFFER {}", pending.is_some());
                    Response::deferred()
                })
                .expect("register"),
            "complete" => app
                .complete(pending.take().unwrap(), short_snapshot(), now)
                .expect("complete"),
            "cycle" => {
                assert_eq!(mode, "unprotected");
                cycle
                    .get_or_insert_with(|| Cycle::new(local))
                    .batch(|| app.poll(now).expect("filler"));
                if cycle.as_ref().unwrap().count == 65534 {
                    // The worker must again own just its original UDP socket.
                    drop(cycle.take());
                    CYCLE_PORT.store(0, Ordering::Relaxed);
                }
            }
            "signal" => {
                assert!(!CHANGE.swap(true, Ordering::Relaxed));
                app.signal(&["series"]);
                app.poll(now).expect("signal");
            }
            "poll" => app.poll(now).expect("poll"),
            _ => panic!("operation"),
        }
        println!("NEXT {:?}", app.next_timeout());
    })
}

// Consume exactly the remaining identifiers through the public UDP service.
// Never set the allocator or infer reuse from the number of calls alone.
struct Cycle {
    socket: UdpSocket,
    count: u32,
    first: Option<u16>,
}

impl Cycle {
    fn new(local: u16) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("filler");
        socket.connect(("127.0.0.1", local)).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        CYCLE_PORT.store(
            socket.local_addr().unwrap().port().into(),
            Ordering::Relaxed,
        );
        Self {
            socket,
            count: 0,
            first: None,
        }
    }
    fn batch(&mut self, mut poll: impl FnMut()) {
        let end = (self.count + 4096).min(65534);
        assert!(self.count < end);
        let mut data = [0; 1473];
        for n in self.count..end {
            let mut get = *b"\x54\x01\0\0\0\0\0\0\xb4temp";
            get[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            get[4..8].copy_from_slice(&n.to_be_bytes());
            assert_eq!(self.socket.send(&get).unwrap(), get.len());
            poll();
            let len = self.socket.recv(&mut data).expect("filler response");
            assert_eq!(len, 10);
            assert_eq!(&data[..2], &[0x54, 69]);
            assert_eq!(&data[4..8], &get[4..8]);
            assert_eq!(&data[8..10], &[0xff, b'x']);
            let mid = u16::from_be_bytes([data[2], data[3]]);
            let first = *self.first.get_or_insert(mid);
            assert_eq!(mid, first.wrapping_add(n as u16));
        }
        println!("CYCLE {} {} {}", self.first.unwrap(), self.count, end);
        self.count = end;
    }
}
