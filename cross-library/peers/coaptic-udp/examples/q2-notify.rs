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

fn commands(mut step: impl FnMut(&str, u64)) {
    let mut last = 0;
    for line in io::stdin().lock().lines().take(64) {
        let line = line.expect("command");
        if line == "quit" {
            return;
        }
        let (action, time) = line.split_once(' ').expect("clock");
        let now: u64 = time.parse().expect("time");
        assert!((last..=60000).contains(&now));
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
        .spawn(move || start(io, &role))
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
    use coaptic::oscore::{DeriveParams, SecurityContext};
    let app = App::profile::<Notification>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("series", get(read).observe(snapshot));
    let mut app = if role == "protected" {
        // RFC 8613 Appendix C.1 public test vector. One isolated loopback trial per process.
        let context = SecurityContext::derive(DeriveParams {
            master_secret: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            master_salt: &[0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40],
            sender_id: &[1],
            recipient_id: &[],
            id_context: &[],
        })
        .expect("test context");
        app.oscore(context).bind(io).expect("protected")
    } else {
        assert_eq!(role, "unprotected");
        app.allow_unprotected().bind(io).expect("unprotected")
    };
    commands(|action, now| {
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
