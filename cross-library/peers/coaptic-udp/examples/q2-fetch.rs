#![forbid(unsafe_code)]
use coaptic::storage::{DatagramIo, DatagramTransport, UdpSocketIo};
use coaptic::{App, Code, Endpoint, Response};
use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, UdpSocket};

struct ObserveIo {
    socket: UdpSocketIo<[u8; 1473]>,
    remaining: Option<usize>,
}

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
        let result = self.socket.recv(buf)?;
        if let Some((n, peer)) = result {
            event("RX", peer, &buf[..n]);
        }
        Ok(result)
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        assert!(SocketAddr::from(dest).ip().is_loopback());
        if bytes.get(1) == Some(&69) {
            if let Some(n) = self.remaining {
                // Underflow disarms the fault before the caller observes the error.
                self.remaining = n.checked_sub(1);
                if n == 0 {
                    event("INTERRUPTED", dest, bytes);
                    return Err(io::Error::other("controlled content send interruption"));
                }
            }
        }
        let n = self.socket.send(dest, bytes)?;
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

coaptic::memory_profile! {
    Reply {
        rx_datagram: (4, 1472), tx_datagram: (4, 1472),
        rx_body: (2, 12288), tx_body: (1, 12288),
        dedup: 16, observe: 1,
    }
}

static DATA: [u8; 11264] = body();
fn answer() -> Response<'static> {
    Response::new(Code::CONTENT)
        .payload_borrowed(&DATA)
        .etag(b"snapshot")
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
}

fn entropy(bytes: &mut [u8]) -> bool {
    bytes.fill(0);
    if bytes.len() == 4 {
        bytes.copy_from_slice(&625u32.to_be_bytes());
    }
    true
}

fn main() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .expect("worker")
        .join()
        .expect("fixture");
}

fn run() {
    let mut args = std::env::args().skip(1);
    let deferred = match args.next().as_deref() {
        Some("immediate") => false,
        Some("deferred") => true,
        _ => panic!("mode"),
    };
    let remaining = args
        .next()
        .map(|n| n.parse::<usize>().expect("content count"));
    let retry = match args.next().as_deref() {
        Some("retry") => {
            assert!(deferred && matches!(remaining, Some(3 | 9)));
            true
        }
        None => false,
        _ => panic!("completion policy"),
    };
    assert!(args.next().is_none() && matches!(remaining, None | Some(3 | 9 | 13 | 19)));
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
    let port = sock.local_addr().unwrap().port();
    sock.set_nonblocking(true).unwrap();
    let io = ObserveIo {
        socket: UdpSocketIo::new(sock, [0; 1473]).unwrap(),
        remaining,
    };
    let mut app = App::profile::<Reply>()
        .routes::<0>()
        .deferred::<1>()
        .block_wise::<true>()
        .allow_unprotected()
        .randomness(entropy)
        .deferred_lifetime(12000)
        .bind(io)
        .expect("app");
    let mut pending = None;
    let mut reads = 0;
    println!("READY {port}");
    io::stdout().flush().unwrap();
    commands(|action, now| {
        match action {
            "poll" => {
                let result = app.poll_with(now, |r, handle| {
                    reads += 1;
                    print!("READ {reads} ");
                    hex(r.payload());
                    if deferred {
                        if pending.is_some() {
                            // Keep the first handle observable through a duplicate dispatch.
                            println!("REDISPATCH {}", handle.is_some());
                            return Response::bad_request();
                        }
                        pending = handle;
                        if pending.is_none() {
                            return Response::bad_request();
                        }
                        Response::deferred()
                    } else {
                        answer()
                    }
                });
                if result.is_err() {
                    println!("POLL_ERROR");
                }
            }
            "complete" => {
                if let Some(handle) = pending.take() {
                    if app.complete(handle, answer(), now).is_err() {
                        if retry {
                            pending = Some(handle);
                        }
                        println!("COMPLETE_ERROR");
                    }
                } else {
                    println!("NO_HANDLE");
                }
            }
            _ => panic!("action"),
        }
        let due = app.next_timeout();
        let busy = app.storage_usage().tx_body.unwrap().occupied;
        println!(
            "STATE {reads} {busy} {} {}",
            due.unwrap_or(u64::MAX),
            pending.is_some()
        );
    });
}
