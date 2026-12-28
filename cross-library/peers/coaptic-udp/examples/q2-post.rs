//! Exercise one tagged POST over real loopback with a one-shot failing transport.
//! Only the driver selects the repair. No response is reconstructed here.
#![forbid(unsafe_code)]
use coaptic::storage::{AsyncDatagramIo, DatagramIo, DatagramTransport, UdpSocketIo};
use coaptic::{App, Code, Endpoint, Request, Response};
use std::future::{pending, Future};
use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, UdpSocket};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

coaptic::memory_profile! {
    Store {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (2, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

struct Transport {
    udp: UdpSocketIo<[u8; 1153]>,
    refuse: Option<usize>,
    stall: bool,
}

fn hex(bytes: &[u8]) {
    for b in bytes {
        print!("{b:02x}");
    }
    println!();
}

fn packet(kind: &str, peer: Endpoint, bytes: &[u8]) {
    let peer = SocketAddr::from(peer);
    assert!(peer.ip().is_loopback());
    print!("{kind} {} ", peer.port());
    hex(bytes);
}

impl DatagramTransport for Transport {
    type Error = io::Error;
}

impl DatagramIo for Transport {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Endpoint)>> {
        let frame = DatagramIo::recv(&mut self.udp, buf)?;
        if let Some((len, peer)) = frame {
            packet("RX", peer, &buf[..len]);
        }
        Ok(frame)
    }

    fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        assert!(SocketAddr::from(peer).ip().is_loopback());
        if let Some(left) = self.refuse.take() {
            if left == 0 {
                packet("REFUSED", peer, bytes);
                return Err(io::Error::other("single controlled refusal"));
            }
            self.refuse = Some(left - 1);
        }
        let n = DatagramIo::send(&mut self.udp, peer, bytes)?;
        assert_eq!(n, bytes.len());
        packet("TX", peer, bytes);
        Ok(n)
    }
}

// A pending outer poll alone does not prove that we dropped a send.
struct Outstanding;
impl Drop for Outstanding {
    fn drop(&mut self) {
        println!("SEND_DROPPED");
    }
}

impl AsyncDatagramIo for Transport {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        match DatagramIo::recv(self, buf)? {
            Some(frame) => Ok(frame),
            None => pending().await,
        }
    }

    async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        if std::mem::take(&mut self.stall) {
            packet("PENDING", peer, bytes);
            let _guard = Outstanding;
            pending::<()>().await;
        }
        DatagramIo::send(self, peer, bytes)
    }
}

struct Clock;
impl coaptic::platform::AsyncTimer for Clock {
    async fn wait_until(&mut self, _: u64) {
        pending().await
    }
}

fn once<F: Future>(future: F) -> Poll<F::Output> {
    let mut future = pin!(future);
    let result = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    if result.is_pending() {
        println!("POLL_PENDING");
    }
    result
}

fn entropy(out: &mut [u8]) -> bool {
    out.fill(0);
    if out.len() == 4 {
        out.copy_from_slice(&625u32.to_be_bytes());
    }
    true
}

static BODY: &[u8; 35] = b"0123456789abcdefABCDEFGHIJKLMNOPxyz";

fn run() {
    let borrowed = match std::env::args().nth(1).as_deref() {
        Some("static") => false,
        Some("borrowed") => true,
        _ => panic!("body constructor"),
    };
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = socket.local_addr().unwrap().port();
    socket.set_nonblocking(true).unwrap();
    let transport = Transport {
        udp: UdpSocketIo::new(socket, [0; 1153]).unwrap(),
        refuse: None,
        stall: false,
    };
    let mut app = App::profile::<Store>()
        .routes::<0>()
        .deferred::<1>()
        .block_wise::<true>()
        .allow_unprotected()
        .randomness(entropy)
        .bind(transport)
        .expect("App");
    let mut count = 0u32;
    let mut held = None;
    let deferred = match std::env::args().nth(2).as_deref() {
        Some("deferred") => true,
        Some("immediate") => false,
        _ => panic!("response mode"),
    };
    let answer = || {
        let result = Response::changed()
            .content_format(coaptic::ContentFormat::OCTET_STREAM)
            .max_age(37)
            .etag(b"v1");
        if borrowed {
            result.payload_borrowed(BODY)
        } else {
            result.with_static(BODY)
        }
    };
    let backing = if borrowed { "borrowed" } else { "static" };
    println!(
        "READY {port} {backing} {}",
        if deferred { "deferred" } else { "immediate" }
    );
    io::stdout().flush().unwrap();
    let mut last = 0u64;
    for line in io::stdin().lock().lines().take(16) {
        let line = line.unwrap();
        if line == "quit" {
            return;
        }
        let (action, at) = line.split_once(' ').unwrap();
        let now: u64 = at.parse().unwrap();
        assert!((last..=260000).contains(&now));
        last = now;
        let mut handle = |req: Request<'_>, capability: Option<coaptic::DeferredReply>| {
            if req.code() == Code::GET && req.path() == ["count"] {
                return Response::content_copy(&count.to_be_bytes());
            }
            if req.code() != Code::POST || req.path() != ["upload"] {
                println!("UNEXPECTED_HANDLER");
                return Response::bad_request();
            }
            count += 1;
            print!("WRITE {count} ");
            hex(req.body().unwrap_or(req.payload()));
            if deferred {
                // Retain the original capability even if a probe reaches the handler.
                if count == 1 {
                    held = capability;
                }
                println!("HANDLE {}", capability.is_some() as u8);
                Response::deferred()
            } else {
                answer()
            }
        };
        if matches!(action, "async" | "drop") {
            assert!(!deferred);
            app.transport_mut().stall = action == "drop";
            let ready = once(app.wait_async(now, &mut Clock, pending()));
            assert!(matches!(ready, Poll::Ready(Ok(_))));
            let mut time = || Ok::<_, ()>(now);
            match once(app.progress_with_async(now, &mut time, &mut Clock, now + 50, &mut handle)) {
                Poll::Ready(Ok(())) => println!("ASYNC_OK"),
                Poll::Ready(Err(_)) => println!("ASYNC_ERROR"),
                Poll::Pending => println!("CANCELLED"),
            }
        } else {
            if let Some(cut) = action
                .strip_prefix("refuse")
                .or_else(|| action.strip_prefix("cut"))
            {
                let n: usize = cut.parse().unwrap();
                assert!(n < 3);
                app.transport_mut().refuse = Some(n);
            } else {
                assert!(matches!(action, "poll" | "complete"));
            }
            let result = if action == "complete" || action.starts_with("cut") {
                assert!(deferred);
                held.map(|original| app.complete(original, answer(), now))
            } else {
                Some(app.poll_with(now, &mut handle))
            };
            app.transport_mut().refuse = None;
            match result {
                None => println!("NO_HANDLE"),
                Some(Ok(_)) => println!("POLL_OK"),
                Some(Err(coaptic::app::Error::Io(e)))
                    if e.to_string() == "single controlled refusal" =>
                {
                    println!("IO_ERROR")
                }
                Some(Err(_)) => println!("OTHER_ERROR"),
            }
        }
        let queued = app.engine_mut().tx_occupied();
        let stored = app.storage_usage().tx_body.unwrap().occupied;
        println!("STATE {count} {queued} {stored}");
        println!("DONE {line}");
        io::stdout().flush().unwrap();
    }
    panic!("unterminated trial")
}

fn main() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}
