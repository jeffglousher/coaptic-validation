//! Loopback resource for an independent Observe and Block2 reader.
//! Both modes use the same bytes. Coaptic owns all protocol state.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use coaptic::profiles::Constrained;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Code, Request, Response};

static REGISTER_ONLY: AtomicBool = AtomicBool::new(false);
static BORROWED: AtomicBool = AtomicBool::new(false);
static SATURATIONS: AtomicUsize = AtomicUsize::new(0);
static VERSION: AtomicUsize = AtomicUsize::new(0);

const fn pattern<const N: usize>(version: usize) -> [u8; N] {
    let mut bytes = [0; N];
    let mut offset = 0;
    while offset < N {
        bytes[offset] = ((offset * 17 + offset / 64 + version * 43) % 251) as u8;
        offset += 1;
    }
    bytes
}

static FIRST: [u8; 997] = pattern(0);
static SECOND: [u8; 849] = pattern(1);
static THIRD: [u8; 711] = pattern(2);

fn snapshot() -> Response<'static> {
    let v = VERSION.load(Ordering::Relaxed);
    let body: &'static [u8] = match v {
        0 => &FIRST,
        1 => &SECOND,
        _ => &THIRD,
    };
    let response = if BORROWED.load(Ordering::Relaxed) {
        Response::new(Code::CONTENT).payload_copy_full(body)
    } else {
        Response::content(body)
    };
    response.etag(&[b'v', b'0' + v as u8])
}

fn read(request: Request<'_>) -> Response<'static> {
    if REGISTER_ONLY.load(Ordering::Relaxed) && !request.is_observe_register() {
        return snapshot();
    }
    snapshot().observe(VERSION.load(Ordering::Relaxed) as u32)
}

fn advance(_: Request<'_>) -> Response<'static> {
    if VERSION.load(Ordering::Relaxed) >= 2 {
        return Response::service_unavailable();
    }
    VERSION.fetch_add(1, Ordering::Relaxed);
    Response::changed()
}

fn state(_: Request<'_>) -> Response<'static> {
    let version = VERSION.load(Ordering::Relaxed);
    let errors = SATURATIONS.load(Ordering::Relaxed);
    Response::content_copy(&[version as u8, errors.min(255) as u8])
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let recover = mode.starts_with("recover-");
    let mut parts = mode.trim_start_matches("recover-").split('-');
    match parts.next() {
        Some("static") => {}
        Some("borrowed") => BORROWED.store(true, Ordering::Relaxed),
        _ => std::process::exit(2),
    }
    match parts.next() {
        Some("register") => REGISTER_ONLY.store(true, Ordering::Relaxed),
        Some("always") => {}
        _ => std::process::exit(2),
    }
    match (parts.next(), parts.next()) {
        (Some("one"), None) => serve::<1>(recover),
        (Some("two"), None) => serve::<2>(recover),
        _ => std::process::exit(2),
    }
}

fn serve<const SLOTS: usize>(recover: bool) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let app = App::profile::<coaptic::profiles::WithTxBody<Constrained, SLOTS, 4096>>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("series", get(read).post(advance).observe(snapshot));
    let app = if recover {
        app.route("state", get(state))
    } else {
        app
    };
    let mut app = app.bind(io).expect("server bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let clock = Instant::now();
    let mut signalled = 0;
    while clock.elapsed() < Duration::from_secs(45) {
        if let Err(error) = app.poll(clock.elapsed().as_millis() as u64) {
            if recover
                && matches!(
                    error,
                    coaptic::app::Error::Block(coaptic::error::BlockTransferError::Saturated)
                )
            {
                // Keep polling, never retry the application effect.
                SATURATIONS.fetch_add(1, Ordering::Relaxed);
            } else {
                eprintln!("POLL {error:?}");
                return;
            }
        }
        let v = VERSION.load(Ordering::Relaxed);
        if v != signalled {
            signalled = v;
            app.signal(&["series"]);
        }
        thread::sleep(Duration::from_millis(1));
    }
}
