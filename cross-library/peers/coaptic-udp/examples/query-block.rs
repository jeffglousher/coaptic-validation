//! Independent loopback resource. The library owns all block and selection state.
#![forbid(unsafe_code)]

use coaptic::profiles::{Constrained, WithTxBody};
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Code, ContentFormat, Request, Response};
use std::io::{self, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, Instant};

static COPY: AtomicBool = AtomicBool::new(false);
static RICH: AtomicBool = AtomicBool::new(false);
static CALLS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
static SATURATIONS: AtomicUsize = AtomicUsize::new(0);

const fn make<const N: usize>(base: u8) -> [u8; N] {
    let mut body = [0; N];
    let mut i = 0;
    while i < N {
        body[i] = base + ((i * 17 + i / 64) % 26) as u8;
        i += 1;
    }
    body
}

static A: [u8; 997] = make(b'A');
static B: [u8; 909] = make(b'a');

// A and B differ only in the final byte of the final query field.
fn read(request: Request<'_>) -> Response<'static> {
    let mut last = None;
    for field in request.uri_query() {
        let Ok(value) = field else {
            return Response::bad_request();
        };
        last = value.as_bytes().last().copied();
    }
    let (index, body, tag, format, age, segment, argument): (
        usize,
        &'static [u8],
        &[u8],
        _,
        _,
        _,
        _,
    ) = match last {
        Some(b'a') => (
            0,
            &A,
            b"tagA",
            ContentFormat::OCTET_STREAM,
            75,
            "alpha",
            "v=1",
        ),
        Some(b'b') => (1, &B, b"tagB", ContentFormat::TEXT_PLAIN, 91, "beta", "v=2"),
        _ => return Response::bad_request(),
    };
    CALLS[index].fetch_add(1, Relaxed);
    let reply = if COPY.load(Relaxed) {
        Response::new(Code::CONTENT).payload_copy_full(body)
    } else {
        Response::content(body)
    };
    let reply = reply.etag(tag).content_format(format).max_age(age);
    if RICH.load(Relaxed) {
        reply
            .location_path("parts")
            .location_path(segment)
            .location_query("view=full")
            .location_query(argument)
    } else {
        reply
    }
}

fn state(_: Request<'_>) -> Response<'static> {
    Response::content_copy(&[
        CALLS[0].load(Relaxed).min(255) as u8,
        CALLS[1].load(Relaxed).min(255) as u8,
        SATURATIONS.load(Relaxed).min(255) as u8,
    ])
}

fn main() {
    let mode = std::env::args().nth(1).expect("profile");
    let mut parts = mode.split('-');
    match parts.next() {
        Some("static") => {}
        Some("borrowed") => COPY.store(true, Relaxed),
        _ => std::process::exit(2),
    }
    match parts.next() {
        Some("rich") => RICH.store(true, Relaxed),
        Some("scalar") => {}
        _ => std::process::exit(2),
    }
    match (parts.next(), parts.next()) {
        (Some("one"), None) => serve::<1>(),
        (Some("two"), None) => serve::<2>(),
        _ => std::process::exit(2),
    }
}

fn serve<const SLOTS: usize>() {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let mut app = App::profile::<WithTxBody<Constrained, SLOTS, 4096>>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("series", get(read))
        .route("state", get(state))
        .bind(io)
        .expect("server bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let clock = Instant::now();
    while clock.elapsed() < Duration::from_secs(45) {
        if let Err(error) = app.poll(clock.elapsed().as_millis() as u64) {
            if matches!(
                error,
                coaptic::app::Error::Block(coaptic::error::BlockTransferError::Saturated)
            ) {
                SATURATIONS.fetch_add(1, Relaxed);
            } else {
                eprintln!("POLL {error:?}");
                return;
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
}
