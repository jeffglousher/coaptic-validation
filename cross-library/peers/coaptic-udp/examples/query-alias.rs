//! Serve two successive versions of the same resource to exercise ambiguous Continue.
#![forbid(unsafe_code)]

use coaptic::profiles::{Constrained, WithTxBody};
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, post, App, Code, ContentFormat, Request, Response};
use std::io::{self, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

const CAPACITY: usize = 12 * 1024;
// The extra modes use the same two slots as the frozen alias test.
#[derive(Clone, Copy)]
enum Profile {
    Alias,
    Distinct,
    Shared,
    Overflow,
}

static PROFILE: OnceLock<Profile> = OnceLock::new();
static VERSION: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static FULL: AtomicUsize = AtomicUsize::new(0);
static BORROW: AtomicBool = AtomicBool::new(false);
static SATURATIONS: AtomicUsize = AtomicUsize::new(0);
static LAST_ERROR: AtomicUsize = AtomicUsize::new(0);
static OTHER_ERRORS: AtomicUsize = AtomicUsize::new(0);

const fn make(first: u8) -> [u8; CAPACITY] {
    let mut data = [0; CAPACITY];
    let mut i = 0;
    while i < CAPACITY {
        data[i] = first + ((i * 17 + i / 1024) % 26) as u8;
        i += 1;
    }
    data
}

static OLD: [u8; CAPACITY] = make(b'A');
static NEW: [u8; CAPACITY] = make(b'a');

fn series(request: Request<'_>) -> Response<'static> {
    let profile = *PROFILE.get().expect("profile set before bind");
    CALLS.fetch_add(1, Relaxed);
    let version = if matches!(profile, Profile::Distinct) {
        let mut fields = request.uri_query();
        match (fields.next(), fields.next(), fields.next()) {
            (Some(Ok(_)), Some(Ok(last)), None) => match last.as_bytes().last() {
                Some(b'q') => 0,
                Some(b'r') => 1,
                _ => return Response::bad_request(),
            },
            _ => return Response::bad_request(),
        }
    } else {
        VERSION.load(Relaxed)
    };
    if version == 2 {
        return Response::not_found().separate();
    }
    let (data, tag, path) = if version == 0 {
        (&OLD, b"tagA", "alpha")
    } else {
        (&NEW, b"tagB", "beta")
    };
    let length = if FULL.load(Relaxed) & (1 << version) == 0 {
        CAPACITY - 1024
    } else {
        CAPACITY
    };
    let reply = if BORROW.load(Relaxed) {
        Response::new(Code::CONTENT).payload_borrowed(&data[..length])
    } else {
        Response::content(&data[..length])
    };
    let reply = reply.etag(tag);
    match profile {
        Profile::Alias => reply
            .content_format(ContentFormat::OCTET_STREAM)
            .max_age(75)
            .location_path("parts")
            .location_path(path),
        Profile::Overflow if version == 0 => reply.location_path("retained-location"),
        _ => reply,
    }
}

fn state(_: Request<'_>) -> Response<'static> {
    Response::content_copy(&[
        VERSION.load(Relaxed) as u8,
        CALLS.load(Relaxed).min(255) as u8,
        SATURATIONS.load(Relaxed).min(255) as u8,
        OTHER_ERRORS.load(Relaxed).min(255) as u8,
        LAST_ERROR.load(Relaxed) as u8,
    ])
}

// A separate public-API observation. A successful poll alone says nothing about
// whether the application was offered a handle or could finish the response.
fn admission<const N: usize>(controlled: bool) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let mut app = App::profile::<WithTxBody<Constrained, 2, CAPACITY>>()
        .routes::<0>()
        .deferred::<N>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(io)
        .expect("server bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let clock = Instant::now();
    // Dispatch, offers, completions, errors, tag length (255 if absent), tag.
    let mut stats = [0u8; 13];
    // This is the caller's monotonic clock. Never change the host clock.
    let mut virtual_ms = 0u64;
    while clock.elapsed() < Duration::from_secs(45) {
        let now = if controlled {
            virtual_ms
        } else {
            clock.elapsed().as_millis() as u64
        };
        let mut offered = None;
        let result = app.poll_with(now, |request, candidate| {
            if controlled {
                match request.path() {
                    ["near"] if virtual_ms == 0 => virtual_ms = 246_999,
                    ["expire"] if virtual_ms < 247_000 => virtual_ms = 247_000,
                    _ => {}
                }
                if matches!(request.path(), ["near"] | ["expire"] | ["clock"]) {
                    return Response::content_copy(&virtual_ms.to_be_bytes());
                }
            }
            if request.path() == ["state"] {
                return Response::content_copy(&stats);
            }
            if request.path() != ["object"] {
                return Response::not_found();
            }
            stats[0] = stats[0].saturating_add(1);
            stats[4..].fill(0);
            stats[4] = 255;
            let mut tags = request.request_tag();
            if let Some(tag) = tags.next() {
                if tag.len() > 8 || tags.next().is_some() {
                    return Response::bad_request();
                }
                stats[4] = tag.len() as u8;
                stats[5..5 + tag.len()].copy_from_slice(tag);
            }
            offered = candidate;
            if offered.is_some() {
                stats[1] = stats[1].saturating_add(1);
            }
            Response::deferred()
        });
        if result.is_err() {
            stats[3] = stats[3].saturating_add(1);
        } else if let Some(handle) = offered {
            let reply = Response::content(&NEW[..CAPACITY - 1024]).etag(b"tagB");
            let index = if app.complete(handle, reply, now).is_ok() {
                2
            } else {
                3
            };
            stats[index] = stats[index].saturating_add(1);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn main() {
    let mode = std::env::args().nth(1).expect("profile");
    if mode == "two" {
        admission::<2>(true);
        return;
    }
    if mode == "admission" || mode == "expiry" {
        admission::<1>(mode == "expiry");
        return;
    }
    let (api, full) = mode.split_once('-').expect("capacity");
    let profile = match full {
        "distinct" => Profile::Distinct,
        "shared" => Profile::Shared,
        "overflow" => Profile::Overflow,
        _ => Profile::Alias,
    };
    let _ = PROFILE.set(profile);
    let mask = match full {
        "neither" => 0,
        "first" | "distinct" | "shared" | "overflow" => 1,
        "second" => 2,
        "both" => 3,
        _ => std::process::exit(2),
    };
    FULL.store(mask, Relaxed);
    match api {
        "static" => {}
        "borrowed" => BORROW.store(true, Relaxed),
        _ => std::process::exit(2),
    }
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let mut app = App::profile::<WithTxBody<Constrained, 2, CAPACITY>>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("series", get(series))
        .route(
            "reset",
            post(|_| {
                VERSION.store(0, Relaxed);
                Response::new(Code::CHANGED)
            }),
        )
        .route(
            "missing",
            post(|_| {
                VERSION.store(2, Relaxed);
                Response::new(Code::CHANGED)
            }),
        )
        .route("state", get(state))
        .route(
            "change",
            post(|_| {
                VERSION.store(1, Relaxed);
                Response::new(Code::CHANGED)
            }),
        )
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
                use coaptic::app::Error;
                use coaptic::error::BlockTransferError;
                let kind = match error {
                    Error::Block(BlockTransferError::IdentityMismatch) => 1,
                    Error::Block(BlockTransferError::LengthInconsistent) => 2,
                    Error::Block(BlockTransferError::NoTransfer) => 3,
                    Error::Block(BlockTransferError::OutsideWindow) => 4,
                    Error::Block(BlockTransferError::AlreadyComplete) => 5,
                    Error::Block(_) => 6,
                    Error::Response(_) => 7,
                    Error::Slot(_) => 8,
                    Error::Saturated => 9,
                    _ => 10,
                };
                LAST_ERROR.store(kind, Relaxed);
                OTHER_ERRORS.fetch_add(1, Relaxed);
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
}
