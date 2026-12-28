//! Step the unprotected App clock while retaining real IPv4 loopback sockets.
//! The external driver controls packet delivery and compares both wire views.
#![forbid(unsafe_code)]

use coaptic::storage::{BodyTag, DatagramIo, DatagramTransport, UdpSocketIo};
use coaptic::{get, profiles, App, CallFailure, Code, Endpoint, Request, Response};
use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

coaptic::memory_profile! {
    TwoUploads {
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

static EFFECTS: AtomicU32 = AtomicU32::new(0);

fn count(_: Request<'_>) -> Response<'static> {
    Response::content_copy(&EFFECTS.load(Ordering::Relaxed).to_be_bytes())
}

fn record(request: Request<'_>) {
    let data = request.body().unwrap_or(request.payload());
    print!("WRITE ");
    hex(data);
    EFFECTS.fetch_add(1, Ordering::Relaxed);
}

fn reply(request: Request<'_>) -> Response<'static> {
    record(request);
    Response::changed()
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
        .max_age(37)
        .etag(b"v1")
        .with_static(b"0123456789abcdefABCDEFGHIJKLMNOPqrstuvwxyz!@#$%^")
}

coaptic::memory_profile! {
    TwoReplies {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (2, 4096), tx_body: (2, 4096),
        dedup: 4, observe: 2,
    }
}

fn isolation(request: Request<'_>) -> Response<'static> {
    // Select bytes from the uploaded body alone. The suite owns the expected
    // mapping from queries and Request-Tags to each representation.
    let variant = request.body().unwrap_or(request.payload()).first().copied();
    if variant == Some(0) {
        return reply(request);
    }
    record(request);
    if variant == Some(1) {
        Response::changed()
            .content_format(coaptic::ContentFormat::OCTET_STREAM)
            .max_age(51)
            .etag(b"v2")
            .with_static(b"aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbcccccccccccccccc")
    } else {
        Response::changed().payload_copy(b"unexpected")
    }
}

fn large_reply(request: Request<'_>, borrowed: bool) -> Response<'static> {
    print!("{} ", if borrowed { "borrowed" } else { "static" });
    record(request);
    let response = Response::changed()
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
        .max_age(37)
        .etag(b"v1");
    if borrowed {
        response.payload_borrowed(&BODY[..2501])
    } else {
        response.with_static(&BODY[..2501])
    }
}

fn store(request: Request<'_>) -> Response<'static> {
    record(request);
    Response::changed().payload_copy(b"stored")
}

fn commands(step: impl FnMut(&str, u64)) {
    commands_until(60000, step);
}

fn commands_until(last_tick: u64, mut step: impl FnMut(&str, u64)) {
    let mut last = 0;
    for line in io::stdin().lock().lines().take(64) {
        let line = line.expect("command");
        if line == "quit" {
            return;
        }
        let (action, time) = line.split_once(' ').expect("clock");
        let now: u64 = time.parse().expect("time");
        assert!((last..=last_tick).contains(&now));
        last = now;
        step(action, now);
        println!("DONE {action} {now}");
        io::stdout().flush().expect("receipt");
    }
    panic!("incomplete command stream");
}

const BODY: [u8; 3000] = body();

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
    LongUpload {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (2, 4096), tx_body: (1, 32768),
        dedup: 4, observe: 2,
    }
}

// A fresh process provides one predictable token and a nonzero initial
// delay sample. Re-sampling after send would give the minimum interval.
static NEXT_WRITE: AtomicBool = AtomicBool::new(false);
static SAMPLE: AtomicU32 = AtomicU32::new(625);

fn feedback_entropy(bytes: &mut [u8]) -> bool {
    bytes.fill(0);
    match bytes.len() {
        4 => bytes.copy_from_slice(&SAMPLE.load(Ordering::Relaxed).to_be_bytes()),
        8 if NEXT_WRITE.load(Ordering::Relaxed) => bytes.copy_from_slice(b"newtoken"),
        8 => bytes.copy_from_slice(b"q1tokens"),
        _ => {}
    }
    true
}

fn header(r: &Response<'_>, peer: Endpoint) {
    println!("CODE {:?}", r.code());
    print!("CALL ");
    if let Some(token) = r.token() {
        hex(token.as_bytes());
    } else {
        println!("absent");
    }
    println!("PEER {} {:?}", r.peer() == Some(peer), r.ty());
    println!("MID {:?}", r.message_id().map(|n| n.get()));
    println!(
        "META {:?} {:?}",
        r.format().map(|f| f.get()),
        r.max_age_secs()
    );
    print!("ETAG ");
    if let Some(tag) = r.etag_bytes() {
        hex(tag);
    } else {
        println!("absent");
    }
    println!(
        "PAYLOAD {} {} {}",
        r.payload_src_len(),
        r.payload_truncated(),
        r.has_body()
    );
}

// The callback collection API is unavailable on older source pins.
// Keep the snapshot and full-response capacities independent.
#[cfg(feature = "full-response-probe")]
coaptic::memory_profile! {
    FullUpload {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (2, 12288), tx_body: (1, 32768),
        dedup: 4, observe: 2,
    }
}

#[cfg(feature = "full-response-probe")]
fn parts(label: &str, bytes: &[u8]) {
    // Stay inside the controller's per-line limit.
    for part in bytes.chunks(4096) {
        print!("{label} ");
        hex(part);
    }
}

#[cfg(feature = "full-response-probe")]
fn full_client(io: ObserveIo, peer: Endpoint) {
    static UPLOAD: [u8; 23553] = body();
    SAMPLE.store(0, Ordering::Relaxed);
    let mut app = App::profile::<FullUpload>()
        .full_responses()
        .randomness(feedback_entropy)
        .block_wise::<true>()
        .allow_unprotected()
        .bind(io)
        .expect("bind");
    let mut current = None;
    commands(|action, now| match action {
        "start" => {
            assert!(current.is_none());
            let call = app
                .put("sink")
                .q_block1()
                .non()
                .request_tag(BodyTag::new(b"A").expect("tag"))
                .payload(&UPLOAD)
                .q_block2()
                .to(peer)
                .deadline(now + 24000)
                .send(now)
                .expect("PUT");
            current = Some(call);
        }
        "poll" => match app.poll(now) {
            Ok(()) => {}
            Err(coaptic::app::Error::Block(reason)) => println!("BLOCK_ERROR {reason:?}"),
            Err(_) => println!("POLL_ERROR"),
        },
        "take" | "visit" | "short" => {
            let call = current.expect("call");
            let mut out = [0xa5u8; 11267];
            let capacity = if action == "short" {
                out.len() - 1
            } else {
                out.len()
            };
            let render = |r: Response<'_>| {
                header(&r, peer);
                parts("DATA", r.payload());
                parts("BODY", r.body().unwrap_or(&[]));
                r.payload().len()
            };
            let status = if action == "visit" {
                app.take_response_with(call, render)
            } else {
                app.take_response_into(call, &mut out[..capacity])
                    .map(|o| o.map(|v| v.map(render)))
            };
            match status {
                Ok(Some(Ok(len))) => {
                    if action == "take" {
                        parts("COPY", &out[..len]);
                    }
                    current = None;
                }
                Ok(None) => println!("PENDING"),
                Err(e) => println!("BUFFER {e:?} {}", out.iter().all(|x| *x == 0xa5)),
                Ok(Some(Err(e))) => println!("FAILED {e:?}"),
            }
        }
        _ => panic!("action"),
    });
}

fn feedback_client(io: ObserveIo, peer: Endpoint, role: &str) {
    let combined = role == "combined";
    let entropy: fn(&mut [u8]) -> bool = feedback_entropy;
    #[cfg(feature = "distinct-upload-probe")]
    let entropy = if role == "continue-distinct" {
        distinct_entropy
    } else {
        entropy
    };
    static LONG_BODY: [u8; 32768] = body();
    static FRESH_BODY: [u8; 3000] = [165; 3000];
    let mut app = App::profile::<LongUpload>()
        .randomness(entropy)
        .block_wise::<true>()
        .allow_unprotected()
        .bind(io)
        .expect("bind");
    let mut current = None;
    commands(|action, now| match action {
        "start" | "full" | "fresh" | "boundary" => {
            assert!(current.is_none());
            let fresh = action == "fresh";
            NEXT_WRITE.store(fresh, Ordering::Relaxed);
            let bytes = match action {
                "boundary" => {
                    // Minimum sampled interval and a one-byte final fragment.
                    SAMPLE.store(0, Ordering::Relaxed);
                    &LONG_BODY[..23 * 1024 + 1]
                }
                "full" => &LONG_BODY[..],
                "fresh" => &FRESH_BODY[..],
                _ => &LONG_BODY[..24213],
            };
            let tag = if fresh { b"B" } else { b"A" };
            let request = app
                .put("sink")
                .q_block1()
                .non()
                .request_tag(BodyTag::new(tag).expect("tag"))
                .payload(bytes);
            #[cfg(feature = "distinct-upload-probe")]
            let request = if role == "continue-distinct" {
                request.q_block1_distinct_tokens()
            } else {
                request
            };
            let request = if combined {
                request.q_block2()
            } else {
                request
            };
            let call = request
                .to(peer)
                .deadline(now + 24000)
                .send(now)
                .expect("PUT");
            current = Some(call);
            SAMPLE.store(0, Ordering::Relaxed);
        }
        "poll" => match app.poll(now) {
            Ok(()) => {}
            Err(coaptic::app::Error::Block(reason)) => println!("BLOCK_ERROR {reason:?}"),
            Err(_) => println!("POLL_ERROR"),
        },
        "cancel" => println!("CANCEL {}", app.cancel(current.expect("call"))),
        "take" => {
            match app.take_response(current.expect("call")) {
                Some(Err(CallFailure::Cancelled)) => println!("CANCELLED"),
                Some(Ok(r)) if combined => {
                    header(&r, peer);
                    print!("DATA ");
                    hex(r.payload());
                    print!("BODY ");
                    hex(r.body().unwrap_or(&[]));
                }
                Some(Ok(r)) if r.code() == Code::CHANGED && r.payload() == b"stored" => {
                    println!("STORED");
                }
                Some(Ok(r)) if r.code() == Code::CHANGED && r.payload() == b"second" => {
                    println!("SECOND");
                }
                Some(_) => println!("UNEXPECTED"),
                None => {
                    println!("PENDING");
                    return;
                }
            }
            current = None;
        }
        _ => panic!("action"),
    });
}

// A three-set representation at SZX 0. Observe handler effects separately
// from the UDP replies, including cached retransmissions.
fn long_reply(_: Request<'_>) -> Response<'static> {
    static DATA: [u8; 373] = body();
    let reads = EFFECTS.fetch_add(1, Ordering::Relaxed) + 1;
    println!("READ {reads}");
    Response::content(&DATA)
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
        .max_age(37)
        .etag(b"v1")
}

// Two sets at SZX 0, with an eight-byte final payload. The second route
// selects a distinct representation under the same storage limits.
fn selection(_: Request<'_>) -> Response<'static> {
    static DATA: [u8; 184] = body();
    let reads = EFFECTS.fetch_add(1, Ordering::Relaxed) + 1;
    println!("READ {reads} large");
    Response::content(&DATA)
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
        .etag(b"v1")
}

fn competing(_: Request<'_>) -> Response<'static> {
    static DATA: [u8; 184] = [0xa5; 184];
    let reads = EFFECTS.fetch_add(1, Ordering::Relaxed) + 1;
    println!("READ {reads} other");
    Response::content(&DATA)
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
        .etag(b"v2")
}

coaptic::memory_profile! {
    DeferredReplies {
        rx_datagram: (4, 1472), tx_datagram: (4, 1472),
        rx_body: (2, 12288), tx_body: (2, 12288),
        dedup: 16, observe: 1,
    }
}

// Keep offer, completion and subsequent timer polls as separate steps.
// The second resource has different bytes and an independent validator.
fn deferred_replies(io: ObserveIo) {
    static FIRST: [u8; 11264] = body();
    static SECOND: [u8; 11264] = [0xa5; 11264];
    let mut app = App::profile::<DeferredReplies>()
        .routes::<0>()
        .deferred::<2>()
        .block_wise::<true>()
        .allow_unprotected()
        .randomness(feedback_entropy)
        .deferred_lifetime(12000)
        .bind(io)
        .expect("bind");
    let mut pending = None;
    let mut calls = 0u32;
    commands(|action, now| match action {
        "poll" => {
            let result = app.poll_with(now, |req, handle| {
                let other = match req.path() {
                    ["state"] => return Response::content_copy(&calls.to_be_bytes()),
                    ["large"] => false,
                    ["other"] => true,
                    _ => return Response::not_found(),
                };
                calls += 1;
                println!("OFFER {calls} {other} {}", handle.is_some());
                if pending.is_some() || handle.is_none() {
                    return Response::bad_request();
                }
                pending = handle.map(|h| (h, other));
                Response::deferred()
            });
            match result {
                Ok(()) => {}
                Err(coaptic::app::Error::Block(reason)) => println!("BLOCK_ERROR {reason:?}"),
                Err(_) => println!("POLL_ERROR"),
            }
        }
        "complete" => {
            if let Some((handle, other)) = pending.take() {
                let (data, version) = if other {
                    (&SECOND, b"d2")
                } else {
                    (&FIRST, b"d1")
                };
                let reply = Response::content(data)
                    .etag(version)
                    .content_format(coaptic::ContentFormat::OCTET_STREAM);
                if app.complete(handle, reply, now).is_err() {
                    println!("COMPLETE_ERROR");
                }
            } else {
                println!("NO_HANDLE");
            }
        }
        _ => panic!("action"),
    });
}

#[cfg(feature = "full-response-probe")]
coaptic::memory_profile! {
    PairServer {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (2, 32768), tx_body: (1, 12288),
        dedup: 4, observe: 2,
    }
}

#[cfg(feature = "full-response-probe")]
fn pair_reply(req: Request<'_>, borrowed: bool) -> Response<'static> {
    static REPLY: [u8; 11267] = {
        let mut b = [0; 11267];
        let mut i = 0;
        while i < b.len() {
            b[i] = (17 + 3 * i + 11 * (i / 1024)) as u8;
            i += 1;
        }
        b
    };
    let n = EFFECTS.fetch_add(1, Ordering::Relaxed) + 1;
    let backing = if borrowed { "borrowed" } else { "static" };
    println!("DISPATCH {n} {backing}");
    parts("WRITE", req.body().unwrap_or(req.payload()));
    let r = Response::changed()
        .content_format(coaptic::ContentFormat::OCTET_STREAM)
        .max_age(37)
        .etag(b"v1");
    if borrowed {
        r.payload_borrowed(&REPLY)
    } else {
        r.with_static(&REPLY)
    }
}

#[cfg(feature = "full-response-probe")]
fn pair_server(io: ObserveIo, borrowed: bool) {
    SAMPLE.store(0, Ordering::Relaxed);
    let handler: fn(Request<'_>) -> Response<'static> = if borrowed {
        |r| pair_reply(r, true)
    } else {
        |r| pair_reply(r, false)
    };
    let mut app = App::profile::<PairServer>()
        .randomness(feedback_entropy)
        .block_wise::<true>()
        .allow_unprotected()
        .route("sink", get(count).put(handler))
        .bind(io)
        .expect("bind");
    commands(|action, now| match action {
        "poll" => app.poll(now).expect("server poll"),
        "count" => println!("COUNT {}", EFFECTS.load(Ordering::Relaxed)),
        _ => panic!("unknown action"),
    });
}

#[cfg(feature = "full-response-probe")]
coaptic::memory_profile! {
    OneSlot {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (1, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

#[cfg(any(feature = "full-response-probe", feature = "distinct-upload-probe"))]
// Each process owns one watch or upload. Keep the initial token stable
// and supply distinct deterministic eight-byte draws thereafter.
fn distinct_entropy(bytes: &mut [u8]) -> bool {
    static DRAW: AtomicU32 = AtomicU32::new(0);
    if bytes.len() == 8 {
        let draw = DRAW.fetch_add(1, Ordering::Relaxed);
        if draw != 0 {
            bytes[..4].copy_from_slice(b"next");
            bytes[4..].copy_from_slice(&draw.to_be_bytes());
            return true;
        }
    }
    feedback_entropy(bytes)
}

#[cfg(feature = "full-response-probe")]
fn retention_client(io: ObserveIo, peer: Endpoint, watch: bool) {
    SAMPLE.store(0, Ordering::Relaxed);
    let mut app = App::profile::<OneSlot>()
        .randomness(if watch {
            distinct_entropy
        } else {
            feedback_entropy
        })
        .block_wise::<true>()
        .allow_unprotected()
        .bind(io)
        .expect("bind");
    let mut current = [None, None];
    commands_until(605000, |action, now| {
        match action {
            "first" | "replace" if watch => {
                if action == "replace" && !app.cancel(current[0].take().expect("original call")) {
                    println!("REFUSED cancel");
                } else {
                    assert!(current[0].is_none());
                    match app
                        .get("data")
                        .observe()
                        .q_block2()
                        .non()
                        .to(peer)
                        .send(now)
                    {
                        Ok(call) => current[0] = Some(call),
                        Err(_) => println!("REFUSED {action}"),
                    }
                }
            }
            "renew" if watch => {
                match app
                    .get("data")
                    .reregister_call(current[0].expect("original call"))
                    .q_block2()
                    .non()
                    .to(peer)
                    .send(now)
                {
                    Ok(call) => current[0] = Some(call),
                    Err(_) => println!("REFUSED renew"),
                }
            }
            "first" | "bound" | "other" if !watch => {
                let second = action == "other";
                NEXT_WRITE.store(second, Ordering::Relaxed);
                let call = app
                    .get("data")
                    .to(peer)
                    .query(if second { "right" } else { "left" })
                    .non()
                    .q_block2()
                    .deadline(if action == "bound" { 1002 } else { 230000 })
                    .send(now)
                    .expect("send");
                current[second as usize] = Some(call);
            }
            "poll" => {
                if let Err(reason) = app.poll(now) {
                    println!("POLL {reason:?}");
                }
            }
            "cancel" => println!("CANCEL {}", app.cancel(current[0].expect("first"))),
            "read" | "check" => {
                let which = (action == "check") as usize;
                match app.take_response(current[which].expect("call")) {
                    Some(Ok(r)) => {
                        header(&r, peer);
                        println!("AT {:?}", r.received_at_ms());
                        if watch {
                            println!("SERIAL {:?}", r.observe_seq());
                        }
                        print!("DATA ");
                        hex(r.payload());
                        print!("BODY ");
                        hex(r.body().unwrap_or(&[]));
                    }
                    Some(Err(err)) => println!("FAIL {err:?}"),
                    None => println!("PENDING"),
                }
            }
            _ => panic!("unknown command"),
        }
        println!(
            "SLOT {} NEXT {:?}",
            app.storage_usage().rx_body.unwrap().occupied,
            app.next_timeout()
        );
    });
}

fn main() {
    // Debug builds can exceed the Windows main stack while binding fixed
    // body pools. Give every role the same host stack before dispatch.
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .expect("worker")
        .join()
        .expect("fixture run");
}

fn run() {
    let mut args = std::env::args().skip(1);
    let role = args.next().expect("role");
    let port = args.next().expect("port").parse().expect("port");
    assert!(port != 0 && args.next().is_none());
    let peer = Endpoint::v4([127, 0, 0, 1], port);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let local = socket.local_addr().expect("address").port();
    let io = ObserveIo(UdpSocketIo::new(socket, [0; 1473]).expect("UDP"));
    println!("READY {local}");
    io::stdout().flush().expect("ready");
    match role.as_str() {
        #[cfg(feature = "full-response-probe")]
        "retention" | "watch" => retention_client(io, peer, role == "watch"),
        "q2defer" => deferred_replies(io),
        "q2single" => {
            let mut app = App::profile::<TwoUploads>()
                .randomness(feedback_entropy)
                .block_wise::<true>()
                .allow_unprotected()
                .route("large", get(selection))
                .route("other", get(competing))
                .route("sink", get(count))
                .bind(io)
                .expect("bind");
            commands(|action, now| {
                assert_eq!(action, "poll");
                match app.poll(now) {
                    Ok(()) => {}
                    Err(coaptic::app::Error::Block(reason)) => println!("BLOCK_ERROR {reason:?}"),
                    Err(_) => println!("POLL_ERROR"),
                }
            });
        }
        "q2spacing" => {
            let mut app = App::profile::<TwoReplies>()
                .randomness(feedback_entropy)
                .block_wise::<true>()
                .allow_unprotected()
                .route("large", get(long_reply))
                .route("sink", get(count))
                .bind(io)
                .expect("bind");
            commands(|action, now| {
                assert_eq!(action, "poll");
                match app.poll(now) {
                    Ok(()) => {}
                    Err(coaptic::app::Error::Block(reason)) => println!("BLOCK_ERROR {reason:?}"),
                    Err(_) => println!("POLL_ERROR"),
                }
                SAMPLE.store(0, Ordering::Relaxed);
            });
        }
        "isolation" => {
            let mut app = App::profile::<TwoReplies>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .route("sink", get(count).put(isolation))
                .bind(io)
                .expect("bind");
            commands(|action, now| {
                assert_eq!(action, "poll");
                app.poll(now).expect("server poll");
            });
        }
        "server" | "reply" | "reply-static" | "reply-borrowed" => {
            let (path, handler): (&str, fn(Request<'_>) -> Response<'static>) = match role.as_str()
            {
                "reply-static" => ("upload", |req| large_reply(req, false)),
                "reply-borrowed" => ("upload", |req| large_reply(req, true)),
                "reply" => ("sink", reply),
                _ => ("sink", store),
            };
            let mut app = App::profile::<TwoUploads>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .route(path, get(count).put(handler))
                .bind(io)
                .expect("bind");
            commands(|action, now| {
                assert_eq!(action, "poll");
                app.poll(now).expect("server poll");
            });
        }
        #[cfg(feature = "full-response-probe")]
        "pair-static" | "pair-borrowed" => pair_server(io, role == "pair-borrowed"),
        "continue" => feedback_client(io, peer, &role),
        #[cfg(feature = "distinct-upload-probe")]
        "continue-distinct" => feedback_client(io, peer, &role),
        #[cfg(feature = "full-response-probe")]
        "combined-full" => full_client(io, peer),
        "combined" => feedback_client(io, peer, &role),
        "client" => {
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .bind(io)
                .expect("bind");
            let mut current = None;
            commands(|action, now| match action {
                "start" | "fresh" => {
                    assert!(current.is_none());
                    let tag = if action == "start" { b"A" } else { b"B" };
                    let call = app
                        .put("sink")
                        .q_block1()
                        .non()
                        .request_tag(BodyTag::new(tag).expect("tag"))
                        .payload(&BODY)
                        .to(peer)
                        .send(now)
                        .expect("PUT");
                    current = Some(call);
                }
                "poll" => {
                    app.poll(now).expect("client poll");
                }
                "cancel" => println!("CANCEL {}", app.cancel(current.expect("call"))),
                "take" => {
                    match app.take_response(current.expect("call")) {
                        Some(Err(CallFailure::Cancelled)) => println!("CANCELLED"),
                        Some(Ok(r)) if r.code() == Code::CHANGED && r.payload() == b"stored" => {
                            println!("STORED");
                        }
                        Some(_) => println!("UNEXPECTED"),
                        None => {
                            println!("PENDING");
                            return;
                        }
                    }
                    current = None;
                }
                _ => panic!("action"),
            });
        }
        _ => panic!("role"),
    }
}
