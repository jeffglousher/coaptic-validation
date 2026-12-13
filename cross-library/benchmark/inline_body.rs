//! Inline layout and two completed GETs on one pair of fixed SmallDevice Apps.
//! Host diagnostic only. One process per mode. No allocation or timing claim.
//! The OSCORE inputs and deterministic identity source are public test data.
//! Never use this fixture, its contexts, or its reset sequence on a real network.
#![forbid(unsafe_code)]

use coaptic::app::AppStore;
use coaptic::message::{BlockValue, decode};
use coaptic::oscore::{DeriveParams, SecurityContext};
use coaptic::profiles::Constrained;
use coaptic::resources::SmallDevice;
use coaptic::storage::{DatagramIo, DatagramTransport, UdpSocketIo};
use coaptic::{
    App, Call, Code, ContentFormat, Endpoint, Metrics, Response, ResponseBufferError, get,
};
use std::cell::Cell;
use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

const N: usize = 2000;
const BLOCK: usize = 1024;
const DATAGRAM: usize = 1152;
const SCRATCH: usize = DATAGRAM + 1;
const DEADLINE: Duration = Duration::from_secs(2);
const MAX_POLLS: u32 = 1_000_000;

// Overlapping 2,000-byte windows differ at every position. Stale delivery
// cannot satisfy the second request. Count the full backing object once.
static BODY: [u8; N + 1] = {
    let mut data = [0; N + 1];
    let mut i = 0;
    while i <= N {
        data[i] = (i % 251) as u8;
        i += 1;
    }
    data
};

fn selected() -> &'static [u8] {
    let start = OFFSET.get();
    &BODY[start..start + N]
}

type Socket = UdpSocketIo<[u8; SCRATCH]>;
type Device<I> = App<Constrained, I, 4, true, AppStore<Constrained, true>, 0, 1, 4, 1>;
type Server = Device<Meter<false>>;
type Client = Device<Meter<true>>;

// A single-threaded transport witness outside the Apps. No packet retention.
// The wrapper adds no bytes or references to the plain bound socket.
#[repr(transparent)]
struct Meter<const CLIENT: bool>(Socket);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Packets {
    count: u32,
    bytes: usize,
    protected: u32,
}

impl Packets {
    const ZERO: Self = Self {
        count: 0,
        bytes: 0,
        protected: 0,
    };

    fn record(&mut self, request: bool, bytes: &[u8]) {
        let msg = decode(bytes).expect("CoAP datagram");
        assert!(bytes.len() <= DATAGRAM);
        if msg.oscore().is_some() {
            self.protected += 1;
        } else if !request {
            let value = msg
                .block2()
                .expect("Block2 response")
                .expect("Block2 encoding");
            assert_eq!(value.num(), self.count);
            assert_eq!(usize::from(value.size()), BLOCK);
            let start = self.count as usize * BLOCK;
            let end = (start + BLOCK).min(N);
            assert_eq!(value.more(), end < N);
            assert!(msg.payload() == &selected()[start..end]);
        }
        self.count += 1;
        self.bytes += bytes.len();
    }
}

#[derive(Clone, Copy)]
struct Witness {
    requests: Packets,
    received_requests: Packets,
    responses: Packets,
    received_responses: Packets,
    handler_calls: u32,
}

impl Witness {
    const EMPTY: Self = Self {
        requests: Packets::ZERO,
        received_requests: Packets::ZERO,
        responses: Packets::ZERO,
        received_responses: Packets::ZERO,
        handler_calls: 0,
    };

    fn check(&self, protected: bool) {
        let count = N.div_ceil(BLOCK) as u32;
        assert_eq!(self.requests, self.received_requests);
        assert_eq!(self.responses, self.received_responses);
        for direction in [self.requests, self.responses] {
            assert_eq!(direction.count, count);
            assert_eq!(direction.protected, if protected { count } else { 0 });
        }
        assert_eq!(self.handler_calls, count);
    }
}

thread_local! {
    static OFFSET: Cell<usize> = const { Cell::new(0) };
    static WITNESS: Cell<Witness> = const { Cell::new(Witness::EMPTY) };
}

impl<const CLIENT: bool> DatagramTransport for Meter<CLIENT> {
    type Error = io::Error;
}

impl<const CLIENT: bool> DatagramIo for Meter<CLIENT> {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Endpoint)>> {
        let Some((n, source)) = self.0.recv(buf)? else {
            return Ok(None);
        };
        let mut w = WITNESS.get();
        if CLIENT {
            w.received_responses.record(false, &buf[..n]);
        } else {
            w.received_requests.record(true, &buf[..n]);
        }
        WITNESS.set(w);
        Ok(Some((n, source)))
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        let n = self.0.send(dest, bytes)?;
        assert_eq!(n, bytes.len());
        let mut w = WITNESS.get();
        if CLIENT {
            w.requests.record(true, bytes);
        } else {
            w.responses.record(false, bytes);
        }
        WITNESS.set(w);
        Ok(n)
    }
}

fn socket<const CLIENT: bool>() -> Meter<CLIENT> {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback UDP");
    udp.set_nonblocking(true).unwrap();
    Meter(UdpSocketIo::new(udp, [0; SCRATCH]).expect("caller scratch"))
}

fn device<const CLIENT: bool>(protected: bool) -> Device<Meter<CLIENT>> {
    // ConfiguredBuilder enables full responses. The return type fixes the
    // profile, four routes, no deferred jobs, one Call, 4 bindings, 1 context.
    let mut builder = App::with_resources(SmallDevice::new().block_wise::<true>())
        .token_length(8)
        .deterministic_for_tests();
    if !CLIENT {
        builder = builder.route(
            "large",
            get(|_| {
                let mut w = WITNESS.get();
                w.handler_calls += 1;
                WITNESS.set(w);
                Response::content(selected()).content_format(ContentFormat::OCTET_STREAM)
            }),
        );
    }
    if protected {
        let context = SecurityContext::derive(DeriveParams {
            master_secret: b"public-inline-body-test-only",
            master_salt: &[],
            sender_id: if CLIENT { &[1] } else { &[2] },
            recipient_id: if CLIENT { &[2] } else { &[1] },
            id_context: &[],
        })
        .unwrap();
        builder = builder.oscore(context);
    } else {
        builder = builder.allow_unprotected();
    }
    let mut app = builder.bind(socket::<CLIENT>()).unwrap();
    let usage = app.resource_usage();
    assert_eq!(usage.routes.occupied, usize::from(!CLIENT));
    assert_eq!(usage.ordinary_tx_capacity, 1);
    assert_eq!(usage.full_response_capacity, 1);
    assert_eq!(usage.security.unwrap().occupied, usize::from(protected));
    assert_eq!(app.oscore().is_some(), protected);
    assert_eq!(size_of_val(&app), size_of::<Device<Socket>>());
    assert_eq!(size_of_val(app.transport()), size_of::<Socket>());
    app
}

fn milliseconds(start: Instant) -> u64 {
    start.elapsed().as_millis().try_into().unwrap()
}

fn wait_for_body(start: Instant, server: &mut Server, client: &mut Client) -> u32 {
    let begin = Instant::now();
    for polls in 1..=MAX_POLLS {
        let now = milliseconds(start);
        server.poll(now).expect("server poll");
        client.poll(now).expect("client poll");
        assert!(begin.elapsed() < DEADLINE, "body deadline");
        let usage = client.resource_usage();
        if usage.completed_replies != 0 {
            assert_eq!(usage.completed_replies, 1);
            assert_eq!(usage.client_replies.occupied, 1);
            assert_eq!(usage.storage.rx_body.unwrap().occupied, 1);
            return polls;
        }
        std::thread::yield_now();
    }
    panic!("poll budget exhausted")
}

fn collect(client: &mut Client, call: Call, output: &mut [u8; N], short: bool) -> u64 {
    if short {
        let refused = client.take_response_into(call, &mut output[..N - 1]);
        assert!(matches!(
            refused,
            Err(ResponseBufferError::TooSmall {
                required: N,
                available: 1999
            })
        ));
        assert!(output.iter().all(|&b| b == 0xa5), "partial write");
        let held = client.resource_usage();
        assert_eq!(held.completed_replies, 1);
        assert_eq!(held.storage.rx_body.unwrap().occupied, 1);
    }
    let address = output.as_ptr();
    let reply = client
        .take_response_into(call, output)
        .expect("adequate buffer")
        .expect("completion held")
        .expect("successful Call");
    assert_eq!(reply.code(), Code::CONTENT);
    assert_eq!(reply.format(), Some(ContentFormat::OCTET_STREAM));
    assert_eq!(reply.peer(), Some(call.peer()));
    assert_eq!(reply.token(), Some(call.token()));
    assert_eq!(reply.payload().as_ptr(), address);
    assert!(!reply.payload_truncated());
    assert!(reply.payload() == selected());
    assert!(reply.body() == Some(selected()));
    let mut weighted = 0_u64;
    for (i, &byte) in output.iter().enumerate() {
        assert_eq!(byte, ((i + usize::from(!short)) % 251) as u8);
        weighted += (i as u64 + 1) * u64::from(byte);
    }
    // Inspect immediately so a second take cannot conceal delayed cleanup.
    let free = client.resource_usage();
    assert_eq!(free.storage.rx_body.unwrap().occupied, 0);
    assert_eq!(free.client_replies.occupied, 0);
    assert_eq!(free.completed_replies, 0);
    assert_eq!(free.client_requests.occupied, 0);
    if let Some(context) = client.oscore() {
        assert!(context.lookup(call.token()).is_none());
    }
    assert!(client.take_response_into(call, output).unwrap().is_none());
    assert_eq!(output.as_slice(), selected());
    weighted
}

struct Round {
    weighted: u64,
    call: Call,
    wire: Witness,
    polls: u32,
    sender_from: u64,
    sender_to: u64,
}

fn round(
    start: Instant,
    server: &mut Server,
    client: &mut Client,
    output: &mut [u8; N],
    short: bool,
) -> Round {
    output.fill(if short { 0xa5 } else { 0x5a });
    let peer = server.transport().0.socket().local_addr().unwrap().into();
    let sender_from = client.oscore().map_or(0, |ctx| ctx.sender_seq());
    if let Some(receiver) = server.oscore() {
        assert!(receiver.replay_fresh(sender_from));
    }
    OFFSET.set(usize::from(!short));
    WITNESS.set(Witness::EMPTY);
    let call = client
        .get("large")
        .to(peer)
        .block2(BlockValue::from_size(0, false, BLOCK as u16).unwrap())
        .send(milliseconds(start))
        .expect("admitted GET");
    let polls = wait_for_body(start, server, client);
    let weighted = collect(client, call, output, short);
    let wire = WITNESS.get();
    wire.check(client.oscore().is_some());
    let sender_to = client.oscore().map_or(0, |ctx| ctx.sender_seq());
    if let Some(receiver) = server.oscore() {
        assert_eq!(sender_to, sender_from + u64::from(wire.requests.count));
        for seq in sender_from..sender_to {
            assert!(!receiver.replay_fresh(seq));
        }
    }
    Round {
        weighted,
        call,
        wire,
        polls,
        sender_from,
        sender_to,
    }
}

fn check_metrics(m: Metrics, received: u32, sent: u32) {
    assert_eq!(m.rx_accepted, received);
    assert_eq!(
        (m.saturated, m.nstart_reject, m.token_capacity_refused),
        (0, 0, 0)
    );
    assert_eq!(
        (m.admission_refusal_sent, m.admission_refusal_unsent),
        (0, 0)
    );
    assert_eq!((m.hard_rx_exhausted, m.hard_tx_exhausted), (0, 0));
    assert_eq!(m.tx_ok, sent);
    assert_eq!(
        (m.rx_error, m.tx_fail, m.con_retransmit, m.give_up),
        (0, 0, 0, 0)
    );
    assert_eq!((m.admission_rx_refused, m.admission_tx_refused), (0, 0));
}

fn layout(server: &Server, client: &Client, output: &[u8; N]) {
    let s = size_of_val(server);
    let c = size_of_val(client);
    let st = size_of_val(server.transport());
    let ct = size_of_val(client.transport());
    let body = size_of_val(&BODY);
    let out = size_of_val(output);
    let total = s + c + body + out;
    print!(
        r#""bytes":{{"server_app":{s},"client_app":{c},"static_body":{body},"output":{out},"scoped_total":{total},"#
    );
    // A component view of the same App bytes. Subtraction assigns padding
    // outside the transport to the remainder. Scratch is nested in transport.
    print!(r#""server_bound_transport_in_app":{st},"client_bound_transport_in_app":{ct},"#);
    print!(
        r#""server_remainder":{},"client_remainder":{},"#,
        s - st,
        c - ct
    );
    print!(
        r#""scratch_in_each_transport":{SCRATCH},"witness_instance_bytes":{}}},"#,
        size_of::<Witness>()
    );
}

fn capacities() {
    let r = SmallDevice::new().block_wise::<true>();
    let c = r.pool_capacities();
    let routes = r.route_capacity();
    let calls = r.client_capacity();
    let deferred = r.deferred_capacity();
    let contexts = r.association_capacity();
    let bindings = r.security_request_capacity();
    assert_eq!(
        (c.rx_datagram_bytes, c.tx_datagram_bytes),
        (DATAGRAM, DATAGRAM)
    );
    print!(r#""each_app":{{"routes":{routes},"calls":{calls},"deferred":{deferred},"#);
    print!(r#""contexts_reserved":{contexts},"bindings_per_context":{bindings},"#);
    print!(
        r#""rx_datagrams":{},"tx_datagrams":{},"datagram_bytes":{DATAGRAM},"#,
        c.rx_datagram_slots, c.tx_datagram_slots
    );
    print!(
        r#""rx_bodies":{},"tx_bodies":{},"#,
        c.rx_body_slots.unwrap(),
        c.tx_body_slots.unwrap()
    );
    print!(
        r#""rx_body_bytes":{},"tx_body_bytes":{},"#,
        c.rx_body_bytes.unwrap(),
        c.tx_body_bytes.unwrap()
    );
    print!(
        r#""dedup_entries":{},"observe_entries":{}}},"#,
        c.dedup_entries, c.observe_entries
    );
}

fn report(r: &Round) {
    let w = r.wire;
    print!(
        r#"{{"weighted":{},"poll_pairs":{},"handler_calls":{},"#,
        r.weighted, r.polls, w.handler_calls
    );
    print!(
        r#""requests":{},"request_bytes":{},"#,
        w.requests.count, w.requests.bytes
    );
    print!(
        r#""responses":{},"response_bytes":{},"#,
        w.responses.count, w.responses.bytes
    );
    print!(
        r#""server_rx":{},"client_rx":{},"#,
        w.received_requests.count, w.received_responses.count
    );
    print!(
        r#""oscore_requests":{},"oscore_responses":{},"#,
        w.requests.protected, w.responses.protected
    );
    print!(
        r#""sender_seq_before":{},"sender_seq_after":{}}}"#,
        r.sender_from, r.sender_to
    );
}

fn main() {
    // Host argv parsing is outside the scoped byte count and data path.
    let mut args = std::env::args_os().skip(1);
    let mode = match args.next().as_deref().and_then(|v| v.to_str()) {
        Some("unprotected") => "unprotected",
        Some("oscore") => "oscore",
        _ => panic!("expected one mode, unprotected or oscore"),
    };
    assert!(args.next().is_none());
    drop(args);
    let protected = mode == "oscore";
    let mut server = device::<false>(protected);
    let mut client = device::<true>(protected);
    let mut output = [0; N];
    let start = Instant::now();
    let recovered = round(start, &mut server, &mut client, &mut output, true);
    let reused = round(start, &mut server, &mut client, &mut output, false);
    assert_ne!(recovered.call.token(), reused.call.token());
    assert_eq!(recovered.sender_to, reused.sender_from);
    let requests = recovered.wire.requests.count + reused.wire.requests.count;
    let responses = recovered.wire.responses.count + reused.wire.responses.count;
    let sm = server.metrics();
    let cm = client.metrics();
    check_metrics(sm, requests, responses);
    check_metrics(cm, responses, requests);
    assert_eq!(cm.block2_assemble, responses);
    let datagrams = requests + responses;
    let blocks = cm.block2_assemble;
    print!(r#"{{"schema":"inline-body/2","mode":"{mode}","profile":"SmallDevice/Constrained","#);
    print!(
        r#""block_bytes":{BLOCK},"installed_per_app":{},"#,
        usize::from(protected)
    );
    layout(&server, &client, &output);
    capacities();
    print!(
        r#""attempts":2,"verified_bodies":2,"useful_bytes":{},"datagrams":{datagrams},"#,
        2 * N
    );
    print!(
        r#""too_small":1,"available":1999,"required":{N},"unchanged":true,"block2_assembled":{blocks},"#
    );
    print!(
        r#""server_saturated":{},"client_saturated":{},"#,
        sm.saturated, cm.saturated
    );
    print!(r#""recovered":"#);
    report(&recovered);
    print!(r#","reuse":"#);
    report(&reused);
    println!("}}");
}
