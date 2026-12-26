//! Inspect GET dispatch and public pool occupancy in a deterministic App poll.
//! In-memory diagnostics only. The independent loopback reader owns the endpoint result.
#![forbid(unsafe_code)]

use coaptic::profiles::{Constrained, WithTxBody};
use coaptic::storage::{DatagramIo, DatagramTransport};
use coaptic::{get, App, Code, Endpoint, Request, Response};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const READER: Endpoint = Endpoint::v4([192, 0, 2, 1], 5683);
static READS: AtomicUsize = AtomicUsize::new(0);
static BORROWED: AtomicBool = AtomicBool::new(false);
static INITIAL: AtomicBool = AtomicBool::new(false);

const fn body<const N: usize>(version: usize) -> [u8; N] {
    let mut data = [0u8; N];
    let mut i = 0;
    while i < N {
        data[i] = ((17 * i + i / 64 + 43 * version) % 251) as u8;
        i += 1;
    }
    data
}

static V0: [u8; 997] = body(0);
static V1: [u8; 849] = body(1);

fn snapshot() -> Response<'static> {
    let (payload, tag): (&'static [u8], _) = if INITIAL.load(Relaxed) {
        (&V0, b"v0")
    } else {
        (&V1, b"v1")
    };
    let response = if BORROWED.load(Relaxed) {
        Response::new(Code::CONTENT).payload_copy_full(payload)
    } else {
        Response::content(payload)
    };
    response.etag(tag)
}

fn read(req: Request<'_>) -> Response<'static> {
    READS.fetch_add(1, Relaxed);
    if req.is_observe_register() {
        snapshot().observe(0)
    } else {
        snapshot()
    }
}

#[derive(Default)]
struct Link {
    next: Cell<Option<&'static [u8]>>,
    sent: RefCell<Option<Vec<u8>>>,
}

impl DatagramTransport for &Link {
    type Error = &'static str;
}

impl DatagramIo for &Link {
    fn recv(&mut self, dst: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some(packet) = self.next.take() else {
            return Ok(None);
        };
        let n = packet.len();
        dst.get_mut(..n)
            .ok_or("short receive")?
            .copy_from_slice(packet);
        Ok(Some((n, READER)))
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if dest != READER || self.sent.borrow().is_some() {
            return Err("unexpected destination or second send");
        }
        self.sent.replace(Some(bytes.to_vec()));
        Ok(bytes.len())
    }
}

// The two GETs differ only in the Observe option and the Uri-Path delta.
// The follow-up is identical across all cases and has a distinct eight-byte token.
const PLAIN: &[u8] = b"\x48\x01\x71\x03reader\x00\x00\xb6series\xc1\x03";
const REGISTER: &[u8] = b"\x48\x01\x71\x03reader\x00\x00\x60\x56series\xc1\x03";
const FOLLOW: &[u8] = b"\x48\x01\x71\x04reader\x00\x01\xb6series\xc1\x13";

fn dump(packet: Option<&[u8]>) {
    if let Some(bytes) = packet {
        for b in bytes {
            print!("{b:02x}");
        }
    } else {
        print!("-");
    }
}

fn run<const N: usize>(api: &str, case: &str) {
    READS.store(0, Relaxed);
    BORROWED.store(api == "borrowed", Relaxed);
    INITIAL.store(case == "notify", Relaxed);
    let link = Link::default();
    let mut app = App::profile::<WithTxBody<Constrained, N, 4096>>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("series", get(read).observe(snapshot))
        .bind(&link)
        .expect("diagnostic app");
    let first = if case == "plain" { PLAIN } else { REGISTER };
    let usage = app.storage_usage();
    assert_eq!(usage.tx_body.expect("TX pool").capacity, N);
    assert_eq!(usage.tx_body.expect("TX pool").occupied, 0);
    assert_eq!(usage.observe.occupied, 0);
    for (time, packet) in [(0, Some(first)), (3200, None), (3320, Some(FOLLOW))] {
        if time == 3200 && case == "notify" {
            INITIAL.store(false, Relaxed);
            assert_eq!(app.signal(&["series"]), 1);
        }
        link.next.set(packet);
        let poll = match app.poll(time) {
            Ok(()) => "ok",
            Err(coaptic::app::Error::Block(coaptic::error::BlockTransferError::Saturated)) => {
                "Block(Saturated)"
            }
            Err(error) => panic!("unexpected poll error {error:?}"),
        };
        assert!(link.next.take().is_none(), "unconsumed input");
        let usage = app.storage_usage();
        let occupied = usage.tx_body.expect("TX pool").occupied;
        let observers = usage.observe.occupied;
        let reads = READS.load(Relaxed);
        print!("{api} {case} {N} {time} {reads} {occupied} {observers} {poll} ");
        dump(packet);
        print!(" ");
        dump(link.sent.take().as_deref());
        println!();
    }
}

fn main() {
    for api in ["static", "borrowed"] {
        for case in ["plain", "register", "notify"] {
            run::<1>(api, case);
            run::<2>(api, case);
        }
    }
}
