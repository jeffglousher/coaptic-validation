//! Host-only duplicate replay mechanism. Compiled by replay_scale.py.
use coaptic::resources::Resources;
use coaptic::storage::{DatagramIo, DatagramTransport, DedupEntry};
use coaptic::{App, Endpoint, Request, Response, post};
use std::hint::black_box;
use std::io::{self, Write};
use std::mem::{size_of, size_of_val};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

coaptic::memory_profile! {
    Pools {
        rx_datagram: (8, 512), tx_datagram: (8, 512),
        rx_body: (1, 1024), tx_body: (1, 1024),
        dedup: 4, observe: 8,
    }
}

static EFFECTS: AtomicUsize = AtomicUsize::new(0);

fn effect(request: Request<'_>) -> Response<'static> {
    let i = EFFECTS.fetch_add(1, Ordering::Relaxed);
    assert_eq!(request.peer(), peer(i as u16));
    Response::changed().payload_copy(&[i as u8])
}

#[derive(Default)]
struct Io {
    pending: Option<u16>,
    expected: Option<u16>,
    verified: usize,
}

impl DatagramTransport for Io {
    type Error = core::convert::Infallible;
}

fn peer(i: u16) -> Endpoint {
    Endpoint::v4([192, 0, 2, 1], 10000 + i)
}

impl DatagramIo for Io {
    fn recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some(i) = self.pending.take() else {
            return Ok(None);
        };
        // Identical requests. Only the peer can distinguish the cached response.
        let request = [0x41, 2, 0, 1, 7, 0xb5, b'v', b'a', b'l', b'u', b'e'];
        out[..request.len()].copy_from_slice(&request);
        Ok(Some((request.len(), peer(i))))
    }

    fn send(&mut self, to: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        let i = self.expected.take().expect("unexpected second reply");
        assert_eq!(to, peer(i));
        assert_eq!(black_box(bytes), &[0x61, 68, 0, 1, 7, 0xff, i as u8]);
        self.verified += 1;
        Ok(bytes.len())
    }
}

fn barrier() {
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    assert_eq!(input.trim(), "go");
}

fn run<const N: usize>(live: usize, count: usize) {
    let mut app = App::with_resources(Resources::<Pools>::new().dedup_entries::<N>())
        .allow_unprotected()
        .deterministic_for_tests()
        .route("value", post(effect))
        .bind(Io::default())
        .unwrap();
    assert_eq!(app.engine().capacities().dedup_entries, N);
    assert!(live.is_power_of_two() && live <= N && N <= 256);
    assert_eq!(DedupEntry::REPLAY_MAX, 256);
    assert!(count >= live && count % live == 0);
    let bytes = size_of_val(&app);
    let mut deliver = |i: usize| {
        let id = black_box((i & (live - 1)) as u16);
        let transport = app.transport_mut();
        transport.pending = Some(id);
        transport.expected = Some(id);
        app.poll(1).unwrap();
        assert!(app.transport().pending.is_none());
        assert!(app.transport().expected.is_none());
    };
    for i in 0..2048 {
        deliver(i);
    }
    assert_eq!(EFFECTS.load(Ordering::Relaxed), live);
    println!("ready {} {}", bytes, size_of::<Option<DedupEntry>>());
    barrier();
    let start = Instant::now();
    for i in 0..count {
        deliver(i);
    }
    let elapsed = start.elapsed().as_nanos();
    let effects = EFFECTS.load(Ordering::Relaxed);
    let verified = black_box(app.transport().verified) - 2048;
    assert_eq!(verified, count);
    assert_eq!(effects, live);
    println!("done {elapsed} {verified} {effects}");
    barrier();
}

fn main() {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .map(|s| s.parse::<usize>().unwrap())
        .collect();
    match args[..] {
        [4, live, count] => run::<4>(live, count),
        [32, live, count] => run::<32>(live, count),
        [256, live, count] => run::<256>(live, count),
        _ => panic!("unexpected profile"),
    }
}
