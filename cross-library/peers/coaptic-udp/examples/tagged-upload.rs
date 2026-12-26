//! Two concurrent Block1 operations with distinct Request-Tags (RFC 9175 §3.5.2).
//! Unprotected operation. Replay-resistant body integrity is out of scope.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use coaptic::app::AppStore;
use coaptic::storage::{BodyTag, MemoryProfile, UdpSocketIo};
use coaptic::{App, Call, ContentFormat, Endpoint, Error, Response};

// Two uploads fit. Leave one extra datagram in each direction for control
// traffic and ingress. A 128-byte TX slot selects native 64-byte blocks.
coaptic::memory_profile! {
    Tagged {
        rx_datagram: (3, 1152), tx_datagram: (3, 128),
        rx_body: (1, 1024), tx_body: (2, 1024),
        dedup: 4, observe: 2,
    }
}

const SCRATCH: usize = Tagged::RX_DATAGRAM_BYTES + 1;
type Client = App<Tagged, UdpSocketIo<[u8; SCRATCH]>, 0, true, AppStore<Tagged, true>, 0, 2>;

const fn body(mask: u8) -> [u8; 1024] {
    let mut bytes = [0; 1024];
    let mut i = 0;
    while i < bytes.len() {
        bytes[i] = ((i + 53 * (i / 256)) % 256) as u8 ^ mask;
        i += 1;
    }
    bytes
}

// Distinguish both tags and generations, including at repeated block offsets.
static BODIES: [[[u8; 1024]; 2]; 2] = [[body(0), body(0x55)], [body(0xaa), body(0xff)]];

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("version"), None, None) => {
            let manifest = include_str!("../../../../coaptic-benchmark-source/Cargo.toml");
            let version = manifest
                .lines()
                .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
                .expect("Coaptic version");
            println!("{version}");
            ExitCode::SUCCESS
        }
        (Some("put"), Some(address), None) => {
            if let Ok(peer) = address.parse::<SocketAddrV4>() {
                if *peer.ip() == Ipv4Addr::LOCALHOST && peer.port() != 0 {
                    return run(Endpoint::v4(peer.ip().octets(), peer.port()));
                }
            }
            ExitCode::from(2)
        }
        _ => {
            eprintln!("usage: tagged-upload version | put 127.0.0.1:PORT");
            ExitCode::from(2)
        }
    }
}

fn put(
    app: &mut Client,
    peer: Endpoint,
    tag: u8,
    payload: &[u8],
    now: u64,
) -> Result<Call, Error<io::Error>> {
    app.put("sink")
        .to(peer)
        .content_format(ContentFormat::OCTET_STREAM)
        .request_tag(BodyTag::new(&[tag]).expect("one-byte Request-Tag"))
        .payload(payload)
        .send(now)
}

fn refuse(app: &mut Client, peer: Endpoint, round: usize, tag: u8, payload: &[u8], now: u64) {
    let before = app.resource_usage();
    let sent = app.metrics().tx_ok;
    let error = put(app, peer, tag, payload, now).expect_err("unexpected admission");
    let delta = app.metrics().tx_ok - sent;
    let after = app.resource_usage();
    println!(
        "REFUSED {round} {} {error:?} {delta} {} {}",
        char::from(tag),
        after.client_requests.occupied,
        after.storage.tx_body.expect("TX bodies").occupied
    );
    io::stdout().flush().expect("refusal receipt");
    assert_eq!(delta, 0, "refused PUT sent a datagram");
    assert_eq!(before, after, "refused PUT changed occupancy");
    assert!(matches!(
        (tag, error),
        (b'A', Error::RequestTagInUse) | (b'C', Error::Saturated)
    ));
}

fn receipt(round: usize, tag: u8, response: &Response<'_>) {
    print!(
        "RESULT {round} {} {} ",
        char::from(tag),
        response.code().as_raw()
    );
    for byte in response.token().expect("response token").as_bytes() {
        print!("{byte:02x}");
    }
    print!(" ");
    for byte in response.payload() {
        print!("{byte:02x}");
    }
    println!();
    io::stdout().flush().expect("upload receipt");
}

fn run(peer: Endpoint) -> ExitCode {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let io = UdpSocketIo::new(socket, [0; SCRATCH]).expect("UDP");
    let mut app = App::profile::<Tagged>()
        .routes::<0>()
        .client_calls::<2>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(io)
        .expect("client bind");
    let clock = Instant::now();
    let now = || clock.elapsed().as_millis() as u64;
    for (round, [a, b]) in BODIES.iter().enumerate() {
        let deadline = now() + 10_000;
        let first = put(&mut app, peer, b'A', a, now()).expect("start A");
        refuse(&mut app, peer, round, b'A', b, now());

        // The origin acknowledges A's first CON separately. This releases
        // the NSTART credit while retaining the pending operation and body.
        while app.resource_usage().storage.tx_datagram.occupied != 0 {
            if now() >= deadline {
                eprintln!("timeout waiting for Empty ACK");
                return ExitCode::from(3);
            }
            app.poll(now()).expect("poll for Empty ACK");
            thread::sleep(Duration::from_millis(1));
        }
        let second = put(&mut app, peer, b'B', b, now()).expect("start B");
        refuse(&mut app, peer, round, b'C', a, now());
        let mut pending = [Some(first), Some(second)];
        while pending.iter().any(Option::is_some) {
            if now() >= deadline {
                eprintln!("timeout waiting for upload responses");
                return ExitCode::from(3);
            }
            app.poll(now()).expect("poll uploads");
            for (tag, slot) in [b'A', b'B'].into_iter().zip(&mut pending) {
                if let Some(response) = slot.and_then(|call| app.take_response(call)) {
                    receipt(round, tag, &response.expect("PUT response"));
                    *slot = None;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        let usage = app.resource_usage();
        let occupied = [
            usage.client_requests.occupied,
            usage.client_replies.occupied,
            usage.storage.tx_body.expect("TX bodies").occupied,
            usage.storage.tx_datagram.occupied,
        ];
        let [requests, replies, bodies, datagrams] = occupied;
        println!("RELEASE {round} {requests} {replies} {bodies} {datagrams}");
        io::stdout().flush().expect("release receipt");
        assert_eq!(occupied, [0; 4], "live storage after both completions");
    }
    ExitCode::SUCCESS
}
