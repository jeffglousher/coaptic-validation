//! Unprotected loopback Block1 fixture. The App owns upload and assembly.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use coaptic::profiles::Constrained;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, ContentFormat, Endpoint, Request, Response};

// Native Block1 chooses the largest segment that fits the TX datagram.
// With 1152-byte Constrained slots this entire PUT would fit in one packet.
// The client alone uses 128-byte TX slots so 64-byte blocks fit but 128-byte
// blocks do not. Leave RX, both body pools, history and Observe unchanged.
// This profile exercises correctness only. The server uses stock Constrained.
coaptic::memory_profile! {
    UploadClient {
        rx_datagram: (2, 1152), tx_datagram: (2, 128),
        rx_body: (1, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

const SCRATCH: usize = Constrained::RX_DATAGRAM_BYTES + 1;
static EFFECTS: AtomicU32 = AtomicU32::new(0);
const BODY: [u8; 1024] = {
    let mut bytes = [0; 1024];
    let mut i = 0;
    while i < bytes.len() {
        bytes[i] = ((i + 53 * (i / 256)) % 256) as u8;
        i += 1;
    }
    bytes
};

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
        (Some("serve"), None, None) => serve(),
        (Some("put"), Some(address), None) => {
            if let Ok(peer) = address.parse::<SocketAddrV4>() {
                if *peer.ip() == Ipv4Addr::LOCALHOST && peer.port() != 0 {
                    return upload(Endpoint::v4(peer.ip().octets(), peer.port()));
                }
            }
            ExitCode::from(2)
        }
        _ => {
            eprintln!("usage: coaptic-upload version | serve | put 127.0.0.1:PORT");
            ExitCode::from(2)
        }
    }
}

fn count(_: Request<'_>) -> Response<'static> {
    let mut bytes = [0; 10];
    let mut tail = &mut bytes[..];
    if write!(&mut tail, "{}", EFFECTS.load(Ordering::Relaxed)).is_err() {
        return Response::service_unavailable();
    }
    let len = 10 - tail.len();
    Response::content_copy(&bytes[..len])
}

fn store(request: Request<'_>) -> Response<'static> {
    if request.body().unwrap_or(request.payload()) != BODY {
        return Response::bad_request();
    }
    // Preserve every actual effect, including a repeated invocation.
    EFFECTS.fetch_add(1, Ordering::Relaxed);
    Response::changed().payload_copy(b"stored")
}

fn loopback() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    socket
}

fn serve() -> ExitCode {
    let socket = loopback();
    let port = socket.local_addr().expect("address").port();
    let io = UdpSocketIo::new(socket, [0; SCRATCH]).expect("UDP");
    let mut app = App::profile::<Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .route("sink", get(count).put(store))
        .bind(io)
        .expect("server bind");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let clock = Instant::now();
    while clock.elapsed() < Duration::from_secs(120) {
        app.poll(clock.elapsed().as_millis() as u64)
            .expect("server poll");
        thread::sleep(Duration::from_millis(1));
    }
    ExitCode::SUCCESS
}

fn upload(endpoint: Endpoint) -> ExitCode {
    let io = UdpSocketIo::new(loopback(), [0; SCRATCH]).expect("UDP");
    let mut app = App::profile::<UploadClient>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(io)
        .expect("client bind");
    let clock = Instant::now();
    let call = app
        .put("sink")
        .to(endpoint)
        .content_format(ContentFormat::OCTET_STREAM)
        .payload(&BODY)
        .send(0)
        .expect("start PUT");
    while clock.elapsed() < Duration::from_secs(7) {
        app.poll(clock.elapsed().as_millis() as u64)
            .expect("client poll");
        if let Some(result) = app.take_response(call) {
            let reply = result.expect("PUT result");
            print!("RESULT {} ", reply.code().as_raw());
            for byte in reply.body().unwrap_or(reply.payload()) {
                print!("{byte:02x}");
            }
            println!();
            return ExitCode::SUCCESS;
        }
        thread::sleep(Duration::from_millis(1));
    }
    eprintln!("timeout waiting for PUT response");
    ExitCode::from(3)
}
