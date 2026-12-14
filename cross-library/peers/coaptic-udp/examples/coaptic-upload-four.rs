//! Hold three or four uploads with the paired /sink handler and readiness loop.
//! The short profile intentionally narrows only the receive-body byte limit.
#![forbid(unsafe_code)]

#[cfg(any(unix, windows))]
#[path = "../../../../coaptic-benchmark-source/examples/support/udp_wait.rs"]
mod udp_wait;

use std::io::{self, Write};
use std::net::UdpSocket;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use coaptic::profiles::Constrained;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Request, Response};

coaptic::memory_profile! {
    FourUploads {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (4, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

coaptic::memory_profile! {
    ThreeUploads {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (3, 4096), tx_body: (1, 4096),
        dedup: 4, observe: 2,
    }
}

coaptic::memory_profile! {
    FourShort {
        rx_datagram: (2, 1152), tx_datagram: (2, 1152),
        rx_body: (4, 1024), tx_body: (1, 4096),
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

// Keep the three concrete App types monomorphized with the same setup and loop.
macro_rules! server {
    ($profile:ty, $mode:expr, $ready:expr) => {{
        let socket = loopback();
        let port = socket.local_addr().expect("address").port();
        let io = UdpSocketIo::new(socket, [0; SCRATCH]).expect("UDP");
        let mut app = App::profile::<$profile>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .route("sink", get(count).put(store))
            .bind(io)
            .expect("server bind");
        if $mode == "size" {
            println!("{}", std::mem::size_of_val(&app));
            return ExitCode::SUCCESS;
        }
        println!("READY {port}");
        io::stdout().flush().expect("ready output");
        let clock = Instant::now();
        while clock.elapsed() < Duration::from_secs(120) {
            let now = clock.elapsed().as_millis() as u64;
            app.poll(now).expect("server poll");
            #[cfg(any(unix, windows))]
            if $ready {
                let due = app.next_poll_at(now).unwrap_or(120_000).min(120_000);
                udp_wait::wait([app.transport().socket()], clock, Some(due)).expect("UDP wait");
                continue;
            }
            thread::sleep(Duration::from_millis(1));
        }
        ExitCode::SUCCESS
    }};
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next().as_deref(), args.next()) {
        #[cfg(any(unix, windows))]
        (Some("four"), Some(mode @ ("serve" | "size")), None) => server!(FourUploads, mode, true),
        #[cfg(any(unix, windows))]
        (Some("three"), Some(mode @ ("serve" | "size")), None) => server!(ThreeUploads, mode, true),
        #[cfg(any(unix, windows))]
        (Some("short4"), Some(mode @ ("serve" | "size")), None) => server!(FourShort, mode, true),
        _ => ExitCode::from(2),
    }
}
