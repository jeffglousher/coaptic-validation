//! Return the discovery response code and body for a compact unprotected GET.
//! The common server binary stays unchanged. The observer checks Link Format.
#![forbid(unsafe_code)]

use coaptic::profiles::Constrained;
use coaptic::storage::{Endpoint, MemoryProfile, UdpSocketIo};
use coaptic::App;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("benchmark-get") {
        return ExitCode::from(2);
    }
    let Some(peer) = args.next().and_then(|s| s.parse::<SocketAddrV4>().ok()) else {
        return ExitCode::from(2);
    };
    if *peer.ip() != Ipv4Addr::LOCALHOST || peer.port() == 0 || args.len() != 1 {
        return ExitCode::from(2);
    }
    let query = match args.next().as_deref() {
        Some(".well-known/core") => None,
        Some(".well-known/core?href=/nested/test") => Some("href=/nested/test"),
        Some(".well-known/core?href=/nested*") => Some("href=/nested*"),
        Some(".well-known/core?href=/nested") => Some("href=/nested"),
        _ => return ExitCode::from(2),
    };
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    socket.set_nonblocking(true).expect("nonblocking");
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("io");
    let mut app = App::profile::<Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(io)
        .expect("bind app");
    let endpoint = Endpoint::v4(peer.ip().octets(), peer.port());
    let request = app.get(".well-known/core").to(endpoint);
    let request = match query {
        Some(q) => request.query(q),
        None => request,
    };
    let start = Instant::now();
    let call = request.send(0).expect("send");
    while start.elapsed() < Duration::from_secs(7) {
        app.poll(start.elapsed().as_millis() as u64).expect("poll");
        if let Some(result) = app.take_response(call) {
            let response = result.expect("response");
            print!("RESULT {} ", response.code().as_raw());
            for byte in response.payload() {
                print!("{byte:02x}");
            }
            println!();
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    ExitCode::from(3)
}
