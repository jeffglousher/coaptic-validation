//! Observe exactly what the public Call API delivers for a POST.
#![forbid(unsafe_code)]

use coaptic::profiles::Constrained;
use coaptic::storage::{Endpoint, MemoryProfile, UdpSocketIo};
use coaptic::App;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn main() {
    let port: u16 = std::env::args().nth(1).unwrap().parse().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let io = UdpSocketIo::new(socket, [0u8; Constrained::RX_DATAGRAM_BYTES + 1]).unwrap();
    let mut app = App::profile::<Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(io)
        .unwrap();
    let start = Instant::now();
    let peer = Endpoint::v4([127, 0, 0, 1], port);
    let call = app.post("create").to(peer).send(0).unwrap();
    while start.elapsed() < Duration::from_secs(3) {
        app.poll(start.elapsed().as_millis() as u64).unwrap();
        if let Some(outcome) = app.take_response(call) {
            match outcome {
                Ok(response) => {
                    print!("RESULT {} ", response.code().as_raw());
                    for b in response.payload() {
                        print!("{b:02x}");
                    }
                    println!();
                }
                Err(_) => println!("NO_RESULT"),
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    println!("NO_RESULT");
}
