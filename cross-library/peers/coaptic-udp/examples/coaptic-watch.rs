//! Unprotected Observe client. Coaptic owns ordering, ACKs and deregistration.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::process::ExitCode;
use std::sync::mpsc::{sync_channel, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use coaptic::profiles::Constrained;
use coaptic::storage::{MemoryProfile, UdpSocketIo};
use coaptic::{App, Call, Endpoint, Response};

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
        (Some("watch"), Some(port), None) => match port.parse::<u16>() {
            Ok(port @ 1..=u16::MAX) => watch(Endpoint::v4([127, 0, 0, 1], port)),
            _ => ExitCode::from(2),
        },
        _ => {
            eprintln!("usage: coaptic-watch version | watch PORT");
            ExitCode::from(2)
        }
    }
}

fn receipt(label: &str, reply: &Response<'_>) {
    print!("{label} {} ", reply.code().as_raw());
    for byte in reply.token().expect("received token").as_bytes() {
        print!("{byte:02x}");
    }
    match reply.observe_seq() {
        Some(serial) => print!(" {serial} "),
        None => print!(" None "),
    }
    for byte in reply.payload() {
        print!("{byte:02x}");
    }
    println!();
    io::stdout().flush().expect("application receipt");
}

fn read_command() -> bool {
    let mut stdin = io::stdin().lock();
    let mut bytes = [0; 5];
    stdin.read_exact(&mut bytes).is_ok()
        && (bytes == *b"READ\n"
            || (bytes == *b"READ\r"
                && stdin.read_exact(&mut bytes[..1]).is_ok()
                && bytes[0] == b'\n'))
}

enum Stage {
    Initial,
    Watching,
    Cancelling,
    WaitRead,
    Reading(Call),
}

fn watch(peer: Endpoint) -> ExitCode {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("loopback");
    socket.set_nonblocking(true).expect("nonblocking");
    let io = UdpSocketIo::new(socket, [0; Constrained::RX_DATAGRAM_BYTES + 1]).expect("UDP");
    let mut app = App::profile::<Constrained>()
        .block_wise::<false>()
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(io)
        .expect("client bind");

    // Never block App polling while the oracle probes the cancelled subscription.
    let (tx, rx) = sync_channel(1);
    let _reader = thread::spawn(move || tx.send(read_command()));
    let clock = Instant::now();
    let call = app
        .get("counter")
        .observe()
        .to(peer)
        .send(0)
        .expect("observe");
    let mut stage = Stage::Initial;
    let mut count = 0;
    while clock.elapsed() < Duration::from_secs(30) {
        let now = clock.elapsed().as_millis() as u64;
        app.poll(now).expect("client poll");
        if let Some(result) = app.take_response(call) {
            let reply = result.expect("Observe result");
            match stage {
                Stage::Initial => {
                    receipt("INITIAL", &reply);
                    stage = Stage::Watching;
                }
                Stage::Cancelling if reply.observe_seq().is_none() => {
                    assert_eq!(reply.code().as_raw(), 69);
                    assert_eq!(reply.token(), Some(call.token()));
                    println!("CANCEL {count}");
                    io::stdout().flush().expect("cancellation receipt");
                    stage = Stage::WaitRead;
                }
                _ => {
                    // Log every update, including any stale or post-cancel delivery.
                    count += 1;
                    receipt("UPDATE", &reply);
                    if count == 2 {
                        let stop = app
                            .get("counter")
                            .deregister_call(call)
                            .to(peer)
                            .send(now)
                            .expect("deregister");
                        assert_eq!(stop, call);
                        stage = Stage::Cancelling;
                    }
                }
            }
        }
        match stage {
            Stage::WaitRead => match rx.try_recv() {
                Ok(true) => {
                    let read = app.get("counter").to(peer).send(now).expect("readback");
                    stage = Stage::Reading(read);
                }
                Err(TryRecvError::Empty) => {}
                _ => {
                    eprintln!("expected READ");
                    return ExitCode::from(2);
                }
            },
            Stage::Reading(read) => {
                if let Some(result) = app.take_response(read) {
                    receipt("FINAL", &result.expect("readback result"));
                    println!("COUNT {count}");
                    return ExitCode::SUCCESS;
                }
            }
            _ => {}
        }
        thread::sleep(Duration::from_millis(1));
    }
    eprintln!("timeout waiting for Observe lifecycle");
    ExitCode::from(3)
}
