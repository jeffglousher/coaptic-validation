//! Coaptic UDP endpoint. This process does not link coap-lite or aiocoap.
#![forbid(unsafe_code)]

#[cfg(any(unix, windows))]
#[path = "../../../../coaptic-benchmark-source/examples/support/udp_wait.rs"]
mod udp_wait;

use std::io::{self, Write};
use std::net::{SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use coaptic::app::AppAssembled;
use coaptic::message::{BlockValue, ContentFormat};
use coaptic::oscore::{DeriveParams, SecurityContext};
use coaptic::profiles::Constrained;
use coaptic::storage::{Endpoint, MemoryLayout, MemoryProfile, UdpSocketIo};
use coaptic::{get, App, Request, Response};

const SCRATCH: usize = Constrained::RX_DATAGRAM_BYTES + 1;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    match mode.as_deref() {
        Some("serve") => serve::<false>(false),
        Some("benchmark-serve") => serve::<true>(true),
        Some("benchmark-serve-sleep") => serve::<true>(false),
        Some("get" | "benchmark-get") => {
            let Some(addr) = args.next() else {
                return usage();
            };
            let Some(path) = args.next() else {
                return usage();
            };
            get_path(&addr, &path, mode.as_deref() == Some("benchmark-get"))
        }
        Some("benchmark-oscore-kat") => {
            let role = args.next();
            if args.next().is_some() {
                return usage();
            }
            oscore_kat(role.as_deref())
        }
        Some("version") => {
            let manifest = include_str!("../../../../coaptic-benchmark-source/Cargo.toml");
            let version = manifest
                .lines()
                .find_map(|line| {
                    line.strip_prefix("version = ")?
                        .strip_prefix('"')?
                        .strip_suffix('"')
                })
                .expect("Coaptic package version");
            println!("{version}");
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: coaptic-udp serve | benchmark-serve | benchmark-serve-sleep | get HOST:PORT PATH | benchmark-get HOST:PORT PATH | benchmark-oscore-kat client|server | version");
    ExitCode::from(2)
}

fn oscore_kat(role: Option<&str>) -> ExitCode {
    // RFC 8613 Appendix C.1 public inputs. The benchmark owns the expected keys.
    const MASTER_SECRET: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    const MASTER_SALT: [u8; 8] = [0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40];

    let (sender_id, recipient_id): (&[u8], &[u8]) = match role {
        Some("client") => (&[], &[1]),
        Some("server") => (&[1], &[]),
        _ => return usage(),
    };
    let context = SecurityContext::derive(DeriveParams {
        master_secret: &MASTER_SECRET,
        master_salt: &MASTER_SALT,
        sender_id,
        recipient_id,
        id_context: &[],
    })
    .expect("derive the RFC 8613 Appendix C.1 context");
    print!("OSCORE-C1 ");
    print_hex(context.sender_key());
    print!(" ");
    print_hex(context.recipient_key());
    print!(" ");
    print_hex(context.common_iv());
    println!();
    ExitCode::SUCCESS
}

fn test(_: Request<'_>) -> Response<'static> {
    Response::content(b"coaptic")
}

fn benchmark_test(_: Request<'_>) -> Response<'static> {
    Response::content(b"qualification")
}

fn benchmark_nested(_: Request<'_>) -> Response<'static> {
    Response::content(b"nested")
}

const LARGE_BODY: [u8; 1024] = {
    let mut bytes = [0; 1024];
    let mut offset = 0;
    while offset < bytes.len() {
        bytes[offset] = ((offset + 53 * (offset / 256)) % 256) as u8;
        offset += 1;
    }
    bytes
};

fn benchmark_large(_: Request<'_>) -> Response<'static> {
    Response::content(&LARGE_BODY)
        .content_format(ContentFormat::OCTET_STREAM)
        .etag(b"large-v1")
}

fn serve<const BLOCK_WISE: bool>(readiness: bool) -> ExitCode
where
    Constrained: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().expect("addr").port();
    let io = UdpSocketIo::new(socket, [0u8; SCRATCH]).expect("io");
    let builder = App::profile::<Constrained>()
        .deterministic_for_tests()
        .block_wise::<BLOCK_WISE>()
        .allow_unprotected();
    let builder = if BLOCK_WISE {
        builder
            .route("test", get(benchmark_test))
            .route("nested/test", get(benchmark_nested))
            .route("large", get(benchmark_large))
            .well_known_core()
    } else {
        builder.route("test", get(test))
    };
    let mut app = builder.bind(io).expect("bind app");
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let started = Instant::now();
    // Parent stops the process. Bound its lifetime if the 30-minute soak loses its owner.
    let lifetime_ms = if BLOCK_WISE { 1_860_000 } else { 30_000 };
    let deadline = started + Duration::from_millis(lifetime_ms);
    while Instant::now() < deadline {
        let now = elapsed_ms(started);
        app.poll(now).expect("poll");
        #[cfg(any(unix, windows))]
        if readiness {
            let due = app.next_poll_at(now).unwrap_or(lifetime_ms).min(lifetime_ms);
            udp_wait::wait([app.transport().socket()], started, Some(due)).expect("UDP wait");
            continue;
        }
        thread::sleep(Duration::from_millis(2));
    }
    ExitCode::SUCCESS
}

fn get_path(addr: &str, path: &str, benchmark: bool) -> ExitCode {
    let route = match path.trim_start_matches('/') {
        "test" => "test",
        "missing" => "missing",
        "nested/test" if benchmark => "nested/test",
        "large" if benchmark => return get_profile::<true>(addr, "large", true),
        other => {
            eprintln!("unsupported fixture path {other}");
            return ExitCode::from(2);
        }
    };
    get_profile::<false>(addr, route, benchmark)
}

fn get_profile<const BLOCK_WISE: bool>(addr: &str, route: &'static str, benchmark: bool) -> ExitCode
where
    Constrained: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).expect("nonblocking");
    let io = UdpSocketIo::new(socket, [0u8; SCRATCH]).expect("io");
    let mut app = App::profile::<Constrained>()
        .deterministic_for_tests()
        .block_wise::<BLOCK_WISE>()
        .allow_unprotected()
        .bind(io)
        .expect("bind app");
    let peer: SocketAddr = addr.parse().expect("address");
    let endpoint = match peer {
        SocketAddr::V4(v4) => Endpoint::v4(v4.ip().octets(), v4.port()),
        SocketAddr::V6(_) => panic!("ipv4 only"),
    };
    let started = Instant::now();
    let outgoing = app.get(route).to(endpoint);
    let outgoing = if BLOCK_WISE {
        outgoing.block2(BlockValue::new(0, false, 2).expect("64-byte Block2 preference"))
    } else {
        outgoing
    };
    let call = outgoing.send(elapsed_ms(started)).expect("send");
    let deadline = started + Duration::from_secs(if benchmark { 7 } else { 3 });
    loop {
        app.poll(elapsed_ms(started)).expect("poll");
        if let Some(result) = app.take_response(call) {
            let response = result.expect("call");
            let code = response.code().as_raw();
            if benchmark {
                let payload = if BLOCK_WISE && response.code().is_success() {
                    let Some(body) = response.body() else {
                        eprintln!("no assembled Block2 body");
                        return ExitCode::from(3);
                    };
                    body
                } else {
                    response.payload()
                };
                print!("RESULT {code} ");
                print_hex(payload);
                println!();
            } else {
                println!(
                    "RESULT {code} {}",
                    String::from_utf8_lossy(response.payload())
                );
            }
            return ExitCode::SUCCESS;
        }
        if Instant::now() > deadline {
            eprintln!("timeout waiting for {addr} {route}");
            return ExitCode::from(3);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn print_hex(bytes: &[u8]) {
    for byte in bytes {
        print!("{byte:02x}");
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}
