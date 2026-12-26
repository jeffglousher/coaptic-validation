//! Independent CoAP endpoint. The only CoAP codec in this process is coap-lite.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::UdpSocket;
use std::process::ExitCode;
use std::time::Duration;

use coap_lite::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    match mode.as_deref() {
        Some("serve") => serve(false),
        Some("benchmark-serve") => serve(true),
        Some("get" | "benchmark-get") => {
            let Some(addr) = args.next() else {
                return usage();
            };
            let Some(path) = args.next() else {
                return usage();
            };
            get(&addr, &path, mode.as_deref() == Some("benchmark-get"))
        }
        Some("version") => {
            // Matches the exact dependency pin in this adapter's Cargo.toml.
            println!("0.13.3");
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: coap-lite-peer serve | benchmark-serve | get HOST:PORT PATH | benchmark-get HOST:PORT PATH | version");
    ExitCode::from(2)
}

fn serve(benchmark: bool) -> ExitCode {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let port = socket.local_addr().expect("addr").port();
    println!("READY {port}");
    io::stdout().flush().expect("ready output");
    let mut buf = [0u8; 1280];
    let mut next_mid = 0x7000_u16;
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let (n, src) = match socket.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(error) => panic!("recv: {error}"),
        };
        let request = match Packet::from_bytes(&buf[..n]) {
            Ok(packet) => packet,
            Err(_) => continue,
        };
        let path = uri_path(&request);
        let (kind, payload): (ResponseType, &[u8]) = match (benchmark, path.as_str()) {
            (true, "test") => (ResponseType::Content, b"qualification"),
            (true, "nested/test") => (ResponseType::Content, b"nested"),
            (false, "test") => (ResponseType::Content, b"lite"),
            _ => (ResponseType::NotFound, b"missing"),
        };
        let mut response = Packet::new();
        // coap-lite supplies the codec. The fixture supplies the routing and
        // choices of reply type and message ID, with no retransmission or cache.
        if benchmark {
            if request.header.code != MessageClass::Request(RequestType::Get) {
                continue;
            }
            match request.header.get_type() {
                MessageType::Confirmable => {
                    response.header.set_type(MessageType::Acknowledgement);
                    response.header.message_id = request.header.message_id;
                }
                MessageType::NonConfirmable => {
                    response.header.set_type(MessageType::NonConfirmable);
                    response.header.message_id = next_mid;
                    next_mid = next_mid.wrapping_add(1);
                }
                _ => continue,
            }
        } else {
            response.header.set_type(MessageType::Acknowledgement);
            response.header.message_id = request.header.message_id;
        }
        response.set_token(request.get_token().to_vec());
        response.header.code = MessageClass::Response(kind);
        response.payload = payload.to_vec();
        let bytes = response.to_bytes().expect("encode");
        socket.send_to(&bytes, src).expect("send");
    }
    ExitCode::SUCCESS
}

fn get(addr: &str, path: &str, benchmark: bool) -> ExitCode {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_secs(if benchmark { 7 } else { 2 })))
        .expect("timeout");
    socket.connect(addr).expect("connect UDP peer");
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(RequestType::Get);
    request.header.message_id = 0x1741;
    request.set_token(vec![0x17, 0x41]);
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        request.add_option(CoapOption::UriPath, segment.as_bytes().to_vec());
    }
    let bytes = request.to_bytes().expect("encode");
    socket.send(&bytes).expect("send");
    let mut buf = [0u8; 1280];
    let n = socket.recv(&mut buf).expect("response");
    let response = Packet::from_bytes(&buf[..n]).expect("decode");
    if !matches!(response.header.code, MessageClass::Response(_)) {
        eprintln!("not an application response: {:?}", response.header.code);
        return ExitCode::from(3);
    }
    let code = u8::from(response.header.code);
    if benchmark {
        if response.header.get_type() != MessageType::Acknowledgement
            || response.header.message_id != request.header.message_id
            || response.get_token() != request.get_token()
        {
            eprintln!("response does not match the fixture's piggybacked exchange");
            return ExitCode::from(3);
        }
        print!("RESULT {code} ");
        for byte in &response.payload {
            print!("{byte:02x}");
        }
        println!();
    } else {
        println!(
            "RESULT {code} {}",
            String::from_utf8_lossy(&response.payload)
        );
    }
    ExitCode::SUCCESS
}

fn uri_path(packet: &Packet) -> String {
    packet
        .get_option(CoapOption::UriPath)
        .map(|values| {
            values
                .iter()
                .map(|value| String::from_utf8_lossy(value))
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}
