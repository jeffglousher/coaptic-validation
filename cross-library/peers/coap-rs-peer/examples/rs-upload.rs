//! Stock coap-rs client segmentation and server BlockHandler assembly.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use coap::{server::UdpCoapListener, Server, UdpCoAPClient};
use coap_lite::{CoapRequest, ContentFormat, MessageType, RequestType, ResponseType};
use tokio::{net::UdpSocket, time::timeout};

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

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "version" => {
            // Exact coap dependency pin in Cargo.toml.
            println!("0.29.0");
            Ok(())
        }
        [cmd] if cmd == "serve" => serve().await,
        [cmd, addr] if cmd == "put" => {
            let peer = addr
                .parse::<SocketAddrV4>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if *peer.ip() != Ipv4Addr::LOCALHOST || peer.port() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected loopback",
                ));
            }
            timeout(Duration::from_secs(7), upload(addr)).await?
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: rs-upload version | serve | put 127.0.0.1:PORT",
        )),
    }
}

async fn serve() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port();
    let server = Server::from_listeners(vec![Box::new(UdpCoapListener::from_socket(socket))]);
    println!("READY {port}");
    io::stdout().flush()?;
    timeout(Duration::from_secs(120), server.run(resource)).await?
}

async fn resource(mut request: Box<CoapRequest<SocketAddr>>) -> Box<CoapRequest<SocketAddr>> {
    let method = *request.get_method();
    let path = request.get_path();
    if let Some(response) = request.response.as_mut() {
        match (path.as_str(), method) {
            ("sink", RequestType::Put) if request.message.payload == BODY => {
                // Count all actual effects. A repeated invocation must remain visible.
                EFFECTS.fetch_add(1, Ordering::Relaxed);
                response.set_status(ResponseType::Changed);
                response.message.payload = b"stored".to_vec();
            }
            ("sink", RequestType::Put) => response.set_status(ResponseType::BadRequest),
            ("sink", RequestType::Get) => {
                response.set_status(ResponseType::Content);
                response.message.payload = EFFECTS.load(Ordering::Relaxed).to_string().into_bytes();
            }
            ("sink", _) => response.set_status(ResponseType::MethodNotAllowed),
            _ => response.set_status(ResponseType::NotFound),
        }
    }
    request
}

async fn upload(addr: &str) -> io::Result<()> {
    let mut client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", addr).await?;
    client.set_block1_size(64);
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Put);
    request.set_path("sink");
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token(vec![0x31, 0x92]);
    request
        .message
        .set_content_format(ContentFormat::ApplicationOctetStream);
    request.message.payload = BODY.to_vec();
    let reply = client.send(request).await?.message;
    let mut out = io::stdout().lock();
    write!(out, "RESULT {} ", u8::from(reply.header.code))?;
    for byte in reply.payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}
