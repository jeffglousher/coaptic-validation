//! UDP fixture using upstream coap-rs for retries, message exchange and Block2.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::SocketAddr;
use std::time::Duration;

use coap::{server::UdpCoapListener, Server, UdpCoAPClient};
use coap_lite::{CoapOption, CoapRequest, ContentFormat, MessageType, RequestType, ResponseType};
use tokio::{net::UdpSocket, time::timeout};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command] if command == "version" => {
            // Exact coap dependency pin in Cargo.toml.
            println!("0.29.0");
            Ok(())
        }
        [command] if command == "benchmark-serve" => serve().await,
        [command, address, path] if command == "benchmark-get" => {
            timeout(Duration::from_secs(7), get(address, path)).await?
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: coap-rs-peer version | benchmark-serve | benchmark-get HOST:PORT PATH",
        )),
    }
}

async fn serve() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port();
    let server = Server::from_listeners(vec![Box::new(UdpCoapListener::from_socket(socket))]);
    println!("READY {port}");
    io::stdout().flush()?;
    // Parent normally stops us. Leave a bounded margin for the 30-minute soak.
    timeout(Duration::from_secs(1860), server.run(resource)).await?
}

// Match the other servers' immutable fixture. The upstream reply owns its payload.
const LARGE_BODY: [u8; 1024] = {
    let mut bytes = [0; 1024];
    let mut offset = 0;
    while offset < bytes.len() {
        bytes[offset] = ((offset + 53 * (offset / 256)) % 256) as u8;
        offset += 1;
    }
    bytes
};

async fn resource(mut request: Box<CoapRequest<SocketAddr>>) -> Box<CoapRequest<SocketAddr>> {
    let method = *request.get_method();
    let path = request.get_path();
    if let Some(response) = request.response.as_mut() {
        response.set_status(ResponseType::Content);
        match (method, path.as_str()) {
            (RequestType::Get, ".well-known/core") => {
                // Application-provided directory for the non-router endpoint.
                response
                    .message
                    .set_content_format(ContentFormat::ApplicationLinkFormat);
                response.message.payload = b"</test>,</nested/test>,</large>".to_vec();
            }
            (RequestType::Get, "test") => response.message.payload = b"qualification".to_vec(),
            (RequestType::Get, "nested/test") => response.message.payload = b"nested".to_vec(),
            (RequestType::Get, "large") => {
                response
                    .message
                    .set_content_format(ContentFormat::ApplicationOctetStream);
                response
                    .message
                    .add_option(CoapOption::ETag, b"large-v1".to_vec());
                response.message.payload = LARGE_BODY.to_vec();
            }
            (RequestType::Get, _) => response.set_status(ResponseType::NotFound),
            _ => response.set_status(ResponseType::MethodNotAllowed),
        }
    }
    request
}

async fn get(address: &str, path: &str) -> io::Result<()> {
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", address).await?;
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Get);
    request.set_path(path);
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token(vec![0x31, 0x92]);
    if path.trim_start_matches('/') == "large" {
        // NUM=0, M=0, SZX=2 requests at most 64 bytes. coap-rs drives all follow-ups.
        request.message.add_option(CoapOption::Block2, vec![2]);
    }
    let reply = client.send(request).await?.message;
    let mut out = io::stdout().lock();
    write!(out, "RESULT {} ", u8::from(reply.header.code))?;
    for byte in reply.payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}
