//! Unprotected loopback Observe counter with stock coap-rs observation handling.
//! Its Observer registers and updates resources only via PUT. Publish the
//! initial value and each POST increment with a native loopback PUT. This
//! extra traffic makes this a correctness fixture only.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use coap::{server::UdpCoapListener, Server, UdpCoAPClient};
use coap_lite::{CoapRequest, MessageType, RequestType, ResponseType};
use tokio::{net::UdpSocket, time::timeout};

static VALUE: AtomicU32 = AtomicU32::new(0);

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("version"), None) => {
            // Exact coap dependency pin in Cargo.toml.
            println!("0.29.0");
            Ok(())
        }
        (Some("serve"), None) => serve().await,
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: rs-observe version | serve",
        )),
    }
}

async fn serve() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port();
    let server = Server::from_listeners(vec![Box::new(UdpCoapListener::from_socket(socket))]);
    let service = tokio::spawn(server.run(move |req| resource(req, port)));
    timeout(Duration::from_secs(2), publish(port, 0)).await??;
    println!("READY {port}");
    io::stdout().flush()?;
    timeout(Duration::from_secs(120), service).await??
}

async fn publish(port: u16, value: u32) -> io::Result<()> {
    let addr = format!("127.0.0.1:{port}");
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", addr).await?;
    let mut req = CoapRequest::new();
    req.set_method(RequestType::Put);
    req.set_path("counter");
    req.message.header.set_type(MessageType::Confirmable);
    req.message.set_token(vec![0xd1, 0x0c]);
    req.message.payload = value.to_string().into_bytes();
    if *client.send(req).await?.get_status() != ResponseType::Changed {
        return Err(io::Error::other("counter PUT refused"));
    }
    Ok(())
}

async fn resource(
    mut request: Box<CoapRequest<SocketAddr>>,
    port: u16,
) -> Box<CoapRequest<SocketAddr>> {
    let method = *request.get_method();
    let path = request.get_path();
    if let Some(response) = request.response.as_mut() {
        match (path.as_str(), method) {
            ("counter", RequestType::Get) => {
                response.set_status(ResponseType::Content);
                response.message.payload = VALUE.load(Ordering::Relaxed).to_string().into_bytes();
            }
            ("counter", RequestType::Post) => {
                // The fixture serializes increments on a single writer socket.
                let next = VALUE.load(Ordering::Relaxed).wrapping_add(1);
                let result = timeout(Duration::from_secs(1), publish(port, next)).await;
                response.set_status(if matches!(result, Ok(Ok(()))) {
                    ResponseType::Changed
                } else {
                    ResponseType::InternalServerError
                });
            }
            ("counter", RequestType::Put) => {
                if let Some(value) = std::str::from_utf8(&request.message.payload)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    VALUE.store(value, Ordering::Relaxed);
                    response.set_status(ResponseType::Changed);
                } else {
                    response.set_status(ResponseType::BadRequest);
                }
            }
            ("counter", _) => response.set_status(ResponseType::MethodNotAllowed),
            _ => response.set_status(ResponseType::NotFound),
        }
    }
    request
}
