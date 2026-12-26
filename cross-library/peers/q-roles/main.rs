//! Native coap 0.29.0. Only the first GET option is selected by the caller.
#![forbid(unsafe_code)]
use coap::{server::UdpCoapListener, Server, UdpCoAPClient};
use coap_lite::{CoapOption, CoapRequest, ContentFormat, MessageType, RequestType, ResponseType};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;
use tokio::{net::UdpSocket, time::timeout};

static COUNTS: Mutex<(usize, usize)> = Mutex::new((0, 0));

fn body() -> Vec<u8> {
    (0..2000).map(|i| (i % 251) as u8).collect()
}

async fn resource(mut req: Box<CoapRequest<SocketAddr>>) -> Box<CoapRequest<SocketAddr>> {
    let route = (*req.get_method(), req.get_path());
    if let Some(response) = req.response.as_mut() {
        match (route.0, route.1.as_str()) {
            (RequestType::Get, "upload") => {
                let (accepted, calls) = *COUNTS.lock().unwrap();
                response.set_status(ResponseType::Content);
                response
                    .message
                    .set_content_format(ContentFormat::TextPlain);
                response.message.payload = format!("{accepted}:{calls}").into_bytes();
            }
            (RequestType::Post, "upload") => {
                let mut counts = COUNTS.lock().unwrap();
                counts.1 += 1;
                if req.message.payload == body()
                    && req.message.get_content_format()
                        == Some(ContentFormat::ApplicationOctetStream)
                {
                    counts.0 += 1;
                    response.set_status(ResponseType::Created);
                } else {
                    response.set_status(ResponseType::BadRequest);
                }
            }
            (RequestType::Get, "large") => {
                response.set_status(ResponseType::Content);
                response
                    .message
                    .set_content_format(ContentFormat::ApplicationOctetStream);
                response
                    .message
                    .add_option(CoapOption::ETag, b"large".to_vec());
                response.message.payload = body();
            }
            _ => response.set_status(ResponseType::MethodNotAllowed),
        }
    }
    req
}

async fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.as_slice() == ["server"] {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        println!("READY {}", socket.local_addr()?.port());
        io::stdout().flush()?;
        let server = Server::from_listeners(vec![Box::new(UdpCoapListener::from_socket(socket))]);
        return server.run(resource).await;
    }
    let [command, port, op] = args.as_slice() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let port: u16 = port.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    if command != "client" || port == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let addr = format!("127.0.0.1:{port}");
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", addr.as_str()).await?;
    let mut req = CoapRequest::new();
    req.message.header.set_type(MessageType::Confirmable);
    req.message.set_token(vec![0x31, 0x92]);
    if op == "upload" {
        req.set_method(RequestType::Post);
        req.set_path("upload");
        req.message
            .set_content_format(ContentFormat::ApplicationOctetStream);
        req.message.payload = body();
    } else {
        req.set_method(RequestType::Get);
        req.set_path("large");
        match op.as_str() {
            "large" => req.message.add_option(CoapOption::Unknown(31), vec![14]),
            "classic" => req.message.add_option(CoapOption::Block2, vec![6]),
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }
    }
    let reply = client.send(req).await?.message;
    let mut out = io::stdout().lock();
    write!(out, "RESULT {} ", u8::from(reply.header.code))?;
    for byte in reply.payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    timeout(Duration::from_secs(30), run()).await?
}
