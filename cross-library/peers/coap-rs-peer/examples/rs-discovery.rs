//! Loopback discovery queries using the stock coap-rs UDP client.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use coap::UdpCoAPClient;
use coap_lite::{CoapOption, CoapRequest, MessageType, RequestType};
use tokio::time::timeout;

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: rs-discovery benchmark-get 127.0.0.1:PORT .well-known/core?href=FILTER \
         (FILTER is /nested/test, /nested* or /nested)",
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(command), Some(address), Some(target), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Err(usage());
    };
    let peer: SocketAddrV4 = address.parse().map_err(|_| usage())?;
    let (path, query) = target.split_once('?').ok_or_else(usage)?;
    if command != "benchmark-get"
        || *peer.ip() != Ipv4Addr::LOCALHOST
        || peer.port() == 0
        || path != ".well-known/core"
        || !matches!(
            query,
            "href=/nested/test" | "href=/nested*" | "href=/nested"
        )
    {
        return Err(usage());
    }
    timeout(Duration::from_secs(7), get(peer, path, query)).await?
}

async fn get(peer: SocketAddrV4, path: &str, query: &str) -> io::Result<()> {
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", peer).await?;
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Get);
    request.set_path(path);
    // Keep the href's slashes and optional trailing star inside one Uri-Query.
    request
        .message
        .add_option(CoapOption::UriQuery, query.as_bytes().to_vec());
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token(vec![0x31, 0x92]);

    let reply = client.send(request).await?.message;
    let mut out = io::stdout().lock();
    write!(out, "RESULT {} ", u8::from(reply.header.code))?;
    for byte in reply.payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}
