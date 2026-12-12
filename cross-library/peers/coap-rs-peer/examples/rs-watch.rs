//! Unprotected loopback Observe via the stock coap-rs callback and terminator.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use coap::{client::ObserveMessage, UdpCoAPClient};
use coap_lite::{CoapRequest, MessageType, Packet, RequestType};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("version"), None, None) => {
            // Exact coap dependency pin in Cargo.toml.
            println!("0.29.0");
            Ok(())
        }
        (Some("watch"), Some(port), None) => {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            timeout(Duration::from_secs(25), watch(port)).await?
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: rs-watch version | watch PORT",
        )),
    }
}

fn get(token: [u8; 2]) -> CoapRequest<SocketAddr> {
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Get);
    request.set_path("counter");
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token(token.to_vec());
    request
}

fn receipt(label: &str, message: &Packet) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "{label} {} ", u8::from(message.header.code))?;
    for byte in message.get_token() {
        write!(out, "{byte:02x}")?;
    }
    match message.get_observe_value() {
        Some(Ok(serial)) => write!(out, " {serial} ")?,
        None => write!(out, " None ")?,
        Some(Err(_)) => return Err(io::Error::other("invalid Observe option")),
    }
    for byte in &message.payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)?;
    out.flush()
}

fn read_command() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut bytes = [0; 5];
    input.read_exact(&mut bytes)?;
    if bytes == *b"READ\r" {
        input.read_exact(&mut bytes[4..])?;
    }
    if bytes != *b"READ\n" {
        return Err(io::Error::other("expected READ"));
    }
    Ok(())
}

async fn watch(port: u16) -> io::Result<()> {
    let peer = format!("127.0.0.1:{port}");
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", peer).await?;
    // Forward every callback unchanged, including stale and late deliveries.
    let (sender, mut events) = mpsc::channel(8);
    let overflow = Arc::new(AtomicBool::new(false));
    let failed = Arc::clone(&overflow);
    let stop = client
        .observe_with(get([0x31, 0x91]), move |result| {
            if sender.try_send(result).is_err() {
                failed.store(true, Ordering::Release);
            }
        })
        .await?;
    let mut terminator = Some(stop);
    let mut delivered = 0;
    while let Some(result) = events.recv().await {
        receipt(if delivered == 0 { "INITIAL" } else { "UPDATE" }, &result?)?;
        delivered += 1;
        if delivered == 3 {
            terminator
                .take()
                .expect("single termination")
                .send(ObserveMessage::Terminate)
                .map_err(|_| io::Error::other("observation ended before cancellation"))?;
        }
    }
    if overflow.load(Ordering::Acquire) || terminator.is_some() {
        return Err(io::Error::other("incomplete Observe callback stream"));
    }

    // coap-rs 0.29.0 discards the deregistration response. The closed callback
    // stream confirms task exit. Only the independent wire peer sees the exchange.
    let updates = delivered - 1;
    println!("CANCEL {updates}");
    io::stdout().flush()?;

    // Keep Tokio polling so late CONs reach the native transport during the guard.
    let (command, read) = oneshot::channel();
    let _reader = std::thread::spawn(move || command.send(read_command()));
    read.await.map_err(|_| io::Error::other("stdin closed"))??;
    let reply = client.send(get([0x31, 0x92])).await?;
    receipt("FINAL", &reply.message)?;
    println!("COUNT {updates}");
    io::stdout().flush()
}
