//! Serial unprotected GETs on one coap-rs UDP client. The library owns MIDs and retries.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, Write};
use std::time::Duration;

use coap::UdpCoAPClient;
use coap_lite::{CoapRequest, MessageType, RequestType};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("version"), None, None) => {
            // Exact coap dependency pin in Cargo.toml.
            println!("0.29.0");
            io::stdout().flush()
        }
        (Some("read"), Some(port), None) => {
            let port = port
                .parse::<std::num::NonZeroU16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            read(port.get()).await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: rs-soak version | read PORT",
        )),
    }
}

fn command(input: &mut impl BufRead, sequence: u32) -> io::Result<bool> {
    // The longest command is GET 4096 plus CRLF. Bound input even if the driver fails.
    let mut line = String::new();
    if input.take(10).read_line(&mut line)? == 0 {
        return Ok(false);
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected sequential GET N or STOP",
        )
    };
    let line = line.strip_suffix('\n').ok_or_else(invalid)?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line == "STOP" {
        return Ok(false);
    }
    if sequence > 4096 || line != format!("GET {sequence}") {
        return Err(invalid());
    }
    Ok(true)
}

fn receipt(out: &mut impl Write, sequence: u32, code: u8, payload: &[u8]) -> io::Result<()> {
    write!(out, "RESULT {sequence} {code} ")?;
    for byte in payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)?;
    out.flush()
}

async fn read(port: u16) -> io::Result<()> {
    let peer = format!("127.0.0.1:{port}");
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", peer).await?;
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    writeln!(out, "READY")?;
    out.flush()?;
    let mut sequence = 1;
    // No outstanding exchange when the driver is idle. Resume Tokio for each native send.
    while command(&mut input, sequence)? {
        let mut request = CoapRequest::new();
        request.set_method(RequestType::Get);
        request.set_path("test");
        request.message.header.set_type(MessageType::Confirmable);
        request.message.set_token(sequence.to_be_bytes().to_vec());
        let reply = timeout(Duration::from_secs(8), client.send(request))
            .await??
            .message;
        receipt(
            &mut out,
            sequence,
            u8::from(reply.header.code),
            &reply.payload,
        )?;
        sequence += 1;
    }
    Ok(())
}
