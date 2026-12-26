//! Boundary checks on one native UDP client. No replacement after an I/O error.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, Write};
use std::time::Duration;

use coap::UdpCoAPClient;
use coap_lite::{CoapOption, CoapRequest, MessageType, Packet, RequestType};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("version"), None, None) => {
            // The driver verifies crate versions and features against Cargo's build units.
            println!("0.29.0 0.13.3 {}", Packet::MAX_SIZE);
            Ok(())
        }
        (Some("read"), Some(port), None) => {
            let port = port
                .parse::<std::num::NonZeroU16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            run(port.get()).await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: rs-limit version | read PORT",
        )),
    }
}

async fn run(port: u16) -> io::Result<()> {
    let mut client =
        UdpCoAPClient::new_with_specific_source("127.0.0.1:0", format!("127.0.0.1:{port}")).await?;
    // coap 0.29.0 counts the first attempt toward this budget.
    client.set_transport_retries(1);
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    writeln!(out, "READY")?;
    out.flush()?;
    for n in 1u16..=10 {
        let mut line = String::new();
        if (&mut input).take(10).read_line(&mut line)? == 0 || line == "STOP\n" {
            return Ok(());
        }
        if n > 9 || line != format!("GET {n}\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected GET N or STOP",
            ));
        }
        let mut request = CoapRequest::new();
        request.set_method(RequestType::Get);
        request.set_path("test");
        request.message.header.set_type(MessageType::Confirmable);
        request.message.set_token(n.to_be_bytes().to_vec());
        if n <= 3 {
            // Header, token and path occupy 11 bytes. Each of the five query
            // components adds a two-byte option header. Total 1279, 1280, 1281.
            for size in [252, 252, 252, 252, 249 + usize::from(n)] {
                request
                    .message
                    .add_option(CoapOption::UriQuery, vec![b'x'; size]);
            }
        }
        match timeout(Duration::from_secs(4), client.send(request)).await? {
            Ok(reply) => {
                let msg = reply.message;
                write!(out, "RESULT {n} {} ", u8::from(msg.header.code))?;
                hex(&mut out, msg.get_token())?;
                writeln!(out, " {}", msg.payload.len())?;
                // Stay inside the common control reader's 2048-byte line budget.
                for (part, bytes) in msg.payload.chunks(768).enumerate() {
                    write!(out, "BODY {n} {part} ")?;
                    hex(&mut out, bytes)?;
                    writeln!(out)?;
                }
            }
            Err(e) => {
                write!(
                    out,
                    "ERROR {n} {:?} {} ",
                    e.kind(),
                    e.raw_os_error().unwrap_or(0)
                )?;
                hex(&mut out, e.to_string().as_bytes())?;
                writeln!(out)?;
            }
        }
        out.flush()?;
    }
    Ok(())
}

fn hex(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    Ok(())
}
