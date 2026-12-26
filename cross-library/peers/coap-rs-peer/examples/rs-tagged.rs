//! Two overlap rounds on one native unprotected coap-rs UDP client.
//! The application supplies distinct tokens and Request-Tags (RFC 9175 §3.5.2).
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::time::Duration;

use coap::UdpCoAPClient;
use coap_lite::{CoapOption, CoapRequest, ContentFormat, MessageType, RequestType};
use tokio::sync::mpsc;
use tokio::time::timeout;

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
            "usage: rs-tagged version | watch PORT",
        )),
    }
}

// The first upload must keep polling while the driver withholds START r B.
fn commands() -> mpsc::Receiver<[u8; 10]> {
    let (sender, receiver) = mpsc::channel(1);
    let _reader = std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        for _ in 0..4 {
            let mut line = [0; 10];
            if input.read_exact(&mut line).is_err()
                || (line[9] == b'\r' && input.read_exact(&mut line[9..]).is_err())
                || sender.blocking_send(line).is_err()
            {
                break;
            }
        }
    });
    receiver
}

async fn start(commands: &mut mpsc::Receiver<[u8; 10]>, round: u8, tag: u8) -> io::Result<()> {
    let mut expected = *b"START 0 A\n";
    expected[6] += round;
    expected[8] = tag;
    if commands.recv().await != Some(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected START command",
        ));
    }
    Ok(())
}

async fn watch(port: u16) -> io::Result<()> {
    let peer = format!("127.0.0.1:{port}");
    let mut client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", peer).await?;
    client.set_block1_size(64);
    let mut commands = commands();
    for round in 0..2 {
        start(&mut commands, round, b'A').await?;
        let second = async {
            start(&mut commands, round, b'B').await?;
            upload(&client, round, b'B').await
        };
        tokio::try_join!(upload(&client, round, b'A'), second)?;
    }
    Ok(())
}

async fn upload(client: &UdpCoAPClient, round: u8, tag: u8) -> io::Result<()> {
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Put);
    request.set_path("sink");
    request.message.header.set_type(MessageType::Confirmable);
    let index = 2 * round + u8::from(tag == b'B');
    request.message.set_token(vec![0x31, 0x90 + index]);
    request
        .message
        .set_content_format(ContentFormat::ApplicationOctetStream);
    // coap-lite 0.13.3 has no named Request-Tag option. CoAPClient carries
    // the application-supplied option through native Block1 segmentation.
    request
        .message
        .add_option(CoapOption::Unknown(292), vec![tag]);
    let mask = [0x00, 0x55, 0xaa, 0xff][usize::from(index)];
    request.message.payload = BODY.iter().map(|byte| byte ^ mask).collect();
    let reply = client.send(request).await?.message;
    let mut out = io::stdout().lock();
    write!(
        out,
        "RESULT {round} {} {} ",
        char::from(tag),
        u8::from(reply.header.code)
    )?;
    for byte in reply.payload {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)?;
    out.flush()
}
