//! Use the stock coap-rs UDP client, including its normal response decoder.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::num::NonZeroU16;
use std::time::Duration;

use coap::UdpCoAPClient;
use coap_lite::{CoapRequest, MessageType, RequestType};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: rs-lengths PORT 8|9|12|13",
        )
    };
    let [port, length] = args.as_slice() else {
        return Err(invalid());
    };
    let port = port.parse::<NonZeroU16>().map_err(|_| invalid())?;
    // coap-lite 0.13.3 stores the length as a bare nibble. Never pass a
    // larger fixture length through the assertion in Header::set_token_length.
    let length: u8 = match length.as_str() {
        "8" => 8,
        "9" => 9,
        "12" => 12,
        "13" => 13,
        _ => return Err(invalid()),
    };
    let peer = format!("127.0.0.1:{port}");
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", peer).await?;
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Get);
    request.set_path("test");
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token((1..=length).collect());

    let result = timeout(Duration::from_secs(3), client.send(request)).await;
    let mut output = io::stdout().lock();
    match result {
        Err(_) => writeln!(output, "TIMEOUT"),
        Ok(Err(err)) => Err(err),
        Ok(Ok(reply)) => {
            write!(output, "RESULT {} ", u8::from(reply.message.header.code))?;
            for byte in reply.message.payload {
                write!(output, "{byte:02x}")?;
            }
            writeln!(output)
        }
    }
}
