//! Let the stock client own token matching and ACK or Reset handling.
#![forbid(unsafe_code)]

use coap::UdpCoAPClient;
use coap_lite::{CoapRequest, MessageType, RequestType};
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let port: u16 = std::env::args().nth(1).unwrap().parse().unwrap();
    let peer = format!("127.0.0.1:{port}");
    let client = UdpCoAPClient::new_with_specific_source("127.0.0.1:0", &peer).await?;
    let mut request = CoapRequest::new();
    request.set_method(RequestType::Post);
    request.set_path("create");
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token(vec![0x31, 0x92]);
    match tokio::time::timeout(Duration::from_secs(3), client.send(request)).await {
        Ok(Ok(reply)) => {
            print!("RESULT {} ", u8::from(reply.message.header.code));
            for b in reply.message.payload {
                print!("{b:02x}");
            }
            println!();
        }
        _ => println!("NO_RESULT"),
    }
    Ok(())
}
