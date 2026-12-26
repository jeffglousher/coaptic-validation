//! Suite-owned client reservation control. One invocation is one host process.
//! State is disposable and trusted. This fixture provides no durable backend.
use coaptic::message::{Code, Message, MessageId, Token, Type, decode};
use coaptic::oscore::{DeriveParams, Error, SecurityContext, SenderReservationError};
use std::fs::{self, File};
use std::io::{self, Write};

fn persist(end: u64) -> io::Result<()> {
    let mut file = File::create("bound")?;
    file.write_all(&end.to_be_bytes())?;
    file.sync_all()
}

fn main() {
    let count: u64 = std::env::args().nth(1).unwrap().parse().unwrap();
    assert!(matches!(count, 1 | 10 | 11));
    let secret = fs::read("context").unwrap();
    assert_eq!(secret.len(), 16);
    let context = |client: bool| {
        SecurityContext::derive(DeriveParams {
            master_secret: &secret,
            master_salt: &[],
            sender_id: if client { &[] } else { &[1] },
            recipient_id: if client { &[1] } else { &[] },
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = context(true);
    let mut reference = context(false);
    let start = u64::from_be_bytes(fs::read("bound").unwrap().try_into().unwrap());
    client.restore_sender_reservation(start).unwrap();
    for index in start..start + count {
        let token = Token::new(&[1]).unwrap();
        let mid = MessageId::new(index.try_into().unwrap());
        let get = Message::con(Code::GET, mid, token);
        let mut wire = [0; 256];
        if client.sender_reservation_end() == Some(index) {
            let refused = client.reserve_sender_sequences(10, |_| Err(()));
            assert!(matches!(
                refused,
                Err(SenderReservationError::Persistence(()))
            ));
            assert_eq!(
                client.protect_request(&get, &mut wire),
                Err(Error::SequenceUnreserved)
            );
            assert_eq!(client.sender_seq(), index);
            assert_eq!(
                client.reserve_sender_sequences(10, persist).unwrap(),
                index + 10
            );
        }
        let length = client.protect_request(&get, &mut wire).unwrap();
        let mut plain = [0; 256];
        let (opened, binding) = reference
            .unprotect_request(&decode(&wire[..length]).unwrap(), &mut plain)
            .unwrap();
        assert_eq!(opened.code(), Code::GET);
        let reply = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
            .with_token(token)
            .with_payload(b"ok");
        let mut ack = [0; 256];
        let bytes = reference
            .protect_response(&reply, binding, &mut ack)
            .unwrap();
        let request = client.take(token).unwrap();
        let response = client
            .unprotect_response(&decode(&ack[..bytes]).unwrap(), request, &mut plain)
            .unwrap();
        assert_eq!(response.code(), Code::CONTENT);
        assert_eq!(response.payload(), b"ok");
        for byte in &wire[..length] {
            print!("{byte:02x}");
        }
        println!();
    }
    io::stdout().flush().unwrap();
    std::process::exit(0);
}
