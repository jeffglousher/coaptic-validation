//! Feed retained datagrams directly to the pinned codec. No UDP stack or client state.
#![forbid(unsafe_code)]

use coap_lite::Packet;
use std::io::{self, BufRead, Read, Write};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid sample")
}

fn main() -> io::Result<()> {
    let input = io::stdin();
    let mut out = io::stdout().lock();
    for (i, line) in io::BufReader::new(input.lock().take(262_144))
        .lines()
        .enumerate()
    {
        let line = line?;
        if i >= 1024 || !(8..=2048).contains(&line.len()) || line.len() % 2 != 0 || !line.is_ascii()
        {
            return Err(invalid());
        }
        let raw = (0..line.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&line[at..at + 2], 16).map_err(|_| invalid()))
            .collect::<io::Result<Vec<u8>>>()?;
        write!(out, "{i} {line} ")?;
        match Packet::from_bytes(&raw) {
            Err(err) => writeln!(out, "ERR {err:?}")?,
            Ok(packet) => {
                write!(
                    out,
                    "OK {} {:04x} ",
                    u8::from(packet.header.code),
                    packet.header.message_id
                )?;
                for byte in packet.get_token() {
                    write!(out, "{byte:02x}")?;
                }
                write!(out, " ")?;
                for byte in &packet.payload {
                    write!(out, "{byte:02x}")?;
                }
                writeln!(out)?;
            }
        }
    }
    Ok(())
}
