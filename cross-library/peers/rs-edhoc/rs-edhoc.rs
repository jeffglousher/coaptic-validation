//! One stock coap 0.29.0 EDHOC exchange, supervised on IPv4 loopback.
//! stdout is a private comparison pipe. Do not archive session digests.
#![forbid(unsafe_code)]

use coap::{
    client::UdpTransport,
    edhoc::{
        edhoc_initiate,
        router::{edhoc_route, EdhocRouterState},
        EdhocError, EdhocIdentity, EdhocResponderStore, OscoreSecrets, EDHOC_WELL_KNOWN_PATH,
    },
    router::Router,
    server::UdpCoapListener,
    Server, UdpCoAPClient,
};
use lakers::{Credential, EDHOCError};
use sha2::{Digest, Sha256};
use std::{
    future::ready,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::UdpSocket, sync::oneshot, time::timeout};

type Check<T> = Result<T, &'static str>;

// Public synthetic CCS from tools/interop/libedhoc/peer.c, never deployment
// credentials. KIDs 00 and 01 identify the fixed P-256 points G and 2G.
const INITIATOR: &[u8; 82] = b"\xa1\x08\xa1\x01\xa5\x01\x02\x02\x41\x00\x20\x01\x21\x58\x20\
    \x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\
    \x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96\
    \x22\x58\x20\
    \x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\
    \x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5";
const RESPONDER: &[u8; 82] = b"\xa1\x08\xa1\x01\xa5\x01\x02\x02\x41\x01\x20\x01\x21\x58\x20\
    \x7c\xf2\x7b\x18\x8d\x03\x4f\x7e\x8a\x52\x38\x03\x04\xb5\x1a\xc3\
    \xc0\x89\x69\xe2\x77\xf2\x1b\x35\xa6\x0b\x48\xfc\x47\x66\x99\x78\
    \x22\x58\x20\
    \x07\x77\x55\x10\xdb\x8e\xd0\x40\x29\x3d\x9a\xc6\x9f\x74\x30\xdb\
    \xba\x7d\xad\xe6\x3c\xe9\x82\x29\x9e\x04\xb7\x9d\x22\x78\x73\xd1";

fn credentials(initiator: bool) -> Check<(EdhocIdentity, Credential)> {
    let (own, trusted, scalar) = if initiator {
        (INITIATOR, RESPONDER, 1)
    } else {
        (RESPONDER, INITIATOR, 2)
    };
    let mut private_key = [0; 32];
    private_key[31] = scalar;
    let identity = EdhocIdentity {
        private_key,
        credential: Credential::parse_ccs(own).map_err(|_| "identity")?,
    };
    Ok((identity, Credential::parse_ccs(trusted).map_err(|_| "pin")?))
}

fn output(line: std::fmt::Arguments<'_>) -> Check<()> {
    let mut pipe = io::stdout().lock();
    writeln!(pipe, "{line}")
        .and_then(|_| pipe.flush())
        .map_err(|_| "output")
}

fn compact_id(value: &[u8]) -> Check<u8> {
    match value {
        [id @ (0x00..=0x17 | 0x20..=0x37)] => Ok(*id),
        _ => Err("identifier"),
    }
}

fn established(keys: OscoreSecrets) -> Check<()> {
    let sender = compact_id(&keys.sender_id)?;
    let recipient = compact_id(&keys.recipient_id)?;
    if sender == recipient
        || keys.master_secret.len() != 16
        || keys.master_salt.len() != 8
        || keys.master_secret.iter().all(|b| *b == 0)
        || keys.master_salt.iter().all(|b| *b == 0)
        || keys.prk_out.iter().all(|b| *b == 0)
    {
        return Err("export");
    }
    output(format_args!(
        "{{\"complete\":true,\"method\":3,\"suite\":2,\"message4\":true,\
         \"sender_id\":\"{sender:02x}\",\"recipient_id\":\"{recipient:02x}\",\
         \"master_secret_sha256\":\"{:x}\",\"master_salt_sha256\":\"{:x}\"}}",
        Sha256::digest(&keys.master_secret),
        Sha256::digest(&keys.master_salt)
    ))
}

fn classify(error: EdhocError) -> &'static str {
    match error {
        EdhocError::Protocol(EDHOCError::MacVerificationFailed) => "authentication",
        EdhocError::Protocol(EDHOCError::UnexpectedCredential) => "credential",
        EdhocError::Protocol(_) => "protocol",
        EdhocError::Io(_) => "transport",
        EdhocError::Peer(_) => "peer",
        _ => "handshake",
    }
}

async fn initiate(socket: UdpSocket, peer: SocketAddr) -> Check<()> {
    let (own, trusted) = credentials(true)?;
    let local = socket.local_addr().map_err(|_| "local")?;
    let client = UdpCoAPClient::from_transport(UdpTransport {
        socket,
        peer_addr: peer,
    });
    output(format_args!("{{\"ready\":true,\"local\":\"{local}\"}}"))?;
    let keys = edhoc_initiate(&client, EDHOC_WELL_KNOWN_PATH, &own, Some(trusted))
        .await
        .map_err(classify)?;
    established(keys)
}

// Blocking stdin on a separate thread keeps UDP and the deadline live. There
// is one command and the process ends after one case, even on a broken pipe.
fn stop_command() -> Check<oneshot::Receiver<bool>> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let mut command = [0; 5];
            let valid = io::stdin().read_exact(&mut command).is_ok() && &command == b"STOP\n";
            let _ = tx.send(valid); // The receiver can be gone on timeout.
        })
        .map_err(|_| "control")?;
    Ok(rx)
}

async fn respond(socket: UdpSocket, peer: SocketAddr) -> Check<()> {
    let (own, trusted) = credentials(false)?;
    let local = socket.local_addr().map_err(|_| "local")?;
    let store = Arc::new(EdhocResponderStore::new(own));
    let sessions = Arc::new(Mutex::new(Ok(0_u8)));
    let session = Arc::clone(&sessions);
    // The stock hook precedes the M4 transmission. Only the external observer
    // can establish M4 delivery and compare both sides' exports.
    let hook = move |from: SocketAddr, keys: OscoreSecrets| {
        if let Ok(mut count) = session.lock() {
            *count = if from == peer && *count == Ok(0) {
                established(keys).map(|()| 1)
            } else {
                Err("unexpected-session")
            };
        }
        ready(())
    };
    let state = EdhocRouterState {
        store: Arc::clone(&store),
        credentials: Arc::new(trusted),
        hook: Some(Arc::new(hook)),
    };
    let router = Router::from_state(state).route(EDHOC_WELL_KNOWN_PATH, edhoc_route());
    let server = Server::from_listeners(vec![Box::new(UdpCoapListener::from_socket(socket))]);
    let stop = stop_command()?;
    output(format_args!("{{\"ready\":true,\"local\":\"{local}\"}}"))?;
    tokio::select! {
        _ = server.serve(router) => return Err("server"),
        result = stop => if !matches!(result, Ok(true)) { return Err("control"); },
    }
    let sessions = (*sessions.lock().map_err(|_| "hook")?)?;
    let pending = store.pending_sessions();
    output(format_args!(
        "{{\"stopped\":true,\"sessions\":{sessions},\"pending\":{pending}}}"
    ))?;
    if pending != 0 {
        return Err("pending");
    }
    Ok(())
}

async fn run() -> Check<()> {
    let mut args = std::env::args().skip(1);
    let role = args.next().ok_or("role")?;
    let port = args
        .next()
        .ok_or("port")?
        .parse::<u16>()
        .map_err(|_| "port")?;
    if port == 0 || args.next().is_some() {
        return Err("arguments");
    }
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| "bind")?;
    socket.connect(peer).await.map_err(|_| "connect")?;
    match role.as_str() {
        "initiator" => initiate(socket, peer).await,
        "responder" => respond(socket, peer).await,
        _ => Err("role"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("ERROR panic")));
    match timeout(Duration::from_secs(8), run())
        .await
        .unwrap_or(Err("timeout"))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("ERROR {reason}");
            ExitCode::FAILURE
        }
    }
}
