//! [`CoapRsPeer`]: first external backend (`coap` / coap-rs on crates.io).

pub(crate) mod blocks;

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use coap::Server;
use coap::client::{ClientTransport, CoAPClient, ObserveMessage, UdpCoAPClient, UdpTransport};
use coap::request::RequestBuilder;
use coap::server::{Listener, Responder, TransportRequestSender, UdpCoapListener};
use coap_lite::block_handler::BlockValue;
use coap_lite::{
    CoapOption, CoapRequest, ContentFormat as LiteCf, MessageClass, MessageType as LiteType,
    RequestType, ResponseType,
};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

use crate::observe_loss::ObserveLoss;
use crate::pcap::Capture;
use crate::peer::{ClientRequest, ClientResponse, Peer, PeerError};
use crate::site;
use coaptic::message::{Code, Type};

/// coap-rs backend (tokio server + [`UdpCoAPClient`]).
pub struct CoapRsPeer {
    rt: Runtime,
    capture: Capture,
    log_server: bool,
    stop: Option<oneshot::Sender<()>>,
    addr: Option<SocketAddr>,
    notify: crate::peer::NotifyMailbox,
    observe: Option<ObserveHold>,
    off: Option<UdpSocket>,
    restarted: Option<ObserveOwner>,
}

const OBSERVE_QUEUE: usize = 8;
const OBSERVE_WIRE_LIMIT: usize = 2048;

struct ObserveHold {
    notifications: std::sync::mpsc::Receiver<Result<ClientResponse, PeerError>>,
    failed: Arc<AtomicBool>,
    cancel: Option<oneshot::Sender<ObserveMessage>>,
    owner: Option<ObserveOwner>,
}

// coap-rs delivers the reassembled payload with the *last* packet's header.
// Retain one actual first block for sequence attribution. SDK requests,
// response matching, ACKs and reassembly all stay in coap-rs.
type BlockZero = Arc<Mutex<Option<coap_lite::Packet>>>;

struct ObserveTransport {
    udp: UdpTransport,
    first: BlockZero,
    loss: ObserveLoss,
}

#[async_trait]
impl ClientTransport for ObserveTransport {
    async fn send(&self, bytes: &[u8]) -> std::io::Result<usize> {
        self.udp.send(bytes).await
    }

    async fn recv(&self, bytes: &mut [u8]) -> std::io::Result<(usize, Option<SocketAddr>)> {
        let (len, source) = self.udp.recv(bytes).await?;
        // The same owner-scoped, single-use rule drops the datagram before
        // either SDK sees it. Never fabricate an ACK or suppress a retry.
        let (len, source) = if source == Some(self.udp.peer_addr)
            && self.loss.received(self.udp.peer_addr, &bytes[..len])
        {
            self.udp.recv(bytes).await?
        } else {
            (len, source)
        };
        if source != Some(self.udp.peer_addr) {
            return Err(std::io::Error::other("unexpected Observe source"));
        }
        let packet = coap_lite::Packet::from_bytes(&bytes[..len])
            .map_err(|_| std::io::Error::other("invalid Observe packet"))?;
        if packet
            .get_first_option_as::<BlockValue>(CoapOption::Block2)
            .is_some_and(|b| b.is_ok_and(|b| b.num == 0 && b.more))
        {
            let mut first = self.first.lock().expect("Observe block zero");
            if first.is_some() {
                return Err(std::io::Error::other("overlapping Observe snapshots"));
            }
            *first = Some(packet);
        }
        Ok((len, source))
    }
}

fn observed_response(
    packet: &coap_lite::Packet,
    registration: &[u8],
    first: &BlockZero,
) -> Result<ClientResponse, PeerError> {
    let mut response = from_lite(packet);
    let Some(block) = packet.get_first_option_as::<BlockValue>(CoapOption::Block2) else {
        if first.lock().expect("Observe block zero").is_some() {
            return Err("unfinished Observe block zero".into());
        }
        return Ok(response);
    };
    let first = first
        .lock()
        .expect("Observe block zero")
        .take()
        .ok_or("missing Observe block zero")?;
    let sequence = first
        .get_observe_value()
        .and_then(Result::ok)
        .ok_or("missing block-zero Observe sequence")?;
    if !block.is_ok_and(|b| b.num == 1 && !b.more && b.size() == 1024)
        || !first
            .get_first_option_as::<BlockValue>(CoapOption::Block2)
            .is_some_and(|b| b.is_ok_and(|b| b.num == 0 && b.more && b.size() == 1024))
        || first.get_token() != registration
        || packet.get_token() == registration
        || response.observe.is_some()
        || first.payload.len() != 1024
        || response.payload.len() <= first.payload.len()
        || !response.payload.starts_with(&first.payload)
        || response.etag.len() != 1
        || first.get_first_option(CoapOption::ETag) != response.etag.first()
        || first.get_first_option(CoapOption::ContentFormat)
            != packet.get_first_option(CoapOption::ContentFormat)
    {
        return Err("Observe callback did not match block zero".into());
    }
    response.observe = Some(sequence);
    Ok(response)
}

struct ObserveOwner {
    registration_token: Vec<u8>,
    next_readback: u64,
    state: Observation,
    // Keep a dormant handle for the OFF scenario after stopping the SDK runtime.
    socket: UdpSocket,
    client: CoAPClient<ObserveTransport>,
    first: BlockZero,
    loss: ObserveLoss,
    destination: SocketAddr,
    path: Vec<String>,
    query: Vec<String>,
    accept: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Observation {
    Active,
    Terminal,
    Cancelled,
}

impl ObserveOwner {
    // The SDK generates MIDs but leaves request tokens to callers. Burn
    // every token before I/O, including failed requests and recovery.
    fn fresh_token(&mut self) -> Result<Vec<u8>, PeerError> {
        loop {
            let token = self.next_readback.to_be_bytes();
            self.next_readback = self
                .next_readback
                .checked_add(1)
                .ok_or("Observe read-back token space exhausted")?;
            if token.as_slice() != self.registration_token {
                return Ok(token.to_vec());
            }
        }
    }

    fn matches(&self, dest: SocketAddr, req: &ClientRequest) -> bool {
        dest == self.destination
            && req.path == self.path
            && req.query == self.query
            && req.accept == self.accept
    }
}

impl ObserveHold {
    fn receive(&self, timeout: Duration) -> Result<ClientResponse, PeerError> {
        if self.failed.load(Ordering::Acquire) {
            return Err("observe notification queue or wire limit exceeded".into());
        }
        let response = self.notifications.recv_timeout(timeout);
        if self.failed.load(Ordering::Acquire) {
            return Err("observe notification queue or wire limit exceeded".into());
        }
        response.map_err(|error| PeerError(error.to_string()))?
    }
}

impl Drop for ObserveHold {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(ObserveMessage::Terminate);
        }
    }
}

fn queue_notification(
    sender: &std::sync::mpsc::SyncSender<Result<ClientResponse, PeerError>>,
    failed: &AtomicBool,
    packet: std::io::Result<coap_lite::Packet>,
    registration: &[u8],
    first: &BlockZero,
) {
    if failed.load(Ordering::Acquire) {
        return;
    }
    let response = match packet {
        Ok(packet) => {
            if packet.to_bytes_with_limit(OBSERVE_WIRE_LIMIT).is_err() {
                failed.store(true, Ordering::Release);
                return;
            }
            observed_response(&packet, registration, first)
        }
        Err(error) => Err(PeerError(error.to_string())),
    };
    if sender.try_send(response).is_err() {
        failed.store(true, Ordering::Release);
    }
}

impl Default for CoapRsPeer {
    fn default() -> Self {
        Self::new()
    }
}

impl CoapRsPeer {
    /// New peer on a current-thread-friendly multi-thread runtime.
    #[must_use]
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("coap-rs-plugtest")
            .build()
            .expect("tokio runtime");
        Self {
            rt,
            capture: Capture::new(),
            log_server: false,
            stop: None,
            addr: None,
            notify: Arc::new(Mutex::new(None)),
            observe: None,
            off: None,
            restarted: None,
        }
    }

    pub(crate) fn logged_server() -> Self {
        let mut server = Self::new();
        server.log_server = true;
        server
    }

    /// Native Observe handles registration, notification and ACKs. The
    /// application owns the representation for PUT and GET, including GET
    /// after native deregistration (RFC 7641 section 4.1).
    pub(crate) fn stock_observe_server(
        &self,
        client: &mut dyn Peer,
        scenario: &str,
    ) -> Result<(), PeerError> {
        let owner_get = scenario == "TD_COAP_OBS_10";
        let update = scenario == "TD_COAP_OBS_09";
        let reset = scenario == "TD_COAP_OBS_06";
        let loss = scenario == "TD_COAP_OBS_11";
        let offline = scenario == "TD_COAP_OBS_05";
        let refresh = scenario == "TD_COAP_OBS_04";
        let terminal = matches!(scenario, "TD_COAP_OBS_07" | "TD_COAP_OBS_08");
        let deleted = scenario == "TD_COAP_OBS_07";
        let restarting = refresh
            .then(|| RestartableObserver::new(&self.capture))
            .transpose()
            .map_err(|error| PeerError(error.to_string()))?;
        let drop_ack = ObserveLoss::default();
        let cancel = scenario == "TD_COAP_OBS_12";
        let (dest, publisher) = self
            .rt
            .block_on(async {
                let dest = if let Some(server) = &restarting {
                    server.socket.local_addr()?
                } else {
                    let (dest, listener): (_, Box<dyn Listener>) =
                        if cancel || reset || loss || terminal || offline {
                            // This UDP listener only synthesizes an ACK for /separate.
                            // On /obs both taps record bytes before any controlled loss.
                            let mut tap =
                                SeparateListener::bind("127.0.0.1:0", Some(self.capture.clone()))
                                    .await?;
                            if loss {
                                tap.drop_ack = Some(drop_ack.clone());
                            }
                            (tap.local_addr()?, Box::new(tap))
                        } else {
                            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
                            (
                                socket.local_addr()?,
                                Box::new(UdpCoapListener::from_socket(socket)),
                            )
                        };
                    start_observer(listener).await;
                    dest
                };
                let publisher =
                    UdpCoAPClient::new_with_std_socket(UdpSocket::bind("127.0.0.1:0")?, dest)
                        .await?;
                Ok::<_, std::io::Error>((dest, publisher))
            })
            .map_err(|error| PeerError(error.to_string()))?;

        // Seed a resource and trigger each change through the actual SDK
        // before grading. The client-only PCAP excludes this other endpoint.
        let publish = |step: u8, payload: &[u8]| -> Result<(), PeerError> {
            let mut request = CoapRequest::<SocketAddr>::new();
            let mutate = terminal && step == 4;
            let remove = mutate && deleted;
            request.set_method(if remove {
                RequestType::Delete
            } else {
                RequestType::Put
            });
            request.set_path("obs");
            request.message.header.set_type(LiteType::Confirmable);
            request.message.set_token(vec![step]);
            if !remove {
                request.message.set_content_format(if mutate {
                    LiteCf::ApplicationOctetStream
                } else {
                    LiteCf::TextPlain
                });
                request.message.payload = payload.to_vec();
            }
            let response = self
                .rt
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(2), publisher.send(request)).await
                })
                .map_err(|_| PeerError(format!("{scenario} publisher timeout")))?
                .map_err(|error| PeerError(error.to_string()))?;
            if response.message.header.get_type() != LiteType::Acknowledgement
                || response.message.header.code
                    != MessageClass::Response(if remove {
                        ResponseType::Deleted
                    } else {
                        ResponseType::Changed
                    })
                || response.message.get_token() != [step]
            {
                return Err(format!("{scenario} publisher response").into());
            }
            Ok(())
        };
        publish(1, site::OBS_BODY)?;
        let mut registration = ClientRequest::get(&["obs"]);
        registration.observe = Some(0);
        let first = match client.begin_observe(dest, &registration) {
            Ok(response) => response,
            Err(error) => {
                // Distinguish a rejected malformed registration from silence.
                let trace = client.take_capture();
                if trace.snapshot().len() == 2
                    && crate::grade::stock_registration_fault(&trace).is_ok()
                {
                    if offline {
                        return Err("OBS_05 rejected registration before client suspension".into());
                    }
                    if terminal {
                        return Err(
                            format!("{scenario} registration rejected before mutation").into()
                        );
                    }
                    if refresh {
                        return Err("OBS_04 registration rejected before restart".into());
                    }
                    if update {
                        return Err("OBS_09 registration rejected before resource update".into());
                    }
                    if reset {
                        return Err("OBS_06 registration rejected before restart".into());
                    }
                    if loss {
                        return Err("OBS_11 registration rejected before loss".into());
                    }
                    if cancel {
                        return Err("OBS_12 registration rejected before cancellation".into());
                    }
                    if owner_get {
                        return Err("OBS_10 registration rejected before plain GET".into());
                    }
                    return Err(crate::runner::OBSERVE_SERVER_REGISTRATION.into());
                }
                return Err(error);
            }
        };
        let stock_fault = first.ty == Type::NonConfirmable && first.content_format.is_none();
        if first.code != Code::CONTENT
            || first.payload != site::OBS_BODY
            || first.observe.is_none()
            || ((loss || refresh || terminal || offline)
                && !matches_delivery(&client.take_capture().snapshot(), 1, &first))
            || (!stock_fault
                && (first.ty != Type::Acknowledgement || first.content_format != Some(0)))
        {
            return Err(format!("{scenario} stock server initial representation").into());
        }
        let changes = |client: &mut dyn Peer,
                       start: u8,
                       read_back: bool|
         -> Result<(), PeerError> {
            let endpoint = client.local_addr().ok_or("missing observer endpoint")?;
            for (step, body) in [(start, site::OBS_BODY_2), (start + 1, site::OBS_BODY)] {
                std::thread::sleep(Duration::from_millis(20));
                let index = (terminal || offline).then(|| client.take_capture().snapshot().len());
                publish(step, body)?;
                let next = client.take_notification(Duration::from_secs(3))?;
                if next.ty != Type::Confirmable
                    || next.code != Code::CONTENT
                    || next.payload != body
                    || next.observe.is_none()
                    || next.content_format != first.content_format
                    || index.is_some_and(|i| {
                        !matches_delivery(&client.take_capture().snapshot(), i, &next)
                    })
                    || ((loss || refresh)
                        && !matches_delivery(
                            &client.take_capture().snapshot(),
                            2 * usize::from(step - 1),
                            &next,
                        ))
                {
                    return Err(format!("{scenario} stock server notification").into());
                }
                if read_back {
                    let reply = client.request_on_observe(dest, &ClientRequest::get(&["obs"]))?;
                    if reply.ty != Type::Acknowledgement
                        || reply.code != Code::CONTENT
                        || reply.content_format != Some(0)
                        || reply.observe.is_some()
                        || reply.payload != body
                        || client.local_addr() != Some(endpoint)
                    {
                        return Err("OBS_09 stock updated resource read-back".into());
                    }
                }
            }
            client.observe_quiet_for(Duration::from_millis(20))
        };
        changes(client, 2, false)?;
        if offline {
            let owner = client.local_addr().ok_or("OBS_05 missing observer")?;
            let late = stock_client_off(client, dest, &self.capture, publish)?;
            let mut fresh = crate::coaptic::CoapticPeer::new();
            let recovery = (|| -> Result<(), PeerError> {
                let reply = fresh.begin_observe(dest, &registration)?;
                let other = fresh
                    .local_addr()
                    .ok_or("OBS_05 missing recovery endpoint")?;
                if other == owner
                    || reply.code != Code::CONTENT
                    || reply.ty != first.ty
                    || reply.payload != site::OBS_BODY
                    || reply.content_format != first.content_format
                    || reply.observe.is_none()
                    || !matches_delivery(&fresh.take_capture().snapshot(), 1, &reply)
                {
                    return Err("OBS_05 fresh registration".into());
                }
                changes(&mut fresh, 12, false)?;
                let server: Vec<_> = self
                    .capture
                    .snapshot()
                    .into_iter()
                    .filter(|p| p.src == other || p.dst == other)
                    .collect();
                crate::grade::observe_taps(&fresh.take_capture().snapshot(), &server, 6)?;
                Ok(())
            })();
            if late != 0 {
                let suffix = recovery
                    .err()
                    .map(|e| format!(". Recovery: {e}"))
                    .unwrap_or_default();
                return Err(format!(
                    "OBS_05 {late} sends to suspended client during probes{suffix}"
                )
                .into());
            }
            recovery?;
            return Ok(());
        }
        if terminal {
            let endpoint = client.local_addr().ok_or("missing observer")?;
            let faults = check_stock_terminal(client, dest, deleted, publish);
            let recovery = (|| -> Result<(), PeerError> {
                let pos = client.take_capture().snapshot().len();
                let again = client.begin_observe(dest, &registration)?;
                if client.local_addr() != Some(endpoint)
                    || again.payload != site::OBS_BODY
                    || again.ty != first.ty
                    || again.code != Code::CONTENT
                    || again.content_format != first.content_format
                    || again.observe.is_none()
                    || !matches_delivery(&client.take_capture().snapshot(), pos + 1, &again)
                {
                    return Err("fresh registration mismatch".into());
                }
                changes(client, 8, false)
            })();
            // A protocol failure must not hide a failed recovery (or vice versa).
            if !faults.is_empty() {
                let suffix = recovery
                    .err()
                    .map(|e| format!(". Recovery: {e}"))
                    .unwrap_or_default();
                return Err(format!("{scenario} {}{suffix}", faults.join(", ")).into());
            }
            recovery?;
            let observed =
                crate::grade::stock_terminal_observer(&self.capture.snapshot(), deleted)?;
            crate::grade::observe_taps(&client.take_capture().snapshot(), &observed, 16)?;
            return Ok(());
        }
        if let Some(server) = restarting {
            return check_stock_refresh(
                client,
                dest,
                server,
                &self.capture,
                &registration,
                publish,
            );
        }
        if update {
            // CoAP#4 permits another client to PUT each update. A separate
            // plain GET on the observer socket verifies the stored value.
            changes(client, 4, true)?;
            if stock_fault {
                crate::grade::stock_update_registration_fault(&client.take_capture())?;
                return Err(crate::runner::OBSERVE_SERVER_UPDATE_REGISTRATION.into());
            }
        } else if loss {
            check_stock_loss(client, dest, &self.capture, &drop_ack, publish)?;
            if stock_fault {
                crate::grade::stock_loss_fault(&self.capture)?;
                return Err(crate::runner::OBSERVE_SERVER_LOSS.into());
            }
        } else if cancel || reset {
            let endpoint = client.local_addr().ok_or("missing observer")?;
            if reset {
                // Drop application state but preserve the socket. The old
                // notification must provoke RST without application delivery.
                client.restart_observe_client()?;
                if client.local_addr() != Some(endpoint) {
                    return Err("OBS_06 restart changed endpoint".into());
                }
                publish(4, site::OBS_BODY_2)?;
                client.observe_quiet_for(Duration::from_secs(1))?;
            } else {
                let mut deregister = ClientRequest::get(&["obs"]);
                deregister.observe = Some(1);
                let reply = client.request_on_observe(dest, &deregister)?;
                if reply.ty != Type::Acknowledgement
                    || reply.code != Code::CONTENT
                    || reply.payload != site::OBS_BODY
                    || reply.content_format != Some(0)
                    || reply.observe.is_some()
                    || client.local_addr() != Some(endpoint)
                {
                    return Err("OBS_12 cancellation did not return the resource".into());
                }
            }
            let start = if reset { 5 } else { 4 };
            for (step, body) in [
                (start, site::OBS_BODY),
                (start + 1, site::OBS_BODY_2),
                (start + 2, site::OBS_BODY),
            ] {
                publish(step, body)?;
                client.observe_quiet_for(Duration::from_secs(1))?;
            }
            let again = client.begin_observe(dest, &registration)?;
            if client.local_addr() != Some(endpoint)
                || again.ty != first.ty
                || again.code != Code::CONTENT
                || again.payload != site::OBS_BODY
                || again.content_format != first.content_format
                || again.observe.is_none()
            {
                return Err(format!("{scenario} fresh registration on original endpoint").into());
            }
            changes(client, start + 3, false)?;
            let observed = crate::grade::stock_published_observer(&self.capture.snapshot(), reset)?;
            let received = client.take_capture().snapshot();
            if received.len() != observed.len()
                || !received.iter().zip(&observed).all(|(a, b)| {
                    a.src == b.src && a.dst == b.dst && a.bytes == b.bytes && !a.decrypted
                })
            {
                return Err(format!("{scenario} observer and server disagree").into());
            }
            if stock_fault {
                if reset {
                    crate::grade::stock_restart_registration_fault(&self.capture)?;
                    return Err(crate::runner::OBSERVE_SERVER_RESET_REGISTRATION.into());
                }
                crate::grade::stock_cancel_registration_fault(&self.capture)?;
                return Err(crate::runner::OBSERVE_SERVER_CANCEL_REGISTRATION.into());
            }
        } else if owner_get {
            let endpoint = client
                .local_addr()
                .ok_or("OBS_10 missing client endpoint")?;
            let reply = client.request_on_observe(dest, &ClientRequest::get(&["obs"]))?;
            if reply.ty != Type::Acknowledgement
                || reply.code != Code::CONTENT
                || reply.content_format != Some(0)
                || reply.observe.is_some()
                || reply.payload != site::OBS_BODY
                || client.local_addr() != Some(endpoint)
            {
                return Err("OBS_10 stock server plain GET".into());
            }
            changes(client, 4, false)?;
            if stock_fault {
                crate::grade::stock_owner_registration_fault(&client.take_capture())?;
                return Err(crate::runner::OBSERVE_SERVER_OWNER_REGISTRATION.into());
            }
        } else if stock_fault {
            crate::grade::stock_registration_fault(&client.take_capture())?;
            return Err(crate::runner::OBSERVE_SERVER_REGISTRATION.into());
        }
        Ok(())
    }

    fn sdk_client(
        &self,
        socket: &UdpSocket,
        dest: SocketAddr,
        first: &BlockZero,
        loss: &ObserveLoss,
    ) -> Result<CoAPClient<ObserveTransport>, PeerError> {
        let transport = socket
            .try_clone()
            .map_err(|error| PeerError(error.to_string()))?;
        transport
            .set_nonblocking(true)
            .map_err(|error| PeerError(error.to_string()))?;
        let _entered = self.rt.enter();
        Ok(CoAPClient::from_transport(ObserveTransport {
            udp: UdpTransport {
                socket: tokio::net::UdpSocket::from_std(transport)
                    .map_err(|error| PeerError(error.to_string()))?,
                peer_addr: dest,
            },
            first: Arc::clone(first),
            loss: loss.clone(),
        }))
    }

    fn power_off(&mut self) -> Result<ObserveOwner, PeerError> {
        let mut hold = self.observe.take().ok_or("missing Observe listener")?;
        let owner = hold.owner.take().ok_or("missing Observe transport")?;
        // Stop every SDK task without issuing a deregistration. The dormant
        // socket handle preserves the endpoint across OFF or restart.
        hold.cancel.take();
        let previous = std::mem::take(self);
        self.addr = previous.addr;
        drop(previous);
        Ok(owner)
    }

    fn register(
        &mut self,
        dest: SocketAddr,
        req: &ClientRequest,
        refresh: bool,
    ) -> Result<ClientResponse, PeerError> {
        if req.path.len() > 8
            || req.query.len() > 8
            || req
                .path
                .iter()
                .chain(&req.query)
                .map(String::len)
                .sum::<usize>()
                > 512
        {
            return Err("Observe owner identity exceeds fixture bound".into());
        }
        let mut registration = build_lite_request(req)?;
        let retained = self
            .observe
            .as_ref()
            .and_then(|hold| hold.owner.as_ref())
            .is_some_and(|owner| owner.state != Observation::Active || refresh);
        let mut owner = if let Some(restarted) = &mut self.restarted {
            if !restarted.matches(dest, req) || req.observe != Some(0) || refresh {
                return Err("invalid registration after restart".into());
            }
            let token = restarted.fresh_token()?;
            registration.message.set_token(token.clone());
            restarted.registration_token = token;
            self.restarted.take().ok_or("missing restarted transport")?
        } else if retained {
            let hold = self.observe.as_mut().ok_or("missing Observe listener")?;
            let owner = hold.owner.as_mut().ok_or("missing Observe transport")?;
            if hold.failed.load(Ordering::Acquire)
                || !owner.matches(dest, req)
                || req.observe != Some(0)
            {
                return Err("invalid same-endpoint registration".into());
            }
            let token = if refresh {
                owner.registration_token.clone()
            } else {
                owner.fresh_token()?
            };
            registration.message.set_token(token.clone());
            owner.registration_token = token;
            // Refresh replaces the SDK callback for this token. A terminal
            // error already ended the relation. Neither sends another cancel.
            hold.cancel.take();
            hold.owner.take().ok_or("missing Observe transport")?
        } else {
            self.observe = None;
            let socket = UdpSocket::bind(if dest.is_ipv4() {
                "127.0.0.1:0"
            } else {
                "[::1]:0"
            })
            .map_err(|error| PeerError(error.to_string()))?;
            let local = socket
                .local_addr()
                .map_err(|error| PeerError(error.to_string()))?;
            self.addr = Some(local);
            if registration.message.get_token().is_empty() {
                // Simultaneously bound fixture clients need distinct initial tokens.
                registration
                    .message
                    .set_token(u64::from(local.port()).to_be_bytes().to_vec());
            }
            let first = BlockZero::default();
            let loss = ObserveLoss::default();
            let client = self.sdk_client(&socket, dest, &first, &loss)?;
            ObserveOwner {
                registration_token: registration.message.get_token().to_vec(),
                next_readback: 1,
                state: Observation::Active,
                socket,
                client,
                first,
                loss,
                destination: dest,
                path: req.path.clone(),
                query: req.query.clone(),
                accept: req.accept,
            }
        };
        self.observe = None;
        owner.state = Observation::Active;
        owner.client.set_receive_timeout(req.timeout);
        let (sender, notifications) = std::sync::mpsc::sync_channel(OBSERVE_QUEUE);
        let failed = Arc::new(AtomicBool::new(false));
        let callback_failed = Arc::clone(&failed);
        let first = Arc::clone(&owner.first);
        let registration_token = owner.registration_token.clone();
        let cancel = self
            .rt
            .block_on(owner.client.observe_with(registration, move |response| {
                queue_notification(
                    &sender,
                    &callback_failed,
                    response,
                    &registration_token,
                    &first,
                );
            }))
            .map_err(|error| PeerError(error.to_string()))?;
        self.observe = Some(ObserveHold {
            notifications,
            failed,
            cancel: Some(cancel),
            owner: Some(owner),
        });
        self.take_notification(req.timeout)
    }
}

impl Peer for CoapRsPeer {
    fn name(&self) -> &'static str {
        "coap-rs"
    }

    fn start_server(&mut self) -> Result<SocketAddr, PeerError> {
        self.stop_server();
        site::reset();
        let (tx, rx) = oneshot::channel();
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let notify = Arc::clone(&self.notify);
        let log = self.log_server.then(|| self.capture.clone());
        self.rt.spawn(async move {
            let listener = match SeparateListener::bind("127.0.0.1:0", log).await {
                Ok(listener) => listener,
                Err(e) => {
                    eprintln!("coap-rs bind: {e}");
                    return;
                }
            };
            let Ok(addr) = listener.local_addr() else {
                return;
            };
            let _ = addr_tx.send(addr);
            let mut server = Server::from_listeners(vec![Box::new(listener)]);
            // Built-in observe returns 4.04 unless the resource was PUTted first.
            // Plugtest /obs is GET-only; the handler owns Observe.
            server.automatic_observe_handling(true).await;
            let run = server.run(move |req| {
                let n = Arc::clone(&notify);
                async move { handle_request(req, &n) }
            });
            tokio::select! {
                _ = run => {}
                _ = rx => {}
            }
        });
        let addr = addr_rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|e| e.to_string())?;
        // Let the listen task enter recv before the first client datagram.
        std::thread::sleep(Duration::from_millis(40));
        self.stop = Some(tx);
        self.addr = Some(addr);
        Ok(addr)
    }

    fn stop_server(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        self.addr = None;
    }

    fn send_request(
        &mut self,
        dest: SocketAddr,
        req: &ClientRequest,
    ) -> Result<ClientResponse, PeerError> {
        if req.code == Code::EMPTY {
            return raw_ping(dest, req.timeout, &self.capture);
        }
        let dest_s = dest.to_string();
        let built = build_lite_request(req)?;
        let timeout = req.timeout;
        let resp = self
            .rt
            .block_on(async move {
                let client = UdpCoAPClient::new(&dest_s).await?;
                tokio::time::timeout(timeout, client.send(built))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "client"))?
            })
            .map_err(|e| PeerError(e.to_string()))?;
        Ok(from_lite(&resp.message))
    }

    fn poll(&mut self, _now_ms: u64) -> Result<(), PeerError> {
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.addr
    }

    fn begin_observe(
        &mut self,
        dest: SocketAddr,
        req: &ClientRequest,
    ) -> Result<ClientResponse, PeerError> {
        self.register(dest, req, false)
    }

    fn suspend_observe_client(&mut self) -> Result<(), PeerError> {
        self.off = Some(self.power_off()?.socket);
        Ok(())
    }

    fn restart_observe_client(&mut self) -> Result<(), PeerError> {
        let mut owner = self.power_off()?;
        drop(owner.client);
        // A new SDK instance starts on the same socket with no registration.
        // Only the harness keeps the prior request identity for recovery.
        owner.first = BlockZero::default();
        owner.loss = ObserveLoss::default();
        owner.client =
            self.sdk_client(&owner.socket, owner.destination, &owner.first, &owner.loss)?;
        self.addr = Some(
            owner
                .socket
                .local_addr()
                .map_err(|error| PeerError(error.to_string()))?,
        );
        self.restarted = Some(owner);
        Ok(())
    }

    fn arm_observe_loss(
        &mut self,
        peer: SocketAddr,
        token: &[u8],
        ack: bool,
    ) -> Result<(), PeerError> {
        let owner = self
            .observe
            .as_ref()
            .and_then(|hold| hold.owner.as_ref())
            .ok_or("CON loss requires observation")?;
        if ack
            || owner.destination != peer
            || owner.registration_token != token
            || owner.path != ["obs"]
            || owner.state != Observation::Active
        {
            return Err("loss owner not registered".into());
        }
        owner.loss.arm(peer, token, false).map_err(Into::into)
    }

    fn observe_losses(&self) -> usize {
        self.observe
            .as_ref()
            .and_then(|hold| hold.owner.as_ref())
            .map_or(0, |owner| owner.loss.consumed())
    }

    fn observe_quiet_for(&mut self, duration: Duration) -> Result<(), PeerError> {
        if self.observe_during(duration)?.is_some() {
            return Err("unexpected Observe delivery during quiet interval".into());
        }
        Ok(())
    }

    fn observe_during(&mut self, duration: Duration) -> Result<Option<ClientResponse>, PeerError> {
        use std::sync::mpsc::RecvTimeoutError;
        if self.restarted.is_some() {
            // The fresh SDK receive loop is live without an application
            // subscription. Its actual ACK or RST is checked on the server tap.
            std::thread::sleep(duration);
            return Ok(None);
        }
        let hold = self.observe.as_ref().ok_or("missing Observe owner")?;
        let start = std::time::Instant::now();
        let response = match hold.notifications.recv_timeout(duration) {
            Ok(delivery) => Some(delivery?),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected)
                if hold
                    .owner
                    .as_ref()
                    .is_some_and(|o| o.state == Observation::Cancelled) =>
            {
                // Explicit GET with the same token replaces the SDK callback.
                // The runner also checks the server wire log over the whole interval.
                std::thread::sleep(duration.saturating_sub(start.elapsed()));
                None
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err("Observe listener disconnected".into());
            }
        };
        if hold.failed.load(Ordering::Acquire) {
            return Err("observe notification queue or wire limit exceeded".into());
        }
        Ok(response)
    }

    fn take_notification(&mut self, timeout: Duration) -> Result<ClientResponse, PeerError> {
        let response = self
            .observe
            .as_ref()
            .ok_or("same-owner request not supported without Observe client")?
            .receive(timeout);
        match &response {
            Err(_) => self.observe = None,
            Ok(packet)
                if matches!(packet.code, Code::NOT_FOUND | Code::NOT_ACCEPTABLE)
                    && packet.observe.is_none() =>
            {
                if let Some(hold) = self.observe.as_mut() {
                    hold.cancel.take();
                    if let Some(owner) = &mut hold.owner {
                        owner.state = Observation::Terminal;
                    }
                }
            }
            _ => {}
        }
        response
    }

    fn request_on_observe(
        &mut self,
        dest: SocketAddr,
        req: &ClientRequest,
    ) -> Result<ClientResponse, PeerError> {
        let hold = self
            .observe
            .as_mut()
            .ok_or("same-owner request not supported without Observe client")?;
        let owner = hold.owner.as_mut().ok_or("no retained Observe transport")?;
        if hold.failed.load(Ordering::Acquire)
            || !owner.matches(dest, req)
            || owner.state == Observation::Cancelled
            || (owner.state == Observation::Terminal && req.observe.is_some())
            || req.ty != Type::Confirmable
            || req.code != Code::GET
            || req.observe.is_some_and(|value| value > 1)
            || !req.payload.is_empty()
            || req.content_format.is_some()
            || !req.etag.is_empty()
            || !req.if_match.is_empty()
            || req.if_none_match
            || req.block2.is_some()
            || req.token_len.is_some()
            || req.timeout.is_zero()
            || req.timeout > Duration::from_secs(3)
        {
            return Err("unsupported same-owner Observe request".into());
        }
        if req.observe == Some(0) {
            return self.register(dest, req, true);
        }
        let mut request = build_lite_request(req)?;
        let token = if req.observe == Some(1) {
            // The SDK's Terminate command discards the response. Use the
            // same SDK client and token for an explicit GET so the original
            // TD can check the complete response as well as non-delivery.
            hold.cancel.take();
            owner.state = Observation::Cancelled;
            owner.registration_token.clone()
        } else {
            owner.fresh_token()?
        };
        request.message.set_token(token);
        let response = self
            .rt
            .block_on(async {
                tokio::time::timeout(req.timeout, owner.client.send(request))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read-back"))?
            })
            .map_err(|error| PeerError(error.to_string()))?;
        Ok(from_lite(&response.message))
    }

    fn take_capture(&mut self) -> Capture {
        self.capture.clone()
    }

    fn notify(&mut self, path: &[&str], payload: &[u8]) -> Result<(), PeerError> {
        *self.notify.lock().expect("n") = Some((
            path.iter().map(|s| (*s).to_owned()).collect(),
            payload.to_vec(),
        ));
        Ok(())
    }

    fn supports_dtls(&self) -> bool {
        cfg!(feature = "dtls")
    }
}

impl Drop for CoapRsPeer {
    fn drop(&mut self) {
        self.observe = None;
        self.stop_server();
    }
}

async fn start_observer(listener: Box<dyn Listener>) {
    let mut server = Server::from_listeners(vec![listener]);
    // In coap 0.28.1 this argument is named bypass.
    server.automatic_observe_handling(false).await;
    let latest = Mutex::new(None);
    tokio::spawn(
        server.run(move |mut request: Box<CoapRequest<SocketAddr>>| {
            stock_representation(&mut request, &latest);
            std::future::ready(request)
        }),
    );
}

// OBS_04 drops every server task, including the SDK observer and retry state.
// Keep the bound socket open throughout. Rebinding a port could lose packets.
struct RestartableObserver {
    socket: UdpSocket,
    runtime: Option<Runtime>,
}

impl RestartableObserver {
    fn new(log: &Capture) -> std::io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let mut server = Self {
            socket,
            runtime: None,
        };
        server.restart(log)?;
        Ok(server)
    }

    fn restart(&mut self, log: &Capture) -> std::io::Result<()> {
        drop(self.runtime.take());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let socket = tokio::net::UdpSocket::from_std(self.socket.try_clone()?)?;
            let tap = SeparateListener::from_socket(socket, Some(log.clone()));
            start_observer(Box::new(tap)).await;
            Ok::<_, std::io::Error>(())
        })?;
        self.runtime = Some(rt);
        Ok(())
    }
}

// Stop polling the original client while leaving its UDP socket bound.
// A new PUT changes the representation. It must not stand in for a retry.
fn stock_client_off(
    client: &mut dyn Peer,
    dest: SocketAddr,
    capture: &Capture,
    publish: impl Fn(u8, &[u8]) -> Result<(), PeerError>,
) -> Result<usize, PeerError> {
    let owner = client.local_addr().ok_or("OBS_05 missing observer")?;
    let first = capture.snapshot();
    if first.len() != 12 {
        return Err("OBS_05 incomplete initial traffic".into());
    }
    let initial: Vec<_> = first
        .into_iter()
        .filter(|p| p.src == owner || p.dst == owner)
        .collect();
    crate::grade::observe_taps(&client.take_capture().snapshot(), &initial, 6)?;
    client.suspend_observe_client()?;
    let sent = || {
        capture
            .snapshot()
            .iter()
            .filter(|p| p.src == dest && p.dst == owner)
            .count()
    };
    let before = sent();
    publish(4, site::OBS_BODY_2)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while sent() == before {
        if std::time::Instant::now() >= deadline {
            return Err("OBS_05 no initial CON after suspension".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // Measure from the first observed send, never the PUT request.
    // Advance the representation once per attempt, as on the local server.
    let until = std::time::Instant::now() + Duration::from_secs(96);
    for step in 5u8..=8 {
        let before = sent();
        publish(
            step,
            if step % 2 == 0 {
                site::OBS_BODY_2
            } else {
                site::OBS_BODY
            },
        )?;
        while sent() == before && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        if sent() == before {
            break;
        }
    }
    std::thread::sleep(until.saturating_duration_since(std::time::Instant::now()));
    let before = sent();
    for (step, body) in [
        (9, site::OBS_BODY),
        (10, site::OBS_BODY_2),
        (11, site::OBS_BODY),
    ] {
        publish(step, body)?;
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(sent() - before)
}

// Publication changes only the resource. The SDK owns all notifications,
// tokens, observer state and removals. Keep probing after a missing terminal.
fn check_stock_terminal(
    client: &mut dyn Peer,
    dest: SocketAddr,
    deleted: bool,
    publish: impl Fn(u8, &[u8]) -> Result<(), PeerError>,
) -> Vec<String> {
    let mut faults = Vec::new();
    let endpoint = client.local_addr();
    if let Err(error) = publish(4, site::OBS_BODY_2) {
        faults.push(format!("mutation failed: {error}"));
    }
    match client.observe_during(Duration::from_secs(1)) {
        Ok(Some(ref v))
            if v.ty == Type::Confirmable
                && v.code
                    == if deleted {
                        Code::NOT_FOUND
                    } else {
                        Code::NOT_ACCEPTABLE
                    }
                && v.observe.is_none()
                && v.payload.is_empty()
                && v.content_format.is_none()
                && matches_delivery(&client.take_capture().snapshot(), 6, v) => {}
        Ok(Some(_)) => faults.push("unexpected terminal delivery".to_owned()),
        Err(error) => faults.push(format!("terminal poll: {error}")),
        Ok(None) => faults.push("no terminal delivery".to_owned()),
    }
    let pos = client.take_capture().snapshot().len();
    match client.request_on_observe(dest, &ClientRequest::get(&["obs"])) {
        Err(error) => faults.push(format!("readback failed: {error}")),
        Ok(reply)
            if reply.ty != Type::Acknowledgement
                || reply.observe.is_some()
                || reply.code
                    != if deleted {
                        Code::NOT_FOUND
                    } else {
                        Code::CONTENT
                    }
                || reply.content_format != if deleted { None } else { Some(42) }
                || reply.payload != if deleted { &[][..] } else { site::OBS_BODY_2 }
                || !matches_delivery(&client.take_capture().snapshot(), pos + 1, &reply)
                || client.local_addr() != endpoint =>
        {
            faults.push("resource readback mismatch".to_owned())
        }
        Ok(_) => {}
    }
    for (step, body) in [
        (5, site::OBS_BODY),
        (6, site::OBS_BODY_2),
        (7, site::OBS_BODY),
    ] {
        if let Err(error) = publish(step, body) {
            faults.push(format!("PUT {step} failed: {error}"));
        }
        let start = std::time::Instant::now();
        let window = Duration::from_secs(1);
        let mut count = 0;
        while let Some(remaining) = window.checked_sub(start.elapsed()) {
            match client.observe_during(remaining) {
                Ok(None) => break,
                Ok(Some(_)) => count += 1,
                Err(error) => {
                    faults.push(format!("PUT {step} polling interrupted: {error}"));
                    break;
                }
            }
        }
        if count > 0 {
            faults.push(format!("PUT {step} delivered {count} more notifications"));
        }
    }
    faults
}

fn check_stock_refresh(
    client: &mut dyn Peer,
    dest: SocketAddr,
    mut server: RestartableObserver,
    log: &Capture,
    registration: &ClientRequest,
    publish: impl Fn(u8, &[u8]) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    let endpoint = client.local_addr().ok_or("OBS_04 missing observer")?;
    if log.snapshot().len() != 12 || client.take_capture().snapshot().len() != 6 {
        return Err("OBS_04 first observation incomplete".into());
    }
    server
        .restart(log)
        .map_err(|error| PeerError(error.to_string()))?;
    publish(4, site::OBS_BODY_2)?;
    client.observe_quiet_for(crate::runner::OBSERVE_RESET_WAIT)?;
    if log.snapshot().len() != 14 {
        return Err("OBS_04 unexpected traffic before refresh".into());
    }
    let fresh = client.request_on_observe(dest, registration)?;
    if fresh.payload != site::OBS_BODY_2
        || !matches_delivery(&client.take_capture().snapshot(), 7, &fresh)
    {
        return Err("OBS_04 refreshed application response".into());
    }
    let mut missing = Vec::new();
    let check = (|| -> Result<(), PeerError> {
        for (step, body, index) in [(5, site::OBS_BODY, 8), (6, site::OBS_BODY_2, 10)] {
            std::thread::sleep(Duration::from_millis(20));
            publish(step, body)?;
            match client.take_notification(Duration::from_secs(4)) {
                Ok(value)
                    if value.payload == body
                        && matches_delivery(&client.take_capture().snapshot(), index, &value) => {}
                Ok(_) => return Err("OBS_04 wrong application change after refresh".into()),
                // An ACK can reach the server even when no application value was
                // delivered. Preserve that failure and attempt the other change.
                Err(e) if e.0 == "timeout waiting for response" => missing.push(step),
                Err(e) => return Err(e),
            }
            client.observe_quiet_for(Duration::from_millis(100))?;
        }
        drop(server);
        let observed = crate::grade::stock_refresh_observer(&log.snapshot())
            .map_err(|_| PeerError("OBS_04 cannot correlate incomplete server trace".into()))?;
        let received = client.take_capture().snapshot();
        if client.local_addr() != Some(endpoint) || received.len() != 12 {
            return Err("OBS_04 client endpoint or tap".into());
        }
        crate::grade::refresh_taps(&received, &observed)?;
        Ok(())
    })();
    refresh_result(&missing, check)
}

fn refresh_result(missing: &[u8], check: Result<(), PeerError>) -> Result<(), PeerError> {
    if missing.is_empty() {
        return check;
    }
    let failure = format!("OBS_04 no application delivery for PUT steps {missing:?}");
    match check {
        Ok(()) => Err(failure.into()),
        Err(e) => Err(format!("{failure}. {e}").into()),
    }
}

// coap 0.28.1 forwards plain GETs to the application. Keep this server's
// latest accepted body separate from the Coaptic site and the SDK's observer.
fn stock_representation(
    request: &mut CoapRequest<SocketAddr>,
    latest: &Mutex<Option<(&'static [u8], LiteCf)>>,
) {
    let path = request.get_path();
    let method = *request.get_method();
    let deregister = matches!(
        request.get_observe_flag(),
        Some(Ok(coap_lite::ObserveOption::Deregister))
    );
    let Some(response) = request.response.as_mut() else {
        return;
    };
    response.set_status(ResponseType::NotFound);
    // Native Observe consumes registration and removes the observer
    // before forwarding its deregistering GET to this resource handler.
    if path != "obs"
        || (request.message.get_option(CoapOption::Observe).is_some()
            && !(method == RequestType::Get && deregister))
    {
        return;
    }
    match method {
        RequestType::Put => {
            if let (
                Some(format @ (LiteCf::TextPlain | LiteCf::ApplicationOctetStream)),
                Some(body),
            ) = (
                request.message.get_content_format(),
                site::observe_update_body(&request.message.payload),
            ) {
                *latest.lock().expect("stock PUT") = Some((body, format));
                response.set_status(ResponseType::Changed);
            }
        }
        RequestType::Delete => {
            if latest.lock().expect("stock DELETE").take().is_some() {
                response.set_status(ResponseType::Deleted);
            }
        }
        RequestType::Get => {
            if let Some((body, format)) = *latest.lock().expect("stock GET") {
                response.set_status(ResponseType::Content);
                response.message.set_content_format(format);
                response.message.payload = body.to_vec();
            }
        }
        _ => {}
    }
}

fn handle_request(
    mut request: Box<CoapRequest<SocketAddr>>,
    _notify: &crate::peer::NotifyMailbox,
) -> Box<CoapRequest<SocketAddr>> {
    // RFC 7252 ping: empty CON → empty RST.
    if request.message.header.code == MessageClass::Empty
        && request.message.header.get_type() == LiteType::Confirmable
    {
        if let Some(resp) = request.response.as_mut() {
            resp.message.header.set_type(LiteType::Reset);
            resp.message.header.code = MessageClass::Empty;
            resp.message.payload.clear();
        }
        return request;
    }
    let path = request.get_path();
    let method = *request.get_method();
    let query = request
        .message
        .get_option(CoapOption::UriQuery)
        .map(|vals| {
            vals.iter()
                .filter_map(|v| std::str::from_utf8(v).ok().map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if let Some(resp) = request.response.as_mut() {
        match (method, path.as_str()) {
            (RequestType::Get, "test") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::TEST_BODY.to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
            }
            (RequestType::Put, "test") => {
                resp.set_status(ResponseType::Changed);
            }
            (RequestType::Post, "test") => {
                resp.set_status(ResponseType::Created);
                resp.message
                    .add_option(CoapOption::LocationPath, b"location1".to_vec());
                resp.message
                    .add_option(CoapOption::LocationPath, b"location2".to_vec());
                resp.message
                    .add_option(CoapOption::LocationPath, b"location3".to_vec());
                resp.message
                    .add_option(CoapOption::LocationQuery, b"first=1".to_vec());
                resp.message
                    .add_option(CoapOption::LocationQuery, b"second=2".to_vec());
            }
            (RequestType::Delete, "test") => {
                resp.set_status(ResponseType::Deleted);
            }
            (RequestType::Get, "separate") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::SEP_BODY.to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
                let req_ty = request.message.header.get_type();
                let req_mid = request.message.header.message_id;
                let fresh = next_server_mid(req_mid);
                match req_ty {
                    LiteType::Confirmable => {
                        resp.message.header.set_type(LiteType::Confirmable);
                        resp.message.header.message_id = fresh;
                    }
                    LiteType::NonConfirmable => {
                        resp.message.header.set_type(LiteType::NonConfirmable);
                        resp.message.header.message_id = fresh;
                    }
                    LiteType::Acknowledgement | LiteType::Reset => {}
                }
            }
            (RequestType::Get, "query") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::TEST_BODY.to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
            }
            (RequestType::Get, "seg1/seg2/seg3") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::TEST_BODY.to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
            }
            (RequestType::Get, "validate") => {
                let (body, etag) = site::validation_snapshot();
                let etags = request
                    .message
                    .get_option(CoapOption::ETag)
                    .map(|v| v.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_default();
                if etags.iter().any(|t| t == &etag) {
                    resp.set_status(ResponseType::Valid);
                    resp.message.add_option(CoapOption::ETag, etag);
                } else {
                    resp.set_status(ResponseType::Content);
                    resp.message.payload = body;
                    resp.message.set_content_format(LiteCf::TextPlain);
                    resp.message.add_option(CoapOption::ETag, etag);
                }
            }
            (RequestType::Put, "validate") => {
                let (_, etag) = site::validation_snapshot();
                let if_match = request.message.get_option(CoapOption::IfMatch);
                let if_none = request.message.get_option(CoapOption::IfNoneMatch);
                if if_none.is_some() {
                    resp.set_status(ResponseType::PreconditionFailed);
                } else if let Some(tags) = if_match {
                    if tags.iter().any(|t| t.is_empty() || t == &etag) {
                        site::validation_update(&request.message.payload);
                        resp.set_status(ResponseType::Changed);
                    } else {
                        resp.set_status(ResponseType::PreconditionFailed);
                    }
                } else {
                    site::validation_update(&request.message.payload);
                    resp.set_status(ResponseType::Changed);
                }
            }
            (RequestType::Get, "multi-format") => {
                let accept = request
                    .message
                    .get_option(CoapOption::Accept)
                    .and_then(|v| v.front());
                // Accept is a 0–2 byte uint. RFC 7252 §3.2 requires
                // receivers to handle leading zeroes within that limit.
                match accept.map(Vec::as_slice) {
                    Some([41] | [0, 41]) => {
                        resp.set_status(ResponseType::Content);
                        resp.message.payload = site::XML_BODY.to_vec();
                        resp.message.add_option(CoapOption::ContentFormat, vec![41]);
                    }
                    None | Some([] | [0] | [0, 0]) => {
                        resp.set_status(ResponseType::Content);
                        resp.message.payload = site::TEST_BODY.to_vec();
                        resp.message.set_content_format(LiteCf::TextPlain);
                    }
                    Some(v) if v.len() > 2 => resp.set_status(ResponseType::BadOption),
                    Some(_) => resp.set_status(ResponseType::NotAcceptable),
                }
            }
            (RequestType::Put, "create1") => {
                resp.set_status(
                    if request
                        .message
                        .get_option(CoapOption::IfNoneMatch)
                        .is_some()
                        && site::create_once(&request.message.payload)
                    {
                        ResponseType::Created
                    } else {
                        ResponseType::PreconditionFailed
                    },
                );
            }
            (RequestType::Get, "create1") => {
                if let Some(body) = site::created_snapshot() {
                    resp.set_status(ResponseType::Content);
                    resp.message.payload = body;
                    resp.message.set_content_format(LiteCf::TextPlain);
                } else {
                    resp.set_status(ResponseType::NotFound);
                }
            }
            (RequestType::Get, "large") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::response_body().to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
            }
            (RequestType::Put, "large-update") => {
                site::record_upload("large-update", &request.message.payload, None);
                resp.set_status(ResponseType::Changed);
            }
            (RequestType::Post, "large-create") => {
                site::record_upload("large-create", &request.message.payload, None);
                resp.set_status(ResponseType::Created);
                resp.message
                    .add_option(CoapOption::LocationPath, b"large-create".to_vec());
                resp.message
                    .add_option(CoapOption::LocationPath, b"ps".to_vec());
            }
            (RequestType::Post, "large-post") => {
                let continuation = request
                    .message
                    .get_first_option_as::<BlockValue>(CoapOption::Block2)
                    .and_then(Result::ok)
                    .map(|b| u32::from(b.num))
                    .filter(|n| *n > 0 && request.message.get_option(CoapOption::Block1).is_none());
                site::record_upload("large-post", &request.message.payload, continuation);
                resp.set_status(ResponseType::Changed);
                resp.message.payload = site::response_body().to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
            }
            (RequestType::Get, "obs" | "obs-non") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::OBS_BODY.to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
                resp.message.set_observe_value(0);
            }
            (RequestType::Delete, "obs") => {
                resp.set_status(ResponseType::Deleted);
            }
            (RequestType::Get, ".well-known/core") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = if site::link_profile() == "historical" {
                    site::filter_catalog(&query).into_bytes()
                } else {
                    site::typed_directory(&query).as_bytes().to_vec()
                };
                resp.message
                    .set_content_format(LiteCf::try_from(40).unwrap_or(LiteCf::TextPlain));
            }
            (RequestType::Get, "path") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::PATH_LINKS.as_bytes().to_vec();
                resp.message
                    .set_content_format(LiteCf::try_from(40).unwrap_or(LiteCf::TextPlain));
            }
            (RequestType::Get, "path/sub1") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::PATH_SUB1.to_vec();
            }
            (RequestType::Get, "path/sub2") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = b"/path/sub2".to_vec();
            }
            (RequestType::Get, "secure") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = site::SECURE_BODY.to_vec();
                resp.message.set_content_format(LiteCf::TextPlain);
            }
            (RequestType::Get, "link1" | "link2" | "link3") => {
                resp.set_status(ResponseType::Content);
                resp.message.payload = b"link1".to_vec();
            }
            _ => {
                resp.set_status(ResponseType::NotFound);
            }
        }
    }
    request
}

fn build_lite_request(req: &ClientRequest) -> Result<CoapRequest<SocketAddr>, PeerError> {
    let method = match req.code {
        Code::GET => RequestType::Get,
        Code::POST => RequestType::Post,
        Code::PUT => RequestType::Put,
        Code::DELETE => RequestType::Delete,
        other => return Err(PeerError(format!("coap-rs: unsupported method {other}"))),
    };
    let path = if req.path.is_empty() {
        String::new()
    } else {
        format!("/{}", req.path.join("/"))
    };
    let payload = if req.payload.is_empty() {
        None
    } else {
        Some(req.payload.clone())
    };
    let query = req
        .query
        .iter()
        .map(|q| q.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let mut options = Vec::new();
    if let Some(cf) = req.content_format {
        options.push((CoapOption::ContentFormat, cf.to_be_bytes().to_vec()));
    }
    if let Some(acc) = req.accept {
        options.push((CoapOption::Accept, acc.to_be_bytes().to_vec()));
    }
    for t in &req.etag {
        options.push((CoapOption::ETag, t.clone()));
    }
    for t in &req.if_match {
        options.push((CoapOption::IfMatch, t.clone()));
    }
    if req.if_none_match {
        options.push((CoapOption::IfNoneMatch, Vec::new()));
    }
    if let Some(obs) = req.observe {
        options.push((CoapOption::Observe, encode_u32(obs)));
    }
    if let Some((num, more, size)) = req.block2 {
        let v = coaptic::message::BlockValue::from_size(num, more, size)
            .map_err(|e| format!("block2: {e:?}"))?;
        options.push((CoapOption::Block2, v.encode().as_bytes().to_vec()));
    }
    let token = match req.token_len {
        Some(0) => Some(Vec::new()),
        Some(n) => Some((0..n).map(|i| 0xC0u8.wrapping_add(i as u8)).collect()),
        None => None,
    };
    Ok(
        // Direct UDP uses the destination IP and port as URI defaults (RFC
        // 7252 §5.10.1). Passing IP:port as a DNS name creates a bad Uri-Host.
        RequestBuilder::request_path(&path, method, payload, query, None)
            .confirmable(req.ty == Type::Confirmable)
            .token(token)
            .options(options)
            .build(),
    )
}

fn encode_u32(n: u32) -> Vec<u8> {
    let b = n.to_be_bytes();
    let start = b.iter().position(|x| *x != 0).unwrap_or(3);
    b[start..].to_vec()
}

fn from_lite(msg: &coap_lite::Packet) -> ClientResponse {
    let code = Code::from_raw(u8::from(msg.header.code));
    let ty = match msg.header.get_type() {
        coap_lite::MessageType::Confirmable => Type::Confirmable,
        coap_lite::MessageType::NonConfirmable => Type::NonConfirmable,
        coap_lite::MessageType::Acknowledgement => Type::Acknowledgement,
        coap_lite::MessageType::Reset => Type::Reset,
    };
    let content_format = msg
        .get_option(CoapOption::ContentFormat)
        .and_then(|v| v.front())
        .map(|b| u16::try_from(uint_from_bytes(b)).unwrap_or(u16::MAX));
    let observe = msg
        .get_option(CoapOption::Observe)
        .and_then(|v| v.front())
        .map(|b| uint_from_bytes(b));
    let etag = msg
        .get_option(CoapOption::ETag)
        .map(|v| v.iter().cloned().collect())
        .unwrap_or_default();
    let location_path = opt_strings(msg, CoapOption::LocationPath);
    let location_query = opt_strings(msg, CoapOption::LocationQuery);
    ClientResponse {
        datagram: coaptic::message::Token::new(msg.get_token()).map(|token| {
            (
                coaptic::message::MessageId::new(msg.header.message_id),
                token,
            )
        }),
        ty,
        code,
        payload: msg.payload.clone(),
        body: None,
        content_format,
        observe,
        etag,
        location_path,
        location_query,
        rst: ty == Type::Reset && code == Code::EMPTY,
    }
}

fn opt_strings(msg: &coap_lite::Packet, opt: CoapOption) -> Vec<String> {
    msg.get_option(opt)
        .map(|v| {
            v.iter()
                .filter_map(|b| std::str::from_utf8(b).ok().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn uint_from_bytes(b: &[u8]) -> u32 {
    let mut n = 0u32;
    for x in b {
        n = n.saturating_mul(256).saturating_add(u32::from(*x));
    }
    n
}

fn raw_ping(
    dest: SocketAddr,
    timeout: Duration,
    capture: &Capture,
) -> Result<ClientResponse, PeerError> {
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let local = sock.local_addr().map_err(|e| e.to_string())?;
    // Empty CON, MID 0x5049.
    let wire = [0x40, 0x00, 0x50, 0x49];
    sock.send_to(&wire, dest).map_err(|e| e.to_string())?;
    capture.push(local, dest, &wire, false);
    let mut buf = [0u8; 64];
    let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    capture.push(from, local, &buf[..n], false);
    let parsed = coaptic::message::decode(&buf[..n]).map_err(|e| format!("{e:?}"))?;
    if parsed.is_empty_rst() {
        Ok(ClientResponse {
            datagram: Some((parsed.message_id(), parsed.token())),
            ty: Type::Reset,
            code: Code::EMPTY,
            payload: Vec::new(),
            body: None,
            content_format: None,
            observe: None,
            etag: Vec::new(),
            location_path: Vec::new(),
            location_query: Vec::new(),
            rst: true,
        })
    } else {
        Err(PeerError(format!(
            "ping expected RST, got {} {}",
            parsed.ty(),
            parsed.code()
        )))
    }
}

/// Silence unused-import noise when `ContentFormat` try_from needs a path.
#[allow(dead_code)]
static _KEEP: AtomicBool = AtomicBool::new(false);

static SERVER_MID: AtomicU16 = AtomicU16::new(0x4000);

fn next_server_mid(avoid: u16) -> u16 {
    let mid = SERVER_MID.fetch_add(1, Ordering::Relaxed);
    if mid == avoid {
        SERVER_MID.fetch_add(1, Ordering::Relaxed)
    } else {
        mid
    }
}

fn empty_ack_wire(mid: u16) -> [u8; 4] {
    let bytes = mid.to_be_bytes();
    [0x60, 0x00, bytes[0], bytes[1]]
}

fn uri_path(packet: &coap_lite::Packet) -> String {
    packet
        .get_option(CoapOption::UriPath)
        .map(|vals| {
            vals.iter()
                .filter_map(|v| std::str::from_utf8(v).ok())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

/// CON GET `/separate` → request Message ID, so the listener can empty-ACK
/// before the handler's separate CON.
fn separate_con_mid(bytes: &[u8]) -> Option<u16> {
    let packet = coap_lite::Packet::from_bytes(bytes).ok()?;
    if packet.header.get_type() != LiteType::Confirmable {
        return None;
    }
    if packet.header.code != MessageClass::Request(RequestType::Get) {
        return None;
    }
    (uri_path(&packet) == "separate").then_some(packet.header.message_id)
}

struct SeparateListener {
    drop_ack: Option<ObserveLoss>,
    log: Option<Capture>,
    socket: tokio::net::UdpSocket,
    response_rx: tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
    response_tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
}

pub(crate) fn matches_delivery(
    packets: &[crate::pcap::Packet],
    index: usize,
    value: &ClientResponse,
) -> bool {
    packets
        .get(index)
        .and_then(|p| coaptic::message::decode(&p.bytes).ok())
        .is_some_and(|p| {
            value.datagram == Some((p.message_id(), p.token()))
                && value.ty == p.ty()
                && value.code == p.code()
                && value.payload == p.payload()
                && value.observe == p.observe().and_then(Result::ok)
                && value.content_format == p.content_format().and_then(Result::ok).map(|v| v.get())
        })
}

fn loss_taps_agree(client: &[crate::pcap::Packet], server: &[crate::pcap::Packet]) -> bool {
    if client.len() != server.len() || !matches!(server.len(), 13 | 17) {
        return false;
    }
    let same = |a: usize, b: usize| {
        let (x, y) = (&client[a], &server[b]);
        !x.decrypted && !y.decrypted && x.src == y.src && x.dst == y.dst && x.bytes == y.bytes
    };
    // The server tap establishes the actual overlap. While polling is
    // paused both CONs can queue. The client may send ACK 5 before it
    // reads CON 6. This crossing is impossible on the passing path.
    (0..server.len()).all(|i| same(i, i))
        || (server.len() == 13
            && (0..10).all(|i| same(i, i))
            && same(10, 11)
            && same(11, 10)
            && same(12, 12))
}

// Exercise both losses even when the first retry never arrives. A timeout
// is distinct from a transport or application error and cannot earn a pass.
fn check_stock_loss(
    client: &mut dyn Peer,
    dest: SocketAddr,
    capture: &Capture,
    drop_ack: &ObserveLoss,
    publish: impl Fn(u8, &[u8]) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    use coaptic::message::decode;
    let endpoint = client.local_addr().ok_or("OBS_11 missing observer")?;
    let before = client.take_capture().snapshot();
    let request = before.first().ok_or("OBS_11 registration missing")?;
    let token = decode(&request.bytes)
        .map_err(|_| "OBS_11 registration")?
        .token();
    client.arm_observe_loss(dest, token.as_bytes(), false)?;
    publish(4, site::OBS_BODY_2)?;
    client.observe_quiet_for(Duration::from_millis(100))?;
    if client.observe_losses() != 1 {
        return Err("OBS_11 notification drop missed".into());
    }
    let recovered = client.observe_during(Duration::from_secs(5))?;
    drop_ack.arm(endpoint, token.as_bytes(), true)?;
    publish(5, site::OBS_BODY)?;
    let fourth = client.take_notification(Duration::from_secs(3))?;
    client.observe_quiet_for(Duration::from_millis(100))?;
    if drop_ack.consumed() != 1 {
        return Err("OBS_11 ACK drop missed".into());
    }
    client.observe_quiet_for(Duration::from_secs(5))?;

    // Keep the client socket open without polling. The next PUT changes
    // the resource *before* the client can ACK the fifth notification.
    publish(6, site::OBS_BODY_2)?;
    std::thread::sleep(Duration::from_millis(100));
    publish(7, site::OBS_BODY)?;
    std::thread::sleep(Duration::from_millis(100));
    let fifth = client.take_notification(Duration::from_secs(3))?;
    let sixth = client.take_notification(Duration::from_secs(3))?;
    client.observe_quiet_for(Duration::from_millis(100))?;
    let received = client.take_capture().snapshot();
    let owner = crate::grade::stock_loss_observer(&capture.snapshot(), recovered.is_some())?;
    if client.local_addr() != Some(endpoint)
        || client.observe_losses() != 1
        || drop_ack.consumed() != 1
        || !loss_taps_agree(&received, &owner)
    {
        return Err("OBS_11 incomplete losses or taps disagree".into());
    }
    let matches = |index, value: &ClientResponse| matches_delivery(&owner, index, value);
    let complete = if let Some(third) = recovered {
        matches(7, &third) && matches(9, &fourth) && matches(13, &fifth) && matches(15, &sixth)
    } else {
        matches(7, &fourth) && matches(9, &fifth) && matches(10, &sixth)
    };
    if !complete {
        return Err("OBS_11 application delivery differs from notification".into());
    }
    Ok(())
}

impl SeparateListener {
    async fn bind(addr: &str, log: Option<Capture>) -> std::io::Result<Self> {
        Ok(Self::from_socket(
            tokio::net::UdpSocket::bind(addr).await?,
            log,
        ))
    }

    fn from_socket(socket: tokio::net::UdpSocket, log: Option<Capture>) -> Self {
        let (response_tx, response_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            log,
            drop_ack: None,
            socket,
            response_rx,
            response_tx,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

struct SeparateResponder {
    address: SocketAddr,
    tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
}

#[async_trait]
impl Responder for SeparateResponder {
    async fn respond(&self, response: Vec<u8>) {
        let _ = self.tx.send((response, self.address));
    }

    fn address(&self) -> SocketAddr {
        self.address
    }
}

#[async_trait]
impl Listener for SeparateListener {
    async fn listen(
        mut self: Box<Self>,
        sender: TransportRequestSender,
    ) -> std::io::Result<tokio::task::JoinHandle<std::io::Result<()>>> {
        Ok(tokio::spawn(async move { self.receive_loop(sender).await }))
    }
}

impl SeparateListener {
    async fn receive_loop(&mut self, sender: TransportRequestSender) -> std::io::Result<()> {
        let local = self.local_addr()?;
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                message = self.socket.recv_from(&mut buf) => {
                    let (n, from) = message?;
                    let bytes = buf[..n].to_vec();
                    if let Some(log) = &self.log {
                        // Suppress a deliberately lost GET before sending even an empty ACK.
                        if log.transport(from, local, &bytes, false) {
                            continue;
                        }
                    }
                    if self.drop_ack.as_ref().is_some_and(|rule| rule.received(from, &bytes)) {
                        continue;
                    }
                    if let Some(mid) = separate_con_mid(&bytes) {
                        let ack = empty_ack_wire(mid);
                        if let Some(log) = &self.log {
                            log.push(local, from, &ack, false);
                        }
                        self.socket.send_to(&ack, from).await?;
                    }
                    sender
                        .send((
                            bytes,
                            Arc::new(SeparateResponder {
                                address: from,
                                tx: self.response_tx.clone(),
                            }),
                        ))
                        .map_err(|_| std::io::Error::other("server channel error"))?;
                }
                response = self.response_rx.recv() => {
                    let Some((bytes, to)) = response else {
                        return Ok(());
                    };
                    // Like CapturingIo, record before send so a fast peer
                    // cannot finish and snapshot the log ahead of us.
                    if let Some(log) = &self.log {
                        log.push(local, to, &bytes, false);
                    }
                    if let Some(rule) = &self.drop_ack {
                        rule.sent(to, &bytes);
                    }
                    self.socket.send_to(&bytes, to).await?;
                }
            }
        }
    }
}

#[cfg(test)]
mod observe_tests {
    use super::*;

    #[test]
    fn refresh_contract_preserves_timeouts_alongside_subsequent_errors() {
        let err = refresh_result(&[5], Err("late change".into())).unwrap_err();
        assert_eq!(
            err.0,
            "OBS_04 no application delivery for PUT steps [5]. late change"
        );
        assert!(refresh_result(&[5, 6], Ok(())).is_err());
        assert!(refresh_result(&[], Err("unexpected".into())).is_err());
        refresh_result(&[], Ok(())).unwrap();
    }

    #[test]
    fn observe_loss_allows_only_the_queued_ack_crossing_on_failure() {
        let server: Vec<_> = (0..17)
            .map(|i| crate::pcap::Packet {
                src: "127.0.0.1:3010".parse().unwrap(),
                dst: "127.0.0.1:3011".parse().unwrap(),
                bytes: vec![i],
                decrypted: false,
                t_ns: u128::from(i),
            })
            .collect();
        for size in [13, 17] {
            let trace = &server[..size];
            assert!(loss_taps_agree(trace, trace));
            for i in 0..size {
                for j in i + 1..size {
                    let mut edited = trace.to_vec();
                    edited.swap(i, j);
                    assert_eq!(
                        loss_taps_agree(&edited, trace),
                        (size, i, j) == (13, 10, 11)
                    );
                }
                let mut edited = trace.to_vec();
                edited[i].bytes[0] ^= 1;
                assert!(!loss_taps_agree(&edited, trace));
                edited.remove(i);
                assert!(!loss_taps_agree(&edited, trace));
            }
        }
    }

    fn queue_unfragmented(
        sender: &std::sync::mpsc::SyncSender<Result<ClientResponse, PeerError>>,
        failed: &AtomicBool,
        packet: std::io::Result<coap_lite::Packet>,
    ) {
        queue_notification(sender, failed, packet, &[1], &BlockZero::default());
    }

    fn packet(payload: usize) -> coap_lite::Packet {
        let mut packet = coap_lite::Packet::new();
        packet.header.set_type(LiteType::NonConfirmable);
        packet.header.code = MessageClass::Response(ResponseType::Content);
        packet.set_token(vec![1]);
        packet.payload = vec![7; payload];
        packet
    }

    #[test]
    fn block_zero_must_match_the_assembled_callback_and_is_consumed_once() {
        let mut first = packet(1024);
        first.set_observe_value(7);
        first.add_option(CoapOption::ETag, b"v1".to_vec());
        first.add_option(CoapOption::Block2, vec![0x0e]);
        first.set_content_format(LiteCf::TextPlain);
        let mut last = packet(2000);
        last.set_token(vec![2]);
        last.add_option(CoapOption::Block2, vec![0x16]);
        last.add_option(CoapOption::ETag, b"v1".to_vec());
        last.set_content_format(LiteCf::TextPlain);
        let tap = BlockZero::default();
        for fault in [
            "registration",
            "alias",
            "body",
            "etag",
            "format",
            "observe",
            "number",
            "missing",
        ] {
            let mut changed = last.clone();
            let mut head = first.clone();
            match fault {
                "registration" => head.set_token(vec![3]),
                "alias" => changed.set_token(vec![1]),
                "body" => changed.payload[32] ^= 1,
                "etag" => head.clear_option(CoapOption::ETag),
                "format" => head.clear_option(CoapOption::ContentFormat),
                "observe" => changed.set_observe_value(7),
                "number" => changed.clear_option(CoapOption::Block2),
                "missing" => head.clear_option(CoapOption::Observe),
                _ => unreachable!(),
            }
            *tap.lock().unwrap() = Some(head);
            assert!(
                observed_response(&changed, &[1], &tap).is_err(),
                "accepted {fault}"
            );
        }
        *tap.lock().unwrap() = Some(first);
        let response = observed_response(&last, &[1], &tap).unwrap();
        assert_eq!(response.observe, Some(7));
        let single = packet(5);
        let delivery = from_lite(&single);
        let mut different = single.clone();
        different.header.message_id ^= 1;
        assert_ne!(delivery, from_lite(&different));
        different = single;
        different.set_token(vec![2]);
        assert_ne!(delivery, from_lite(&different));
        assert_eq!(response.payload, last.payload);
        assert!(observed_response(&last, &[1], &tap).is_err());
    }

    #[test]
    fn quiet_intervals_refuse_listener_failure_and_unexpected_delivery() {
        let mut client = CoapRsPeer::new();
        assert!(client.observe_quiet_for(Duration::ZERO).is_err());
        let (sender, hold) = queue();
        let failed = Arc::clone(&hold.failed);
        client.observe = Some(hold);
        client.observe_quiet_for(Duration::ZERO).unwrap();
        queue_unfragmented(&sender, &failed, Ok(packet(2)));
        assert!(client.observe_quiet_for(Duration::ZERO).is_err());
        failed.store(true, Ordering::Release);
        assert!(client.observe_quiet_for(Duration::ZERO).is_err());
        failed.store(false, Ordering::Release);
        drop(sender);
        assert!(client.observe_quiet_for(Duration::ZERO).is_err());
    }

    fn queue() -> (
        std::sync::mpsc::SyncSender<Result<ClientResponse, PeerError>>,
        ObserveHold,
    ) {
        let (sender, notifications) = std::sync::mpsc::sync_channel(OBSERVE_QUEUE);
        (
            sender,
            ObserveHold {
                notifications,
                failed: Arc::new(AtomicBool::new(false)),
                cancel: None,
                owner: None,
            },
        )
    }

    #[test]
    fn same_owner_readback_refuses_invalid_requests_then_preserves_observation() {
        let _guard = crate::runner::harness_lock();
        let mut server = crate::coaptic::CoapticPeer::new();
        let dest = server.start_server().unwrap();
        let mut client = CoapRsPeer::new();
        let readback = ClientRequest::get(&["obs"]);
        assert!(client.request_on_observe(dest, &readback).is_err());
        let mut registration = readback.clone();
        registration.observe = Some(0);
        for request in [&readback, &registration] {
            let direct = build_lite_request(request).unwrap();
            assert_eq!(direct.get_path(), "obs");
            assert_eq!(
                direct.message.get_observe_value().transpose().unwrap(),
                request.observe
            );
            assert!(
                direct
                    .message
                    .get_first_option(CoapOption::UriHost)
                    .is_none()
            );
            assert!(
                direct
                    .message
                    .get_first_option(CoapOption::UriPort)
                    .is_none()
            );
            assert_eq!(*direct.get_method(), RequestType::Get);
            assert_eq!(direct.message.header.get_type(), LiteType::Confirmable);
        }
        assert_eq!(
            client.begin_observe(dest, &registration).unwrap().payload,
            site::OBS_BODY
        );
        let endpoint = client.local_addr();
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        let before = server.take_capture().snapshot().len();
        let token = client
            .observe
            .as_ref()
            .unwrap()
            .owner
            .as_ref()
            .unwrap()
            .registration_token
            .clone();
        assert!(
            client
                .arm_observe_loss(other.local_addr().unwrap(), &token, false)
                .is_err()
        );
        assert!(client.arm_observe_loss(dest, &[], false).is_err());
        assert!(client.arm_observe_loss(dest, &token, true).is_err());
        assert_eq!(client.observe_losses(), 0);
        let mut wrong_path = readback.clone();
        wrong_path.path = vec!["test".into()];
        let mut wrong_refresh = registration.clone();
        wrong_refresh.accept = Some(42);
        let mut wrong_cancel = wrong_path.clone();
        wrong_cancel.observe = Some(1);
        let mut invalid = readback.clone();
        invalid.observe = Some(2);
        let mut put = readback.clone();
        put.code = Code::PUT;
        for (destination, request) in [
            (other.local_addr().unwrap(), &readback),
            (dest, &wrong_path),
            (dest, &wrong_refresh),
            (dest, &wrong_cancel),
            (dest, &invalid),
            (dest, &put),
        ] {
            assert!(client.request_on_observe(destination, request).is_err());
            assert_eq!(client.local_addr(), endpoint);
        }
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(
            server.take_capture().snapshot().len(),
            before,
            "refusal performed I/O"
        );
        other
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        assert!(other.recv_from(&mut [0u8; 64]).is_err());
        assert_eq!(
            client.request_on_observe(dest, &readback).unwrap().payload,
            site::OBS_BODY
        );
        server.update_observed(&["obs"], site::OBS_BODY_2).unwrap();
        let notification = client.take_notification(Duration::from_secs(1)).unwrap();
        assert_eq!(notification.payload, site::OBS_BODY_2);
        assert_eq!(notification.ty, Type::Confirmable);
        let response = client.request_on_observe(dest, &readback).unwrap();
        assert_eq!(response.payload, site::OBS_BODY_2);
        assert!(response.observe.is_none());
        assert_eq!(client.local_addr(), endpoint);
        // Exhaustion refuses without wrapping/reusing a token or cancelling Observe.
        client
            .observe
            .as_mut()
            .unwrap()
            .owner
            .as_mut()
            .unwrap()
            .next_readback = u64::MAX;
        std::thread::sleep(Duration::from_millis(25));
        let before = server.take_capture().snapshot().len();
        assert!(client.request_on_observe(dest, &readback).is_err());
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(server.take_capture().snapshot().len(), before);
        server.update_observed(&["obs"], site::OBS_BODY).unwrap();
        assert_eq!(
            client
                .take_notification(Duration::from_secs(1))
                .unwrap()
                .payload,
            site::OBS_BODY
        );
        assert_eq!(
            client.begin_observe(dest, &registration).unwrap().payload,
            site::OBS_BODY
        );
        assert_eq!(
            client.request_on_observe(dest, &readback).unwrap().payload,
            site::OBS_BODY
        );
    }

    #[test]
    fn complete_notification_boundary_and_refusal_after_overflow() {
        let (sender, hold) = queue();
        let complete = packet(OBSERVE_WIRE_LIMIT - 6);
        assert_eq!(
            complete
                .to_bytes_with_limit(OBSERVE_WIRE_LIMIT)
                .unwrap()
                .len(),
            OBSERVE_WIRE_LIMIT
        );
        queue_unfragmented(&sender, &hold.failed, Ok(complete));
        assert_eq!(
            hold.receive(Duration::ZERO).unwrap().payload,
            vec![7; OBSERVE_WIRE_LIMIT - 6]
        );
        for _ in 0..OBSERVE_QUEUE {
            queue_unfragmented(&sender, &hold.failed, Ok(packet(2)));
        }
        queue_unfragmented(&sender, &hold.failed, Ok(packet(2)));
        assert!(hold.receive(Duration::ZERO).is_err());
        assert_eq!(hold.notifications.try_iter().count(), OBSERVE_QUEUE);
        // Loss remains visible even after capacity becomes available.
        queue_unfragmented(&sender, &hold.failed, Ok(packet(2)));
        assert!(hold.receive(Duration::ZERO).is_err());
    }

    #[test]
    fn oversized_transport_failure_empty_queue_and_drop_cancel() {
        let (sender, mut hold) = queue();
        assert!(hold.receive(Duration::ZERO).is_err());
        queue_unfragmented(
            &sender,
            &hold.failed,
            Err(std::io::Error::other("transport failed")),
        );
        assert_eq!(
            hold.receive(Duration::ZERO).unwrap_err().0,
            "transport failed"
        );
        queue_unfragmented(&sender, &hold.failed, Ok(packet(OBSERVE_WIRE_LIMIT - 5)));
        assert!(hold.receive(Duration::ZERO).is_err());
        let (cancel, mut receiver) = oneshot::channel();
        hold.cancel = Some(cancel);
        drop(hold);
        assert!(matches!(receiver.try_recv(), Ok(ObserveMessage::Terminate)));
        // A fresh registration owns fresh refusal state.
        let (sender, hold) = queue();
        queue_unfragmented(&sender, &hold.failed, Ok(packet(2)));
        assert_eq!(hold.receive(Duration::ZERO).unwrap().payload, vec![7; 2]);
    }

    #[test]
    fn peer_failure_cancels_and_releases_the_observe_owner() {
        let mut peer = CoapRsPeer::new();
        let (sender, mut hold) = queue();
        let (cancel, mut receiver) = oneshot::channel();
        hold.cancel = Some(cancel);
        let failed = Arc::clone(&hold.failed);
        peer.observe = Some(hold);
        queue_unfragmented(&sender, &failed, Ok(packet(2)));
        assert_eq!(
            peer.take_notification(Duration::ZERO).unwrap().payload,
            vec![7; 2]
        );
        assert!(peer.observe.is_some());
        for _ in 0..=OBSERVE_QUEUE {
            queue_unfragmented(&sender, &failed, Ok(packet(2)));
        }
        assert!(peer.take_notification(Duration::ZERO).is_err());
        assert!(peer.observe.is_none());
        assert!(matches!(receiver.try_recv(), Ok(ObserveMessage::Terminate)));
    }
}
