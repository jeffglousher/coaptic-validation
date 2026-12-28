//! Run one TD against a client/server peer pair and grade the pcap.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use coaptic::message::{Code, Type};

use crate::catalog;
use crate::grade::Catalog;
use crate::pcap::Capture;
use crate::peer::{ClientRequest, Peer, PeerError};
use crate::site;

/// Which implementations sit on each side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pair {
    /// Client backend name (`coaptic`, `coap-rs`).
    pub client: &'static str,
    /// Server backend name.
    pub server: &'static str,
}

impl Pair {
    /// Label for logs (`coaptic→coap-rs`).
    #[must_use]
    pub fn label(self) -> String {
        format!("{}→{}", self.client, self.server)
    }
}

/// Useful role matrix: mixed interop plus same-impl coaptic.
#[must_use]
pub fn default_pairs() -> Vec<Pair> {
    vec![
        Pair {
            client: "coap-rs",
            server: "coaptic",
        },
        Pair {
            client: "coaptic",
            server: "coap-rs",
        },
        Pair {
            client: "coaptic",
            server: "coaptic",
        },
    ]
}

/// Construct a named peer.
pub fn peer_by_name(name: &str) -> Result<Box<dyn Peer>, PeerError> {
    match name {
        "coaptic" => Ok(Box::new(crate::coaptic::CoapticPeer::new())),
        "coap-rs" => Ok(Box::new(crate::coap_rs::CoapRsPeer::new())),
        other => Err(PeerError(format!(
            "unknown peer {other:?} (extension point: implement crate::peer::Peer)"
        ))),
    }
}

/// Sanitized counts for one native server lifetime. No endpoint data.
#[derive(Debug, Default, serde::Serialize)]
pub struct BlockStart {
    /// First representation in this attempt.
    pub initial: u8,
    /// Server tap, including the publishing peer.
    pub packets: usize,
    /// Published versions confirmed by the publishing client.
    pub published: usize,
    /// Application delivery sizes in order.
    pub deliveries: Vec<usize>,
    /// Number with all the expected bytes for their step.
    pub matching_bodies: usize,
    /// Number reporting text/plain.
    pub matching_formats: usize,
    /// Every completed publication also checked at the server tap.
    pub publisher_verified: bool,
    /// Observer and server saw the same observer datagrams in causal order.
    pub taps_verified: bool,
    /// All requirements satisfied for this start.
    pub passed: bool,
}

/// Request a 1024-byte maximum explicitly. This control is never scheduled.
pub fn explicit_stock_block_controls() -> [TdResult; 2] {
    let _guard = harness_lock();
    ["TD_COAP_OBS_13", "TD_COAP_OBS_14"].map(|id| crate::coap_rs::blocks::run(id, true))
}

/// Outcome of one TD × pair.
#[derive(Debug)]
pub struct TdResult {
    /// TD identifier.
    pub id: String,
    /// Role pair.
    pub pair: Pair,
    /// `None` if the run and grade succeeded.
    pub error: Option<String>,
    /// Per-start receipts for the stock Observe Block2 server only.
    pub block_starts: Vec<BlockStart>,
    /// Merged capture (for debugging / PCAP dump).
    pub capture: Capture,
}

/// One TD at a time: plugtest site state is process-global, and parallel
/// `cargo test` workers would otherwise interleave `site::reset`.
pub(crate) fn harness_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Supplemental size filters. These are suite controls outside the TD catalog.
pub const SIZE_CONTROLS: &[(&str, &str)] = &[
    ("SIZE_SHORT", "sz=12"),
    ("SIZE_PREFIX", "sz=12*"),
    ("SIZE_EXACT", "sz=123"),
    ("SIZE_1024", "sz=1024"),
    ("SIZE_2000", "sz=2000"),
];

/// Run the named TD against the golden catalog, or a size control against exact membership.
pub fn run_td(id: &str, pair: Pair) -> TdResult {
    run_with_uploads(id, pair).0
}

/// Collect handler inputs before another TD can reset the shared test site.
pub fn run_with_uploads(id: &str, pair: Pair) -> (TdResult, Vec<site::Upload>) {
    let _guard = harness_lock();
    collect_locked(id, pair, false)
}

/// Standalone retrieval control. Only the response grows. Keep the same upload.
pub fn run_extended_reply(id: &str, pair: Pair) -> (TdResult, Vec<site::Upload>) {
    assert!(matches!(id, "TD_COAP_BLOCK_02" | "TD_COAP_BLOCK_05"));
    let _guard = harness_lock();
    site::with_extended_reply(|| collect_locked(id, pair, true))
}

fn collect_locked(id: &str, pair: Pair, extended: bool) -> (TdResult, Vec<site::Upload>) {
    site::take_uploads();
    let mut result = run_locked(id, pair, extended);
    let calls = site::take_uploads();
    if id == "TD_COAP_BLOCK_05" && !calls.is_empty() {
        let packets = result.capture.snapshot();
        let numbers = packets.chunks_exact(2).filter_map(|pair| {
            let msg = coaptic::message::decode(&pair[0].bytes).ok()?;
            if msg.code() != Code::POST || msg.block1().is_some() || !msg.payload().is_empty() {
                return None;
            }
            Some(msg.block2()?.ok()?.num())
        });
        if !site::retrievals_witnessed(&calls, numbers) {
            let reason = result.error.get_or_insert_with(String::new);
            if !reason.is_empty() {
                reason.push_str(". ");
            }
            reason.push_str("handler retrieval without matching empty POST");
        }
    }
    (result, calls)
}

fn run_locked(id: &str, pair: Pair, extended: bool) -> TdResult {
    if let Some(reason) = catalog::skip_reason(id) {
        return TdResult {
            id: id.to_owned(),
            pair,
            error: Some(format!("SKIP: {reason}")),
            block_starts: Vec::new(),
            capture: Capture::new(),
        };
    }
    if pair.client == "coaptic"
        && pair.server == "coap-rs"
        && matches!(id, "TD_COAP_OBS_13" | "TD_COAP_OBS_14")
    {
        return crate::coap_rs::blocks::run(id, false);
    }
    if matches!(
        id,
        "TD_COAP_OBS_01"
            | "TD_COAP_OBS_04"
            | "TD_COAP_OBS_05"
            | "TD_COAP_OBS_06"
            | "TD_COAP_OBS_07"
            | "TD_COAP_OBS_08"
            | "TD_COAP_OBS_09"
            | "TD_COAP_OBS_10"
            | "TD_COAP_OBS_11"
            | "TD_COAP_OBS_12"
    ) && pair.client == "coaptic"
        && pair.server == "coap-rs"
    {
        let mut server = crate::coap_rs::CoapRsPeer::new();
        let mut client = crate::coaptic::CoapticPeer::new();
        let run = server.stock_observe_server(&mut client, id);
        // The server trace must include each mutation from the other publisher
        // and the server's quiet intervals, even if the client was silent.
        let capture = if matches!(
            id,
            "TD_COAP_OBS_04"
                | "TD_COAP_OBS_05"
                | "TD_COAP_OBS_06"
                | "TD_COAP_OBS_07"
                | "TD_COAP_OBS_08"
                | "TD_COAP_OBS_11"
                | "TD_COAP_OBS_12"
        ) {
            server.take_capture()
        } else {
            client.take_capture()
        };
        return grade_td(id, pair, run, capture, false);
    }
    let size_control = SIZE_CONTROLS.iter().find(|(name, _)| *name == id);
    // The stock coap-rs client has no wire tap. Capture at least one side for every pair.
    let discovery = catalog::LINK.contains(&id) || size_control.is_some();
    // CORE_31 already logs the adapter's raw ping. A second tap would
    // duplicate both datagrams. All other self-controls need the server tap.
    let self_tap = pair.client == "coap-rs"
        && (discovery
            || catalog::BLOCK.contains(&id)
            || (catalog::CORE.contains(&id) && id != "TD_COAP_CORE_31"));
    let server = if pair.server == "coap-rs" && (catalog::CONDITIONAL.contains(&id) || self_tap) {
        Ok(Box::new(crate::coap_rs::CoapRsPeer::logged_server()) as Box<dyn Peer>)
    } else {
        peer_by_name(pair.server)
    };
    let mut server = match server {
        Ok(p) => p,
        Err(e) => {
            return TdResult {
                id: id.to_owned(),
                pair,
                error: Some(e.0),
                block_starts: Vec::new(),
                capture: Capture::new(),
            };
        }
    };
    let mut client = match peer_by_name(pair.client) {
        Ok(p) => p,
        Err(e) => {
            return TdResult {
                id: id.to_owned(),
                pair,
                error: Some(e.0),
                block_starts: Vec::new(),
                capture: Capture::new(),
            };
        }
    };
    let addr = match server.start_server() {
        Ok(a) => a,
        Err(e) => {
            return TdResult {
                id: id.to_owned(),
                pair,
                error: Some(format!("start_server: {e}")),
                block_starts: Vec::new(),
                capture: Capture::new(),
            };
        }
    };
    // Record a lost request and its retry on one tap. Only the Coaptic
    // client has a native transport tap for these GETs.
    let loss = matches!(id, "TD_COAP_CORE_15" | "TD_COAP_CORE_16").then(|| {
        let tap = if pair.client == "coaptic" {
            client.take_capture()
        } else {
            server.take_capture()
        };
        tap.arm_request_loss();
        tap
    });
    let run = match size_control {
        Some((_, query)) => link(client.as_mut(), addr, &[*query]),
        None => drive_td(id, addr, client.as_mut(), server.as_mut()),
    };
    // coap-rs ACKs a separate CON before `send` returns, on its own socket.
    // The coaptic server records that ACK on a later poll. Wait until the
    // empty ACK is in the server log so the snapshot is the whole exchange.
    if matches!(
        id,
        "TD_COAP_CORE_09" | "TD_COAP_CORE_11" | "TD_COAP_CORE_16"
    ) {
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if exchange_has_response_ack(&client.take_capture(), &server.take_capture()) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    let capture = loss.unwrap_or_else(|| {
        // Keep one chronological tap for each transfer, including all continuations.
        if catalog::BLOCK.contains(&id) {
            return if pair.client == "coaptic" {
                client.take_capture()
            } else {
                server.take_capture()
            };
        }
        let capture = Capture::new();
        // OBS05/11 likewise need a single tap to recognize retransmissions.
        if !matches!(id, "TD_COAP_OBS_11" | "TD_COAP_OBS_05") {
            capture.extend_from(&client.take_capture());
        }
        capture.extend_from(&server.take_capture());
        capture
    });
    server.stop_server();
    if size_control.is_some() {
        return TdResult {
            id: id.to_owned(),
            pair,
            error: run.err().map(|e| e.0),
            block_starts: Vec::new(),
            capture,
        };
    }
    grade_td(id, pair, run, capture, extended)
}

fn grade_td(
    id: &str,
    pair: Pair,
    run: Result<(), PeerError>,
    capture: Capture,
    extended: bool,
) -> TdResult {
    let load = || {
        let mut catalog = Catalog::load()?;
        if extended {
            catalog
                .tds
                .get_mut(id)
                .and_then(|td| td.block.as_mut())
                .ok_or("missing transfer expectation")?
                .extended_reply = true;
        }
        Ok::<_, String>(catalog)
    };
    let error = match run {
        Ok(()) => match load().and_then(|mut c| {
            if catalog::LINK.contains(&id) && site::link_profile() != "historical" {
                // Only the typed profile changes the golden query spellings.
                for (key, value) in [
                    ("TD_COAP_LINK_02", "rt=type1"),
                    ("TD_COAP_LINK_04", "rt=type2"),
                    ("TD_COAP_LINK_05", "if=if*"),
                ] {
                    c.tds.get_mut(key).unwrap().coap[0].uri_query = Some(vec![value.to_owned()]);
                }
                c.tds.get_mut("TD_COAP_LINK_02").unwrap().coap[1].payload =
                    Some(crate::grade::ExpectPayload::Obj {
                        contains: Some("type1".to_owned()),
                        hex: None,
                    });
            }
            if matches!(id, "TD_COAP_OBS_07" | "TD_COAP_OBS_08") {
                if pair.server == "coap-rs" {
                    c.grade_stock_terminal(id, &capture)
                } else if capture.snapshot().len()
                    != if pair.client == pair.server { 32 } else { 16 }
                {
                    Err("terminal missing or extra tap".into())
                } else {
                    c.grade(id, &capture)
                }
            } else if id == "TD_COAP_OBS_05" && pair.server == "coap-rs" {
                c.grade_stock_off(&capture)
            } else if id == "TD_COAP_OBS_04" && pair.server == "coap-rs" {
                c.grade_stock_refresh(&capture)
            } else if id == "TD_COAP_OBS_04"
                && capture.snapshot().len() != if pair.client == pair.server { 24 } else { 12 }
            {
                Err("OBS04 missing or extra tap".into())
            } else if id == "TD_COAP_OBS_12" && pair.server == "coap-rs" {
                c.grade_stock_cancel(&capture)
            } else if id == "TD_COAP_OBS_06" && pair.server == "coap-rs" {
                c.grade_stock_restart(&capture)
            } else if id == "TD_COAP_OBS_11" && pair.server == "coap-rs" {
                c.grade_stock_loss(&capture)
            } else {
                c.grade(id, &capture)
            }
        }) {
            Ok(()) => None,
            Err(e) => Some(format!("grade: {e}")),
        },
        Err(e) if matches!(id, "TD_COAP_OBS_07" | "TD_COAP_OBS_08") && pair.server == "coap-rs" => {
            Some(
                match load().and_then(|c| c.grade_stock_terminal(id, &capture)) {
                    Ok(()) => e.0,
                    Err(wire) => format!("{}. Wire grade: {wire}", e.0),
                },
            )
        }
        Err(e) if id == "TD_COAP_OBS_05" && pair.server == "coap-rs" => {
            Some(match load().and_then(|c| c.grade_stock_off(&capture)) {
                Ok(()) => e.0,
                Err(wire) => format!("{}. Wire grade: {wire}", e.0),
            })
        }
        Err(e) if id == "TD_COAP_OBS_04" && pair.server == "coap-rs" => {
            Some(match load().and_then(|c| c.grade_stock_refresh(&capture)) {
                Ok(()) => e.0,
                Err(wire) => format!("{}. Wire grade: {wire}", e.0),
            })
        }
        Err(e)
            if matches!(
                id,
                "TD_COAP_BLOCK_03" | "TD_COAP_BLOCK_04" | "TD_COAP_BLOCK_05"
            ) =>
        {
            // Report both the application and the wire error when both fail.
            Some(match load().and_then(|c| c.grade(id, &capture)) {
                Ok(()) => e.0,
                Err(wire) => format!("{}. Wire grade: {wire}", e.0),
            })
        }
        Err(e) => Some(e.0),
    };
    TdResult {
        id: id.to_owned(),
        pair,
        error,
        block_starts: Vec::new(),
        capture,
    }
}

/// True when some datagram is an empty ACK of a CON 2.05.
fn exchange_has_response_ack(client: &Capture, server: &Capture) -> bool {
    let mut packets = client.snapshot();
    packets.extend(server.snapshot());
    let response_mid = packets.iter().find_map(|packet| {
        let bytes = packet.bytes.as_slice();
        (bytes.len() >= 4 && (bytes[0] >> 4) == 0x04 && bytes[1] == 0x45)
            .then_some(u16::from_be_bytes([bytes[2], bytes[3]]))
    });
    let Some(mid) = response_mid else {
        return false;
    };
    packets.iter().any(|packet| {
        let bytes = packet.bytes.as_slice();
        bytes.len() == 4
            && bytes[0] == 0x60
            && bytes[1] == 0
            && u16::from_be_bytes([bytes[2], bytes[3]]) == mid
    })
}

fn drive_td(
    id: &str,
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    match id {
        "TD_COAP_CORE_01" => basic(client, dest, ClientRequest::get(&["test"]), Code::CONTENT),
        "TD_COAP_CORE_02" => basic(
            client,
            dest,
            ClientRequest::request(Code::DELETE, &["test"]),
            Code::DELETED,
        ),
        "TD_COAP_CORE_03" => {
            let mut r = ClientRequest::request(Code::PUT, &["test"]);
            r.payload = site::TEST_BODY.to_vec();
            r.content_format = Some(0);
            basic(client, dest, r, Code::CHANGED)
        }
        "TD_COAP_CORE_04" | "TD_COAP_CORE_18" | "TD_COAP_CORE_19" => {
            let mut r = ClientRequest::request(Code::POST, &["test"]);
            r.payload = site::TEST_BODY.to_vec();
            r.content_format = Some(0);
            let got = client.send_request(dest, &r)?;
            expect_codes(id, got.code, &[Code::CREATED, Code::CHANGED])?;
            Ok(())
        }
        "TD_COAP_CORE_05" => {
            let mut r = ClientRequest::get(&["test"]);
            r.ty = Type::NonConfirmable;
            basic(client, dest, r, Code::CONTENT)
        }
        "TD_COAP_CORE_06" => {
            let mut r = ClientRequest::request(Code::DELETE, &["test"]);
            r.ty = Type::NonConfirmable;
            basic(client, dest, r, Code::DELETED)
        }
        "TD_COAP_CORE_07" => {
            let mut r = ClientRequest::request(Code::PUT, &["test"]);
            r.ty = Type::NonConfirmable;
            r.payload = site::TEST_BODY.to_vec();
            r.content_format = Some(0);
            basic(client, dest, r, Code::CHANGED)
        }
        "TD_COAP_CORE_08" => {
            let mut r = ClientRequest::request(Code::POST, &["test"]);
            r.ty = Type::NonConfirmable;
            r.payload = site::TEST_BODY.to_vec();
            r.content_format = Some(0);
            let got = client.send_request(dest, &r)?;
            expect_codes(id, got.code, &[Code::CREATED, Code::CHANGED])
        }
        "TD_COAP_CORE_09" | "TD_COAP_CORE_11" | "TD_COAP_CORE_17" => {
            separate_get(client, dest, id, Duration::from_secs(3))
        }
        "TD_COAP_CORE_10" | "TD_COAP_CORE_12" => {
            let mut r = ClientRequest::get(&["test"]);
            r.token_len = Some(if id == "TD_COAP_CORE_12" { 0 } else { 4 });
            let delivered = client.send_request(dest, &r)?;
            // This SDK has no client tap. The server has already recorded
            // its response by the time the client delivers it.
            let tap = if client.name() == "coap-rs" {
                server.take_capture()
            } else {
                client.take_capture()
            };
            let packets = tap.snapshot();
            if packets.len() != 2
                || delivered.payload != site::TEST_BODY
                || !crate::coap_rs::matches_delivery(&packets, 1, &delivered)
            {
                return Err(
                    format!("{id} application delivery does not match direct response").into(),
                );
            }
            Ok(())
        }
        "TD_COAP_CORE_13" => basic(
            client,
            dest,
            ClientRequest::get(&["seg1", "seg2", "seg3"]),
            Code::CONTENT,
        ),
        "TD_COAP_CORE_14" => {
            let mut r = ClientRequest::get(&["query"]);
            r.query = vec!["first=1".into(), "second=2".into(), "third=3".into()];
            basic(client, dest, r, Code::CONTENT)
        }
        "TD_COAP_CORE_15" => {
            let mut r = ClientRequest::get(&["test"]);
            r.timeout = Duration::from_secs(8);
            let got = client.send_request(dest, &r)?;
            expect_codes(id, got.code, &[Code::CONTENT])?;
            if got.payload != site::TEST_BODY {
                return Err(PeerError("CORE_15 payload".into()));
            }
            Ok(())
        }
        "TD_COAP_CORE_16" => separate_get(client, dest, id, Duration::from_secs(8)),
        "TD_COAP_CORE_20" => {
            for (format, body) in [(0, site::TEST_BODY), (41, site::XML_BODY)] {
                let mut request = ClientRequest::get(&["multi-format"]);
                request.accept = Some(format);
                let got = client.send_request(dest, &request)?;
                expect_codes(id, got.code, &[Code::CONTENT])?;
                if got.content_format != Some(format) || got.payload != body {
                    return Err(PeerError("CORE20 negotiated representation".into()));
                }
            }
            Ok(())
        }
        "TD_COAP_CORE_21" => {
            let first = client.send_request(dest, &ClientRequest::get(&["validate"]))?;
            expect_codes(id, first.code, &[Code::CONTENT])?;
            if first.etag.is_empty() {
                return Err(PeerError("CORE_21 expected ETag".into()));
            }
            let mut r = ClientRequest::get(&["validate"]);
            r.etag = first.etag.clone();
            let second = client.send_request(dest, &r)?;
            expect_codes(id, second.code, &[Code::VALID])?;
            if second.etag != first.etag || !second.payload.is_empty() {
                return Err("CORE21 valid cache response".into());
            }
            let mut update = ClientRequest::request(Code::PUT, &["validate"]);
            update.content_format = Some(0);
            update.payload = site::UPDATE_BODY.to_vec();
            expect_codes(
                id,
                client.send_request(dest, &update)?.code,
                &[Code::CHANGED],
            )?;
            let third = client.send_request(dest, &r)?;
            expect_codes(id, third.code, &[Code::CONTENT])?;
            if third.payload != site::UPDATE_BODY
                || third.etag.is_empty()
                || third.etag == first.etag
            {
                return Err("CORE21 changed representation/ETag".into());
            }
            Ok(())
        }
        "TD_COAP_CORE_22" => {
            let first = client.send_request(dest, &ClientRequest::get(&["validate"]))?;
            expect_codes(id, first.code, &[Code::CONTENT])?;
            if first.etag.is_empty() {
                return Err("CORE22 initial ETag".into());
            }
            let mut ok = ClientRequest::request(Code::PUT, &["validate"]);
            ok.payload = site::UPDATE_BODY.to_vec();
            ok.content_format = Some(0);
            ok.if_match = first.etag.clone();
            let got = client.send_request(dest, &ok)?;
            expect_codes(id, got.code, &[Code::CHANGED])?;
            let current = client.send_request(dest, &ClientRequest::get(&["validate"]))?;
            expect_codes(id, current.code, &[Code::CONTENT])?;
            if current.payload != site::UPDATE_BODY
                || current.etag.is_empty()
                || current.etag == first.etag
            {
                return Err("CORE22 update readback".into());
            }
            let mut concurrent = ClientRequest::request(Code::PUT, &["validate"]);
            concurrent.content_format = Some(0);
            concurrent.payload = site::CONCURRENT_BODY.to_vec();
            expect_codes(
                id,
                client.send_request(dest, &concurrent)?.code,
                &[Code::CHANGED],
            )?;
            let mut bad = ClientRequest::request(Code::PUT, &["validate"]);
            bad.content_format = Some(0);
            bad.payload = site::REFUSED_BODY.to_vec();
            bad.if_match = current.etag;
            let got = client.send_request(dest, &bad)?;
            expect_codes(id, got.code, &[Code::PRECONDITION_FAILED])?;
            let recovered = client.send_request(dest, &ClientRequest::get(&["validate"]))?;
            expect_codes(id, recovered.code, &[Code::CONTENT])?;
            if recovered.payload != site::CONCURRENT_BODY {
                return Err("CORE22 refused write changed resource".into());
            }
            Ok(())
        }
        "TD_COAP_CORE_23" => {
            let mut r = ClientRequest::request(Code::PUT, &["create1"]);
            r.if_none_match = true;
            r.content_format = Some(0);
            r.payload = site::UPDATE_BODY.to_vec();
            let got = client.send_request(dest, &r)?;
            expect_codes(id, got.code, &[Code::CREATED])?;
            r.payload = site::REFUSED_BODY.to_vec();
            expect_codes(
                id,
                client.send_request(dest, &r)?.code,
                &[Code::PRECONDITION_FAILED],
            )?;
            let recovered = client.send_request(dest, &ClientRequest::get(&["create1"]))?;
            expect_codes(id, recovered.code, &[Code::CONTENT])?;
            if recovered.payload != site::UPDATE_BODY {
                return Err("CORE23 failed creation changed resource".into());
            }
            Ok(())
        }
        "TD_COAP_CORE_31" => {
            let got = client.send_request(dest, &ClientRequest::ping())?;
            if !got.rst {
                return Err(PeerError(format!(
                    "CORE_31 expected RST, got {} {}",
                    got.ty, got.code
                )));
            }
            Ok(())
        }
        "TD_COAP_BLOCK_01" => block2(client, dest, true, 64),
        "TD_COAP_BLOCK_02" => block2(client, dest, false, 1024),
        "TD_COAP_BLOCK_03" => block1(client, dest, Code::PUT, &["large-update"], Code::CHANGED),
        "TD_COAP_BLOCK_04" => block1(client, dest, Code::POST, &["large-create"], Code::CREATED),
        "TD_COAP_BLOCK_05" => block1(client, dest, Code::POST, &["large-post"], Code::CHANGED),
        "TD_COAP_BLOCK_06" => block2(client, dest, true, 16),
        "TD_COAP_LINK_01" => link(client, dest, &[]),
        "TD_COAP_LINK_02" => link(client, dest, &["rt=Type1"]),
        "TD_COAP_LINK_03" => link(client, dest, &["rt=*"]),
        "TD_COAP_LINK_04" => link(client, dest, &["rt=Type2"]),
        "TD_COAP_LINK_05" => link(client, dest, &["if=If*"]),
        "TD_COAP_LINK_06" => link(client, dest, &["sz=*"]),
        "TD_COAP_LINK_07" => link(client, dest, &["href=/link1"]),
        "TD_COAP_LINK_08" => link(client, dest, &["href=/link*"]),
        "TD_COAP_LINK_09" => {
            link(client, dest, &[])?;
            let got = client.send_request(dest, &ClientRequest::get(&["path"]))?;
            expect_codes(id, got.code, &[Code::CONTENT])?;
            let target = check_hierarchy_payload(
                got.content_format,
                got.body.as_deref().unwrap_or(&got.payload),
            )?;
            let path: Vec<&str> = target.trim_start_matches('/').split('/').collect();
            let sub = client.send_request(dest, &ClientRequest::get(&path))?;
            expect_codes(id, sub.code, &[Code::CONTENT])?;
            if sub.payload != site::PATH_SUB1 {
                return Err(PeerError("LINK_09 /path/sub1 payload".into()));
            }
            Ok(())
        }
        id if id.starts_with("TD_COAP_OBS_") => observe(id, dest, client, server),
        id if id.starts_with("TD_COAP_DTLS_") => Err(PeerError(format!(
            "{id}: drive via runner::run_dtls (feature dtls)"
        ))),
        other => Err(PeerError(format!("no driver for {other}"))),
    }
}

fn basic(
    client: &mut dyn Peer,
    dest: SocketAddr,
    req: ClientRequest,
    want: Code,
) -> Result<(), PeerError> {
    let got = client.send_request(dest, &req)?;
    expect_codes("basic", got.code, &[want])
}

fn expect_codes(id: &str, got: Code, want: &[Code]) -> Result<(), PeerError> {
    if want.contains(&got) {
        Ok(())
    } else {
        Err(PeerError(format!(
            "{id}: got {got}, expected one of {want:?}"
        )))
    }
}

fn separate_get(
    client: &mut dyn Peer,
    dest: SocketAddr,
    id: &str,
    timeout: Duration,
) -> Result<(), PeerError> {
    let mut r = ClientRequest::get(&["separate"]);
    r.timeout = timeout;
    if id == "TD_COAP_CORE_17" {
        r.ty = Type::NonConfirmable;
    }
    r.token_len = Some(if id == "TD_COAP_CORE_11" { 8 } else { 4 });
    let got = client.send_request(dest, &r)?;
    expect_codes(id, got.code, &[Code::CONTENT])?;
    if got.payload != site::SEP_BODY {
        return Err(PeerError(format!(
            "{id}: payload {:?}",
            String::from_utf8_lossy(&got.payload)
        )));
    }
    Ok(())
}

fn block2(
    client: &mut dyn Peer,
    dest: SocketAddr,
    early: bool,
    size: u16,
) -> Result<(), PeerError> {
    let mut r = ClientRequest::get(&["large"]);
    if early {
        r.block2 = Some((0, false, size));
    }
    r.timeout = Duration::from_secs(20);
    let got = client.send_request(dest, &r)?;
    expect_codes("block2", got.code, &[Code::CONTENT])?;
    let body = got.body.as_deref().unwrap_or(&got.payload);
    let expect = site::response_body();
    if body != expect {
        return Err(PeerError(format!(
            "block2 assembled {} bytes, want {}",
            body.len(),
            expect.len()
        )));
    }
    Ok(())
}

fn block1(
    client: &mut dyn Peer,
    dest: SocketAddr,
    method: Code,
    path: &[&str],
    want: Code,
) -> Result<(), PeerError> {
    let mut r = ClientRequest::request(method, path);
    r.payload = site::large_body();
    r.content_format = Some(0);
    r.timeout = Duration::from_secs(20);
    let got = client.send_request(dest, &r)?;
    expect_codes("block1", got.code, &[want])?;
    site::check_upload(path[0], &r.payload)?;
    if path == ["large-post"] {
        let body = got.body.as_deref().unwrap_or(&got.payload);
        let expected = site::response_body();
        if body != expected {
            return Err(PeerError(format!(
                "BLOCK_05 response representation {} bytes, expected {}",
                body.len(),
                expected.len()
            )));
        }
    }
    Ok(())
}

fn link(client: &mut dyn Peer, dest: SocketAddr, query: &[&str]) -> Result<(), PeerError> {
    let mut r = ClientRequest::get(&[".well-known", "core"]);
    let profile = site::link_profile();
    let typed = profile != "historical";
    r.query = query
        .iter()
        .map(|s| {
            if typed {
                s.to_ascii_lowercase()
            } else {
                (*s).to_owned()
            }
        })
        .collect();
    // The paired plain controls change only the initial Block2 request.
    if profile != "plain" {
        r.block2 = Some((0, false, 64));
    }
    let got = client.send_request(dest, &r)?;
    expect_codes("link", got.code, &[Code::CONTENT])?;
    // Independent expected membership: do not reuse the server's filter.
    let indices: &[usize] = match query {
        [] => &[0, 1, 2, 3, 4, 5],
        ["rt=Type1"] => &[0, 2],
        ["rt=*"] => &[0, 1, 2, 3],
        ["rt=Type2"] => &[0, 1],
        ["if=If*"] => &[0, 1],
        ["sz=*"] => &[0, 5],
        ["sz=2000"] if typed => &[5],
        ["sz=1024"] if typed => &[],
        ["sz=12" | "sz=2000"] => &[],
        ["sz=12*" | "sz=123"] => &[0],
        ["sz=1024"] => &[5],
        ["href=/link1"] => &[1],
        ["href=/link*"] => &[1, 2, 3],
        _ => return Err(PeerError("link: unknown expected query".into())),
    };
    check_link_payload(
        got.content_format,
        got.body.as_deref().unwrap_or(&got.payload),
        indices,
    )
}

fn check_hierarchy_payload(format: Option<u16>, payload: &[u8]) -> Result<&str, PeerError> {
    if format != Some(40) {
        return Err(PeerError(
            "LINK_09: missing/incorrect child link content-format".into(),
        ));
    }
    let text = std::str::from_utf8(payload).map_err(|e| PeerError(e.to_string()))?;
    let mut children: Vec<&str> = text.split(',').collect();
    children.sort_unstable();
    if children != ["</path/sub1>", "</path/sub2>"] {
        return Err(PeerError(
            "LINK_09: missing, extra, duplicate or malformed child links".into(),
        ));
    }
    // Select the next request from the verified received representation.
    Ok(children[0]
        .strip_prefix('<')
        .unwrap()
        .strip_suffix('>')
        .unwrap())
}

fn check_link_payload(
    format: Option<u16>,
    payload: &[u8],
    indices: &[usize],
) -> Result<(), PeerError> {
    // A filter that matches nothing yields a zero-length representation.
    if indices.is_empty() && payload.is_empty() && matches!(format, None | Some(40)) {
        return Ok(());
    }
    if format != Some(40) {
        return Err(PeerError(
            "link: missing or incorrect application/link-format".into(),
        ));
    }
    let text = std::str::from_utf8(payload).map_err(|e| PeerError(e.to_string()))?;
    let mut actual: Vec<&str> = text.split(',').collect();
    let directory = if site::link_profile() == "historical" {
        site::LINK_CATALOG
    } else {
        site::TYPED_CATALOG
    };
    let mut expected: Vec<&str> = indices.iter().map(|i| directory[*i]).collect();
    actual.sort_unstable();
    expected.sort_unstable();
    if actual != expected {
        return Err(PeerError(format!(
            "link: expected {expected:?}, received {actual:?}"
        )));
    }
    Ok(())
}

fn observe(
    id: &str,
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if id == "TD_COAP_OBS_05" {
        return observe_client_off(dest, client, server);
    }
    if id == "TD_COAP_OBS_04" {
        return observe_server_reset(dest, client, server);
    }
    if id == "TD_COAP_OBS_14" {
        return observe_pumping(dest, client, server);
    }
    if id == "TD_COAP_OBS_13" {
        return observe_large(dest, client, server);
    }
    if id == "TD_COAP_OBS_11" {
        return observe_con_loss(dest, client, server);
    }
    if matches!(id, "TD_COAP_OBS_07" | "TD_COAP_OBS_08") {
        return observe_resource_terminal(id, dest, client, server);
    }
    if id == "TD_COAP_OBS_09" {
        return observe_resource_update(dest, client, server);
    }
    if matches!(id, "TD_COAP_OBS_10" | "TD_COAP_OBS_12") {
        return observe_owner_request(id, dest, client, server);
    }
    if id == "TD_COAP_OBS_06" {
        return observe_restart(dest, client, server);
    }
    if id == "TD_COAP_OBS_01" {
        return observe_con(dest, client, server);
    }
    if id == "TD_COAP_OBS_02" {
        return observe_non(dest, client, server);
    }
    let path: &[&str] = &["obs"];
    let mut reg = ClientRequest::get(path);
    reg.observe = Some(0);
    let first = client.send_request(dest, &reg)?;
    expect_codes(id, first.code, &[Code::CONTENT])?;
    match id {
        "TD_COAP_OBS_10" => {
            let _ = client.send_request(dest, &ClientRequest::get(path))?;
            server.notify(path, site::OBS_BODY_2)?;
            thread::sleep(Duration::from_millis(80));
            Ok(())
        }
        "TD_COAP_OBS_12" => {
            let mut off = ClientRequest::get(path);
            off.observe = Some(1);
            let _ = client.send_request(dest, &off)?;
            Ok(())
        }
        _ => {
            server.notify(path, site::OBS_BODY_2)?;
            thread::sleep(Duration::from_millis(80));
            Ok(())
        }
    }
}

fn observe_client_off(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: OBS05 requires controlled source and owner inspection".into(),
        ));
    }
    observe_con_at(dest, client, server, Some(0))?;
    let owner = client.local_addr().ok_or("missing client owner")?;
    let first = server.take_capture().snapshot();
    let registration = coaptic::message::decode(&first[0].bytes)
        .map_err(|error| format!("registration: {error:?}"))?;
    let token = registration.token().as_bytes().to_vec();
    if !server.observe_owner_present(owner, &token)? {
        return Err(PeerError("missing initial owner".into()));
    }
    // Keep the socket bound while OFF so no ACK, RST or OS error is sent.
    client.suspend_observe_client()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    server.update_observed(&["obs"], site::OBS_BODY_2)?;
    for attempt in 0..5 {
        loop {
            let count = server.take_capture().snapshot().len();
            if count == 7 + attempt {
                break;
            }
            if count > 7 + attempt || std::time::Instant::now() >= deadline {
                return Err(PeerError(format!(
                    "OBS05 attempt {attempt} capture count {count}"
                )));
            }
            thread::sleep(Duration::from_millis(5));
        }
        if attempt < 4 {
            let body = if attempt % 2 == 0 {
                site::OBS_BODY
            } else {
                site::OBS_BODY_2
            };
            let sent = server.take_capture().snapshot()[6 + attempt].t_ns;
            if server.signal_observed(&["obs"], body)? != 1 {
                return Err(PeerError("OBS05 signal lost owner".into()));
            }
            let completed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| PeerError("OBS05 clock".into()))?
                .as_nanos();
            if completed < sent || completed - sent > 1_000_000_000 {
                return Err("OBS05 late representation change".into());
            }
        }
    }
    while server.observe_owner_present(owner, &token)? {
        if std::time::Instant::now() >= deadline {
            return Err(PeerError("OBS05 owner did not expire".into()));
        }
        thread::sleep(Duration::from_millis(20));
    }
    let absent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| PeerError("OBS05 clock".into()))?
        .as_nanos();
    let packets = server.take_capture().snapshot();
    if packets.len() != 11
        || absent.saturating_sub(packets[10].t_ns)
            < crate::grade::client_off_timeout(packets[7].t_ns.saturating_sub(packets[6].t_ns))
    {
        return Err("OBS05 premature owner removal or unexpected traffic".into());
    }
    let before = packets.len();
    for body in [site::OBS_BODY, site::OBS_BODY_2, site::OBS_BODY] {
        if server.signal_observed(&["obs"], body)? != 0 {
            return Err(PeerError("OBS05 expired owner signaled".into()));
        }
        if server.probe_observed(body)? != 0 {
            return Err("OBS05 expired owner notified".into());
        }
        thread::sleep(Duration::from_secs(1));
        if server.take_capture().snapshot().len() != before {
            return Err(PeerError("OBS05 notification after final timeout".into()));
        }
    }
    let mut recovered = peer_by_name(client.name())?;
    observe_con_at(dest, recovered.as_mut(), server, Some(11))?;
    Ok(())
}

// Default Max-Age for these CON fixtures is 60 s, plus RFC7252 MAX_LATENCY
// of 100 s. Real elapsed time also exceeds RFC7641's 128 s reorder window.
pub(crate) const OBSERVE_RESET_WAIT: Duration = Duration::from_secs(160);
fn observe_server_reset(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: OBS04 requires same-endpoint reset and refresh controls"
                .into(),
        ));
    }
    let mut request = ClientRequest::get(&["obs"]);
    request.observe = Some(0);
    let initial = client.begin_observe(dest, &request)?;
    if initial.payload != site::OBS_BODY
        || !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), 1, &initial)
    {
        return Err(PeerError("OBS04 initial body".into()));
    }
    let client_endpoint = client.local_addr();
    for (index, body) in [(2, site::OBS_BODY_2), (4, site::OBS_BODY)] {
        server.notify_confirmable(&["obs"], body)?;
        let value = client.take_notification(Duration::from_secs(3))?;
        if value.payload != body
            || !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), index, &value)
        {
            return Err(PeerError("OBS04 initial notification".into()));
        }
        client.observe_quiet_for(Duration::from_millis(20))?;
    }
    server.reset_observe_server()?;
    if server.local_addr() != Some(dest) {
        return Err(PeerError("OBS04 changed server endpoint".into()));
    }
    server.notify_confirmable(&["obs"], site::OBS_BODY_2)?;
    // Poll continuously: any unwanted application delivery aborts the quiet interval.
    client.observe_quiet_for(OBSERVE_RESET_WAIT)?;
    let refreshed = client.request_on_observe(dest, &request)?;
    if refreshed.payload != site::OBS_BODY
        || !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), 7, &refreshed)
        || client.local_addr() != client_endpoint
    {
        return Err(PeerError("OBS04 refresh body/endpoint".into()));
    }
    for (index, body) in [(8, site::OBS_BODY_2), (10, site::OBS_BODY)] {
        server.notify_confirmable(&["obs"], body)?;
        let value = client.take_notification(Duration::from_secs(3))?;
        if value.payload != body
            || !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), index, &value)
        {
            return Err(PeerError("OBS04 renewed notification".into()));
        }
        client.observe_quiet_for(Duration::from_millis(20))?;
    }
    Ok(())
}

fn observe_pumping(
    mut dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: controlled pumping fixture requires a controlled Coaptic server".into(),
        ));
    }
    for (case, versions) in [[0, 1, 2], [1, 2, 1]].into_iter().enumerate() {
        if case != 0 {
            server.stop_server();
            dest = server.start_server()?;
        }
        server.update_pumping_observed(&["obs-pumping"], versions[0])?;
        let mut registration = ClientRequest::get(&["obs-pumping"]);
        registration.observe = Some(0);
        for (step, version) in versions.into_iter().enumerate() {
            let response = if step == 0 {
                client.begin_observe(dest, &registration)?
            } else {
                server.update_pumping_observed(&["obs-pumping"], version)?;
                client.take_notification(Duration::from_secs(3))?
            };
            let (body, etag) = site::observe_pumping(version).ok_or("invalid pumping version")?;
            if response.code != Code::CONTENT
                || response.content_format != Some(0)
                || response.body.as_deref().unwrap_or(&response.payload) != body
                || response.etag != [etag.to_vec()]
                || response.observe.is_none()
            {
                return Err(PeerError(format!(
                    "OBS14 incomplete case {case} step {step}"
                )));
            }
            // Observe complete application delivery before scheduling the next representation.
            client.observe_quiet_for(Duration::from_millis(20))?;
        }
    }
    Ok(())
}

fn observe_large(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: complete large Observe fixture requires a controlled Coaptic server".into(),
        ));
    }
    let mut registration = ClientRequest::get(&["obs-large"]);
    registration.observe = Some(0);
    for version in 0..=2 {
        let response = if version == 0 {
            client.begin_observe(dest, &registration)?
        } else {
            server.update_large_observed(&["obs-large"], version)?;
            client
                .take_notification(Duration::from_secs(3))
                .map_err(|error| {
                    PeerError(format!(
                        "{error}; server notification error: {:?}",
                        server.notification_error()
                    ))
                })?
        };
        let (body, etag) = site::observe_large(version).ok_or("invalid fixture version")?;
        if response.code != Code::CONTENT
            || response.content_format != Some(0)
            || response.body.as_deref().unwrap_or(&response.payload) != body
            || response.etag != [etag.to_vec()]
            || response.observe.is_none()
        {
            return Err(PeerError(format!(
                "OBS13 complete version {version}: {} bytes, observe {:?}, etag {:?}",
                response.body.as_deref().unwrap_or(&response.payload).len(),
                response.observe,
                response.etag
            )));
        }
    }
    Ok(())
}

fn observe_con_loss(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: controlled Observe loss requires server ACK-loss control".into(),
        ));
    }
    observe_con(dest, client, server)?;
    let endpoint = client.local_addr().ok_or("missing loss client endpoint")?;
    let initial = server.take_capture().snapshot();
    let registration =
        coaptic::message::decode(&initial[0].bytes).map_err(|e| format!("registration: {e:?}"))?;
    let token = registration.token().as_bytes().to_vec();
    let mut duplicate = false;
    let mut ack_sequence = None;
    let mut ack_datagram = None;
    for (ack_loss, payload) in [(false, site::OBS_BODY_2), (true, site::OBS_BODY)] {
        if ack_loss {
            server.arm_observe_loss(endpoint, &token, true)?;
        } else {
            client.arm_observe_loss(dest, &token, false)?;
        }
        let before = server.take_capture().snapshot().len();
        server.notify_confirmable(&["obs"], payload)?;
        if !ack_loss {
            client.observe_quiet_for(Duration::from_millis(100))?;
            if client.observe_losses() != 1 {
                return Err(PeerError("CON loss was not consumed".into()));
            }
        }
        let mut delivered = None;
        if ack_loss {
            let first = client.take_notification(Duration::from_secs(1))?;
            if first.payload != payload
                || first.ty != Type::Confirmable
                || first.code != Code::CONTENT
                || first.content_format != Some(0)
                || first.observe.is_none()
            {
                return Err(PeerError(
                    "ACK-loss original notification incomplete".into(),
                ));
            }
            client.observe_quiet_for(Duration::from_millis(100))?;
            if server.observe_losses() != 1 {
                return Err(PeerError("ACK loss was not consumed".into()));
            }
            ack_sequence = first.observe;
            ack_datagram = first.datagram;
            delivered = Some(first);
        }
        // Attempt another notification without changing stored resource state.
        // While the first CON remains outstanding, it must not bypass NSTART.
        server.notify_confirmable(
            &["obs"],
            if payload == site::OBS_BODY {
                site::OBS_BODY_2
            } else {
                site::OBS_BODY
            },
        )?;
        if !ack_loss {
            let recovered = client.take_notification(Duration::from_secs(4))?;
            if recovered.payload != payload
                || recovered.ty != Type::Confirmable
                || recovered.code != Code::CONTENT
                || recovered.content_format != Some(0)
                || recovered.observe.is_none()
            {
                return Err(PeerError(
                    "CON-loss recovered notification incomplete".into(),
                ));
            }
        }
        let expected = if ack_loss { 4 } else { 3 };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut settled = None;
        loop {
            let repeated = client.observe_during(Duration::from_millis(20))?;
            let packets = server.take_capture().snapshot();
            if let Some(repeated) = repeated {
                // Only a second complete application callback *after* the
                // server retransmitted the identical CON is this peer failure.
                // A different delivery or missing retry remains a harness error.
                if duplicate
                    || delivered.as_ref() != Some(&repeated)
                    || packets.len() < before + 3
                    || packets[before].bytes != packets[before + 2].bytes
                {
                    return Err("unexpected delivery during Observe loss recovery".into());
                }
                let retry = coaptic::message::decode(&packets[before + 2].bytes)
                    .map_err(|error| format!("invalid retry: {error:?}"))?;
                if repeated.datagram != Some((retry.message_id(), retry.token()))
                    || retry.observe().and_then(Result::ok) != repeated.observe
                    || retry.payload() != repeated.payload
                {
                    return Err("Observe callback did not match retry".into());
                }
                duplicate = true;
            }
            if packets.len() >= before + expected {
                // The SDK may emit its ACK before scheduling the callback.
                let since = settled.get_or_insert_with(std::time::Instant::now);
                if !ack_loss || since.elapsed() >= Duration::from_millis(100) {
                    break;
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(PeerError("Observe loss retry/ACK timeout".into()));
            }
        }
    }
    observe_con_notifications(dest, client, server)?;
    if client.local_addr() != Some(endpoint)
        || client.observe_losses() != 1
        || server.observe_losses() != 1
    {
        return Err(PeerError("Observe loss ownership/count changed".into()));
    }
    if client.name() == "coap-rs" {
        // The PCAP demonstrates retry and ACK ownership, but application
        // delivery must be recorded separately. Correlate both before logging.
        let capture = server.take_capture();
        Catalog::load()?.grade("TD_COAP_OBS_11", &capture)?;
        let packets = capture.snapshot();
        let sequence = ack_sequence.ok_or("missing ACK-loss delivery")?;
        let (mid, token) = ack_datagram.ok_or("missing ACK-loss SDK header")?;
        for index in [9, 11] {
            let wire = coaptic::message::decode(&packets[index].bytes)
                .map_err(|error| format!("invalid ACK-loss packet: {error:?}"))?;
            if (wire.message_id(), wire.token()) != (mid, token)
                || wire.observe().and_then(Result::ok) != Some(sequence)
            {
                return Err("ACK-loss callback and wire identity disagree".into());
            }
        }
        eprintln!(
            "obs11_callback client=coap-rs mid={} sequence={sequence} deliveries={}",
            mid.get(),
            1 + usize::from(duplicate)
        );
    }
    if duplicate {
        return Err(OBSERVE_DUPLICATE_DELIVERY.into());
    }
    Ok(())
}

fn observe_resource_terminal(
    id: &str,
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: terminal resource fixture requires controlled server mutation".into(),
        ));
    }
    observe_con_at(dest, client, server, Some(0))?;
    let endpoint = client.local_addr();
    let deleted = id == "TD_COAP_OBS_07";
    server.set_observed_state(&["obs"], if deleted { 1 } else { 2 })?;
    let terminal = client.take_notification(Duration::from_secs(1))?;
    if !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), 6, &terminal)
        || terminal.ty != Type::Confirmable
        || terminal.code
            != if deleted {
                Code::NOT_FOUND
            } else {
                Code::NOT_ACCEPTABLE
            }
        || terminal.observe.is_some()
        || !terminal.payload.is_empty()
    {
        return Err(PeerError("Observe terminal notification".into()));
    }
    let readback = client.request_on_observe(dest, &ClientRequest::get(&["obs"]))?;
    if !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), 9, &readback)
        || readback.ty != Type::Acknowledgement
        || readback.code
            != if deleted {
                Code::NOT_FOUND
            } else {
                Code::CONTENT
            }
        || readback.observe.is_some()
        || readback.content_format != if deleted { None } else { Some(42) }
        || readback.payload != if deleted { &[][..] } else { site::OBS_BODY_2 }
    {
        return Err(PeerError("Observe terminal fixture readback".into()));
    }
    let before = server.take_capture().snapshot().len();
    for body in [site::OBS_BODY, site::OBS_BODY_2, site::OBS_BODY] {
        if server.probe_observed(body)? != 0 {
            return Err("Observe terminal probe found an active observer".into());
        }
        client.observe_quiet_for(Duration::from_secs(1))?;
    }
    if server.take_capture().snapshot().len() != before {
        return Err(PeerError("Observe traffic after terminal response".into()));
    }
    server.set_observed_state(&["obs"], 0)?;
    // Wait for the owned mailbox command before the fresh registration.
    client.observe_quiet_for(Duration::from_millis(30))?;
    observe_con_at(dest, client, server, Some(10))?;
    if client.local_addr() != endpoint {
        return Err(PeerError(
            "Observe terminal recovery changed endpoint".into(),
        ));
    }
    Ok(())
}

fn observe_resource_update(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: OBS_09 needs controlled server resource mutation".into(),
        ));
    }
    observe_con(dest, client, server)?;
    let endpoint = client.local_addr();
    for body in [site::OBS_BODY_2, site::OBS_BODY] {
        server.update_observed(&["obs"], body)?;
        let notification = client.take_notification(Duration::from_secs(1))?;
        if notification.ty != Type::Confirmable
            || notification.code != Code::CONTENT
            || notification.content_format != Some(0)
            || notification.payload != body
            || notification.observe.is_none()
        {
            return Err(PeerError("OBS_09 complete updated notification".into()));
        }
        let readback = client.request_on_observe(dest, &ClientRequest::get(&["obs"]))?;
        if readback.ty != Type::Acknowledgement
            || readback.code != Code::CONTENT
            || readback.content_format != Some(0)
            || readback.payload != body
            || readback.observe.is_some()
            || client.local_addr() != endpoint
        {
            return Err(PeerError("OBS_09 actual resource readback".into()));
        }
    }
    Ok(())
}

fn observe_owner_request(
    id: &str,
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    observe_con(dest, client, server)?;
    let endpoint = client
        .local_addr()
        .ok_or("Observe client endpoint missing")?;
    let cancel = id == "TD_COAP_OBS_12";
    let mut request = ClientRequest::get(&["obs"]);
    if cancel {
        request.observe = Some(1);
    }
    let response = client.request_on_observe(dest, &request)?;
    if response.ty != Type::Acknowledgement
        || response.code != Code::CONTENT
        || response.payload != site::OBS_BODY
        || response.content_format != Some(0)
        || response.observe.is_some()
    {
        return Err(PeerError(format!(
            "{id} complete unrelated/cancellation response"
        )));
    }
    if client.local_addr() != Some(endpoint) {
        return Err(PeerError(format!("{id} request replaced client endpoint")));
    }
    if cancel {
        let before = server.take_capture().snapshot().len();
        for payload in [site::OBS_BODY, site::OBS_BODY_2, site::OBS_BODY] {
            server.notify_confirmable(&["obs"], payload)?;
            client.observe_quiet_for(Duration::from_secs(1))?;
        }
        if server.take_capture().snapshot().len() != before {
            return Err(PeerError(
                "OBS_12 server sent traffic after cancellation".into(),
            ));
        }
        observe_con(dest, client, server)?;
        if client.local_addr() != Some(endpoint) {
            return Err(PeerError("OBS_12 recovery changed endpoint".into()));
        }
    } else {
        observe_con_notifications(dest, client, server)?;
    }
    Ok(())
}

/// Stock observer sent a NON registration response without the required format.
pub const OBSERVE_SERVER_REGISTRATION: &str =
    "OBS_01 stock server returned NON on CON registration and omitted Content-Format";

/// The client received both changed values and read them back. The stock
/// observer still failed the initial response and notification format checks.
pub const OBSERVE_SERVER_UPDATE_REGISTRATION: &str =
    "OBS_09 stock server returned NON on CON registration and omitted Content-Format";

/// Both registrations failed their TD despite a matching reset and recovery.
pub const OBSERVE_SERVER_RESET_REGISTRATION: &str =
    "OBS_06 stock server returned NON on CON registration and omitted Content-Format";

/// The stock server failed registration, both retry windows and serialization.
pub const OBSERVE_SERVER_LOSS: &str = "OBS_11 stock server returned NON without Content-Format, neither retry within 5 s, overlapping CONs";

/// Both registrations failed their TD after explicit cancellation and recovery.
pub const OBSERVE_SERVER_CANCEL_REGISTRATION: &str =
    "OBS_12 stock server returned NON on CON registration and omitted Content-Format";

/// The plain GET and subsequent updates completed, but registration failed its TD.
pub const OBSERVE_SERVER_OWNER_REGISTRATION: &str =
    "OBS_10 stock server returned NON on CON registration and omitted Content-Format";

/// A matching empty ACK was observed after the client's registration was lost.
pub const OBSERVE_RESTART_ACK: &str =
    "OBS_06 restarted client acknowledged unknown CON instead of resetting it";
/// The SDK delivered a second callback after the same CON was retried.
pub const OBSERVE_DUPLICATE_DELIVERY: &str =
    "OBS_11 duplicate application delivery on ACK-loss retry (2 deliveries for one notification)";

fn observe_restart(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: OBS_06 needs a controlled CON server".into(),
        ));
    }
    observe_con(dest, client, server)?;
    let endpoint = client
        .local_addr()
        .ok_or("OBS_06 missing client endpoint")?;
    client.restart_observe_client()?;
    if client.local_addr() != Some(endpoint) {
        return Err(PeerError("OBS_06 restart changed endpoint".into()));
    }
    server.notify_confirmable(&["obs"], site::OBS_BODY_2)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        client.observe_quiet_for(Duration::from_millis(20))?;
        let packets = server.take_capture().snapshot();
        if packets.len() >= 8 {
            if crate::grade::restart_control(&packets)? == Type::Acknowledgement {
                return Err(OBSERVE_RESTART_ACK.into());
            }
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(PeerError(
                "OBS_06 restarted client did not reset notification".into(),
            ));
        }
    }
    let before = server.take_capture().snapshot().len();
    // Three independently scheduled updates after RST; each quiet interval exceeds
    // the server loop period. Recovery below proves the server remains responsive.
    for payload in [site::OBS_BODY, site::OBS_BODY_2, site::OBS_BODY] {
        server.notify_confirmable(&["obs"], payload)?;
        client.observe_quiet_for(Duration::from_secs(1))?;
    }
    if server.take_capture().snapshot().len() != before {
        return Err(PeerError("OBS_06 server sent traffic after reset".into()));
    }
    observe_con(dest, client, server)?;
    if client.local_addr() != Some(endpoint) {
        return Err(PeerError("OBS_06 recovery changed endpoint".into()));
    }
    Ok(())
}

fn observe_con(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    observe_con_at(dest, client, server, None)
}

fn observe_con_at(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
    start: Option<usize>,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError("SKIP: independent peer fixture gap #200: coap-rs server wrapper has no controlled CON notification source".into()));
    }
    let mut reg = ClientRequest::get(&["obs"]);
    reg.observe = Some(0);
    let first = client.begin_observe(dest, &reg)?;
    if start.is_some_and(|i| {
        !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), i + 1, &first)
    }) || first.ty != Type::Acknowledgement
        || first.code != Code::CONTENT
        || first.payload != site::OBS_BODY
        || first.content_format != Some(0)
        || first.observe.is_none()
    {
        return Err(PeerError("OBS_01 initial representation".into()));
    }
    observe_con_notifications_at(dest, client, server, start)
}

fn observe_con_notifications(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    observe_con_notifications_at(dest, client, server, None)
}

fn observe_con_notifications_at(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
    start: Option<usize>,
) -> Result<(), PeerError> {
    for (offset, payload) in [(2, site::OBS_BODY_2), (4, site::OBS_BODY)] {
        // Separate periodic state changes without accelerating caller time.
        thread::sleep(Duration::from_millis(20));
        server.notify_confirmable(&["obs"], payload)?;
        let next = client.take_notification(Duration::from_secs(3))?;
        if start.is_some_and(|i| {
            !crate::coap_rs::matches_delivery(&server.take_capture().snapshot(), i + offset, &next)
        }) || next.ty != Type::Confirmable
            || next.code != Code::CONTENT
            || next.payload != payload
            || next.content_format != Some(0)
            || next.observe.is_none()
        {
            return Err(PeerError("OBS_01 complete CON notification".into()));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            // The last server-sent CON must be settled before the next update.
            let packets = server.take_capture().snapshot();
            let notification = packets.iter().rev().find_map(|packet| {
                let p = coaptic::message::decode(&packet.bytes).ok()?;
                (packet.src == dest && p.ty() == Type::Confirmable && p.code() == Code::CONTENT)
                    .then_some(p.message_id())
            });
            if notification.is_some_and(|mid| {
                packets.iter().any(|packet| {
                    coaptic::message::decode(&packet.bytes).is_ok_and(|p| {
                        packet.dst == dest
                            && p.ty() == Type::Acknowledgement
                            && p.code() == Code::EMPTY
                            && p.message_id() == mid
                    })
                })
            }) {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(PeerError("OBS_01 notification ACK missing".into()));
            }
            client.poll(0)?;
            thread::sleep(Duration::from_millis(2));
        }
    }
    Ok(())
}

fn observe_non(
    dest: SocketAddr,
    client: &mut dyn Peer,
    server: &mut dyn Peer,
) -> Result<(), PeerError> {
    if server.name() != "coaptic" {
        return Err(PeerError(
            "SKIP: independent peer fixture gap #200: coap-rs server wrapper does not emit NON notifications"
                .into(),
        ));
    }
    let mut reg = ClientRequest::get(&["obs-non"]);
    reg.ty = Type::NonConfirmable;
    reg.observe = Some(0);
    reg.timeout = Duration::from_secs(3);
    let first = client.begin_observe(dest, &reg)?;
    expect_codes("TD_COAP_OBS_02", first.code, &[Code::CONTENT])?;
    if first.ty != Type::NonConfirmable || first.payload != site::OBS_BODY {
        return Err(PeerError("OBS_02 initial NON notification".into()));
    }
    if first.content_format != Some(0) {
        return Err(PeerError("OBS_02 initial content-format".into()));
    }
    let mut previous = first
        .observe
        .ok_or_else(|| PeerError("OBS_02 missing initial Observe sequence".into()))?;
    // The vendored TD repeats its notification steps. Require two later state
    // changes; registration plus a single update does not exercise that loop.
    for payload in [site::OBS_BODY_2, site::OBS_BODY] {
        // Respect the server's NON congestion hold before the next periodic
        // change. A one-shot notify during that hold may legitimately send zero.
        thread::sleep(Duration::from_millis(
            u64::from(coaptic::message::ObserveTransmission::NON_TIMEOUT_MS) + 20,
        ));
        server.notify(&["obs-non"], payload)?;
        let next = client.take_notification(Duration::from_secs(3))?;
        expect_codes("TD_COAP_OBS_02", next.code, &[Code::CONTENT])?;
        if next.ty != Type::NonConfirmable || next.payload != payload {
            return Err(PeerError("OBS_02 next NON notification".into()));
        }
        let sequence = next
            .observe
            .ok_or_else(|| PeerError("OBS_02 missing Observe sequence".into()))?;
        let delta = sequence.wrapping_sub(previous) & 0x00ff_ffff;
        if !(1..0x0080_0000).contains(&delta) {
            return Err(PeerError(format!(
                "OBS_02 sequence {previous} then {sequence}"
            )));
        }
        if next.content_format != first.content_format {
            return Err(PeerError("OBS_02 content-format".into()));
        }
        previous = sequence;
    }
    Ok(())
}

/// Run every in-scope TD on `pairs`. DTLS TDs need `feature = "dtls"`.
pub fn run_suite(ids: &[&str], pairs: &[Pair]) -> Vec<TdResult> {
    let mut out = Vec::new();
    for id in ids {
        if id.starts_with("TD_COAP_DTLS_") {
            #[cfg(feature = "dtls")]
            {
                out.extend(crate::dtls::run_dtls_pairs(id, pairs));
            }
            #[cfg(not(feature = "dtls"))]
            {
                for pair in pairs {
                    out.push(TdResult {
                        id: (*id).to_owned(),
                        pair: *pair,
                        error: Some(format!(
                            "SKIP: {}",
                            catalog::skip_reason(id).unwrap_or("dtls feature")
                        )),
                        block_starts: Vec::new(),
                        capture: Capture::new(),
                    });
                }
            }
            continue;
        }
        for pair in pairs {
            out.push(run_td(id, *pair));
        }
    }
    out
}

#[cfg(test)]
mod link_grade_tests {
    use super::*;

    #[test]
    fn hierarchy_refuses_partial_duplicate_extra_and_wrong_format() {
        let valid = b"</path/sub1>,</path/sub2>";
        assert_eq!(
            check_hierarchy_payload(Some(40), valid).unwrap(),
            "/path/sub1"
        );
        for format in [None, Some(0), Some(50)] {
            assert!(check_hierarchy_payload(format, valid).is_err());
        }
        for invalid in [
            "",
            "</path/sub1>",
            "</path/sub1>,</path/sub1>",
            "</path/sub1>,</path/sub2>,</other>",
            "</path/sub1>,</path/sub2",
        ] {
            assert!(check_hierarchy_payload(Some(40), invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn exact_discovery_refuses_missing_extra_duplicate_and_truncated_links() {
        let valid = site::LINK_CATALOG[1];
        check_link_payload(Some(40), valid.as_bytes(), &[1]).unwrap();
        for format in [None, Some(0), Some(50)] {
            assert!(check_link_payload(format, valid.as_bytes(), &[1]).is_err());
        }
        for invalid in [
            String::new(),
            valid[..valid.len() - 1].to_owned(),
            format!("{valid},{valid}"),
            format!("{valid},{}", site::LINK_CATALOG[3]),
        ] {
            assert!(check_link_payload(Some(40), invalid.as_bytes(), &[1]).is_err());
        }
    }
}
