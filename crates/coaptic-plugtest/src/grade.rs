//! Deterministic pcap grader: CoAP fields, wildcard MID / Token / ports / time.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;

use coaptic::message::{Code, ParsedMessage, Type, decode};
use serde::{Deserialize, Serialize};

use crate::pcap::{Capture, Packet};

/// One expected CoAP datagram (golden JSON).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExpectPacket {
    /// `CON` / `NON` / `ACK` / `RST`. Omit to accept any type.
    #[serde(default, rename = "type")]
    pub ty: Option<String>,
    /// `0.01`, `2.05`, or a list of acceptable codes.
    #[serde(default)]
    pub code: Option<ExpectCode>,
    /// `*` (any) or `echo` (same as the first request in this TD).
    #[serde(default)]
    pub mid: Option<String>,
    /// `*` or `echo`.
    #[serde(default)]
    pub token: Option<String>,
    /// Token length bounds (`{"min":1,"max":8}`).
    #[serde(default)]
    pub token_len: Option<ExpectRange>,
    /// Uri-Path segments that must be present (order matters).
    #[serde(default)]
    pub uri_path: Option<Vec<String>>,
    /// Uri-Query values that must be present (order matters).
    #[serde(default)]
    pub uri_query: Option<Vec<String>>,
    /// Content-Format numeric value, if required.
    #[serde(default)]
    pub content_format: Option<u16>,
    /// Observe: `register` / `deregister` / `present` / `absent`.
    #[serde(default)]
    pub observe: Option<String>,
    /// Block2: `{ "num": 0, "more": true }` (size is not graded).
    #[serde(default)]
    pub block2: Option<ExpectBlock>,
    /// Block1: same shape as [`block2`](Self::block2).
    #[serde(default)]
    pub block1: Option<ExpectBlock>,
    /// Location-Path segments that must appear.
    #[serde(default)]
    pub location_path: Option<Vec<String>>,
    /// Location-Query values that must appear.
    #[serde(default)]
    pub location_query: Option<Vec<String>>,
    /// `empty` / `nonempty` / exact UTF-8 / `{ "contains": "…" }`.
    #[serde(default)]
    pub payload: Option<ExpectPayload>,
    /// Accept option numeric value.
    #[serde(default)]
    pub accept: Option<u16>,
    /// If-None-Match present.
    #[serde(default)]
    pub if_none_match: Option<bool>,
}

/// One or many acceptable codes (`"2.05"` or `["2.01","2.04"]`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExpectCode {
    /// Single `class.detail` string.
    One(String),
    /// Any of these codes.
    Any(Vec<String>),
}

/// Block NUM / M. SZX is not graded (implementations pick legal sizes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExpectBlock {
    /// Block number, if required.
    #[serde(default)]
    pub num: Option<u32>,
    /// More flag, if required.
    #[serde(default)]
    pub more: Option<bool>,
    /// Block size in bytes must be at most this (early size negotiation).
    #[serde(default)]
    pub size_max: Option<u16>,
}

/// Inclusive length bounds. Absent ends are unbounded.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExpectRange {
    /// Minimum length.
    #[serde(default)]
    pub min: Option<usize>,
    /// Maximum length.
    #[serde(default)]
    pub max: Option<usize>,
}

/// Payload expectation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExpectPayload {
    /// `empty`, `nonempty`, or exact UTF-8.
    Word(String),
    /// Substring / hex.
    Obj {
        /// UTF-8 substring.
        #[serde(default)]
        contains: Option<String>,
        /// Exact bytes as hex (`636f7265`).
        #[serde(default)]
        hex: Option<String>,
    },
}

/// Optional DTLS handshake checks.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExpectDtls {
    /// `success` or `alert`.
    #[serde(default)]
    pub handshake: Option<String>,
    /// Cipher suite name that must appear in ClientHello (`TLS_PSK_WITH_AES_128_CCM_8`).
    #[serde(default)]
    pub client_hello_contains: Option<String>,
    /// Cipher suite selected in ServerHello.
    #[serde(default)]
    pub server_hello: Option<String>,
    /// Both directions sent ChangeCipherSpec and an epoch-1 handshake record.
    #[serde(default)]
    pub finished: bool,
}

/// Block-wise train checked against the capture, not only the first slice.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExpectBlockTrain {
    /// Standalone continuation profile, set by the runner before grading.
    #[serde(skip)]
    pub extended_reply: bool,
    /// `block2-early`, `block2-late`, `block1`, or `block1-then-block2`.
    pub kind: String,
    /// Uri-Path of the transfer.
    pub path: Vec<String>,
    /// Client's desired block size. Response sizes must be at most this.
    #[serde(default)]
    pub desired_size: Option<u16>,
    /// Minimum number of slices. Defaults to 2 (a one-block body is not a train).
    #[serde(default)]
    pub min_slices: Option<u32>,
    /// Final response code (`2.04`, `2.01`).
    #[serde(default)]
    pub final_code: Option<String>,
    /// Location-Path on the final response.
    #[serde(default)]
    pub location_path: Option<Vec<String>>,
}

/// Golden record for one TD.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExpectTd {
    /// CoAP datagrams in order (retransmits / extra ACKs may sit between).
    #[serde(default)]
    pub coap: Vec<ExpectPacket>,
    /// DTLS handshake (ignored when the TD is plaintext).
    #[serde(default)]
    pub dtls: Option<ExpectDtls>,
    /// Full block train (nums, M, size, payload lengths).
    #[serde(default)]
    pub block: Option<ExpectBlockTrain>,
    /// Fail if any ACK carries the request Message ID (NON separate response).
    #[serde(default)]
    pub no_request_ack: bool,
    /// Extra CoAP messages after the last expected one are allowed.
    ///
    /// CORE goldens omit this (default `false`) and assert type / token echo /
    /// CON↔ACK MID. Chatty suites (OBS notifications, Block trains, LINK
    /// follow-ups, DTLS) set it: client+server taps duplicate datagrams, and
    /// leftover trains exceed the grader's slack.
    #[serde(default)]
    pub allow_extra: bool,
}

/// Whole golden file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Catalog {
    /// TD id → expectation.
    #[serde(flatten)]
    pub tds: BTreeMap<String, ExpectTd>,
}

impl Catalog {
    /// Parse [`crate::CATALOG_JSON`].
    pub fn load() -> Result<Self, String> {
        serde_json::from_str(crate::CATALOG_JSON).map_err(|e| e.to_string())
    }

    /// Grade `capture` against `td`.
    pub fn grade(&self, td: &str, capture: &Capture) -> Result<(), String> {
        let expect = self
            .tds
            .get(td)
            .ok_or_else(|| format!("{td}: missing golden expectation"))?;
        grade_td(td, expect, capture)
    }

    /// Require the six publisher exchanges and the changed restart seed.
    pub fn grade_stock_refresh(&self, capture: &Capture) -> Result<(), String> {
        if !self.tds.contains_key("TD_COAP_OBS_04") {
            return Err("missing OBS04 expectation".into());
        }
        grade_refresh(&stock_refresh_observer(&capture.snapshot())?, true)
    }

    /// Grade OBS_06 only after checking all nine publisher exchanges and
    /// the three quiet intervals on the original, unfiltered server trace.
    pub fn grade_stock_restart(&self, capture: &Capture) -> Result<(), String> {
        let owner = stock_published_observer(&capture.snapshot(), true)?;
        self.grade("TD_COAP_OBS_06", &Capture::from_packets(owner))
    }

    /// Grade OBS_11 after the publisher and competing update checks.
    pub fn grade_stock_loss(&self, capture: &Capture) -> Result<(), String> {
        let owner = stock_loss_observer(&capture.snapshot(), true)?;
        self.grade("TD_COAP_OBS_11", &Capture::from_packets(owner))
    }

    /// Check the publisher, suspended route and the independent recovery
    /// endpoint before applying the common client-off retry rules.
    pub fn grade_stock_off(&self, capture: &Capture) -> Result<(), String> {
        let all = capture.snapshot();
        let owner = published_series(
            &all,
            "OBS_05",
            &[0, 4, 8, 12, 15, 18, 21, 24, 27, 29, 31, 35, 39],
            17,
        )?;
        // A late PUT can make a new, immediate notification look like a
        // timed retry. Require a completed early change for every retry.
        for (i, at) in [15, 18, 21, 24].into_iter().enumerate() {
            if all[at + 1].dst != all[0].src
                || all[at + 1].t_ns.saturating_sub(owner[i + 6].t_ns) > 1_000_000_000
            {
                return Err("OBS_05 late or unconfirmed change before retry".into());
            }
        }
        if all[27].t_ns.saturating_sub(owner[6].t_ns) < 96_000_000_000
            || [28, 30, 32]
                .iter()
                .any(|&i| all[i + 1].t_ns.saturating_sub(all[i].t_ns) < 1_000_000_000)
        {
            return Err("OBS_05 truncated timeout or quiet probes".into());
        }
        self.grade("TD_COAP_OBS_05", &Capture::from_packets(owner))
    }

    /// Verify resource mutation, subsequent publisher probes, quiet time
    /// and the complete observer timeline at the stock server.
    pub fn grade_stock_terminal(&self, id: &str, capture: &Capture) -> Result<(), String> {
        let deleted = match id {
            "TD_COAP_OBS_07" => true,
            "TD_COAP_OBS_08" => false,
            _ => return Err("unknown terminal scenario".into()),
        };
        let owner = stock_terminal_observer(&capture.snapshot(), deleted)?;
        self.grade(id, &Capture::from_packets(owner))
    }

    /// Grade OBS_12 for the stock coap-rs server. Always require the
    /// publisher evidence before applying the common observer checks.
    pub fn grade_stock_cancel(&self, capture: &Capture) -> Result<(), String> {
        let owner = stock_published_observer(&capture.snapshot(), false)?;
        self.grade("TD_COAP_OBS_12", &Capture::from_packets(owner))
    }
}

/// Grade one TD.
pub fn grade_td(td: &str, expect: &ExpectTd, capture: &Capture) -> Result<(), String> {
    let packets = capture.snapshot();
    // BERT shares a conceptual size with SZX 6. Inspect the actual UDP
    // encoding before converting either Block option to a byte count.
    for p in &packets {
        if (expect.dtls.is_none() || p.decrypted)
            && decode(&p.bytes).is_ok_and(|m| {
                m.options().any(|o| {
                    matches!(o.number().get(), 23 | 27)
                        && o.value().last().is_some_and(|v| v & 7 == 7)
                })
            })
        {
            return Err(format!("{td}: BERT is not a UDP block size"));
        }
    }
    if matches!(td, "TD_COAP_CORE_15" | "TD_COAP_CORE_16") {
        // One lost GET, one retry, then the complete piggybacked or separate exchange.
        let count = if td == "TD_COAP_CORE_15" { 3 } else { 5 };
        if capture.dropped_request() != Some(0)
            || packets.len() != count
            || packets.iter().any(|p| p.decrypted)
            || packets.windows(2).any(|p| p[0].t_ns > p[1].t_ns)
        {
            return Err(format!("{td}: incomplete single-tap loss evidence"));
        }
        let (first, retry) = (&packets[0], &packets[1]);
        if first.src != retry.src
            || first.dst != retry.dst
            || first.bytes != retry.bytes
            || first.t_ns == retry.t_ns
        {
            return Err(format!(
                "{td}: missing identical retry from original client"
            ));
        }
    }
    if crate::catalog::CORE.contains(&td)
        || crate::catalog::BLOCK.contains(&td)
        || crate::catalog::LINK.contains(&td)
    {
        grade_direct_ownership(td, &packets)?;
    }
    if crate::catalog::CONDITIONAL.contains(&td) {
        return grade_conditional(td, &packets);
    }
    if td == "TD_COAP_OBS_05" {
        grade_observe_client_off(&packets)?;
    }
    if td == "TD_COAP_OBS_04" {
        grade_observe_server_reset(&packets)?;
    }
    if td == "TD_COAP_OBS_14" {
        grade_observe_pumping(&packets)?;
    }
    if td == "TD_COAP_OBS_13" {
        grade_observe_large(&packets)?;
    }
    if td == "TD_COAP_OBS_11" {
        grade_observe_loss(&packets)?;
    }
    if matches!(td, "TD_COAP_OBS_07" | "TD_COAP_OBS_08") {
        grade_observe_terminal(&packets, td == "TD_COAP_OBS_07")?;
    }
    if td == "TD_COAP_OBS_09" {
        grade_observe_update(&packets)?;
    }
    if matches!(td, "TD_COAP_OBS_10" | "TD_COAP_OBS_12") {
        grade_observe_owner_request(&packets, td == "TD_COAP_OBS_12")?;
    }
    if td == "TD_COAP_OBS_06" {
        grade_observe_restart(&packets)?;
    }
    if td == "TD_COAP_OBS_01" {
        // Compare notification MIDs within the server direction. The
        // catalog's separate-response "fresh" compares against the client GET.
        grade_confirmable_observe(&packets)?;
    }
    if let Some(ref dtls) = expect.dtls {
        grade_dtls(td, dtls, &packets)?;
    }
    if let Some(ref block) = expect.block {
        grade_block_train(td, block, &packets)?;
    }
    let coap: Vec<(usize, ParsedView)> = packets
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            if expect.dtls.is_some() && !p.decrypted {
                // Prefer decrypted CoAP when DTLS is in play; skip handshake records.
                return None;
            }
            ParsedView::decode(&p.bytes).map(|v| (i, v))
        })
        .collect();

    let mut echo_mid: Option<u16> = None;
    let mut echo_tok: Option<Vec<u8>> = None;
    let mut prev_mid: Option<u16> = None;
    let mut prev_observe: Option<u32> = None;
    // `cursor` is an index into the filtered `coap` list, not a raw packet
    // index. Non-CoAP records (DTLS, garbage) must not skip real replies.
    let mut cursor = 0usize;
    for (step, exp) in expect.coap.iter().enumerate() {
        let mut found = None;
        for (list_i, view) in coap.iter().map(|(_, v)| v).enumerate().skip(cursor) {
            if match_packet(
                view,
                exp,
                echo_mid,
                echo_tok.as_deref(),
                prev_mid,
                prev_observe,
            ) {
                found = Some((list_i, view.clone()));
                cursor = list_i + 1;
                break;
            }
        }
        let Some((_idx, view)) = found else {
            return Err(format!(
                "{td} step {step}: no CoAP datagram matched {exp:?} (saw {} after cursor {cursor})",
                describe_remaining(&coap, cursor)
            ));
        };
        if echo_mid.is_none()
            && (view.code.is_request() || (view.code.is_empty() && view.ty == Type::Confirmable))
        {
            echo_mid = Some(view.mid);
            echo_tok = Some(view.token.clone());
        }
        prev_mid = Some(view.mid);
        if let Some(seq) = view.observe {
            prev_observe = Some(seq);
        }
    }
    if expect.no_request_ack {
        if let Some(mid) = echo_mid {
            if coap
                .iter()
                .any(|(_, view)| view.ty == Type::Acknowledgement && view.mid == mid)
            {
                return Err(format!(
                    "{td}: NON separate response was acknowledged (MID {mid})"
                ));
            }
        }
    }
    if !expect.allow_extra {
        let leftover: Vec<_> = coap
            .iter()
            .skip(cursor)
            .filter(|(_, v)| !v.code.is_empty() || v.ty == Type::Reset)
            .collect();
        if leftover.len() > 4 {
            return Err(format!(
                "{td}: {n} leftover CoAP datagrams (set allow_extra if this TD is chatty)",
                n = leftover.len()
            ));
        }
    }
    Ok(())
}

/// Check the single direct exchange used by the three token fixtures.
/// A length mismatch identifies a missing test stimulus only when the
/// captured requests unambiguously describe the same unprotected GET.
pub fn check_token_fixture(td: &str, packets: &[Packet]) -> Result<(), TokenFixtureError> {
    use TokenFixtureError::{ConflictingCapture, WrongTokenLength};
    let lengths = match td {
        "TD_COAP_CORE_10" | "TD_COAP_CORE_11" => 1..=8,
        "TD_COAP_CORE_12" => 0..=0,
        _ => return Ok(()),
    };
    let first = packets.first().ok_or(ConflictingCapture)?;
    let get = decode(&first.bytes).map_err(|_| ConflictingCapture)?;
    if first.src == first.dst || get.ty() != Type::Confirmable || get.code() != Code::GET {
        return Err(ConflictingCapture);
    }
    let separate = td == "TD_COAP_CORE_11";
    let mut response = None;
    let mut first_ack = u128::MAX;
    let mut first_reply = u128::MAX;
    // Client and server taps are concatenated. Compare first observations
    // across both taps so a later retry cannot hide an early separate reply.
    for p in packets {
        if p.decrypted {
            return Err(ConflictingCapture);
        }
        let msg = decode(&p.bytes).map_err(|_| ConflictingCapture)?;
        let from_client = (p.src, p.dst) == (first.src, first.dst);
        let from_server = (p.src, p.dst) == (first.dst, first.src);
        if msg.code().is_request() {
            if !from_client || p.bytes != first.bytes {
                return Err(ConflictingCapture);
            }
        } else if msg.code().is_response() {
            if !from_server || *response.get_or_insert(&p.bytes) != &p.bytes {
                return Err(ConflictingCapture);
            }
            first_reply = first_reply.min(p.t_ns);
        } else if separate && msg.code().is_empty() && msg.ty() == Type::Acknowledgement {
            if from_server && msg.message_id() == get.message_id() {
                first_ack = first_ack.min(p.t_ns);
            } else if !from_client {
                return Err(ConflictingCapture);
            }
        } else {
            return Err(ConflictingCapture);
        }
    }
    if separate && first_reply != u128::MAX && first_ack >= first_reply {
        return Err(ConflictingCapture);
    }
    if !lengths.contains(&get.token().as_bytes().len()) {
        return Err(WrongTokenLength);
    }
    Ok(())
}

/// A wrong stimulus has a narrower interpretation than a failed exchange.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenFixtureError {
    /// The available requests agree but did not exercise the selected length.
    WrongTokenLength,
    /// The capture is inconsistent with one direct fixture exchange.
    ConflictingCapture,
}

/// Bind captured replies/control messages to actual requests, not matching bytes
/// from an unrelated endpoint. Direct UDP fixtures have one server per run.
fn grade_direct_ownership(td: &str, packets: &[Packet]) -> Result<(), String> {
    check_token_fixture(td, packets).map_err(|error| format!("{td}: {error:?}"))?;
    let parsed = packets
        .iter()
        .map(|p| decode(&p.bytes).map_err(|e| format!("invalid direct UDP capture: {e:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let first = parsed
        .iter()
        .position(|m| m.code().is_request() || (m.code().is_empty() && m.ty() == Type::Confirmable))
        .ok_or("missing direct request")?;
    let server = packets[first].dst;
    for (packet, message) in packets.iter().zip(&parsed) {
        if packet.src == packet.dst {
            return Err("self-addressed capture".into());
        }
        if message.code().is_request()
            || (message.code().is_empty() && message.ty() == Type::Confirmable)
        {
            if packet.dst != server {
                return Err("request addressed to a different server".into());
            }
            continue;
        }
        let matched = packets.iter().zip(&parsed).any(|(prior, request)| {
            if prior.src != packet.dst || prior.dst != packet.src || prior.t_ns > packet.t_ns {
                return false;
            }
            if message.code().is_empty() {
                return request.ty() == Type::Confirmable
                    && request.message_id() == message.message_id();
            }
            packet.src == server
                && request.code().is_request()
                && request.token() == message.token()
                && (message.ty() != Type::Acknowledgement
                    || request.message_id() == message.message_id())
        });
        if !matched {
            return Err("reply/control has no matching endpoint owner".into());
        }
        if message.code().is_empty()
            && (!message.token().as_bytes().is_empty()
                || !message.payload().is_empty()
                || message.options().next().is_some())
        {
            return Err("empty control carries token/options/payload".into());
        }
    }
    Ok(())
}

/// Short conditional workflows, including application-state readback.
fn grade_conditional(td: &str, packets: &[Packet]) -> Result<(), String> {
    let methods: &[Code] = match td {
        "TD_COAP_CORE_20" => &[Code::GET, Code::GET],
        "TD_COAP_CORE_21" => &[Code::GET, Code::GET, Code::PUT, Code::GET],
        "TD_COAP_CORE_22" => &[
            Code::GET,
            Code::PUT,
            Code::GET,
            Code::PUT,
            Code::PUT,
            Code::GET,
        ],
        _ => &[Code::PUT, Code::PUT, Code::GET],
    };
    let codes: &[Code] = match td {
        "TD_COAP_CORE_20" => &[Code::CONTENT, Code::CONTENT],
        "TD_COAP_CORE_21" => &[Code::CONTENT, Code::VALID, Code::CHANGED, Code::CONTENT],
        "TD_COAP_CORE_22" => &[
            Code::CONTENT,
            Code::CHANGED,
            Code::CONTENT,
            Code::CHANGED,
            Code::PRECONDITION_FAILED,
            Code::CONTENT,
        ],
        _ => &[Code::CREATED, Code::PRECONDITION_FAILED, Code::CONTENT],
    };
    // The runner concatenates whole endpoint logs. Never globally
    // deduplicate datagrams, which could hide a missing or extra step.
    let count = methods.len() * 2;
    if ![count, count * 2].contains(&packets.len()) {
        return Err(format!("{td}: missing or extra literal transaction"));
    }
    let (ordered, other) = packets.split_at(count);
    // The saved PCAP has microsecond precision. Ties cannot establish
    // event order or distinguish a second tap from a partial copy.
    let time = |p: &Packet| p.t_ns / 1000;
    if packets.iter().any(|p| p.decrypted) {
        return Err(format!("{td}: expected unprotected captures"));
    }
    if packets
        .chunks_exact(count)
        .any(|tap| tap.windows(2).any(|p| time(&p[0]) >= time(&p[1])))
        || time(&ordered[count - 1]).saturating_sub(time(&ordered[0])) >= 247_000_000
    {
        return Err(format!("{td}: inconclusive short workflow timing"));
    }
    // Coaptic clients use eight-byte tokens and record a client tap.
    // The coap-rs fixture uses an empty token and only a server tap.
    let token_len = if other.is_empty() { 0 } else { 8 };
    if !other.is_empty() {
        for (i, (client, server)) in ordered.iter().zip(other).enumerate() {
            let (sent, received) = if i % 2 == 0 {
                (client, server)
            } else {
                (server, client)
            };
            if (sent.src, sent.dst, &sent.bytes) != (received.src, received.dst, &received.bytes) {
                return Err(format!("{td}: endpoint captures disagree"));
            }
            if time(sent) >= time(received) {
                return Err(format!("{td}: inconclusive endpoint timing"));
            }
        }
    }
    let messages = ordered
        .iter()
        .map(|p| decode(&p.bytes).map_err(|e| format!("conditional capture: {e:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let path = match td {
        "TD_COAP_CORE_20" => "multi-format",
        "TD_COAP_CORE_23" => "create1",
        _ => "validate",
    };
    let mut assigned = HashSet::new();
    for (i, pair) in messages.chunks_exact(2).enumerate() {
        let (request, response) = (&pair[0], &pair[1]);
        // Each step is a new exchange well inside EXCHANGE_LIFETIME.
        // CORE_22 names CMID4 twice. Apply RFC 7252 §4.4 per endpoint pair.
        let owner = &ordered[i * 2];
        if !assigned.insert((owner.src, owner.dst, request.message_id().get())) {
            return Err(format!("{td}: reused request MID on the same endpoints"));
        }
        // These four fixture workflows use one literal path and no
        // additional routing, representation or block options.
        let expected_request: &[u16] = match (td, i) {
            ("TD_COAP_CORE_20", _) => &[11, 17],
            ("TD_COAP_CORE_21", 1 | 3) => &[4, 11],
            ("TD_COAP_CORE_22", 1 | 4) => &[1, 11, 12],
            ("TD_COAP_CORE_23", 0 | 1) => &[5, 11, 12],
            _ if methods[i] == Code::PUT => &[11, 12],
            _ => &[11],
        };
        let expected_response: &[u16] = match codes[i] {
            Code::VALID => &[4],
            Code::CONTENT if matches!(td, "TD_COAP_CORE_21" | "TD_COAP_CORE_22") => &[4, 12],
            Code::CONTENT => &[12],
            _ => &[],
        };
        for (message, numbers) in [(request, expected_request), (response, expected_response)] {
            if !message
                .options()
                .map(|o| o.number().get())
                .eq(numbers.iter().copied())
                || message.options().any(|o| match o.number().get() {
                    1 | 4 => !(1..=8).contains(&o.value().len()),
                    5 => !o.value().is_empty(),
                    12 | 17 => o.value().len() > 2,
                    _ => false,
                })
            {
                return Err(format!("{td}: transaction {i} unexpected options"));
            }
        }
        if request.ty() != Type::Confirmable
            || request.token().as_bytes().len() != token_len
            || request.code() != methods[i]
            || request.uri_path().collect::<Vec<_>>() != [Ok(path)]
            || response.ty() != Type::Acknowledgement
            || response.code() != codes[i]
            || response.message_id() != request.message_id()
            || response.token() != request.token()
            || ordered[i * 2].src != ordered[i * 2 + 1].dst
            || ordered[i * 2].dst != ordered[i * 2 + 1].src
        {
            return Err(format!("{td}: transaction {i} identity/code"));
        }
        if request.code() == Code::PUT
            && request.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
        {
            return Err("PUT Content-Format".into());
        }
        if request.code() == Code::GET && !request.payload().is_empty() {
            return Err("GET payload".into());
        }
        if response.code() != Code::CONTENT && !response.payload().is_empty() {
            return Err("unexpected conditional response body".into());
        }
        if response.code() == Code::CONTENT
            && td != "TD_COAP_CORE_20"
            && response.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
        {
            return Err("expected text/plain conditional representation".into());
        }
    }
    let tags = |i: usize| messages[i].etag().map(|v| v.to_vec()).collect::<Vec<_>>();
    let matches = |i: usize| {
        messages[i]
            .if_match()
            .map(|v| v.to_vec())
            .collect::<Vec<_>>()
    };
    let body = |i: usize, expected: &[u8]| -> Result<(), String> {
        if messages[i].payload() != expected {
            return Err(format!("{td}: payload at {i}"));
        }
        Ok(())
    };
    match td {
        "TD_COAP_CORE_20" => {
            for (i, format, payload) in [
                (0, 0, crate::site::TEST_BODY),
                (2, 41, crate::site::XML_BODY),
            ] {
                if messages[i].accept().and_then(Result::ok).map(u16::from) != Some(format)
                    || messages[i + 1]
                        .content_format()
                        .and_then(Result::ok)
                        .map(u16::from)
                        != Some(format)
                {
                    return Err("CORE20 negotiated format".into());
                }
                body(i + 1, payload)?;
            }
        }
        "TD_COAP_CORE_21" => {
            if !tags(0).is_empty()
                || tags(1).len() != 1
                || tags(2) != tags(1)
                || tags(3) != tags(1)
                || tags(6) != tags(1)
                || tags(7).len() != 1
                || tags(7) == tags(1)
            {
                return Err("CORE21 ETag lifecycle".into());
            }
            body(1, crate::site::TEST_BODY)?;
            body(4, crate::site::UPDATE_BODY)?;
            body(7, crate::site::UPDATE_BODY)?;
        }
        "TD_COAP_CORE_22" => {
            if !tags(0).is_empty()
                || tags(1).len() != 1
                || matches(2) != tags(1)
                || tags(5).len() != 1
                || tags(5) == tags(1)
                || !matches(6).is_empty()
                || matches(8) != tags(5)
                || tags(11).len() != 1
                || tags(11) == tags(5)
                || tags(11) == tags(1)
            {
                return Err("CORE22 conditional ETag lifecycle".into());
            }
            body(1, crate::site::TEST_BODY)?;
            body(2, crate::site::UPDATE_BODY)?;
            body(5, crate::site::UPDATE_BODY)?;
            body(6, crate::site::CONCURRENT_BODY)?;
            body(8, crate::site::REFUSED_BODY)?;
            body(11, crate::site::CONCURRENT_BODY)?;
        }
        _ => {
            if !messages[0].if_none_match() || !messages[2].if_none_match() {
                return Err("CORE23 If-None-Match".into());
            }
            body(0, crate::site::UPDATE_BODY)?;
            body(2, crate::site::REFUSED_BODY)?;
            body(5, crate::site::UPDATE_BODY)?;
        }
    }
    Ok(())
}

/// Five real CON attempts, updated source representations, final timeout and recovery.
fn grade_observe_client_off(ordered: &[Packet]) -> Result<(), String> {
    if ordered.windows(2).any(|w| w[0].t_ns > w[1].t_ns) || ordered.iter().any(|p| p.decrypted) {
        return Err("OBS05 requires an ordered unprotected server trace".into());
    }
    if ordered.len() != 17 {
        return Err("OBS05 requires seventeen server-tap packets".into());
    }
    grade_confirmable_observe(&ordered[..6])?;
    grade_confirmable_observe(&ordered[11..])?;
    let parse = |index: usize| {
        decode(&ordered[index].bytes).map_err(|error| format!("OBS05 packet{index}: {error:?}"))
    };
    let initial = parse(0)?;
    let refresh = parse(11)?;
    let client = ordered[0].src;
    let server = ordered[0].dst;
    if ordered[11].dst != server || ordered[11].src == client || refresh.token() == initial.token()
    {
        return Err("OBS05 fresh recovery owner".into());
    }
    let mut mids = HashSet::new();
    mids.insert(parse(2)?.message_id());
    mids.insert(parse(4)?.message_id());
    let mut previous = parse(4)?
        .observe()
        .and_then(Result::ok)
        .ok_or("OBS05 initial sequence")?;
    let first_interval = ordered[7].t_ns.saturating_sub(ordered[6].t_ns);
    // Bound capture/poll scheduling uncertainty explicitly: 25ms in the first
    // measured interval, scaled with backoff, plus 100ms at each later capture.
    let timing_slack = |multiple: u128| 25_000_000 * multiple + 100_000_000;
    for attempt in 0..5 {
        let index = 6 + attempt;
        let message = parse(index)?;
        let seq = message
            .observe()
            .and_then(Result::ok)
            .ok_or("OBS05 retry Observe")?;
        let body = if attempt % 2 == 0 {
            crate::site::OBS_BODY_2
        } else {
            crate::site::OBS_BODY
        };
        if ordered[index].src != server
            || ordered[index].dst != client
            || message.ty() != Type::Confirmable
            || message.code() != Code::CONTENT
            || message.token() != initial.token()
            || !mids.insert(message.message_id())
            || message.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
            || message.block2().is_some()
            || message.payload() != body
            || seq != ((previous + 1) & 0x00ff_ffff)
        {
            return Err("OBS05 updated complete CON owner/representation".into());
        }
        previous = seq;
        if attempt > 0 {
            let elapsed = ordered[index].t_ns.saturating_sub(ordered[index - 1].t_ns);
            let lower = (2u128 << (attempt - 1)) * 1_000_000_000;
            let upper = (3u128 << (attempt - 1)) * 1_000_000_000 + 1_000_000_000;
            // Caller milliseconds and socket capture straddle the send operation.
            if elapsed + 5_000_000 < lower || elapsed > upper {
                return Err("OBS05 retry outside retained real backoff bounds".into());
            }
            let multiple = 1u128 << (attempt - 1);
            if elapsed.abs_diff(first_interval * multiple) > timing_slack(multiple) {
                return Err("OBS05 retry changed the retained randomized timeout".into());
            }
        }
    }
    if ordered[11].t_ns.saturating_sub(ordered[10].t_ns)
        < client_off_timeout(first_interval).saturating_add(3_000_000_000)
    {
        return Err("OBS05 recovery before final timeout and three quiet probes".into());
    }
    Ok(())
}

// The final timeout precedes every quiet probe. Use the same lower bound
// at the live owner query and at the server tap, with capture slack.
pub(crate) fn client_off_timeout(first_interval: u128) -> u128 {
    (32_000_000_000u128 - 5_000_000).max(
        first_interval
            .saturating_mul(16)
            .saturating_sub(500_000_000),
    )
}

/// Same-token recovery after real elapsed Max-Age plus MAX_LATENCY.
fn grade_observe_server_reset(packets: &[Packet]) -> Result<(), String> {
    match packets.len() {
        12 => grade_refresh(packets, false),
        24 => {
            // The self pair appends a server tap to the client tap.
            // A retransmission is evidence, never an extra copy to discard.
            let (client, server) = packets.split_at(12);
            refresh_taps(client, server)?;
            // Arrival jitter is not evidence of a short server send interval.
            refresh_wait(client)?;
            grade_refresh(server, false)
        }
        _ => Err("OBS04 requires one or two complete ordered taps".into()),
    }
}

pub(crate) fn refresh_taps(client: &[Packet], server: &[Packet]) -> Result<(), String> {
    observe_taps(client, server, 12)
}

pub(crate) fn observe_taps(
    client: &[Packet],
    server: &[Packet],
    count: usize,
) -> Result<(), String> {
    if client.len() != count
        || server.len() != count
        || client.windows(2).any(|w| w[0].t_ns > w[1].t_ns)
        || server.windows(2).any(|w| w[0].t_ns > w[1].t_ns)
    {
        return Err("Observe incomplete or disordered taps".into());
    }
    for (a, b) in client.iter().zip(server) {
        let (sent, received) = if a.src == client[0].src {
            (a, b)
        } else {
            (b, a)
        };
        if a.decrypted
            || b.decrypted
            || a.src != b.src
            || a.dst != b.dst
            || a.bytes != b.bytes
            || sent.t_ns >= received.t_ns
        {
            return Err("Observe inconsistent taps".into());
        }
    }
    Ok(())
}

pub(crate) fn stock_refresh_observer(all: &[Packet]) -> Result<Vec<Packet>, String> {
    let owner = published_series(all, "OBS_04", &[0, 4, 8, 12, 16, 20], 12)?;
    if all[14].t_ns.saturating_sub(all[13].t_ns) < crate::runner::OBSERVE_RESET_WAIT.as_nanos() {
        return Err("OBS04 refresh too early after restart PUT".into());
    }
    Ok(owner)
}

fn grade_refresh(ordered: &[Packet], changed_seed: bool) -> Result<(), String> {
    if ordered.len() != 12
        || ordered.iter().any(|p| p.decrypted)
        || ordered.windows(2).any(|w| w[0].t_ns > w[1].t_ns)
    {
        return Err("OBS04 incomplete or disordered observation".into());
    }
    let initial = decode(&ordered[0].bytes).map_err(|e| format!("OBS04 initial: {e:?}"))?;
    let refresh = decode(&ordered[6].bytes).map_err(|e| format!("OBS04 refresh: {e:?}"))?;
    let last = decode(&ordered[4].bytes).map_err(|e| format!("OBS04 last notification: {e:?}"))?;
    let restarted =
        decode(&ordered[7].bytes).map_err(|e| format!("OBS04 restarted response: {e:?}"))?;
    if ordered[6].src != ordered[0].src
        || ordered[6].dst != ordered[0].dst
        || refresh.token() != initial.token()
        || refresh.message_id() == initial.message_id()
        || initial.options().collect::<Vec<_>>() != refresh.options().collect::<Vec<_>>()
        || initial.payload() != refresh.payload()
        || !initial.payload().is_empty()
    {
        return Err("OBS04 same endpoint, token and request identity refresh".into());
    }
    refresh_wait(ordered)?;
    if restarted.observe() != Some(Ok(0)) || last.observe() != Some(Ok(2)) {
        return Err("OBS04 reset sequence was not exercised".into());
    }
    refresh_grade_series(ordered, changed_seed)
}

fn refresh_wait(ordered: &[Packet]) -> Result<(), String> {
    let last = decode(&ordered[4].bytes).map_err(|_| "OBS04 last notification")?;
    let max_age = match last.max_age() {
        Some(Ok(age)) => age,
        None => 60,
        Some(Err(_)) => return Err("OBS04 malformed Max-Age".into()),
    };
    let wait_ns = (u128::from(max_age) + 100) * 1_000_000_000;
    if ordered[6].t_ns.saturating_sub(ordered[4].t_ns) < wait_ns {
        return Err("OBS04 refresh before real Max-Age plus MAX_LATENCY".into());
    }
    Ok(())
}

fn refresh_grade_series(ordered: &[Packet], changed_seed: bool) -> Result<(), String> {
    // RFC 7252 sections 4.4 and 4.8.2. Check the sender's CONs across
    // the reset. Client GETs and the ACKs echoing them have a separate scope.
    let mut faults = Vec::new();
    for i in [2, 4] {
        for j in [8, 10] {
            let a = decode(&ordered[i].bytes).map_err(|_| "OBS04 initial change")?;
            let b = decode(&ordered[j].bytes).map_err(|_| "OBS04 renewed change")?;
            if ordered[i].src == ordered[j].src
                && ordered[i].dst == ordered[j].dst
                && a.ty() == Type::Confirmable
                && b.ty() == Type::Confirmable
                && a.message_id() == b.message_id()
                && ordered[j].t_ns - ordered[i].t_ns < 247_000_000_000
            {
                faults.push(format!(
                    "server CON MID {} reused within 247 s",
                    a.message_id().get()
                ));
            }
        }
    }
    for (phase, data, flip) in [
        ("initial", &ordered[..6], false),
        ("renewed", &ordered[6..], changed_seed),
    ] {
        if let Err(e) = grade_confirmable_series(data, flip) {
            faults.push(format!("{phase} {e}"));
        }
    }
    if faults.is_empty() {
        Ok(())
    } else {
        Err(format!("OBS04 {}", faults.join(", ")))
    }
}

/// Both independently reset initial-size cases and mixed notification forms.
fn grade_observe_pumping(packets: &[Packet]) -> Result<(), String> {
    let mut ordered = packets.to_vec();
    ordered.sort_by_key(|p| p.t_ns);
    let mut seen = HashSet::new();
    ordered.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    if ordered.len() != 18 {
        return Err("OBS14 requires both initial-size runs (18 unique datagrams)".into());
    }
    let parse =
        |i: usize| decode(&ordered[i].bytes).map_err(|e| format!("OBS14 packet {i}: {e:?}"));
    let mut cursor = 0;
    let mut old_token = None;
    for versions in [[0, 1, 2], [1, 2, 1]] {
        let registration = parse(cursor)?;
        let client = ordered[cursor].src;
        let server = ordered[cursor].dst;
        if client == server
            || registration.ty() != Type::Confirmable
            || registration.code() != Code::GET
            || registration.uri_path().collect::<Vec<_>>() != [Ok("obs-pumping")]
            || registration.observe() != Some(Ok(0))
            || registration.token().is_empty()
            || old_token == Some(registration.token())
            || !registration.payload().is_empty()
        {
            return Err("OBS14 fresh registration identity".into());
        }
        old_token = Some(registration.token());
        cursor += 1;
        let mut previous = None;
        let mut server_mids = HashSet::new();
        let mut client_mids = HashSet::new();
        client_mids.insert(registration.message_id());
        for (step, version) in versions.into_iter().enumerate() {
            let (body, etag) =
                crate::site::observe_pumping(version).ok_or("OBS14 fixture version")?;
            let large = body.len() > 1024;
            let first = parse(cursor)?;
            let seq = first
                .observe()
                .and_then(Result::ok)
                .ok_or("OBS14 missing Observe")?;
            if seq > 0x00ff_ffff
                || previous.is_some_and(|old| {
                    let d = seq.wrapping_sub(old) & 0x00ff_ffff;
                    d == 0 || d >= 0x0080_0000
                })
            {
                return Err("OBS14 Observe progression".into());
            }
            previous = Some(seq);
            if ordered[cursor].src != server
                || ordered[cursor].dst != client
                || first.ty()
                    != if step == 0 {
                        Type::Acknowledgement
                    } else {
                        Type::Confirmable
                    }
                || first.code() != Code::CONTENT
                || first.token() != registration.token()
                || first.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
                || first.etag().collect::<Vec<_>>() != [etag]
                || first.max_age() != Some(Ok(5))
                || first.payload() != if large { &body[..1024] } else { body }
                || (!large && first.block2().is_some())
                || first
                    .block2()
                    .and_then(Result::ok)
                    .map(|b| (b.num(), b.more(), b.size()))
                    != if large { Some((0, true, 1024)) } else { None }
            {
                return Err("OBS14 complete initial/notification representation".into());
            }
            cursor += 1;
            if step == 0 {
                if first.message_id() != registration.message_id() {
                    return Err("OBS14 initial ACK MID".into());
                }
            } else {
                let ack = parse(cursor)?;
                if !server_mids.insert(first.message_id())
                    || ordered[cursor].src != client
                    || ordered[cursor].dst != server
                    || !ack.is_empty_ack()
                    || ordered[cursor].bytes.len() != 4
                    || ack.message_id() != first.message_id()
                {
                    return Err("OBS14 CON ACK ownership".into());
                }
                cursor += 1;
            }
            if large {
                let request = parse(cursor)?;
                let response = parse(cursor + 1)?;
                if ordered[cursor].src != client
                    || ordered[cursor].dst != server
                    || request.ty() != Type::Confirmable
                    || request.code() != Code::GET
                    // RFC 7959 §3.4 reserves the registration token for notifications.
                    || request.token() == registration.token()
                    || !client_mids.insert(request.message_id())
                    || request.uri_path().collect::<Vec<_>>() != [Ok("obs-pumping")]
                    || request.observe().is_some()
                    || !request.payload().is_empty()
                    || request
                        .block2()
                        .and_then(Result::ok)
                        .map(|b| (b.num(), b.more(), b.size()))
                        != Some((1, false, 1024))
                    || ordered[cursor + 1].src != server
                    || ordered[cursor + 1].dst != client
                    || response.ty() != Type::Acknowledgement
                    || response.code() != Code::CONTENT
                    || response.message_id() != request.message_id()
                    || response.token() != request.token()
                    || response.observe().is_some()
                    || response.content_format()
                        != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
                    || response.etag().collect::<Vec<_>>() != [etag]
                    || response.max_age() != Some(Ok(5))
                    || response
                        .block2()
                        .and_then(Result::ok)
                        .map(|b| (b.num(), b.more(), b.size()))
                        != Some((1, false, 1024))
                    || response.payload() != &body[1024..]
                {
                    return Err("OBS14 complete remaining Block2 representation".into());
                }
                cursor += 2;
            }
        }
    }
    if cursor != ordered.len() {
        return Err("OBS14 incomplete cases".into());
    }
    Ok(())
}

/// Complete fixed-size Block2 registration and two later CON representations.
fn grade_observe_large(packets: &[Packet]) -> Result<(), String> {
    let mut ordered = packets.to_vec();
    ordered.sort_by_key(|p| p.t_ns);
    let mut seen = HashSet::new();
    ordered.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    if ordered.len() != 12 {
        return Err("OBS13 requires twelve unique datagrams".into());
    }
    let parse =
        |i: usize| decode(&ordered[i].bytes).map_err(|e| format!("OBS13 packet {i}: {e:?}"));
    let registration = parse(0)?;
    let client = ordered[0].src;
    let server = ordered[0].dst;
    if client == server
        || registration.ty() != Type::Confirmable
        || registration.code() != Code::GET
        || registration.token().is_empty()
        || registration.uri_path().collect::<Vec<_>>() != [Ok("obs-large")]
        || registration.observe() != Some(Ok(0))
        || !registration.payload().is_empty()
    {
        return Err("OBS13 registration identity".into());
    }
    let mut previous = None;
    let mut client_mids = HashSet::new();
    let mut server_mids = HashSet::new();
    client_mids.insert(registration.message_id());
    for (version, first_index, request_index) in [(0, 1, 2), (1, 4, 6), (2, 8, 10)] {
        let (body, etag) = crate::site::observe_large(version).ok_or("OBS13 fixture version")?;
        let first = parse(first_index)?;
        let request = parse(request_index)?;
        let last = parse(request_index + 1)?;
        let seq = first
            .observe()
            .and_then(Result::ok)
            .ok_or("OBS13 block-zero Observe")?;
        if seq > 0x00ff_ffff
            || previous.is_some_and(|old| {
                let d = seq.wrapping_sub(old) & 0x00ff_ffff;
                d == 0 || d >= 0x0080_0000
            })
        {
            return Err("OBS13 sequence progression".into());
        }
        previous = Some(seq);
        if first.ty()
            != if version == 0 {
                Type::Acknowledgement
            } else {
                Type::Confirmable
            }
            || first.token() != registration.token()
            || first
                .block2()
                .and_then(Result::ok)
                .map(|b| (b.num(), b.more(), b.size()))
                != Some((0, true, 1024))
        {
            return Err("OBS13 first block identity/shape".into());
        }
        if version == 0 {
            if first.message_id() != registration.message_id() {
                return Err("OBS13 initial ACK MID".into());
            }
        } else {
            let ack = parse(first_index + 1)?;
            if !server_mids.insert(first.message_id())
                || ordered[first_index + 1].src != client
                || ordered[first_index + 1].dst != server
                || !ack.is_empty_ack()
                || ordered[first_index + 1].bytes.len() != 4
                || ack.message_id() != first.message_id()
            {
                return Err("OBS13 CON acknowledgement".into());
            }
        }
        if ordered[request_index].src != client
            || ordered[request_index].dst != server
            || request.ty() != Type::Confirmable
            || request.code() != Code::GET
            // RFC 7959 §3.4 reserves the registration token for notifications.
            || request.token() == registration.token()
            || !client_mids.insert(request.message_id())
            || request.uri_path().collect::<Vec<_>>() != [Ok("obs-large")]
            || request.observe().is_some()
            || !request.payload().is_empty()
            || request
                .block2()
                .and_then(Result::ok)
                .map(|b| (b.num(), b.more(), b.size()))
                != Some((1, false, 1024))
            || last.ty() != Type::Acknowledgement
            || last.message_id() != request.message_id()
            || last.token() != request.token()
            || last.observe().is_some()
            || last
                .block2()
                .and_then(Result::ok)
                .map(|b| (b.num(), b.more(), b.size()))
                != Some((1, false, 1024))
        {
            return Err("OBS13 complete follow-up identity/shape".into());
        }
        for (index, response, slice) in [
            (first_index, first, &body[..1024]),
            (request_index + 1, last, &body[1024..]),
        ] {
            if ordered[index].src != server
                || ordered[index].dst != client
                || response.code() != Code::CONTENT
                || response.content_format()
                    != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
                || response.etag().collect::<Vec<_>>() != [etag]
                || response.max_age() != Some(Ok(5))
                || response.payload() != slice
            {
                return Err("OBS13 representation body/metadata".into());
            }
        }
    }
    Ok(())
}

/// Single-server tap: retries remain repeated datagrams, never deduplicated.
fn grade_observe_loss(packets: &[Packet]) -> Result<(), String> {
    let mut ordered = packets.to_vec();
    ordered.sort_by_key(|p| p.t_ns);
    if ordered.len() != 17 {
        return Err("OBS11 requires seventeen server-tap datagrams".into());
    }
    grade_confirmable_observe(&ordered[..6])?;
    for indices in [[6, 8, 9, 12], [13, 14, 15, 16]] {
        let mut segment = ordered[..2].to_vec();
        for index in indices {
            segment.push(ordered[index].clone());
        }
        grade_confirmable_observe(&segment)?;
    }
    for (original, retry, ack) in [(6, 7, 8), (9, 11, 12)] {
        if ordered[original].bytes != ordered[retry].bytes
            || ordered[original].src != ordered[retry].src
            || ordered[original].dst != ordered[retry].dst
            || ordered[retry].t_ns <= ordered[original].t_ns
            // Measure the profile deadline from the original server send.
            // The live polling grace period cannot extend this bound.
            || ordered[retry].t_ns - ordered[original].t_ns > 5_000_000_000
        {
            return Err("OBS11 missing, late or changed retry".into());
        }
        if ack == 12
            && (ordered[10].bytes != ordered[12].bytes
                || ordered[10].src != ordered[12].src
                || ordered[10].dst != ordered[12].dst)
        {
            return Err("OBS11 lost ACK/recovery ACK ownership".into());
        }
    }
    for index in [3, 5, 8, 10, 12, 14, 16] {
        if ordered[index].bytes.len() != 4 {
            return Err("OBS11 ACK must be empty".into());
        }
    }
    let mut mids = HashSet::new();
    let mut previous = None;
    for index in [2, 4, 6, 9, 13, 15] {
        let p = decode(&ordered[index].bytes).map_err(|e| format!("OBS11 notification: {e:?}"))?;
        if !mids.insert(p.message_id()) {
            return Err("OBS11 distinct notification MID reused".into());
        }
        let seq = p
            .observe()
            .and_then(Result::ok)
            .ok_or("OBS11 missing sequence")?;
        if let Some(old) = previous {
            let delta = seq.wrapping_sub(old) & 0x00ff_ffff;
            if delta == 0 || delta >= 0x0080_0000 {
                return Err("OBS11 new notification sequence progression".into());
            }
        }
        previous = Some(seq);
    }
    Ok(())
}

/// Terminal notification, persisted resource read-back, and fresh recovery.
/// The runner separately checks timed silence and application non-delivery.
fn grade_observe_terminal(packets: &[Packet], deleted: bool) -> Result<(), String> {
    let ordered = match packets.len() {
        16 => packets,
        32 => {
            let (client, server) = packets.split_at(16);
            observe_taps(client, server, 16)?;
            // The three waits start after the client receives the readback.
            // A delayed response can leave a sufficient gap only on the server.
            if client[10].t_ns.saturating_sub(client[9].t_ns) < 3_000_000_000 {
                return Err("Observe terminal incomplete client quiet time".into());
            }
            server
        }
        _ => return Err("Observe terminal requires one or two full taps".into()),
    };
    if ordered.iter().any(|p| p.decrypted)
        || ordered.windows(2).any(|w| w[0].t_ns > w[1].t_ns)
        || ordered[10].t_ns.saturating_sub(ordered[9].t_ns) < 3_000_000_000
    {
        return Err("Observe terminal order or incomplete quiet time".into());
    }
    let mut assigned = HashSet::new();
    for p in ordered {
        let msg = decode(&p.bytes).map_err(|_| "terminal datagram")?;
        if msg.ty() == Type::Confirmable && !assigned.insert((p.src, p.dst, msg.message_id())) {
            return Err("Observe terminal reused sender MID".into());
        }
    }
    grade_confirmable_observe(&ordered[..6])?;
    grade_confirmable_observe(&ordered[10..])?;
    let parse = |i: usize| decode(&ordered[i].bytes).map_err(|e| format!("terminal {i}: {e:?}"));
    let registration = parse(0)?;
    let terminal = parse(6)?;
    let ack = parse(7)?;
    let request = parse(8)?;
    let reply = parse(9)?;
    let client = ordered[0].src;
    let server = ordered[0].dst;
    if ordered[6].src != server
        || ordered[6].dst != client
        || terminal.ty() != Type::Confirmable
        || terminal.code()
            != if deleted {
                Code::NOT_FOUND
            } else {
                Code::NOT_ACCEPTABLE
            }
        || terminal.token() != registration.token()
        || terminal.observe().is_some()
        || terminal.options().next().is_some()
        || !terminal.payload().is_empty()
        || terminal.message_id() == parse(2)?.message_id()
        || terminal.message_id() == parse(4)?.message_id()
    {
        return Err("Observe terminal ownership/code/options".into());
    }
    if ordered[7].src != client
        || ordered[7].dst != server
        || ack.ty() != Type::Acknowledgement
        || !ack.code().is_empty()
        || ack.message_id() != terminal.message_id()
        || ordered[7].bytes.len() != 4
    {
        return Err("Observe terminal ACK".into());
    }
    if ordered[8].src != client
        || ordered[8].dst != server
        || request.ty() != Type::Confirmable
        || request.code() != Code::GET
        || request.uri_path().collect::<Vec<_>>() != [Ok("obs")]
        || request.options().count() != 1
        || !request.payload().is_empty()
        || request.token().is_empty()
        || request.token() == registration.token()
        || request.message_id() == registration.message_id()
        || ordered[9].src != server
        || ordered[9].dst != client
        || reply.ty() != Type::Acknowledgement
        || reply.message_id() != request.message_id()
        || reply.token() != request.token()
        || reply.code()
            != if deleted {
                Code::NOT_FOUND
            } else {
                Code::CONTENT
            }
        // The readback is a separate GET and may carry cache metadata
        // (RFC 7252 section 5.10.5), including on an error response.
        || matches!(reply.max_age(), Some(Err(_)))
        || reply.options().count() != usize::from(!deleted) + usize::from(reply.max_age().is_some())
        || reply.content_format()
            != if deleted {
                None
            } else {
                Some(Ok(coaptic::message::ContentFormat::OCTET_STREAM))
            }
        || reply.payload()
            != if deleted {
                &[][..]
            } else {
                crate::site::OBS_BODY_2
            }
    {
        return Err("Observe persisted resource readback".into());
    }
    if ordered[10].src != client
        || ordered[10].dst != server
        || parse(10)?.token() == registration.token()
    {
        return Err("Observe fresh same-endpoint recovery".into());
    }
    Ok(())
}

/// Actual resource update: CON delivery plus an independent GET read-back per value.
fn grade_observe_update(packets: &[Packet]) -> Result<(), String> {
    let mut ordered = packets.to_vec();
    ordered.sort_by_key(|p| p.t_ns);
    let mut seen = HashSet::new();
    ordered.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    if ordered.len() != 14 {
        return Err("OBS_09 requires fourteen unique datagrams".into());
    }
    grade_confirmable_observe(&ordered[..6])?;
    let mut updated = ordered[..2].to_vec();
    updated.extend_from_slice(&ordered[6..8]);
    updated.extend_from_slice(&ordered[10..12]);
    grade_confirmable_observe(&updated)?;
    check_update_readbacks(&ordered)
}

fn check_update_readbacks(ordered: &[Packet]) -> Result<(), String> {
    let parse =
        |i: usize| decode(&ordered[i].bytes).map_err(|e| format!("OBS_09 packet {i}: {e:?}"));
    let registration = parse(0)?;
    if registration.options().count() != 2 || !registration.payload().is_empty() {
        return Err("OBS_09 unexpected registration options or body".into());
    }
    let previous = parse(4)?
        .observe()
        .and_then(Result::ok)
        .ok_or("OBS_09 previous sequence")?;
    let next = parse(6)?
        .observe()
        .and_then(Result::ok)
        .ok_or("OBS_09 updated sequence")?;
    let delta = next.wrapping_sub(previous) & 0x00ff_ffff;
    if delta == 0 || delta >= 0x0080_0000 {
        return Err("OBS_09 sequence progression".into());
    }
    for (i, body) in [(8, crate::site::OBS_BODY_2), (12, crate::site::OBS_BODY)] {
        let request = parse(i)?;
        let reply = parse(i + 1)?;
        if ordered[i].src != ordered[0].src
            || ordered[i].dst != ordered[0].dst
            || request.ty() != Type::Confirmable
            || request.code() != Code::GET
            || request.uri_path().collect::<Vec<_>>() != [Ok("obs")]
            || request.options().count() != 1
            || !request.payload().is_empty()
            || request.observe().is_some()
            || request.token().is_empty()
            || request.token() == registration.token()
            || request.message_id() == registration.message_id()
            || (i == 12
                && (request.token() == parse(8)?.token()
                    || request.message_id() == parse(8)?.message_id()))
        {
            return Err("OBS_09 read-back request identity".into());
        }
        if ordered[i + 1].src != ordered[0].dst
            || ordered[i + 1].dst != ordered[0].src
            || reply.ty() != Type::Acknowledgement
            || reply.code() != Code::CONTENT
            || reply.message_id() != request.message_id()
            || reply.token() != request.token()
            || reply.observe().is_some()
            || reply.payload() != body
            || reply.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
        {
            return Err("OBS_09 complete changed resource read-back".into());
        }
    }
    Ok(())
}

/// Same-owner GET/cancellation plus subsequent observation or fresh recovery.
/// OBS_12 quiet duration/non-delivery are asserted by the live runner.
fn grade_observe_owner_request(packets: &[Packet], cancel: bool) -> Result<(), String> {
    let mut ordered = packets.to_vec();
    ordered.sort_by_key(|p| p.t_ns);
    let mut seen = HashSet::new();
    ordered.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    if ordered.len() != if cancel { 14 } else { 12 } {
        return Err("Observe owner request has incomplete/extra datagrams".into());
    }
    grade_confirmable_observe(&ordered[..6])?;
    let parse = |i: usize| {
        decode(&ordered[i].bytes).map_err(|e| format!("Observe owner packet {i}: {e:?}"))
    };
    check_owner_exchange(&ordered, cancel)?;
    if cancel {
        grade_confirmable_observe(&ordered[8..])?;
        check_cancel_recovery(&ordered)?;
    } else {
        let mut continued = ordered[..2].to_vec();
        continued.extend_from_slice(&ordered[8..]);
        grade_confirmable_observe(&continued)?;
        let previous = parse(4)?
            .observe()
            .and_then(Result::ok)
            .ok_or("OBS_10 previous sequence")?;
        let current = parse(8)?
            .observe()
            .and_then(Result::ok)
            .ok_or("OBS_10 continued sequence")?;
        let delta = current.wrapping_sub(previous) & 0x00ff_ffff;
        if delta == 0 || delta >= 0x0080_0000 {
            return Err("OBS_10 sequence did not progress across unrelated GET".into());
        }
    }
    Ok(())
}

// Caller verifies the complete TD length before checking this eight-packet prefix.
fn check_owner_exchange(ordered: &[Packet], cancel: bool) -> Result<(), String> {
    let parse = |i: usize| {
        decode(&ordered[i].bytes).map_err(|e| format!("Observe owner packet {i}: {e:?}"))
    };
    let registration = parse(0)?;
    let request = parse(6)?;
    let reply = parse(7)?;
    let client = ordered[0].src;
    let server = ordered[0].dst;
    if ordered[6].src != client
        || ordered[6].dst != server
        || request.ty() != Type::Confirmable
        || request.code() != Code::GET
        || request.uri_path().collect::<Vec<_>>() != [Ok("obs")]
        || request.options().count() != if cancel { 2 } else { 1 }
        || !request.payload().is_empty()
        || request.observe() != if cancel { Some(Ok(1)) } else { None }
        || request.token().is_empty()
        || (request.token() == registration.token()) != cancel
        || request.message_id() == registration.message_id()
    {
        return Err("Observe owner request path/endpoint/token/MID/Observe".into());
    }
    if ordered[7].src != server
        || ordered[7].dst != client
        || reply.ty() != Type::Acknowledgement
        || reply.code() != Code::CONTENT
        || reply.message_id() != request.message_id()
        || reply.token() != request.token()
        || reply.observe().is_some()
        || reply.payload() != crate::site::OBS_BODY
        || reply.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
    {
        return Err("Observe owner request complete ACK".into());
    }
    Ok(())
}

/// Literal OBS_06 wire sequence plus same-endpoint fresh registration recovery.
/// Quiet duration and discarded application delivery are checked by the runner.
fn grade_observe_restart(packets: &[Packet]) -> Result<(), String> {
    let mut ordered = packets.to_vec();
    ordered.sort_by_key(|p| p.t_ns);
    let mut seen = HashSet::new();
    ordered.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    if ordered.len() != 14 {
        return Err(format!(
            "OBS_06 requires fourteen unique datagrams including recovery, saw {}",
            ordered.len()
        ));
    }
    if restart_control(&ordered[..8])? != Type::Reset {
        return Err("OBS_06 matching empty RST".into());
    }
    grade_confirmable_observe(&ordered[8..])?;
    let initial = decode(&ordered[0].bytes).map_err(|e| format!("OBS_06 registration: {e:?}"))?;
    let recovery = decode(&ordered[8].bytes).map_err(|e| format!("OBS_06 recovery: {e:?}"))?;
    if ordered[8].src != ordered[0].src
        || ordered[8].dst != ordered[0].dst
        || recovery.token() == initial.token()
        || recovery.message_id() == initial.message_id()
    {
        return Err("OBS_06 fresh registration on original endpoint".into());
    }
    // The two series have different tokens but share the same server
    // endpoint and exchange lifetime. The rejected CON also owns its MID.
    let mut mids = HashSet::new();
    for i in [2, 4, 6, 10, 12] {
        let con = decode(&ordered[i].bytes).map_err(|_| "OBS_06 notification")?;
        if !mids.insert(con.message_id()) {
            return Err("OBS_06 reused server notification MID".into());
        }
    }
    Ok(())
}

/// Validate the entire pre-recovery wire prefix before classifying the
/// response. An ACK proves a peer failure and can never pass OBS_06.
pub(crate) fn restart_control(ordered: &[Packet]) -> Result<Type, String> {
    if ordered.len() != 8 {
        return Err("OBS_06 requires eight datagrams before recovery".into());
    }
    grade_confirmable_observe(&ordered[..6])?;
    let initial = decode(&ordered[0].bytes).map_err(|e| format!("OBS_06 registration: {e:?}"))?;
    let previous = decode(&ordered[4].bytes).map_err(|e| format!("OBS_06 previous: {e:?}"))?;
    let note = decode(&ordered[6].bytes).map_err(|e| format!("OBS_06 notification: {e:?}"))?;
    let reset = decode(&ordered[7].bytes).map_err(|e| format!("OBS_06 reset: {e:?}"))?;
    let client = ordered[0].src;
    let server = ordered[0].dst;
    let seq = note
        .observe()
        .and_then(Result::ok)
        .ok_or("OBS_06 Observe sequence")?;
    let previous_seq = previous
        .observe()
        .and_then(Result::ok)
        .ok_or("OBS_06 previous sequence")?;
    let delta = seq.wrapping_sub(previous_seq) & 0x00ff_ffff;
    if ordered[6].src != server
        || ordered[6].dst != client
        || note.ty() != Type::Confirmable
        || note.code() != Code::CONTENT
        || note.token() != initial.token()
        || note.payload() != crate::site::OBS_BODY_2
        || note.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
        || seq > 0x00ff_ffff
        || delta == 0
        || delta >= 0x0080_0000
        // RFC 7252 §§4.4–4.5 scope originating MIDs to the sender.
        || [2, 4]
            .into_iter()
            .any(|i| decode(&ordered[i].bytes).is_ok_and(|p| p.message_id() == note.message_id()))
    {
        return Err("OBS_06 post-restart CON ownership and representation".into());
    }
    if ordered[7].src != client
        || ordered[7].dst != server
        || ordered[7].bytes.len() != 4
        || !matches!(reset.ty(), Type::Reset | Type::Acknowledgement)
        || reset.code() != Code::EMPTY
        || !reset.token().is_empty()
        || !reset.payload().is_empty()
        || reset.options().next().is_some()
        || reset.message_id() != note.message_id()
    {
        return Err("OBS_06 matching empty control".into());
    }
    Ok(reset.ty())
}

/// Narrow failure witness for the stock observer. A transaction that
/// satisfies this check must still fail the ordinary OBS_01 grader.
pub fn stock_registration_fault(capture: &Capture) -> Result<(), String> {
    let packets = capture.snapshot();
    if !matches!(packets.len(), 2 | 6) {
        return Err("OBS_01 incomplete stock fault trace".into());
    }
    stock_observer_packets(&packets)
}

/// The OBS_10 registration fault is attributable only after a complete,
/// independently checked plain GET and two more notifications on the old token.
/// This witness cannot qualify the exchange as a passing TD.
pub fn stock_owner_registration_fault(capture: &Capture) -> Result<(), String> {
    let packets = capture.snapshot();
    if packets.len() != 12 || packets.iter().any(|p| p.decrypted) {
        return Err("OBS_10 incomplete stock owner trace".into());
    }
    check_owner_exchange(&packets, false)?;
    for (index, option_count) in [(0, 2), (6, 1), (7, 1)] {
        let message = decode(&packets[index].bytes)
            .map_err(|e| format!("OBS_10 owner packet {index}: {e:?}"))?;
        if message.options().count() != option_count
            || (index == 6 && !message.payload().is_empty())
        {
            return Err("OBS_10 unexpected owner request or reply options/body".into());
        }
    }
    stock_observer_packets(&packets)
}

/// Recognize the narrow OBS_09 format failure only when both updates and
/// distinct same-endpoint GETs actually completed. This never earns a pass.
pub fn stock_update_registration_fault(capture: &Capture) -> Result<(), String> {
    let packets = capture.snapshot();
    if packets.len() != 14 || packets.iter().any(|packet| packet.decrypted) {
        return Err("OBS_09 incomplete stock update trace".into());
    }
    for index in [9, 13] {
        let msg = decode(&packets[index].bytes)
            .map_err(|e| format!("OBS_09 read-back packet {index}: {e:?}"))?;
        if msg.options().count() != 1 {
            return Err("OBS_09 unexpected stock read-back reply options".into());
        }
    }
    check_update_readbacks(&packets)?;
    stock_observer_packets(&packets)
}

// Publisher requests and notifications share one server tap. Only the
// order of a PUT reply and its associated notification may vary.
pub(crate) fn stock_published_observer(all: &[Packet], reset: bool) -> Result<Vec<Packet>, String> {
    let (td, puts, replies, minimum): (_, &[usize], _, _) = if reset {
        (
            "OBS_06",
            &[0, 4, 8, 12, 16, 18, 20, 24, 28],
            [17, 19, 21],
            1_000_000_000,
        )
    } else {
        // Preserve the original OBS_12 capture-clock tolerance on replay.
        (
            "OBS_12",
            &[0, 4, 8, 14, 16, 18, 22, 26],
            [15, 17, 19],
            950_000_000,
        )
    };
    let owner = published_series(all, td, puts, 14)?;
    for i in replies {
        if all[i + 1].t_ns - all[i].t_ns < minimum {
            return Err(format!("{td} incomplete quiet period"));
        }
    }
    Ok(owner)
}

pub(crate) fn stock_terminal_observer(
    all: &[Packet],
    deleted: bool,
) -> Result<Vec<Packet>, String> {
    let td = if deleted { "OBS_07" } else { "OBS_08" };
    let owner = published_series(all, td, &[0, 4, 8, 12, 18, 20, 22, 26, 30], 16)?;
    for i in [19, 21, 23] {
        if all[i + 1].t_ns.saturating_sub(all[i].t_ns) < 1_000_000_000 {
            return Err(format!("{td} incomplete quiet interval"));
        }
    }
    Ok(owner)
}

pub(crate) fn stock_loss_observer(all: &[Packet], recovered: bool) -> Result<Vec<Packet>, String> {
    let (puts, count): (&[usize], _) = if recovered {
        (&[0, 4, 8, 12, 17, 23, 26], 17)
    } else {
        (&[0, 4, 8, 12, 15, 19, 22], 13)
    };
    let owner = published_series(all, "OBS_11", puts, count)?;
    // PUT 7 must land during an unacknowledged CON, before its first
    // transmission attempt could time out under the default profile.
    let fifth = if recovered { 13 } else { 9 };
    let ack = if recovered { 14 } else { 11 };
    let competing = all[puts[6]].t_ns;
    if competing < owner[fifth].t_ns + 90_000_000
        || owner[ack].t_ns < competing + 90_000_000
        || owner[ack].t_ns >= owner[fifth].t_ns + 2_000_000_000
    {
        return Err("OBS_11 missing competing PUT during pending CON".into());
    }
    if !recovered
        && (all[15].t_ns < owner[6].t_ns + 5_000_000_000
            || all[19].t_ns < owner[8].t_ns + 5_000_000_000)
    {
        return Err("OBS_11 truncated retry interval".into());
    }
    Ok(owner)
}

/// Recognize only the full stock failure. The fifth and sixth CONs both
/// precede the fifth ACK. No ACK is invented for the dropped third CON.
pub fn stock_loss_fault(capture: &Capture) -> Result<(), String> {
    let owner = stock_loss_observer(&capture.snapshot(), false)?;
    stock_messages(
        &owner,
        0,
        0,
        false,
        &[
            (1, 0, None),
            (2, 1, Some(3)),
            (4, 2, Some(5)),
            (6, 3, None),
            (7, 4, Some(8)),
            (9, 5, Some(11)),
            (10, 6, Some(12)),
        ],
    )
}

fn published_series(
    all: &[Packet],
    td: &str,
    puts: &[usize],
    count: usize,
) -> Result<Vec<Packet>, String> {
    if all.len() != count + 2 * puts.len()
        || all.iter().any(|p| p.decrypted)
        || all.windows(2).any(|p| p[0].t_ns > p[1].t_ns)
    {
        return Err(format!("{td} requires the complete ordered server trace"));
    }
    let publisher = all[0].src;
    let server = all[0].dst;
    let client = all[2].src;
    if publisher == server || publisher == client || client == server {
        return Err(format!("{td} requires a separate publisher"));
    }
    let mut mids = HashSet::new();
    // Only the client-off scenario has a second, independent observer.
    let fresh = if td == "OBS_05" {
        let recovery = all[33].src;
        if [publisher, server, client].contains(&recovery) {
            return Err("OBS_05 recovery endpoint reused".into());
        }
        recovery
    } else {
        client
    };
    for (i, at) in puts.iter().copied().enumerate() {
        let req = &all[at];
        let notify = match td {
            "OBS_04" => matches!(at, 4 | 8 | 16 | 20),
            "OBS_05" => matches!(at, 4 | 8 | 12 | 15 | 18 | 21 | 24 | 35 | 39),
            "OBS_06" => matches!(at, 4 | 8 | 12 | 24 | 28),
            "OBS_07" | "OBS_08" => matches!(at, 4 | 8 | 12 | 26 | 30),
            "OBS_11" => i != 0,
            _ => matches!(at, 4 | 8 | 22 | 26),
        };
        let observer = if at >= 35 { fresh } else { client };
        let answer = if notify && all[at + 1].dst == observer {
            at + 2
        } else {
            at + 1
        };
        let ack = &all[answer];
        let q = decode(&req.bytes).map_err(|_| "stock Observe PUT")?;
        let a = decode(&ack.bytes).map_err(|_| "stock Observe PUT reply")?;
        let second = if td == "OBS_12" {
            matches!(i, 1 | 4 | 6)
        } else {
            i % 2 == 1
        };
        let delete = td == "OBS_07" && i == 3;
        let octets = td == "OBS_08" && i == 3;
        let value = if delete {
            &[][..]
        } else if second {
            crate::site::OBS_BODY_2
        } else {
            crate::site::OBS_BODY
        };
        if req.src != publisher
            || req.dst != server
            || ack.src != server
            || ack.dst != publisher
            || q.ty() != Type::Confirmable
            || q.code() != if delete { Code::DELETE } else { Code::PUT }
            || q.token().as_bytes() != [u8::try_from(i + 1).unwrap()]
            || !mids.insert(q.message_id())
            || q.uri_path().collect::<Vec<_>>() != [Ok("obs")]
            || q.options().count() != if delete { 1 } else { 2 }
            || q.content_format()
                != if delete {
                    None
                } else if octets {
                    Some(Ok(coaptic::message::ContentFormat::OCTET_STREAM))
                } else {
                    Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
                }
            || q.payload() != value
            || a.ty() != Type::Acknowledgement
            || a.code() != if delete { Code::DELETED } else { Code::CHANGED }
            || a.token() != q.token()
            || a.message_id() != q.message_id()
            || !a.payload().is_empty()
            || a.options().next().is_some()
        {
            return Err(format!("{td} publisher exchange {i}"));
        }
    }
    let owner: Vec<_> = all
        .iter()
        .filter(|p| {
            ([client, fresh].contains(&p.src) && p.dst == server)
                || (p.src == server && [client, fresh].contains(&p.dst))
        })
        .cloned()
        .collect();
    if owner.len() != count {
        return Err(format!("{td} unexpected observer traffic"));
    }
    Ok(owner)
}

/// Recognize the pinned stock failure only after the full reset and
/// fresh subscription. An ACK to the old notification fails this witness.
pub fn stock_restart_registration_fault(capture: &Capture) -> Result<(), String> {
    let owner = stock_published_observer(&capture.snapshot(), true)?;
    stock_series(&owner[..8], 0, 0, true)?;
    // PUTs 5 through 7 advance the sequence without allocating new MIDs.
    stock_series(&owner[8..], 6, 3, false)?;
    check_fresh_subscription(&owner, true)
}

/// Verify both stock registration failures, including the canceled interval
/// and a fresh subscription. Never substitute this for a passing grade.
pub fn stock_cancel_registration_fault(capture: &Capture) -> Result<(), String> {
    let owner = stock_published_observer(&capture.snapshot(), false)?;
    check_owner_exchange(&owner, true)?;
    stock_series(&owner[..6], 0, 0, false)?;
    // Three PUTs advance the representation but allocate no notification MIDs.
    stock_series(&owner[8..], 5, 2, false)?;
    check_cancel_recovery(&owner)
}

fn check_cancel_recovery(ordered: &[Packet]) -> Result<(), String> {
    check_fresh_subscription(ordered, false)
}

fn check_fresh_subscription(ordered: &[Packet], reset: bool) -> Result<(), String> {
    let parse = |i: usize| decode(&ordered[i].bytes).map_err(|_| "Observe recovery GET");
    let fresh = parse(8)?;
    if ordered[8].src != ordered[0].src
        || ordered[8].dst != ordered[0].dst
        || fresh.token() == parse(0)?.token()
        || fresh.message_id() == parse(0)?.message_id()
        // The reset echoes a server MID, not a client-selected MID.
        || (!reset && fresh.message_id() == parse(6)?.message_id())
    {
        return Err("Observe fresh registration on original endpoint".into());
    }
    Ok(())
}

fn stock_observer_packets(packets: &[Packet]) -> Result<(), String> {
    stock_series(packets, 0, 0, false)
}

fn stock_series(
    packets: &[Packet],
    sequence_base: u32,
    mid_base: u32,
    reset: bool,
) -> Result<(), String> {
    // OBS_09 puts the third notification before its first read-back.
    let third = if reset || packets.len() == 14 { 6 } else { 8 };
    stock_messages(
        packets,
        sequence_base,
        mid_base,
        reset,
        &[
            (1, 0, None),
            (2, 1, Some(3)),
            (4, 2, Some(5)),
            (third, 3, Some(third + 1)),
            (10, 4, Some(11)),
        ],
    )
}

fn stock_messages(
    packets: &[Packet],
    sequence_base: u32,
    mid_base: u32,
    reset: bool,
    layout: &[(usize, u32, Option<usize>)],
) -> Result<(), String> {
    let parse = |i: usize| {
        decode(&packets[i].bytes).map_err(|error| format!("stock Observe packet {i}: {error:?}"))
    };
    let request = parse(0)?;
    let client = packets[0].src;
    let server = packets[0].dst;
    if client == server
        || request.ty() != Type::Confirmable
        || request.code() != Code::GET
        || request.token().is_empty()
        || request.uri_path().collect::<Vec<_>>() != [Ok("obs")]
        || request.observe() != Some(Ok(0))
        || request.options().count() != 2
        || !request.payload().is_empty()
    {
        return Err("OBS_01 stock fault registration".into());
    }
    for &(index, sequence, reply) in layout {
        let body = if sequence % 2 == 1 {
            crate::site::OBS_BODY_2
        } else {
            crate::site::OBS_BODY
        };
        if index >= packets.len() {
            break;
        }
        let message = parse(index)?;
        // coap 0.28.1 observer.rs uses the high four bytes of FNV-1a.
        let hash = body.iter().fold(0xcbf29ce484222325_u64, |v, b| {
            (v ^ u64::from(*b)).wrapping_mul(0x100000001b3)
        });
        if packets[index].src != server
            || packets[index].dst != client
            || message.ty()
                != if index == 1 {
                    Type::NonConfirmable
                } else {
                    Type::Confirmable
                }
            || message.code() != Code::CONTENT
            || message.token() != request.token()
            || message.observe() != Some(Ok(sequence_base + sequence))
            || message.content_format().is_some()
            || message.payload() != body
            || message.etag().collect::<Vec<_>>() != [&hash.to_be_bytes()[..4]]
            || message.size2() != Some(Ok(5))
            || message.options().count() != 3
        {
            return Err("OBS_01 stock fault representation".into());
        }
        if index == 1 {
            if message.message_id() != request.message_id() {
                return Err("OBS_01 stock registration MID".into());
            }
        } else {
            if u32::from(message.message_id().get()) != mid_base + sequence {
                return Err("stock notification MID".into());
            }
            let Some(reply) = reply else {
                continue;
            };
            let ack = parse(reply)?;
            let valid = if reset && index == 6 {
                ack.ty() == Type::Reset && ack.code() == Code::EMPTY && ack.token().is_empty()
            } else {
                ack.is_empty_ack()
            };
            if packets[reply].src != client
                || packets[reply].dst != server
                || !valid
                || ack.message_id() != message.message_id()
                || packets[reply].bytes.len() != 4
            {
                return Err("OBS_01 stock notification ACK".into());
            }
        }
    }
    Ok(())
}

/// Literal OBS_01 exchange: one registration and two fully acknowledged CON
/// notifications. Deduplicate the client/server taps, preserving wire order.
fn grade_confirmable_observe(packets: &[Packet]) -> Result<(), String> {
    grade_confirmable_series(packets, false)
}

fn grade_confirmable_series(packets: &[Packet], changed_seed: bool) -> Result<(), String> {
    let mut ordered: Vec<_> = packets.iter().collect();
    ordered.sort_by_key(|p| p.t_ns);
    let mut seen = HashSet::new();
    ordered.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    if ordered.len() != 6 {
        return Err(format!(
            "OBS_01 requires six unique datagrams, saw {}",
            ordered.len()
        ));
    }
    let parsed: Vec<_> = ordered
        .iter()
        .map(|p| decode(&p.bytes).map_err(|e| format!("OBS_01 decode: {e:?}")))
        .collect::<Result<_, _>>()?;
    let client = ordered[0].src;
    let server = ordered[0].dst;
    if client == server
        || parsed[0].ty() != Type::Confirmable
        || parsed[0].code() != Code::GET
        || parsed[0].token().is_empty()
        || parsed[0].observe() != Some(Ok(0))
        || parsed[0].options().count() != 2
        || !parsed[0].payload().is_empty()
        || parsed[0].uri_path().collect::<Vec<_>>() != [Ok("obs")]
    {
        return Err("OBS_01 CON registration".into());
    }
    let mut previous = None;
    for i in [1, 2, 4] {
        let body = if (i == 2) != changed_seed {
            crate::site::OBS_BODY_2
        } else {
            crate::site::OBS_BODY
        };
        let p = parsed[i];
        if ordered[i].src != server
            || ordered[i].dst != client
            || p.ty()
                != if i == 1 {
                    Type::Acknowledgement
                } else {
                    Type::Confirmable
                }
            || p.code() != Code::CONTENT
            || p.token() != parsed[0].token()
            || p.payload() != body
            || p.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
        {
            return Err(format!("OBS_01 complete representation {i}"));
        }
        let seq = p
            .observe()
            .and_then(Result::ok)
            .ok_or("OBS_01 Observe sequence")?;
        if seq > 0x00ff_ffff
            || previous.is_some_and(|last: u32| {
                let delta = seq.wrapping_sub(last) & 0x00ff_ffff;
                delta == 0 || delta >= 0x0080_0000
            })
        {
            return Err("OBS_01 increasing Observe sequence".into());
        }
        previous = Some(seq);
        if i == 1 {
            if p.message_id() != parsed[0].message_id() {
                return Err("OBS_01 registration ACK MID".into());
            }
        } else {
            let ack = parsed[i + 1];
            // A server CON may use the client's GET MID. Only a second
            // server CON reusing its first MID conflicts here.
            if (i == 4 && p.message_id() == parsed[2].message_id())
                || ordered[i + 1].src != client
                || ordered[i + 1].dst != server
                || !ack.is_empty_ack()
                || !ack.token().is_empty()
                || !ack.payload().is_empty()
                || ack.message_id() != p.message_id()
            {
                return Err(format!("OBS_01 notification ACK ownership {i}"));
            }
        }
    }
    Ok(())
}

fn describe_remaining(coap: &[(usize, ParsedView)], cursor: usize) -> String {
    coap.iter()
        .skip(cursor)
        .take(6)
        .map(|(_, v)| format!("{} {}", v.ty, v.code))
        .collect::<Vec<_>>()
        .join(", ")
}

fn match_packet(
    view: &ParsedView,
    exp: &ExpectPacket,
    echo_mid: Option<u16>,
    echo_tok: Option<&[u8]>,
    prev_mid: Option<u16>,
    prev_observe: Option<u32>,
) -> bool {
    if let Some(ref ty) = exp.ty {
        if !type_matches(view.ty, ty) {
            return false;
        }
    }
    if let Some(ref codes) = exp.code {
        if !code_matches(view.code, codes) {
            return false;
        }
    }
    if let Some(ref mid) = exp.mid {
        match mid.as_str() {
            "*" => {}
            "echo" => {
                if echo_mid != Some(view.mid) {
                    return false;
                }
            }
            "fresh" => {
                if echo_mid.is_none_or(|mid| mid == view.mid) {
                    return false;
                }
            }
            "prev" => {
                if prev_mid != Some(view.mid) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if let Some(ref tok) = exp.token {
        match tok.as_str() {
            "*" => {}
            "echo" => {
                if echo_tok != Some(view.token.as_slice()) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if let Some(ref bounds) = exp.token_len {
        let len = view.token.len();
        if bounds.min.is_some_and(|min| len < min) || bounds.max.is_some_and(|max| len > max) {
            return false;
        }
    }
    if let Some(ref path) = exp.uri_path {
        if &view.uri_path != path {
            return false;
        }
    }
    if let Some(ref query) = exp.uri_query {
        if &view.uri_query != query {
            return false;
        }
    }
    if let Some(cf) = exp.content_format {
        if view.content_format != Some(cf) {
            return false;
        }
    }
    if let Some(acc) = exp.accept {
        if view.accept != Some(acc) {
            return false;
        }
    }
    if let Some(flag) = exp.if_none_match {
        if view.if_none_match != flag {
            return false;
        }
    }
    if let Some(ref obs) = exp.observe {
        match obs.as_str() {
            "register" if view.observe != Some(0) => return false,
            "deregister" if view.observe != Some(1) => return false,
            "present" if view.observe.is_none() => return false,
            "absent" if view.observe.is_some() => return false,
            "increase" => match (prev_observe, view.observe) {
                (Some(prev), Some(next)) if observe_increased(prev, next) => {}
                _ => return false,
            },
            "register" | "deregister" | "present" | "absent" => {}
            _ => return false,
        }
    }
    if let Some(ref b) = exp.block2 {
        if !block_matches(view.block2, b) {
            return false;
        }
    }
    if let Some(ref b) = exp.block1 {
        if !block_matches(view.block1, b) {
            return false;
        }
    }
    if let Some(ref loc) = exp.location_path {
        if &view.location_path != loc {
            return false;
        }
    }
    if let Some(ref loc) = exp.location_query {
        if &view.location_query != loc {
            return false;
        }
    }
    if let Some(ref pay) = exp.payload {
        if !payload_matches(&view.payload, pay) {
            return false;
        }
    }
    true
}

fn type_matches(ty: Type, want: &str) -> bool {
    match want {
        "CON" => ty == Type::Confirmable,
        "NON" => ty == Type::NonConfirmable,
        "ACK" => ty == Type::Acknowledgement,
        "RST" => ty == Type::Reset,
        _ => false,
    }
}

fn code_matches(code: Code, want: &ExpectCode) -> bool {
    let got = format!("{code}");
    match want {
        ExpectCode::One(s) => got == *s,
        ExpectCode::Any(v) => v.iter().any(|s| s == &got),
    }
}

fn block_matches(got: Option<(u32, bool, u16)>, want: &ExpectBlock) -> bool {
    let Some((num, more, size)) = got else {
        return false;
    };
    if want.num.is_some_and(|n| n != num) {
        return false;
    }
    if want.more.is_some_and(|m| m != more) {
        return false;
    }
    if want.size_max.is_some_and(|max| size > max) {
        return false;
    }
    true
}

/// RFC 7641 sequence comparison on the 24-bit serial number.
fn observe_increased(prev: u32, next: u32) -> bool {
    let delta = next.wrapping_sub(prev) & 0x00ff_ffff;
    (1..0x0080_0000).contains(&delta)
}

impl ExpectBlockTrain {
    fn response_len(&self) -> usize {
        if self.extended_reply {
            crate::site::EXTENDED_LEN
        } else {
            crate::site::LARGE_LEN
        }
    }
}

fn grade_block_train(
    td: &str,
    expect: &ExpectBlockTrain,
    packets: &[Packet],
) -> Result<(), String> {
    let min_slices = expect.min_slices.unwrap_or(2);
    match expect.kind.as_str() {
        "block2-early" => grade_block2(td, expect, packets, true, min_slices),
        "block2-late" => grade_block2(td, expect, packets, false, min_slices),
        "block1" | "block1-then-block2" => grade_block1(td, expect, packets, min_slices),
        other => Err(format!("{td}: unknown block train {other}")),
    }
}

// Direct CON download profile. Check each actual request with its own reply.
// A map of response numbers loses duplicates, chronology and exchange ownership.
fn grade_block2(
    td: &str,
    expect: &ExpectBlockTrain,
    packets: &[Packet],
    early: bool,
    min_slices: u32,
) -> Result<(), String> {
    if packets.len() % 2 != 0
        || packets.len() / 2 < min_slices as usize
        || packets.windows(2).any(|p| p[0].t_ns > p[1].t_ns)
    {
        return Err(format!("{td}: incomplete or reordered download"));
    }
    let mut seen = HashSet::new();
    let mut received = 0;
    let mut negotiated = 0;
    for (index, pair) in packets.chunks_exact(2).enumerate() {
        let (req, resp) = (&pair[0], &pair[1]);
        if req.decrypted
            || resp.decrypted
            || req.src == req.dst
            || req.src != packets[0].src
            || req.dst != packets[0].dst
            || resp.src != req.dst
            || resp.dst != req.src
        {
            return Err(format!("{td}: wrong download endpoint"));
        }
        // This fixture sends only Uri-Path and optionally Block2. A different
        // authority, Observe registration or new selector is a different GET.
        let get = decode(&req.bytes).map_err(|_| "invalid GET")?;
        if get.options().any(|o| !matches!(o.number().get(), 11 | 23)) {
            return Err(format!("{td}: unexpected download option"));
        }
        let q = block_view(req)?;
        let a = block_view(resp)?;
        if q.ty != Type::Confirmable
            || q.code != Code::GET
            || q.uri_path != expect.path
            || !q.uri_query.is_empty()
            || !q.payload.is_empty()
            || q.block1.is_some()
            || a.ty != Type::Acknowledgement
            || a.code != Code::CONTENT
            || a.content_format != Some(0)
            || a.block1.is_some()
            || q.mid != a.mid
            || q.token != a.token
            || !seen.insert(q.mid)
        {
            return Err(format!("{td}: invalid download request or reply"));
        }
        let block = a.block2.ok_or("missing Block2 response")?;
        let (num, _, size) = block;
        let valid = if index == 0 {
            if early {
                matches!(q.block2, Some((0, false, desired))
                    if Some(desired) == expect.desired_size && size <= desired)
            } else {
                q.block2.is_none()
            }
        } else {
            // Late negotiation allows one reduction on the first follow-up.
            // The offset check below also requires the adjusted block number.
            let reduction = !early && index == 1 && size < negotiated;
            (size == negotiated || reduction) && q.block2 == Some((num, false, size))
        };
        if !valid {
            return Err(format!("{td}: invalid Block2 negotiation or retrieval"));
        }
        check_body_slice(received, block, &a.payload, expect.response_len())?;
        negotiated = size;
        received += a.payload.len();
    }
    if received != expect.response_len() || (expect.extended_reply && packets.len() < 6) {
        return Err(format!("{td}: incomplete download"));
    }
    Ok(())
}

// Direct atomic upload profile. Use literal exchanges from one tap.
// Deduplicating the packets first would conceal a repeated application request.
fn grade_block1(
    td: &str,
    expect: &ExpectBlockTrain,
    packets: &[Packet],
    min_slices: u32,
) -> Result<(), String> {
    let combined = expect.kind == "block1-then-block2";
    let method = if td == "TD_COAP_BLOCK_03" {
        Code::PUT
    } else {
        Code::POST
    };
    let last = expect.final_code.as_deref().unwrap_or("2.04");
    let mut sent = 0;
    let mut received = 0;
    let mut uploads = 0;
    let mut seen = HashSet::new();
    let mut upload_size = expect.desired_size.unwrap_or(1024);
    let mut response_size = 1024;
    let mut retrievals = 0;
    let mut request_options = None;
    if packets.len() % 2 != 0 || packets.windows(2).any(|p| p[0].t_ns > p[1].t_ns) {
        return Err(format!("{td}: incomplete or reordered exchange"));
    }
    for pair in packets.chunks_exact(2) {
        let (req, resp) = (&pair[0], &pair[1]);
        if req.decrypted
            || resp.decrypted
            || req.src != packets[0].src
            || req.dst != packets[0].dst
            || resp.src != req.dst
            || resp.dst != req.src
        {
            return Err(format!("{td}: wrong transport owner"));
        }
        // BLOCK_05 literally retains the final upload's non-block options.
        // This includes optional Size1. Record this as a fixture mismatch,
        // not as an RFC requirement to send Size1 without Block1.
        let request = decode(&req.bytes).map_err(|_| "invalid upload")?;
        let options = request
            .options()
            .filter(|o| !matches!(o.number().get(), 23 | 27))
            .collect::<Vec<_>>();
        let q = block_view(req)?;
        let a = block_view(resp)?;
        if q.ty != Type::Confirmable
            || q.code != method
            || q.uri_path != expect.path
            || a.ty != Type::Acknowledgement
            || q.mid != a.mid
            || q.token != a.token
            || !seen.insert(q.mid)
        {
            return Err(format!("{td}: invalid direct request or reply"));
        }
        if sent < crate::site::LARGE_LEN {
            uploads += 1;
            let (num, more, size) = q.block1.ok_or("missing Block1")?;
            check_body_slice(sent, (num, more, size), &q.payload, crate::site::LARGE_LEN)?;
            let (ack, collect, next) = a.block1.ok_or("missing Block1 acknowledgment")?;
            if num != ack
                || size > upload_size
                || next > size
                || q.block2.is_some()
                || (uploads > 1 && (size != upload_size || next != size))
            {
                return Err(format!("{td}: upload number, size or options"));
            }
            upload_size = next;
            sent += q.payload.len();
            if more {
                let atomic = a.code == Code::CONTINUE && collect && a.payload.is_empty();
                let partial = method == Code::PUT && a.code == Code::CHANGED && !collect;
                if !(atomic || partial) || a.block2.is_some() {
                    return Err(format!("{td}: wrong intermediate code or Block1 M bit"));
                }
                continue;
            }
            if collect
                || a.code.to_string() != last
                || expect
                    .location_path
                    .as_ref()
                    .is_some_and(|v| v != &a.location_path)
            {
                return Err(format!("{td}: final Block1 response"));
            }
            request_options = Some(options);
            if !combined {
                if a.block2.is_some() {
                    return Err(format!("{td}: unexpected response transfer"));
                }
                continue;
            }
        } else {
            let (num, more, size) = q.block2.ok_or("missing Block2 request")?;
            if request_options.as_ref() != Some(&options) {
                return Err(format!("{td}: literal retrieval option mismatch"));
            }
            if !combined
                || received >= expect.response_len()
                || q.block1.is_some()
                || !q.payload.is_empty()
                || more
                || num == 0
                || size > response_size
                || (retrievals > 0 && size != response_size)
                || a.block2.map(|b| (b.0, b.2)) != Some((num, size))
            {
                return Err(format!("{td}: invalid response retrieval request or reply"));
            }
            retrievals += 1;
        }
        let block = a.block2.ok_or("missing response block")?;
        if a.code.to_string() != last {
            return Err(format!("{td}: wrong response code"));
        }
        check_body_slice(received, block, &a.payload, expect.response_len())?;
        response_size = block.2;
        received += a.payload.len();
    }
    if uploads < min_slices
        || sent != crate::site::LARGE_LEN
        || (combined
            && (received != expect.response_len() || (expect.extended_reply && retrievals < 2)))
    {
        return Err(format!("{td}: incomplete upload or response"));
    }
    Ok(())
}

#[test]
fn stock_block_udp_rejects_bert_before_size_conversion() {
    for (id, option) in [
        ("TD_COAP_BLOCK_01", 10),
        ("TD_COAP_BLOCK_03", 14),
        ("TD_COAP_OBS_13", 10),
        ("TD_COAP_OBS_14", 10),
    ] {
        let capture = Capture::new();
        capture.push(
            "127.0.0.1:40000".parse().unwrap(),
            "127.0.0.1:5683".parse().unwrap(),
            &[0x40, 1, 0, 1, 0xd1, option, 23],
            false,
        );
        let error = Catalog::load().unwrap().grade(id, &capture).unwrap_err();
        assert!(error.contains("BERT"), "{id} {error}");
    }
}

fn block_view(packet: &Packet) -> Result<ParsedView, String> {
    let msg = decode(&packet.bytes).map_err(|_| "invalid block packet")?;
    let view = ParsedView::from_parsed(msg);
    if msg.uri_path().any(|s| s.is_err()) || msg.uri_query().any(|s| s.is_err()) {
        return Err("invalid block request target".into());
    }
    for (number, present) in [
        (27, view.block1.is_some()),
        (23, view.block2.is_some()),
        (12, view.content_format.is_some()),
    ] {
        if msg.options().filter(|o| o.number().get() == number).count() != usize::from(present) {
            return Err("invalid or repeated block option".into());
        }
    }
    Ok(view)
}

fn check_body_slice(
    offset: usize,
    (num, more, size): (u32, bool, u16),
    bytes: &[u8],
    len: usize,
) -> Result<(), String> {
    let size = usize::from(size);
    if (num as usize).checked_mul(size) != Some(offset)
        || offset >= len
        || bytes.len() != (len - offset).min(size)
        || more != (offset + bytes.len() < len)
        || bytes
            .iter()
            .enumerate()
            .any(|(i, b)| usize::from(*b) != (offset + i) % 251)
    {
        return Err(format!("wrong fixture body at byte {offset}"));
    }
    Ok(())
}

fn payload_matches(got: &[u8], want: &ExpectPayload) -> bool {
    match want {
        ExpectPayload::Word(w) if w == "empty" => got.is_empty(),
        ExpectPayload::Word(w) if w == "nonempty" => !got.is_empty(),
        ExpectPayload::Word(w) => got == w.as_bytes(),
        ExpectPayload::Obj { contains, hex } => {
            (contains.is_some() || hex.is_some())
                && contains
                    .as_ref()
                    .is_none_or(|s| std::str::from_utf8(got).is_ok_and(|t| t.contains(s)))
                && hex
                    .as_ref()
                    .is_none_or(|h| hex_decode(h).is_some_and(|b| b == got))
        }
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some(((high << 4) | low) as u8)
        })
        .collect()
}

fn grade_dtls(td: &str, exp: &ExpectDtls, packets: &[Packet]) -> Result<(), String> {
    let wire: Vec<&[u8]> = packets
        .iter()
        .filter(|p| !p.decrypted)
        .map(|p| p.bytes.as_slice())
        .collect();
    if let Some(ref name) = exp.client_hello_contains {
        let suite = cipher_id(name).ok_or_else(|| format!("{td}: unknown cipher {name}"))?;
        let ok = wire.iter().any(|b| client_hello_has_suite(b, suite));
        if !ok {
            return Err(format!(
                "{td}: ClientHello did not advertise {name} (or handshake not on the tap)"
            ));
        }
    }
    if let Some(ref name) = exp.server_hello {
        let suite = cipher_id(name).ok_or_else(|| format!("{td}: unknown cipher {name}"))?;
        let ok = wire.iter().any(|b| server_hello_suite(b) == Some(suite));
        if !ok {
            return Err(format!(
                "{td}: ServerHello did not select {name} (or handshake not on the tap)"
            ));
        }
    }
    match exp.handshake.as_deref() {
        Some("success") => {
            // A decrypted request alone does not prove a completed exchange.
            if !packets.iter().any(|p| {
                p.decrypted && ParsedView::decode(&p.bytes).is_some_and(|v| v.code.is_response())
            }) {
                return Err(format!("{td}: no captured decrypted CoAP response"));
            }
        }
        Some("alert") => {
            // Only plaintext fatal alerts can be interpreted from this tap.
            // Encrypted alert contents require authenticated backend evidence.
            if !wire.iter().any(|b| plaintext_fatal_alert(b)) {
                return Err(format!("{td}: no captured plaintext fatal DTLS alert"));
            }
        }
        Some("decrypt_error") => {
            if !wire.iter().any(|b| plaintext_alert_description(b, 51)) {
                return Err(format!(
                    "{td}: no captured plaintext fatal DTLS alert decrypt_error"
                ));
            }
        }
        None => {}
        Some(value) => return Err(format!("{td}: unknown handshake expectation {value}")),
    }
    if exp.finished && !finished_exchange(packets) {
        return Err(format!(
            "{td}: capture has no ChangeCipherSpec and epoch-1 Finished in both directions"
        ));
    }
    Ok(())
}

fn finished_exchange(packets: &[Packet]) -> bool {
    let mut ready: BTreeMap<SocketAddr, (bool, bool)> = BTreeMap::new();
    for packet in packets.iter().filter(|packet| !packet.decrypted) {
        let mut ccs = false;
        let mut finished = false;
        for record in iter_records(&packet.bytes) {
            if record.content_type == 20 && record.epoch == 0 {
                ccs = true;
            }
            if record.content_type == 22 && record.epoch >= 1 {
                finished = true;
            }
        }
        let entry = ready.entry(packet.src).or_insert((false, false));
        entry.0 |= ccs;
        entry.1 |= finished;
    }
    ready.values().filter(|entry| entry.0 && entry.1).count() >= 2
}

fn cipher_id(name: &str) -> Option<u16> {
    match name {
        "TLS_PSK_WITH_AES_128_CCM_8" => Some(0xC0A8),
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8" => Some(0xC0AE),
        _ => None,
    }
}

/// Minimal DTLS ClientHello cipher-suite scan (best-effort).
pub(crate) fn client_hello_has_suite(record: &[u8], suite: u16) -> bool {
    let Some(body) = dtls_handshake_body(record, 1) else {
        return false;
    };
    // version(2) random(32) session_id cookie cipher_suites
    if body.len() < 35 {
        return false;
    }
    let mut i = 34; // 2+32
    let sid = usize::from(body[i]);
    i += 1 + sid;
    if i >= body.len() {
        return false;
    }
    let cookie = usize::from(body[i]);
    i += 1 + cookie;
    if i + 2 > body.len() {
        return false;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
    i += 2;
    if cs_len == 0 || cs_len % 2 != 0 {
        return false;
    }
    let Some(ciphers) = body.get(i..i + cs_len) else {
        return false;
    };
    ciphers
        .chunks_exact(2)
        .any(|c| u16::from_be_bytes([c[0], c[1]]) == suite)
}

pub(crate) fn server_hello_suite(record: &[u8]) -> Option<u16> {
    let body = dtls_handshake_body(record, 2)?;
    if body.len() < 35 {
        return None;
    }
    let mut i = 34;
    let sid = usize::from(*body.get(i)?);
    i += 1 + sid;
    if i + 2 > body.len() {
        return None;
    }
    Some(u16::from_be_bytes([body[i], body[i + 1]]))
}

fn plaintext_fatal_alert(datagram: &[u8]) -> bool {
    iter_records(datagram).into_iter().any(|record| {
        record.content_type == 21
            && record.epoch == 0
            && record.body.len() == 2
            && record.body[0] == 2
            && record.body[1] != 0
    })
}

fn plaintext_alert_description(datagram: &[u8], description: u8) -> bool {
    iter_records(datagram).into_iter().any(|record| {
        record.content_type == 21
            && record.epoch == 0
            && record.body.len() == 2
            && record.body[0] == 2
            && record.body[1] == description
    })
}

/// One DTLS record inside a datagram.
///
/// Epoch-zero handshake bodies are graded only when the handshake fragment is
/// complete and unfragmented. This does not reassemble flights or decrypt alerts.
struct DtlsRecord<'a> {
    content_type: u8,
    epoch: u16,
    body: &'a [u8],
}

fn iter_records(datagram: &[u8]) -> Vec<DtlsRecord<'_>> {
    let mut out = Vec::new();
    let mut i = 0;
    while datagram.len().saturating_sub(i) >= 13 {
        if datagram[i + 1..i + 3] != [0xfe, 0xfd] {
            break;
        }
        let n = usize::from(u16::from_be_bytes([datagram[i + 11], datagram[i + 12]]));
        let end = i + 13 + n;
        if end > datagram.len() {
            break;
        }
        out.push(DtlsRecord {
            content_type: datagram[i],
            epoch: u16::from_be_bytes([datagram[i + 3], datagram[i + 4]]),
            body: &datagram[i + 13..end],
        });
        i = end;
    }
    out
}

fn dtls_handshake_body(datagram: &[u8], msg_type: u8) -> Option<&[u8]> {
    iter_records(datagram).into_iter().find_map(|record| {
        if record.content_type != 22 || record.epoch != 0 || record.body.len() < 12 {
            return None;
        }
        let frag = record.body;
        if frag[0] != msg_type {
            return None;
        }
        let u24 = |b: &[u8]| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]);
        let n = u24(&frag[1..4]);
        if frag[6..9] != [0, 0, 0] || u24(&frag[9..12]) != n || frag.len() != 12 + n {
            return None;
        }
        Some(&frag[12..])
    })
}

#[derive(Clone, Debug)]
struct ParsedView {
    ty: Type,
    code: Code,
    mid: u16,
    token: Vec<u8>,
    uri_path: Vec<String>,
    uri_query: Vec<String>,
    content_format: Option<u16>,
    accept: Option<u16>,
    observe: Option<u32>,
    block2: Option<(u32, bool, u16)>,
    block1: Option<(u32, bool, u16)>,
    location_path: Vec<String>,
    location_query: Vec<String>,
    if_none_match: bool,
    payload: Vec<u8>,
}

impl ParsedView {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let parsed: ParsedMessage<'_> = decode(bytes).ok()?;
        Some(Self::from_parsed(parsed))
    }

    fn from_parsed(parsed: ParsedMessage<'_>) -> Self {
        let uri_path = parsed
            .uri_path()
            .filter_map(|s| s.ok().map(str::to_owned))
            .collect();
        let uri_query = parsed
            .uri_query()
            .filter_map(|s| s.ok().map(str::to_owned))
            .collect();
        let location_path = parsed
            .location_path()
            .filter_map(|s| s.ok().map(str::to_owned))
            .collect();
        let location_query = parsed
            .location_query()
            .filter_map(|s| s.ok().map(str::to_owned))
            .collect();
        let content_format = parsed
            .content_format()
            .and_then(Result::ok)
            .map(|cf| cf.get());
        let accept = parsed.accept().and_then(Result::ok).map(|cf| cf.get());
        let observe = parsed.observe().and_then(Result::ok);
        let block2 = parsed
            .block2()
            .and_then(Result::ok)
            .map(|b| (b.num(), b.more(), b.size()));
        let block1 = parsed
            .block1()
            .and_then(Result::ok)
            .map(|b| (b.num(), b.more(), b.size()));
        Self {
            ty: parsed.ty(),
            code: parsed.code(),
            mid: parsed.message_id().get(),
            token: parsed.token().as_bytes().to_vec(),
            uri_path,
            uri_query,
            content_format,
            accept,
            observe,
            block2,
            block1,
            location_path,
            location_query,
            if_none_match: parsed.if_none_match(),
            payload: parsed.payload().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use coaptic::message::{Ids, Message, Opt, OptionsBuilder, Token, Type, encode};
    use coaptic::{Code, ContentFormat};

    #[test]
    fn payload_constraints_are_conjunctive_and_malformed_hex_is_refused() {
        let mut want = ExpectPayload::Obj {
            contains: Some("hi".into()),
            hex: Some("6869".into()),
        };
        assert!(payload_matches(b"hi", &want));
        assert!(!payload_matches(b"hi there", &want));
        want = ExpectPayload::Obj {
            contains: None,
            hex: None,
        };
        assert!(!payload_matches(b"anything", &want));
        for bad in ["h0", "123", "a\u{20ac}", "\u{e9}"] {
            assert_eq!(hex_decode(bad), None);
        }
    }

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![kind, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
        r.extend_from_slice(&(body.len() as u16).to_be_bytes());
        r.extend_from_slice(body);
        r
    }

    fn capture(bytes: &[u8], decrypted: bool) -> Capture {
        let cap = Capture::new();
        cap.push(
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            bytes,
            decrypted,
        );
        cap
    }

    #[test]
    fn dtls_success_requires_decrypted_response() {
        let exp = ExpectTd {
            dtls: Some(ExpectDtls {
                handshake: Some("success".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(grade_td("success", &exp, &Capture::new()).is_err());
        let response = [0x60, 0x45, 0, 1];
        assert!(grade_td("success", &exp, &capture(&response, false)).is_err());
        assert!(grade_td("success", &exp, &capture(&[0x40, 1, 0, 1], true)).is_err());
        assert!(grade_td("success", &exp, &capture(&[0xff], true)).is_err());
        grade_td("success", &exp, &capture(&response, true)).unwrap();
    }

    #[test]
    fn dtls_alert_requires_visible_fatal_alert() {
        let exp = ExpectTd {
            dtls: Some(ExpectDtls {
                handshake: Some("alert".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(grade_td("alert", &exp, &Capture::new()).is_err());
        for body in [&[1, 40][..], &[2, 0], &[2], &[2, 40, 0]] {
            assert!(grade_td("alert", &exp, &capture(&record(21, body), false)).is_err());
        }
        let valid = record(21, &[2, 40]);
        grade_td("alert", &exp, &capture(&valid, false)).unwrap();
        for len in 0..valid.len() {
            assert!(grade_td("alert", &exp, &capture(&valid[..len], false)).is_err());
        }
        let mut encrypted = valid.clone();
        encrypted[4] = 1;
        assert!(grade_td("alert", &exp, &capture(&encrypted, false)).is_err());
        assert!(grade_td("alert", &exp, &capture(&valid, true)).is_err());
    }

    #[test]
    fn dtls_coap_expectations_reject_plaintext_injection() {
        let exp: ExpectTd =
            serde_json::from_str(r#"{"dtls":{},"coap":[{"code":"2.05"}]}"#).unwrap();
        let bytes = [0x60, 0x45, 0, 1];
        assert!(grade_td("protected", &exp, &capture(&bytes, false)).is_err());
        grade_td("protected", &exp, &capture(&bytes, true)).unwrap();
    }

    #[test]
    fn echo_requires_an_observed_request() {
        let exp: ExpectTd =
            serde_json::from_str(r#"{"coap":[{"code":"2.05","mid":"echo","token":"echo"}]}"#)
                .unwrap();
        assert!(
            grade_td(
                "missing request",
                &exp,
                &capture(&[0x60, 0x45, 0, 1], false)
            )
            .is_err()
        );
    }

    #[test]
    fn hello_scan_refuses_truncation_fragmentation_and_encrypted_records() {
        let mut body = vec![0; 34];
        body.extend_from_slice(&[0, 0, 0, 2, 0xc0, 0xa8, 1, 0]);
        let mut handshake = vec![
            1,
            0,
            0,
            body.len() as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            body.len() as u8,
        ];
        handshake.extend_from_slice(&body);
        let valid = record(22, &handshake);
        assert!(client_hello_has_suite(&valid, 0xc0a8));
        for len in 0..valid.len() {
            assert!(!client_hello_has_suite(&valid[..len], 0xc0a8));
        }
        for (index, value) in [(4, 1), (19, 1), (24, 1), (16, 1), (2, 0), (62, 3)] {
            let mut invalid = valid.clone();
            invalid[index] = value;
            assert!(
                !client_hello_has_suite(&invalid, 0xc0a8),
                "mutation {index}"
            );
        }
    }

    #[test]
    fn grades_core_01_shape() {
        let mut ids = Ids::new(1);
        let token = Token::from_checked(&[0xAB, 0xCD]);
        let mut opts = OptionsBuilder::<4>::new();
        opts.push(Opt::uri_path("test")).ok();
        let req = ids.con(Code::GET, token).with_options(opts.as_slice());
        let mut buf = [0u8; 64];
        let n = encode(&req, &mut buf).unwrap();
        let cap = Capture::new();
        let a: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: std::net::SocketAddr = "127.0.0.1:2".parse().unwrap();
        cap.push(a, b, &buf[..n], false);

        let cf = ContentFormat::TEXT_PLAIN.encode();
        let mut opts = OptionsBuilder::<4>::new();
        opts.push(Opt::content_format(&cf)).ok();
        let ack = Message::new(Type::Acknowledgement, Code::CONTENT, req.message_id())
            .with_token(token)
            .with_options(opts.as_slice())
            .with_payload(b"hi");
        let n = encode(&ack, &mut buf).unwrap();
        cap.push(b, a, &buf[..n], false);

        let json = r#"{
            "coap": [
                {"type":"CON","code":"0.01","mid":"*","token":"*","uri_path":["test"]},
                {"type":"ACK","code":"2.05","mid":"echo","token":"echo","content_format":0,"payload":"nonempty"}
            ]
        }"#;
        let exp: ExpectTd = serde_json::from_str(json).unwrap();
        grade_td("TD_COAP_CORE_01", &exp, &cap).expect("grade");
    }

    #[test]
    fn grades_core_31_empty_con_rst_mid_echo() {
        let mid = coaptic::message::MessageId::new(0x5049);
        let ping = Message::new(Type::Confirmable, Code::EMPTY, mid);
        let mut buf = [0u8; 16];
        let n = encode(&ping, &mut buf).unwrap();
        let cap = Capture::new();
        let a: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: std::net::SocketAddr = "127.0.0.1:2".parse().unwrap();
        cap.push(a, b, &buf[..n], false);
        let rst = Message::new(Type::Reset, Code::EMPTY, mid);
        let n = encode(&rst, &mut buf).unwrap();
        cap.push(b, a, &buf[..n], false);
        let json = r#"{
            "coap": [
                {"type":"CON","code":"0.00","payload":"empty"},
                {"type":"RST","code":"0.00","mid":"echo"}
            ]
        }"#;
        let exp: ExpectTd = serde_json::from_str(json).unwrap();
        grade_td("TD_COAP_CORE_31", &exp, &cap).expect("grade");
    }

    #[test]
    fn grades_past_leading_non_coap() {
        let mut ids = Ids::new(1);
        let token = Token::from_checked(&[0xAB, 0xCD]);
        let mut opts = OptionsBuilder::<4>::new();
        opts.push(Opt::uri_path("test")).ok();
        let req = ids.con(Code::GET, token).with_options(opts.as_slice());
        let mut buf = [0u8; 64];
        let n = encode(&req, &mut buf).unwrap();
        let cap = Capture::new();
        let a: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: std::net::SocketAddr = "127.0.0.1:2".parse().unwrap();
        cap.push(a, b, &[0x16, 0xfe, 0xfd, 0, 0, 0, 0], false);
        cap.push(a, b, &buf[..n], false);
        let ack = Message::new(Type::Acknowledgement, Code::CONTENT, req.message_id())
            .with_token(token)
            .with_payload(b"hi");
        let n = encode(&ack, &mut buf).unwrap();
        cap.push(b, a, &buf[..n], false);
        let json = r#"{
            "coap": [
                {"code":"0.01","uri_path":["test"]},
                {"code":"2.05"}
            ]
        }"#;
        let exp: ExpectTd = serde_json::from_str(json).unwrap();
        grade_td("lead-noise", &exp, &cap).expect("grade");
    }
}

#[cfg(test)]
mod observe_reset_tests {
    use super::*;
    #[test]
    fn observe_server_reset_real_elapsed_recovery_and_mutation_refusal() {
        for client in ["coap-rs", "coaptic"] {
            check(client);
        }
    }

    // Synthetic wire mutations keep the 160 s live control separate.
    #[test]
    fn refresh_contract_boundary_and_tap_integrity() {
        let c = "127.0.0.1:10000".parse().unwrap();
        let s = "127.0.0.1:10001".parse().unwrap();
        let mut trace = Vec::new();
        for phase in [0u8, 1] {
            for index in 0..6 {
                let mid = phase + 1;
                let id = index / 2;
                let client = matches!(index, 0 | 3 | 5);
                let bytes = match index {
                    0 => vec![0x41, 1, 0, mid, 42, 0x60, 0x53, b'o', b'b', b's'],
                    3 | 5 => vec![0x60, 0, 0, id],
                    _ => {
                        let mut bytes = if index == 1 {
                            vec![0x61, 69, 0, mid, 42, 0x60]
                        } else {
                            vec![0x41, 69, 0, id, 42, 0x61, id]
                        };
                        bytes.extend([0x60, 0xff]);
                        bytes.extend(if id == 1 {
                            crate::site::OBS_BODY_2
                        } else {
                            crate::site::OBS_BODY
                        });
                        bytes
                    }
                };
                trace.push(Packet {
                    src: if client { c } else { s },
                    dst: if client { s } else { c },
                    t_ns: 1_000 + u128::from(phase) * 247_000_000_000 + u128::from(index) * 100,
                    bytes,
                    decrypted: false,
                });
            }
        }
        grade_observe_server_reset(&trace).unwrap();
        let mut early = trace.clone();
        for p in &mut early[6..] {
            p.t_ns -= 1;
        }
        assert!(
            grade_observe_server_reset(&early)
                .unwrap_err()
                .contains("MID")
        );
        // Equal client and server MIDs are allowed in opposite directions.
        for i in [8, 9, 10, 11] {
            early[i].bytes[3] += 2;
        }
        grade_observe_server_reset(&early).unwrap();
        let mut duplicate = early.clone();
        duplicate.insert(1, early[1].clone());
        assert!(grade_observe_server_reset(&duplicate).is_err());
        let mut dual = trace.clone();
        dual.extend(trace);
        assert!(grade_observe_server_reset(&dual).is_err());
        for packet in &mut dual[12..] {
            if packet.src == c {
                packet.t_ns += 1;
            } else {
                packet.t_ns -= 1;
            }
        }
        grade_observe_server_reset(&dual).unwrap();
        dual[2].t_ns += 2;
        grade_observe_server_reset(&dual).unwrap();
        dual[14].t_ns += 1;
        assert!(
            grade_observe_server_reset(&dual)
                .unwrap_err()
                .contains("MID")
        );
        dual[14].t_ns -= 1;
        dual[19].bytes[4] ^= 1;
        assert!(grade_observe_server_reset(&dual).is_err());
    }

    fn check(client: &'static str) {
        let started = std::time::Instant::now();
        let result = crate::runner::run_td(
            "TD_COAP_OBS_04",
            crate::runner::Pair {
                client,
                server: "coaptic",
            },
        );
        assert!(result.error.is_none(), "{client}: {:?}", result.error);
        assert!(started.elapsed() >= std::time::Duration::from_secs(160));
        let mut packets = result.capture.snapshot();
        packets.sort_by_key(|p| p.t_ns);
        let mut seen = HashSet::new();
        packets.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
        assert_eq!(packets.len(), 12);
        grade_observe_server_reset(&packets).unwrap();
        for (target, fault) in [
            (0, "path"),
            (1, "body"),
            (2, "body"),
            (3, "mid"),
            (4, "body"),
            (5, "endpoint"),
            (6, "early"),
            (6, "token"),
            (6, "endpoint"),
            (6, "mid"),
            (7, "body"),
            (8, "body"),
            (9, "mid"),
            (10, "body"),
            (11, "missing"),
        ] {
            let mut changed = packets.clone();
            match fault {
                "missing" => {
                    changed.remove(target);
                }
                "body" | "path" => *changed[target].bytes.last_mut().unwrap() ^= 1,
                "mid" => changed[target].bytes[3] ^= 1,
                "token" => changed[target].bytes[4] ^= 1,
                "endpoint" => changed[target].src = changed[target].dst,
                "early" => {
                    let delta = changed[6].t_ns - changed[4].t_ns - 1_000_000_000;
                    for packet in &mut changed[6..] {
                        packet.t_ns -= delta;
                    }
                }
                _ => unreachable!(),
            }
            assert!(
                grade_observe_server_reset(&changed).is_err(),
                "accepted {target} {fault}"
            );
        }
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create(directory.join(format!("obs-04-{client}.pcap"))).unwrap(),
                )
                .unwrap();
        }
    }
}

#[cfg(test)]
mod observe_off_tests {
    use super::*;
    #[test]
    fn observe_client_off_updated_retries_stop_and_recover() {
        for client in ["coap-rs", "coaptic"] {
            check(client);
        }
    }

    // Surround the real positive observer trace with publisher transactions.
    // This only tests the grader. Never export these constructed datagrams.
    fn check_publisher(owner: &[Packet]) {
        let server = owner[0].dst;
        let publisher = "127.0.0.1:1".parse().unwrap();
        let mut trace = Vec::new();
        for (step, begin, end) in [
            (1, 0, 2),
            (2, 2, 4),
            (3, 4, 6),
            (4, 6, 7),
            (5, 7, 8),
            (6, 8, 9),
            (7, 9, 10),
            (8, 10, 11),
            (9, 11, 11),
            (10, 11, 11),
            (11, 11, 13),
            (12, 13, 15),
            (13, 15, 17),
        ] {
            let mut bytes = vec![0x41, 3, 0, step, step, 0xb3, b'o', b'b', b's', 0x10, 0xff];
            bytes.extend_from_slice(if step % 2 == 0 { b"obs-1" } else { b"obs-0" });
            trace.push(Packet {
                src: publisher,
                dst: server,
                bytes,
                t_ns: 0,
                decrypted: false,
            });
            trace.push(Packet {
                src: server,
                dst: publisher,
                bytes: vec![0x61, 68, 0, step, step],
                t_ns: 0,
                decrypted: false,
            });
            trace.extend_from_slice(&owner[begin..end]);
        }
        let mut time = 0;
        for (i, p) in trace.iter_mut().enumerate() {
            time += match i {
                17 | 20 | 23 | 26 => (2_500_000_000u128 << ((i - 17) / 3)) - 2_000_000,
                27 => 58_500_000_000,
                29 | 31 | 33 => 1_000_000_000,
                _ => 1_000_000,
            };
            p.t_ns = time;
        }
        let catalog = Catalog::load().unwrap();
        let check = |trial| catalog.grade_stock_off(&Capture::from_packets(trial));
        check(trace.clone()).unwrap();
        for i in 0..trace.len() {
            let mut short = trace.clone();
            short.remove(i);
            assert!(check(short).is_err(), "missing {i}");
            let mut changed = trace.clone();
            changed[i].src = changed[i].dst;
            assert!(check(changed).is_err(), "route {i}");
        }
        for i in [15, 18, 21, 24] {
            let mut late = trace.clone();
            late[i].t_ns = late[i + 2].t_ns - 2_000_000;
            late[i + 1].t_ns = late[i + 2].t_ns - 1_000_000;
            assert!(check(late).is_err(), "late change {i}");
        }
        for i in [27, 29, 31, 33] {
            let mut early = trace.clone();
            early[i].t_ns -= 1;
            assert!(check(early).is_err(), "early {i}");
        }
        for i in [0, 4, 8, 12, 15, 18, 21, 24, 27, 29, 31, 35, 39] {
            let mut changed = trace.clone();
            *changed[i].bytes.last_mut().unwrap() ^= 1;
            assert!(check(changed).is_err(), "publisher body {i}");
        }
        for i in [4, 8, 12, 35, 39] {
            let mut alternate = trace.clone();
            let time = alternate[i + 1].t_ns;
            alternate.swap(i + 1, i + 2);
            alternate[i + 1].t_ns = time;
            alternate[i + 2].t_ns = time + 1_000_000;
            if i == 12 {
                // Preserve the first send and every interval measured from it.
                alternate[i + 1].t_ns = time + 1_000_000;
            }
            check(alternate).unwrap();
        }
    }

    fn check(client: &'static str) {
        use coaptic::message::{Message, Opt, encode, encode_uint};
        let result = crate::runner::run_td(
            "TD_COAP_OBS_05",
            crate::runner::Pair {
                client,
                server: "coaptic",
            },
        );
        assert!(result.error.is_none(), "{client}: {:?}", result.error);
        let packets = result.capture.snapshot();
        assert_eq!(packets.len(), 17);
        grade_observe_client_off(&packets).unwrap();
        check_publisher(&packets);
        for (target, fault) in [
            (0, "path"),
            (1, "body"),
            (3, "mid"),
            (6, "body"),
            (6, "token"),
            (6, "endpoint"),
            (7, "sequence"),
            (7, "old-mid"),
            (7, "body"),
            (7, "early"),
            (8, "missing"),
            (8, "endpoint"),
            (9, "token"),
            (9, "format"),
            (10, "body"),
            (10, "sequence"),
            (11, "early-final"),
            (11, "token"),
            (12, "body"),
            (13, "body"),
            (14, "mid"),
            (16, "missing"),
        ] {
            let mut changed = packets.clone();
            match fault {
                "missing" => {
                    changed.remove(target);
                }
                "body" | "path" => *changed[target].bytes.last_mut().unwrap() ^= 1,
                "token" => changed[target].bytes[4] ^= 1,
                "mid" => changed[target].bytes[3] ^= 1,
                "old-mid" => {
                    let previous = [packets[target - 1].bytes[2], packets[target - 1].bytes[3]];
                    changed[target].bytes[2..4].copy_from_slice(&previous);
                }
                "endpoint" => changed[target].src = changed[target].dst,
                "early" | "early-final" => {
                    let delta = changed[target].t_ns - changed[target - 1].t_ns - 1_000_000;
                    for packet in &mut changed[target..] {
                        packet.t_ns -= delta;
                    }
                }
                "sequence" | "format" => {
                    let original = decode(&packets[target].bytes).unwrap();
                    let seq = encode_uint(if fault == "sequence" {
                        0
                    } else {
                        original.observe().unwrap().unwrap()
                    });
                    let format = encode_uint(if fault == "format" { 42 } else { 0 });
                    let options = [Opt::observe(&seq), Opt::content_format(&format)];
                    let message =
                        Message::new(original.ty(), original.code(), original.message_id())
                            .with_token(original.token())
                            .with_options(&options)
                            .with_payload(original.payload());
                    let mut buf = [0; 512];
                    let n = encode(&message, &mut buf).unwrap();
                    changed[target].bytes = buf[..n].to_vec();
                }
                _ => unreachable!(),
            }
            assert!(
                grade_observe_client_off(&changed).is_err(),
                "accepted {target} {fault}"
            );
        }
        for ack in [true, false] {
            let mut changed = packets.clone();
            let mut extra = packets[6].clone();
            if ack {
                extra.bytes = vec![0x60, 0, extra.bytes[2], extra.bytes[3]];
                std::mem::swap(&mut extra.src, &mut extra.dst);
                extra.t_ns += 1_000_000;
            } else {
                extra.t_ns = packets[11].t_ns - 1_000_000;
            }
            changed.push(extra);
            assert!(
                grade_observe_client_off(&changed).is_err(),
                "accepted extra ACK/late notification"
            );
        }
        // Preserve all bytes/order and alter only real-clock gaps. Independent
        // nominal ranges would accept these lost-randomization regressions.
        let first_interval = packets[7].t_ns - packets[6].t_ns;
        for (target, interval) in [
            (8, first_interval * 2 - 500_000_000),
            (9, first_interval * 4 - 1_000_000_000),
            (10, first_interval * 8 - 2_000_000_000),
            (11, first_interval * 16 - 3_000_000_000),
            (11, first_interval * 16 + 100_000_000),
        ] {
            let mut changed = packets.clone();
            let delta = changed[target].t_ns - changed[target - 1].t_ns - interval;
            for packet in &mut changed[target..] {
                packet.t_ns -= delta;
            }
            assert!(
                grade_observe_client_off(&changed).is_err(),
                "accepted changed retained timer at {target}"
            );
        }
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create_new(directory.join(format!("obs-05-{client}.pcap")))
                        .unwrap(),
                )
                .unwrap();
        }
    }
}
