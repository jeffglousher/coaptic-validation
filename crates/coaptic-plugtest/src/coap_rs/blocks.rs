//! Native stock Observe with a separate Block1 publisher. The server library
//! owns the stored body, ETag, registration, notification and Block2 slicing.
use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use coap::Server;
use coap::client::UdpCoAPClient;
use coap_lite::{CoapRequest, ContentFormat, MessageType, RequestType, ResponseType};
use coaptic::message::{Code, Type, decode};

use super::{CoapRsPeer, SeparateListener};
use crate::coaptic::CoapticPeer;
use crate::pcap::{Capture, Packet};
use crate::peer::{ClientRequest, ClientResponse, Peer, PeerError};
use crate::runner::{BlockStart, Pair, TdResult};
use crate::site;

fn body(path: &str, version: u8) -> &'static [u8] {
    match path {
        "obs-large" => site::observe_large(version),
        "obs-pumping" => site::observe_pumping(version),
        _ => None,
    }
    .expect("fixed Observe representation")
    .0
}

async fn start(path: &'static str, tap: Capture) -> std::io::Result<(SocketAddr, UdpCoAPClient)> {
    let listener = SeparateListener::bind("127.0.0.1:0", Some(tap)).await?;
    let dest = listener.local_addr()?;
    let mut server = Server::from_listeners(vec![Box::new(listener)]);
    server.automatic_observe_handling(false).await;
    tokio::spawn(
        server.run(move |mut request: Box<CoapRequest<SocketAddr>>| {
            let method = *request.get_method();
            let valid = request.get_path() == path && request.message.get_observe_value().is_none();
            if let Some(response) = request.response.as_mut() {
                response.set_status(ResponseType::NotFound);
                if valid {
                    match method {
                        RequestType::Put
                            if (0..3).any(|n| request.message.payload == body(path, n)) =>
                        {
                            response.set_status(ResponseType::Changed);
                        }
                        RequestType::Get => {
                            // Never synthesize a successful continuation. The SDK
                            // supplies its saved bytes and ETag after this callback.
                            response.set_status(ResponseType::Content);
                            response
                                .message
                                .set_content_format(ContentFormat::TextPlain);
                        }
                        _ => {}
                    }
                }
            }
            std::future::ready(request)
        }),
    );
    let publisher =
        UdpCoAPClient::new_with_std_socket(UdpSocket::bind("127.0.0.1:0")?, dest).await?;
    Ok((dest, publisher))
}

async fn publish(
    publisher: &UdpCoAPClient,
    path: &str,
    step: usize,
    bytes: &[u8],
) -> Result<(), PeerError> {
    let mut request = CoapRequest::<SocketAddr>::new();
    request.set_method(RequestType::Put);
    request.set_path(path);
    request.message.header.set_type(MessageType::Confirmable);
    request.message.set_token(vec![step as u8 + 1]);
    request.message.set_content_format(ContentFormat::TextPlain);
    request.message.payload = bytes.to_vec();
    let reply = tokio::time::timeout(Duration::from_secs(3), publisher.send(request))
        .await
        .map_err(|_| "publisher timeout")?
        .map_err(|e| e.to_string())?;
    if reply.get_status() != &ResponseType::Changed || reply.message.get_token() != [step as u8 + 1]
    {
        return Err("unconfirmed publication".into());
    }
    Ok(())
}

pub(crate) fn run(id: &str, explicit: bool) -> TdResult {
    let (path, runs): (_, &[[u8; 3]]) = match id {
        "TD_COAP_OBS_13" => ("obs-large", &[[0, 1, 2]]),
        "TD_COAP_OBS_14" => ("obs-pumping", &[[0, 1, 2], [1, 2, 1]]),
        _ => unreachable!("only blockwise Observe"),
    };
    let capture = Capture::new();
    let mut errors = Vec::new();
    let mut block_starts = Vec::new();
    let mut previous = None;
    for versions in runs {
        // Each start gets new native server state, even after an earlier
        // timeout. A failed small-first run cannot suppress large-first.
        let tap = Capture::new();
        let mut receipt = BlockStart {
            initial: versions[0],
            ..BlockStart::default()
        };
        let result = series(&tap, path, versions, explicit, &mut receipt);
        receipt.passed = result.is_ok();
        let log = tap.take();
        receipt.packets = log.len();
        if let Some(q) = log
            .iter()
            .find_map(|p| decode(&p.bytes).ok().filter(|m| m.code() == Code::GET))
        {
            if previous == Some(q.token()) {
                receipt.passed = false;
                errors.push("reused registration token".to_owned());
            }
            previous = Some(q.token());
        }
        if let Err(e) = result {
            errors.push(format!("{path} start {}: {e}", versions[0]));
        }
        block_starts.push(receipt);
        capture.extend_from(&Capture::from_packets(log));
    }
    TdResult {
        id: id.to_owned(),
        pair: Pair {
            client: "coaptic",
            server: "coap-rs",
        },
        error: (!errors.is_empty()).then(|| errors.join(". ")),
        block_starts,
        capture,
    }
}

fn series(
    tap: &Capture,
    path: &'static str,
    versions: &[u8; 3],
    explicit: bool,
    receipt: &mut BlockStart,
) -> Result<(), PeerError> {
    let server = CoapRsPeer::new();
    let (dest, publisher) = server
        .rt
        .block_on(start(path, tap.clone()))
        .map_err(|e| e.to_string())?;
    let mut client = CoapticPeer::new();
    let mut request = ClientRequest::get(&[path]);
    request.observe = Some(0);
    if explicit {
        request.block2 = Some((0, false, 1024));
    }
    let mut responses = Vec::new();
    let mut ends = Vec::new();
    let mut stop = None;
    for (step, &v) in versions.iter().enumerate() {
        server
            .rt
            .block_on(publish(&publisher, path, step, body(path, v)))
            .map_err(|e| format!("publisher step {step}: {e}"))?;
        receipt.published += 1;
        let response = if step == 0 {
            client.begin_observe(dest, &request)
        } else {
            client.take_notification(Duration::from_secs(3))
        };
        match response {
            Ok(value) => {
                let delivered = value.body.as_deref().unwrap_or(&value.payload);
                receipt.deliveries.push(delivered.len());
                receipt.matching_bodies += usize::from(delivered == body(path, v));
                receipt.matching_formats += usize::from(value.content_format == Some(0));
                client.observe_quiet_for(Duration::from_millis(20))?;
                responses.push(value);
            }
            Err(e) => {
                stop = Some(format!("missing delivery at step {step}: {e}"));
            }
        }
        ends.push(tap.snapshot().len());
        if stop.is_some() {
            break;
        }
    }
    let client_addr = client.local_addr().ok_or("no observing endpoint")?;
    // Join the native tasks before freezing the bytes used for both
    // grading and export. A late arrival invalidates the last boundary.
    drop(publisher);
    drop(server);
    let packets = tap.snapshot();
    let owner: Vec<_> = packets
        .iter()
        .filter(|p| p.src == client_addr || p.dst == client_addr)
        .cloned()
        .collect();
    let client_log = client.take_capture().snapshot();
    let taps = crate::grade::observe_taps(&client_log, &owner, owner.len());
    receipt.taps_verified = taps.is_ok() && !owner.is_empty();
    let inputs = Inputs {
        path,
        versions,
        explicit,
        dest,
        client: client_addr,
    };
    let traffic = inputs.check_publisher(&packets, &ends, &client_log)?;
    receipt.publisher_verified = true;
    taps?;
    inputs.grade(&traffic, &responses, stop)
}

struct Inputs<'a> {
    path: &'a str,
    versions: &'a [u8; 3],
    explicit: bool,
    dest: SocketAddr,
    client: SocketAddr,
}

impl Inputs<'_> {
    // Every deep copy here is a bounded diagnostic, outside measurement.
    fn check_publisher<'a>(
        &self,
        tap: &'a [Packet],
        ends: &[usize],
        client_log: &[Packet],
    ) -> Result<Vec<Vec<&'a Packet>>, PeerError> {
        let publisher = tap.first().ok_or("empty server tap")?.src;
        if [self.client, self.dest].contains(&publisher)
            || self.client == self.dest
            || ends.last() != Some(&tap.len())
            || ends.is_empty()
            || ends.len() > 3
            || tap.windows(2).any(|w| w[0].t_ns > w[1].t_ns)
            || tap.iter().any(|p| p.decrypted)
        {
            return Err("publisher endpoints or incomplete tap".into());
        }
        let mut seen = HashSet::new();
        let mut start = 0;
        let mut cursor = 0;
        let mut result = Vec::new();
        for (step, &end) in ends.iter().enumerate() {
            let bytes = body(self.path, self.versions[step]);
            let part = tap.get(start..end).ok_or("publisher ordering")?;
            start = end;
            let (puts, observer): (Vec<_>, Vec<_>) = part
                .iter()
                .partition(|p| p.src == publisher || p.dst == publisher);
            let count = bytes.len().div_ceil(1024);
            if puts.len() != 2 * count
                || part[..2 * count - 1]
                    .iter()
                    .any(|p| p.src != publisher && p.dst != publisher)
                || (step == 0 && part[2 * count - 1].dst != publisher)
                || observer.iter().any(|p| {
                    (p.src, p.dst) != (self.dest, self.client)
                        && (p.src, p.dst) != (self.client, self.dest)
                })
            {
                return Err("missing or misplaced publisher exchange".into());
            }
            for (n, chunk) in bytes.chunks(1024).enumerate() {
                let (req, reply) = (puts[n * 2], puts[n * 2 + 1]);
                let q = decode(&req.bytes).map_err(|_| "publisher request")?;
                let a = decode(&reply.bytes).map_err(|_| "publisher ACK")?;
                let last = n + 1 == count;
                if (req.src, req.dst) != (publisher, self.dest)
                    || (reply.src, reply.dst) != (self.dest, publisher)
                    || q.ty() != Type::Confirmable
                    || q.code() != Code::PUT
                    || q.uri_path().collect::<Vec<_>>() != [Ok(self.path)]
                    || q.token().as_bytes() != [step as u8 + 1]
                    || !seen.insert(q.message_id())
                    || q.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
                    || q.options().count() != count + 1
                    || q.payload() != chunk
                    || a.ty() != Type::Acknowledgement
                    || a.code() != if last { Code::CHANGED } else { Code::CONTINUE }
                    || a.message_id() != q.message_id()
                    || a.token() != q.token()
                    || !a.payload().is_empty()
                    || a.options().count() != count - 1
                {
                    return Err("publisher identity, content or response".into());
                }
                if count == 2 {
                    for msg in [&q, &a] {
                        let block = msg.block1().and_then(Result::ok).ok_or("missing Block1")?;
                        if block.num() != n as u32 || block.szx() != 6 {
                            return Err("wrong publisher block".into());
                        }
                    }
                    // The intermediate ACK M bit is a publication detail (RFC 7959 2.3).
                    if (last && a.block1().and_then(Result::ok).is_none_or(|b| b.more()))
                        || q.block1()
                            .and_then(Result::ok)
                            .is_none_or(|b| b.more() == last)
                    {
                        return Err("wrong publisher M bit".into());
                    }
                }
            }
            // The server can notify before replying to the PUT. The
            // observer cannot poll or send until the publisher returns.
            let ack = puts[puts.len() - 1];
            for p in &observer {
                if (p.src == self.client && p.t_ns <= ack.t_ns)
                    || client_log.get(cursor).is_none_or(|c| {
                        c.t_ns <= ack.t_ns || tap.get(end).is_some_and(|next| c.t_ns >= next.t_ns)
                    })
                {
                    return Err("observer activity outside its publication window".into());
                }
                cursor += 1;
            }
            result.push(observer);
        }
        Ok(result)
    }

    fn grade(
        &self,
        steps: &[Vec<&Packet>],
        delivered: &[ClientResponse],
        stop: Option<String>,
    ) -> Result<(), PeerError> {
        let initial = steps
            .first()
            .and_then(|s| s.first())
            .ok_or("registration not received by server")?;
        let q = decode(&initial.bytes).map_err(|_| "invalid registration")?;
        if initial.src != self.client
            || q.ty() != Type::Confirmable
            || q.code() != Code::GET
            || q.token().is_empty()
            || q.uri_path().collect::<Vec<_>>() != [Ok(self.path)]
            || q.options().count() != 2 + usize::from(self.explicit)
            || q.observe() != Some(Ok(0))
            || !q.payload().is_empty()
            || q.block2().is_some() != self.explicit
            || (self.explicit
                && q.block2()
                    .and_then(Result::ok)
                    .map(|b| (b.num(), b.more(), b.szx()))
                    != Some((0, false, 6)))
        {
            return Err("wrong registration profile".into());
        }
        let mut issues = Vec::new();
        if let Some(reason) = stop {
            issues.push(reason);
        }
        if delivered.len() != 3 || steps.len() != 3 {
            issues.push("incomplete series".into());
        }
        let mut previous = None;
        let mut ids = HashSet::from([q.message_id()]);
        let mut notifications = HashSet::new();
        let mut versions: [Option<&[u8]>; 3] = [None; 3];
        for (step, (packets, value)) in steps.iter().zip(delivered).enumerate() {
            let v = self.versions[step];
            let bytes = body(self.path, v);
            let large = bytes.len() > 1024;
            if packets.len() != if large { 4 } else { 2 } {
                return Err("unexpected observer traffic".into());
            }
            let parse = |i: usize| decode(&packets[i].bytes).map_err(|_| "observer packet");
            let index = usize::from(step == 0);
            let first = parse(index)?;
            let seq = first
                .observe()
                .and_then(Result::ok)
                .ok_or("missing Observe")?;
            let tag = first.etag().next().ok_or("missing ETag")?;
            if tag.is_empty()
                || tag.len() > 8
                || versions
                    .iter()
                    .enumerate()
                    .any(|(i, old)| old.is_some_and(|t| (t == tag) != (i == usize::from(v))))
            {
                return Err("inconsistent representation ETag".into());
            }
            versions[usize::from(v)] = Some(tag);
            if seq > 0x00ff_ffff
                || previous.is_some_and(|old| {
                    !(1..0x0080_0000).contains(&(seq.wrapping_sub(old) & 0x00ff_ffff))
                })
            {
                return Err("non-increasing Observe".into());
            }
            previous = Some(seq);
            if first.ty()
                != if step == 0 {
                    Type::Acknowledgement
                } else {
                    Type::Confirmable
                }
            {
                issues.push(format!("step {step} reply type"));
            }
            if step > 0 {
                let ack = parse(1)?;
                if !notifications.insert(first.message_id())
                    || packets[1].src != self.client
                    || !ack.is_empty_ack()
                    || packets[1].bytes.len() != 4
                    || ack.message_id() != first.message_id()
                {
                    return Err("notification ACK".into());
                }
            } else if q.message_id() != first.message_id() {
                return Err("registration MID".into());
            }
            if first.token() != q.token()
                || packets[index].src != self.dest
                || first.block2().is_some() != large
                || (large
                    && first
                        .block2()
                        .and_then(Result::ok)
                        .map(|b| (b.num(), b.more(), b.szx()))
                        != Some((0, true, 6)))
            {
                return Err("observer route, token or first block".into());
            }
            if value.body.as_deref().unwrap_or(&value.payload) != bytes
                || value.observe != Some(seq)
                || value.etag != [tag.to_vec()]
                || value.code != Code::CONTENT
                || value.ty != first.ty()
                || value.datagram != Some((first.message_id(), first.token()))
                || value.content_format != Some(0)
            {
                issues.push(format!(
                    "step {step} incomplete application delivery or metadata"
                ));
            }
            if large {
                let follow = parse(2)?;
                let reply = parse(3)?;
                if follow.token() == q.token() {
                    issues.push(format!("step {step} reused Observe token"));
                }
                if packets[2].src != self.client
                    || packets[3].src != self.dest
                    || follow.ty() != Type::Confirmable
                    || follow.code() != Code::GET
                    || !ids.insert(follow.message_id())
                    || !follow.payload().is_empty()
                    || follow.uri_path().collect::<Vec<_>>() != [Ok(self.path)]
                    || follow.options().count() != 2
                    || reply.ty() != Type::Acknowledgement
                    || reply.token() != follow.token()
                    || reply.message_id() != follow.message_id()
                    || reply.observe().is_some()
                    || [&follow, &reply].iter().any(|p| {
                        p.block2()
                            .and_then(Result::ok)
                            .map(|b| (b.num(), b.more(), b.szx()))
                            != Some((1, false, 6))
                    })
                {
                    return Err("continuation ownership or block shape".into());
                }
            }
            for (n, slice) in bytes.chunks(1024).enumerate() {
                let m = parse(if n == 0 { index } else { 3 })?;
                if m.code() != Code::CONTENT
                    || m.etag().collect::<Vec<_>>() != [tag]
                    || m.payload() != slice
                    || m.size2() != Some(Ok(bytes.len() as u32))
                    || m.max_age() != first.max_age()
                    || m.max_age().is_some_and(|v| v.is_err())
                    || m.options().count()
                        != 3 + usize::from(n == 0)
                            + usize::from(large)
                            + usize::from(m.max_age().is_some())
                    || m.content_format() != Some(Ok(coaptic::message::ContentFormat::TEXT_PLAIN))
                {
                    issues.push(format!("step {step} block {n} representation or metadata"));
                }
            }
        }
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues.join(", ").into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(src: SocketAddr, dst: SocketAddr, bytes: &[u8]) -> Packet {
        Packet {
            src,
            dst,
            bytes: bytes.to_vec(),
            t_ns: 0,
            decrypted: false,
        }
    }

    // Hand-encoded positive controls. The host SDK does not have to meet
    // the profile for mutations to exercise every later position.
    #[test]
    fn stock_block_grade_checks_each_slice_and_callback() {
        let client = "127.0.0.1:5684".parse().unwrap();
        let dest = "127.0.0.1:5683".parse().unwrap();
        for (path, versions) in [
            ("obs-large", [0, 1, 2]),
            ("obs-pumping", [0, 1, 2]),
            ("obs-pumping", [1, 2, 1]),
        ] {
            let input = Inputs {
                path,
                versions: &versions,
                explicit: false,
                dest,
                client,
            };
            let mut rows = Vec::new();
            let mut callbacks = Vec::new();
            for (i, &v) in versions.iter().enumerate() {
                let mut pkts = Vec::new();
                let bytes = body(path, v);
                let mid = 10 + i as u8;
                let next = 30 + i as u8;
                let tag = 90 + v;
                let long = bytes.len() > 1024;
                if i == 0 {
                    let mut get = vec![0x41, 1, 0, mid, 7, 0x60, 0x50 + path.len() as u8];
                    get.extend(path.as_bytes());
                    pkts.push(packet(client, dest, &get));
                }
                let mut first = vec![
                    if i == 0 { 0x61 } else { 0x41 },
                    69,
                    0,
                    mid,
                    7,
                    0x41,
                    tag,
                    0x21,
                    mid,
                    0x60,
                ];
                if long {
                    first.extend([0xb1, 14, 0x52, 7, 208]);
                } else {
                    first.extend([0xd1, 3, bytes.len() as u8]);
                }
                first.push(0xff);
                first.extend(&bytes[..bytes.len().min(1024)]);
                let m = decode(&first).unwrap();
                callbacks.push(ClientResponse {
                    datagram: Some((m.message_id(), m.token())),
                    ty: m.ty(),
                    code: Code::CONTENT,
                    payload: m.payload().to_vec(),
                    body: Some(bytes.to_vec()),
                    content_format: Some(0),
                    observe: Some(mid.into()),
                    etag: vec![vec![tag]],
                    location_path: vec![],
                    location_query: vec![],
                    rst: false,
                });
                pkts.push(packet(dest, client, &first));
                if i > 0 {
                    pkts.push(packet(client, dest, &[0x60, 0, 0, mid]));
                }
                if long {
                    let mut get = vec![0x41, 1, 0, next, 8, 0xb0 + path.len() as u8];
                    get.extend(path.as_bytes());
                    get.extend([0xc1, 22]);
                    pkts.push(packet(client, dest, &get));
                    let mut ack = vec![
                        0x61, 69, 0, next, 8, 0x41, tag, 0x80, 0xb1, 22, 0x52, 7, 208, 0xff,
                    ];
                    ack.extend(&bytes[1024..]);
                    pkts.push(packet(dest, client, &ack));
                }
                rows.push(pkts);
            }
            let check = |wire: &[Vec<Packet>], app: &[ClientResponse]| {
                let groups: Vec<_> = wire.iter().map(|row| row.iter().collect()).collect();
                input.grade(&groups, app, None)
            };
            check(&rows, &callbacks).unwrap();
            assert!(check(&rows, &callbacks[..2]).is_err());
            for i in 0..3 {
                let mut app = callbacks.clone();
                app[i].body.as_mut().unwrap()[0] ^= 1;
                assert!(check(&rows, &app).is_err());
                let mut app = callbacks.clone();
                app[i].content_format = None;
                assert!(check(&rows, &app).is_err());
                for j in 0..rows[i].len() {
                    let mut wire = rows.clone();
                    *wire[i][j].bytes.last_mut().unwrap() ^= 1;
                    assert!(
                        check(&wire, &callbacks).is_err(),
                        "{path} {versions:?} step {i} frame {j}"
                    );
                }
                if rows[i].len() == 4 {
                    let mut wire = rows.clone();
                    wire[i][2].bytes[4] = 7;
                    wire[i][3].bytes[4] = 7;
                    assert!(check(&wire, &callbacks).is_err());
                    let mut wire = rows.clone();
                    wire[i][3].bytes[6] ^= 1;
                    assert!(check(&wire, &callbacks).is_err());
                }
            }
        }
    }

    #[test]
    fn stock_block_publisher_requires_both_chunks_and_exact_acks() {
        let client = "127.0.0.1:5684".parse().unwrap();
        let dest = "127.0.0.1:5683".parse().unwrap();
        let publisher = "127.0.0.1:5685".parse().unwrap();
        let input = Inputs {
            path: "obs-large",
            versions: &[0, 1, 2],
            explicit: false,
            dest,
            client,
        };
        let mut log = Vec::new();
        for (i, chunk) in body(input.path, 0).chunks(1024).enumerate() {
            let mut put = vec![0x41, 3, 0, i as u8, 1, 0xb9];
            put.extend(b"obs-large");
            put.extend([0x10, 0xd1, 2, if i == 0 { 14 } else { 22 }, 0xff]);
            put.extend(chunk);
            log.push(packet(publisher, dest, &put));
            let ack = [
                0x61,
                if i == 0 { 95 } else { 68 },
                0,
                i as u8,
                1,
                0xd1,
                14,
                if i == 0 { 6 } else { 22 },
            ];
            log.push(packet(dest, publisher, &ack));
        }
        input.check_publisher(&log, &[4], &[]).unwrap();
        let mut update = log.clone();
        for p in &mut update {
            p.bytes[3] += 2;
            p.bytes[4] = 2;
            if p.src == publisher {
                let from = if p.bytes[3] == 2 { 0 } else { 1024 };
                let data = &body(input.path, 1)[from..(from + 1024).min(2000)];
                let offset = p.bytes.len() - data.len();
                p.bytes[offset..].copy_from_slice(data);
            }
        }
        let mut trace = log.clone();
        trace.extend(update);
        trace.insert(7, packet(dest, client, &[0x40, 69, 0, 1]));
        trace.push(packet(client, dest, &[0x60, 0, 0, 1]));
        trace[8].t_ns = 10;
        trace[9].t_ns = 20;
        let mut observer = vec![trace[7].clone(), trace[9].clone()];
        observer[0].t_ns = 11;
        observer[1].t_ns = 12;
        input.check_publisher(&trace, &[4, 10], &observer).unwrap();
        observer[0].t_ns = 10;
        assert!(input.check_publisher(&trace, &[4, 10], &observer).is_err());
        observer[0].t_ns = 11;
        let mut crossed = trace.clone();
        crossed.insert(4, packet(client, dest, &[0x41, 1, 0, 7, 7]));
        crossed[4].t_ns = 2;
        for p in &mut crossed[5..9] {
            p.t_ns = 3;
        }
        let mut client_log = observer.clone();
        client_log.insert(0, crossed[4].clone());
        client_log[0].t_ns = 1;
        input
            .check_publisher(&crossed, &[5, 11], &client_log)
            .unwrap();
        client_log[0].t_ns = 3;
        assert!(
            input
                .check_publisher(&crossed, &[5, 11], &client_log)
                .is_err()
        );
        trace.swap(8, 9);
        trace[8].t_ns = 9;
        assert!(input.check_publisher(&trace, &[4, 10], &observer).is_err());
        for n in 0..4 {
            let mut wrong = log.clone();
            *wrong[n].bytes.last_mut().unwrap() ^= 8;
            assert_eq!(input.check_publisher(&wrong, &[4], &[]).is_ok(), n == 1);
            assert!(input.check_publisher(&log[..n], &[n], &[]).is_err());
        }
    }
}
