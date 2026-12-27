//! UDP datagram capture, PCAP writer, and a [`DatagramIo`] tap.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// CON/NON request (class 0, not empty). Responses and empty ACKs are never dropped.
fn is_coap_request(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes[0] >> 6 != 1 {
        return false;
    }
    let ty = (bytes[0] >> 4) & 0b11;
    let code = bytes[1];
    ty <= 1 && code >> 5 == 0 && code != 0
}

use coaptic::storage::{DatagramIo, Endpoint};

/// One captured UDP payload (the CoAP datagram, or a DTLS record).
#[derive(Clone, Debug)]
pub struct Packet {
    /// Sender (ephemeral ports are wild-carded by the grader).
    pub src: SocketAddr,
    /// Destination.
    pub dst: SocketAddr,
    /// UDP payload bytes.
    pub bytes: Vec<u8>,
    /// Capture clock in nanoseconds since the UNIX epoch. Used for causal ordering.
    pub t_ns: u128,
    /// `true` when these bytes are plaintext CoAP after DTLS unwrap.
    pub decrypted: bool,
}

/// Ordered packet log (shared with a background server thread).
#[derive(Clone, Debug, Default)]
pub struct Capture {
    log: Arc<Mutex<Log>>,
}

#[derive(Clone, Debug, Default)]
struct Log {
    packets: Vec<Packet>,
    drop_next: bool,
    dropped: Option<usize>,
}

impl Capture {
    /// Empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Preserve original sample times when testing a mutated log.
    pub fn from_packets(packets: Vec<Packet>) -> Self {
        Self {
            log: Arc::new(Mutex::new(Log {
                packets,
                ..Log::default()
            })),
        }
    }

    /// Record one datagram.
    pub fn push(&self, src: SocketAddr, dst: SocketAddr, bytes: &[u8], decrypted: bool) {
        assert!(!self.transport(src, dst, bytes, decrypted));
    }

    pub(crate) fn arm_request_loss(&self) {
        let mut log = self.log.lock().expect("capture");
        assert!(log.packets.is_empty() && !log.drop_next);
        log.drop_next = true;
    }

    /// Index of the request suppressed at this tap. Packet copies alone
    /// cannot establish that the transport actually injected loss.
    #[must_use]
    pub fn dropped_request(&self) -> Option<usize> {
        self.log.lock().expect("capture").dropped
    }

    /// Record at one endpoint and tell that transport whether to suppress delivery.
    #[must_use]
    pub(crate) fn transport(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        bytes: &[u8],
        decrypted: bool,
    ) -> bool {
        let t_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut log = self.log.lock().expect("capture");
        let drop = log.drop_next && is_coap_request(bytes);
        if drop {
            log.drop_next = false;
            log.dropped = Some(log.packets.len());
        }
        log.packets.push(Packet {
            src,
            dst,
            bytes: bytes.to_vec(),
            t_ns,
            decrypted,
        });
        drop
    }

    /// Snapshot (does not clear).
    #[must_use]
    pub fn snapshot(&self) -> Vec<Packet> {
        self.log.lock().expect("capture").packets.clone()
    }

    /// Take and clear.
    #[must_use]
    pub fn take(&self) -> Vec<Packet> {
        std::mem::take(&mut *self.log.lock().expect("capture")).packets
    }

    /// Append packets from `other`.
    pub fn extend_from(&self, other: &Capture) {
        let extra = other.snapshot();
        self.log.lock().expect("capture").packets.extend(extra);
    }

    /// Write a classic PCAP (microsecond, LINKTYPE_RAW = IPv4).
    ///
    /// Ephemeral ports stay in the file; the grader wildcards them. Message
    /// ID / Token live in the CoAP payload and are not rewritten.
    pub fn write_pcap(&self, mut w: impl std::io::Write) -> std::io::Result<()> {
        let packets = self.snapshot();
        if packets
            .iter()
            .filter(|p| !p.decrypted)
            .any(|p| !p.src.is_ipv4() || !p.dst.is_ipv4() || p.bytes.len() > 65_507)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "IPv4 capture requires IPv4 endpoints and a legal UDP payload length",
            ));
        }
        // magic, v2.4, thiszone, sigfigs, snaplen, LINKTYPE_RAW
        w.write_all(&0xa1b2c3d4u32.to_le_bytes())?;
        w.write_all(&2u16.to_le_bytes())?;
        w.write_all(&4u16.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&0xffffu32.to_le_bytes())?;
        w.write_all(&101u32.to_le_bytes())?;
        for pkt in packets {
            if pkt.decrypted {
                continue;
            }
            let frame = ipv4_udp_frame(pkt.src, pkt.dst, &pkt.bytes);
            let sec = u32::try_from(pkt.t_ns / 1_000_000_000).unwrap_or(0);
            let usec = u32::try_from((pkt.t_ns / 1000) % 1_000_000).unwrap_or(0);
            let n = u32::try_from(frame.len()).unwrap_or(u32::MAX);
            w.write_all(&sec.to_le_bytes())?;
            w.write_all(&usec.to_le_bytes())?;
            w.write_all(&n.to_le_bytes())?;
            w.write_all(&n.to_le_bytes())?;
            w.write_all(&frame)?;
        }
        Ok(())
    }
}

fn ipv4_udp_frame(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (saddr, sport) = v4_parts(src);
    let (daddr, dport) = v4_parts(dst);
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut out = Vec::with_capacity(ip_len);
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&(u16::try_from(ip_len).unwrap_or(u16::MAX)).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    out.extend_from_slice(&saddr.octets());
    out.extend_from_slice(&daddr.octets());
    let sum = inet_checksum(&out);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&(u16::try_from(udp_len).unwrap_or(u16::MAX)).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    out
}

fn v4_parts(addr: SocketAddr) -> (Ipv4Addr, u16) {
    match addr.ip() {
        IpAddr::V4(v4) => (v4, addr.port()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4() {
                (v4, addr.port())
            } else {
                (Ipv4Addr::LOCALHOST, addr.port())
            }
        }
    }
}

fn inet_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = header.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !sum as u16
}

/// [`DatagramIo`] that logs every send/recv against a known local address.
pub struct CapturingIo<T> {
    inner: T,
    local: SocketAddr,
    capture: Capture,
    decrypted: bool,
    observe_loss: crate::observe_loss::ObserveLoss,
}

impl<T> CapturingIo<T> {
    /// Wrap `inner`. `local` is this socket's address (pcap src on send).
    pub fn new(inner: T, local: SocketAddr, capture: Capture) -> Self {
        Self {
            inner,
            local,
            capture,
            decrypted: false,
            observe_loss: crate::observe_loss::ObserveLoss::default(),
        }
    }

    /// Mark logged payloads as plaintext after DTLS unwrap.
    #[must_use]
    pub fn decrypted(mut self) -> Self {
        self.decrypted = true;
        self
    }

    pub(crate) fn with_observe_loss(mut self, loss: crate::observe_loss::ObserveLoss) -> Self {
        self.observe_loss = loss;
        self
    }
    pub(crate) fn observe_loss(&self) -> crate::observe_loss::ObserveLoss {
        self.observe_loss.clone()
    }

    /// Shared capture log.
    #[must_use]
    pub fn capture(&self) -> &Capture {
        &self.capture
    }

    /// Underlying transport.
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: DatagramIo> coaptic::storage::DatagramTransport for CapturingIo<T> {
    type Error = T::Error;
}
impl<T: DatagramIo> DatagramIo for CapturingIo<T> {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        match self.inner.recv(buf) {
            Ok(Some((n, ep))) => {
                let src = SocketAddr::from(ep);
                let drop = self
                    .capture
                    .transport(src, self.local, &buf[..n], self.decrypted);
                if self.observe_loss.received(src, &buf[..n]) || drop {
                    return Ok(None);
                }
                Ok(Some((n, ep)))
            }
            other => other,
        }
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        // Log before the syscall. A localhost peer can recv and the runner
        // can `take_capture` between `send_to` and `push` (CI flake:
        // request in the pcap, response missing, client already succeeded).
        if self
            .capture
            .transport(self.local, SocketAddr::from(dest), bytes, self.decrypted)
        {
            return Ok(bytes.len());
        }
        self.observe_loss.sent(SocketAddr::from(dest), bytes);
        self.inner.send(dest, bytes)
    }
}

/// Bind `127.0.0.1:0`, non-blocking, short read timeout.
pub fn bind_loopback() -> std::io::Result<(UdpSocket, SocketAddr)> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(5)));
    let addr = sock.local_addr()?;
    Ok((sock, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcap_refuses_ipv6_and_oversize_instead_of_fabricating_ipv4_evidence() {
        for (src, body) in [
            ("[fe80::1%2]:5683", vec![0; 4]),
            ("127.0.0.1:5683", vec![0; 65_508]),
        ] {
            let cap = Capture::new();
            cap.push(
                src.parse().unwrap(),
                "127.0.0.1:5684".parse().unwrap(),
                &body,
                false,
            );
            let mut bytes = Vec::new();
            assert_eq!(
                cap.write_pcap(&mut bytes).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn pcap_records_have_consistent_endian_and_valid_ipv4_udp_layout() {
        let cap = Capture::new();
        let src = "192.0.2.1:12345".parse().unwrap();
        let dst = "192.0.2.2:5683".parse().unwrap();
        cap.push(src, dst, &[0x40, 1, 0, 42], false);
        cap.push(dst, src, &[0x60, 0x45, 0, 42], false);
        cap.push(dst, src, b"excluded decrypted data", true);
        let mut bytes = Vec::new();
        cap.write_pcap(&mut bytes).unwrap();
        assert_eq!(&bytes[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(u16::from_le_bytes(bytes[4..6].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(bytes[6..8].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 101);
        let mut offset = 24;
        for (from, to, payload) in [
            (src, dst, [0x40, 1, 0, 42]),
            (dst, src, [0x60, 0x45, 0, 42]),
        ] {
            let len =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            assert_eq!(len, 32);
            assert_eq!(
                &bytes[offset + 8..offset + 12],
                &bytes[offset + 12..offset + 16]
            );
            let frame = &bytes[offset + 16..offset + 16 + len];
            assert_eq!(frame[0], 0x45);
            assert_eq!(u16::from_be_bytes(frame[2..4].try_into().unwrap()), 32);
            assert_eq!(inet_checksum(&frame[..20]), 0);
            assert_eq!(frame[9], 17);
            assert_eq!(&frame[12..16], &v4_parts(from).0.octets());
            assert_eq!(&frame[16..20], &v4_parts(to).0.octets());
            assert_eq!(
                u16::from_be_bytes(frame[20..22].try_into().unwrap()),
                from.port()
            );
            assert_eq!(
                u16::from_be_bytes(frame[22..24].try_into().unwrap()),
                to.port()
            );
            assert_eq!(u16::from_be_bytes(frame[24..26].try_into().unwrap()), 12);
            assert_eq!(&frame[28..], &payload);
            offset += 16 + len;
        }
        assert_eq!(offset, bytes.len());
    }
}

#[cfg(test)]
mod request_loss_tests {
    use super::*;
    use crate::grade::Catalog;

    #[test]
    fn loss_requires_a_single_tap_and_a_real_repeat() {
        let client = "127.0.0.1:1".parse().unwrap();
        let server = "127.0.0.1:2".parse().unwrap();
        let request = b"\x41\x01\x00\x07T\xb4test";
        let reply = b"\x61\x45\x00\x07T\xc0\xffcore-test-payload";
        let catalog = Catalog::load().unwrap();
        let valid = |c: &Capture| catalog.grade("TD_COAP_CORE_15", c).is_ok();
        let other = Capture::new();
        let tap = Capture::new();
        tap.arm_request_loss();
        assert!(!other.transport(client, server, request, false));
        assert!(tap.transport(client, server, request, false));
        assert!(!tap.transport(client, server, request, false));
        tap.push(server, client, reply, false);
        assert_eq!(tap.dropped_request(), Some(0));
        assert_eq!(other.dropped_request(), None);
        // Deliberately set the sample times instead of relying on clock resolution.
        for (i, p) in tap.log.lock().unwrap().packets.iter_mut().enumerate() {
            p.t_ns = 1 + i as u128;
        }
        assert!(valid(&tap));
        assert!(!valid(&Capture::from_packets(tap.snapshot())));
        let original = tap.snapshot();
        for fault in 0..7 {
            let mut log = tap.log.lock().unwrap();
            log.packets.clone_from(&original);
            let ps = &mut log.packets;
            match fault {
                0 => ps[1].src.set_port(3),
                1 => ps[1].t_ns = ps[0].t_ns,
                2 => ps[1].bytes.push(0x10),
                3 => ps[2].decrypted = true,
                4 => {
                    ps.remove(1);
                }
                5 => ps.push(original[1].clone()),
                _ => ps[2].bytes[4] ^= 1,
            }
            drop(log);
            assert!(!valid(&tap));
        }
        assert!(!tap.take().is_empty());
        assert_eq!(tap.dropped_request(), None);
    }
}
