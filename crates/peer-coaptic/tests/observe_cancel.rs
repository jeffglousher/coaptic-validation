//! A wire-level counterpart for the UDP command rejected in observe-more-1.json.
//! Use literal CoAP bytes so the endpoint and its oracle share no codec.
use serde_json::Value;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn command(port: u16, transport: &str, family: &str, timeout: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_peer-coaptic"));
    cmd.args([
        "client",
        transport,
        &port.to_string(),
        "sesame",
        "counter",
        "GET",
        timeout,
        family,
        "observe-cancel",
    ]);
    cmd
}

struct Client {
    child: Child,
    socket: UdpSocket,
    peer: Option<SocketAddr>,
}

impl Drop for Client {
    fn drop(&mut self) {
        // Also reap the bounded CLI when a wire assertion fails.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Client {
    fn start(addr: &str, family: &str) -> Self {
        let socket = UdpSocket::bind(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(7)))
            .unwrap();
        let child = command(socket.local_addr().unwrap().port(), "udp", family, "12000")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            child,
            socket,
            peer: None,
        }
    }

    fn receive(&mut self) -> Vec<u8> {
        let mut buf = [0; 128];
        let (n, addr) = self.socket.recv_from(&mut buf).unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(addr, *self.peer.get_or_insert(addr), "changed UDP endpoint");
        buf[..n].to_vec()
    }

    fn get(&mut self, cancel: bool) -> (u16, [u8; 8]) {
        let packet = self.receive();
        assert_eq!(
            &packet[..2],
            &[0x48, 1],
            "expected CON GET with default token length"
        );
        let options: &[u8] = if cancel {
            b"\x61\x01\x57counter"
        } else {
            b"\x60\x57counter"
        };
        assert_eq!(&packet[12..], options);
        (
            u16::from_be_bytes([packet[2], packet[3]]),
            packet[4..12].try_into().unwrap(),
        )
    }

    fn send(&self, header: [u8; 2], mid: u16, token: &[u8; 8], body: &[u8]) {
        let packet = [&header[..], &mid.to_be_bytes(), token, body].concat();
        self.socket.send_to(&packet, self.peer.unwrap()).unwrap();
    }

    fn notify(&mut self, mid: u16, token: &[u8; 8], sequence: u8, value: u8) {
        self.send([0x48, 69], mid, token, &[0x61, sequence, 0xff, value]);
        let [hi, lo] = mid.to_be_bytes();
        assert_eq!(
            self.receive(),
            [0x60, 0, hi, lo],
            "missing notification ACK"
        );
    }

    fn register_then_cancel(&mut self) -> (u16, [u8; 8]) {
        let (first, token) = self.get(false);
        self.send([0x68, 69], first, &token, b"\x60\xff0");
        self.notify(0x2e01, &token, 1, b'1');
        let (cancel, reused) = self.get(true);
        // RFC 7641 §3.6 requires the original token and Observe=1.
        assert_eq!(reused, token);
        assert_ne!(cancel, first);
        (cancel, reused)
    }

    fn finish(&mut self, success: bool) -> Value {
        assert_eq!(self.child.wait().unwrap().success(), success);
        let receipt: Value = serde_json::from_reader(self.child.stdout.take().unwrap()).unwrap();
        assert_eq!(receipt["schema"], "coaptic-peer/2");
        receipt
    }
}

fn lifecycle(addr: &str, family: &str) {
    let mut client = Client::start(addr, family);
    let (cancel, token) = client.register_then_cancel();
    client.send([0x68, 69], cancel, &token, b"\xff1"); // No Observe on cancellation.
    let (fresh, new_token) = client.get(false);
    assert_ne!(fresh, cancel);
    assert_ne!(new_token, token);
    client.send([0x68, 69], fresh, &new_token, b"\x60\xff2");
    client.notify(0x2e02, &new_token, 1, b'3');
    client.notify(0x2e03, &new_token, 2, b'4');
    let receipt = client.finish(true);
    assert_eq!(receipt["event"], "response");
    assert_eq!(receipt["code"], 69);
    assert_eq!(receipt["payload_hex"], "302c312c312c322c332c34"); // 0,1,1,2,3,4
}

#[test]
fn unprotected_ipv4_cancel_and_reregister() {
    lifecycle("127.0.0.1:0", "ipv4");
}

#[test]
fn unprotected_ipv6_cancel_and_reregister() {
    lifecycle("[::1]:0", "ipv6");
}

#[test]
fn cancellation_requires_content() {
    let mut client = Client::start("127.0.0.1:0", "ipv4");
    let (cancel, token) = client.register_then_cancel();
    client.send([0x68, 68], cancel, &token, b"\xff1"); // 2.04 Changed
    let receipt = client.finish(false);
    assert_eq!(receipt["event"], "error");
    assert_eq!(
        receipt["message"],
        "Observe lifecycle requires Content responses"
    );
}

#[test]
fn incompatible_modes_cannot_replace_cancellation() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    for (transport, flags) in [
        ("dtls", &[][..]),
        ("udp", &["token-probe"]),
        ("udp", &["block2:0"]),
        ("udp", &["initial-valid"]),
        ("udp", &["qblock2"]),
        ("oscore", &["echo"]),
    ] {
        let output = command(port, transport, "ipv4", "250")
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(receipt["event"], "error");
        assert!(
            receipt["message"]
                .as_str()
                .unwrap()
                .starts_with("observe-cancel requires")
        );
    }
}
