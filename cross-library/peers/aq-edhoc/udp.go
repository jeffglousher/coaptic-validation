package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/aquilliam/edhoc"
	"github.com/aquilliam/oscore"
)

// One controlled loopback exchange with a fixed relay. No general-purpose
// routing, retries, duplicate cache, persistent state or combined EDHOC.
type endpoint struct {
	conn  *net.UDPConn
	mid   uint16
	token []byte
	seen  [3]uint16
	count int
}

func dial(local, peer string) (*endpoint, error) {
	l, err := netip.ParseAddrPort(local)
	if err != nil || l.Addr().String() != "127.0.0.1" {
		return nil, profile
	}
	r, err := netip.ParseAddrPort(peer)
	if err != nil || r.Addr() != l.Addr() || r.Port() == 0 || r == l {
		return nil, profile
	}
	conn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(l), net.UDPAddrFromAddrPort(r))
	if err != nil {
		return nil, err
	}
	if err = conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		conn.Close()
		return nil, err
	}
	var initial [2]byte
	rand.Read(initial[:])
	return &endpoint{conn: conn, mid: binary.BigEndian.Uint16(initial[:])}, nil
}

// Request, response pairs in this fixture are CON POST and piggybacked
// 2.04 ACK, including the outer OSCORE envelopes. Preserve MID and token.
func (p *endpoint) send(request bool, options, payload []byte) error {
	var kind, code byte = 0x60, byte(oscore.Changed)
	if request {
		kind, code = 0x40, byte(oscore.POST)
		p.mid++
		p.token = make([]byte, 8)
		rand.Read(p.token)
	}
	if len(p.token) == 0 || len(p.token) > 8 || len(payload) == 0 {
		return profile
	}
	packet := []byte{kind | byte(len(p.token)), code, byte(p.mid >> 8), byte(p.mid)}
	packet = append(packet, p.token...)
	packet = append(packet, options...)
	packet = append(packet, 0xff)
	packet = append(packet, payload...)
	if len(packet) > 1280 {
		return profile
	}
	n, err := p.conn.Write(packet)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return profile
	}
	return nil
}

func (p *endpoint) receive(request bool) ([]byte, error) {
	var buf [1281]byte
	n, err := p.conn.Read(buf[:])
	if err != nil {
		return nil, err
	}
	if n < 4 || n >= len(buf) {
		return nil, profile
	}
	tkl := int(buf[0] & 15)
	if tkl < 1 || tkl > 8 || n <= 4+tkl {
		return nil, profile
	}
	mid, token := binary.BigEndian.Uint16(buf[2:4]), buf[4:4+tkl]
	if request {
		if buf[0]&0xf0 != 0x40 || buf[1] != byte(oscore.POST) || p.count == len(p.seen) {
			return nil, profile
		}
		for _, previous := range p.seen[:p.count] {
			if previous == mid {
				return nil, profile
			}
		}
		p.seen[p.count] = mid
		p.count++
		p.mid, p.token = mid, bytes.Clone(token)
	} else if buf[0]&0xf0 != 0x60 || buf[1] != byte(oscore.Changed) ||
		mid != p.mid || !bytes.Equal(token, p.token) {
		return nil, profile
	}
	return buf[4+tkl : n], nil
}

// The two exact option vectors from examples/edhoc_udp_peer.rs. Requests
// carry /.well-known/edhoc and format 65, responses carry format 64.
var requestOptions = []byte("\xbb.well-known\x05edhoc\x11\x41")
var responseOptions = []byte("\xc1\x40")

func (p *endpoint) write(n int, msg []byte) error {
	if len(msg) == 0 || len(msg) > capacity {
		return profile
	}
	switch n {
	case 1:
		return p.send(true, requestOptions, edhoc.CoAPMessage1(msg))
	case 3:
		return p.send(true, requestOptions, edhoc.CoAPRequest([]byte{1}, msg))
	case 2, 4:
		return p.send(false, responseOptions, msg)
	default:
		return profile
	}
}

func (p *endpoint) read(n int) ([]byte, error) {
	request := n == 1 || n == 3
	raw, err := p.receive(request)
	if err != nil {
		return nil, err
	}
	expected := responseOptions
	if request {
		expected = requestOptions
	}
	if !bytes.HasPrefix(raw, expected) || len(raw) <= len(expected)+1 || raw[len(expected)] != 0xff {
		return nil, profile
	}
	msg := raw[len(expected)+1:]
	if request {
		cr, body, first, err := edhoc.ParseCoAPRequest(msg)
		if err != nil || first != (n == 1) || (!first && !bytes.Equal(cr, []byte{1})) {
			return nil, profile
		}
		msg = body
	}
	if len(msg) == 0 || len(msg) > capacity {
		return nil, profile
	}
	return msg, nil
}

// This profile allows only the OSCORE option outside. It fits the short
// nibble encoding. The OSCORE implementation parses and verifies its value.
func (p *endpoint) sendOuter(request bool, m *oscore.Message) error {
	if len(m.Options) != 1 || m.Options[0].Number != oscore.OSCORE ||
		(request && m.Code != oscore.POST) || (!request && m.Code != oscore.Changed) {
		return profile
	}
	v := m.Options[0].Value
	if len(v) > 12 {
		return profile
	}
	return p.send(request, append([]byte{0x90 | byte(len(v))}, v...), m.Payload)
}

func (p *endpoint) receiveOuter(request bool) (*oscore.Message, error) {
	b, err := p.receive(request)
	if err != nil {
		return nil, err
	}
	if len(b) < 2 || b[0] < 0x90 || b[0] > 0x9c {
		return nil, profile
	}
	end := 1 + int(b[0]&15)
	if end+1 >= len(b) || b[end] != 0xff {
		return nil, profile
	}
	code := oscore.Changed
	if request {
		code = oscore.POST
	}
	return &oscore.Message{Code: code, Options: []oscore.Option{{Number: oscore.OSCORE, Value: b[1:end]}}, Payload: b[end+1:]}, nil
}

func applicationMessage(request bool) *oscore.Message {
	format := oscore.Option{Number: oscore.ContentFormat, Value: []byte{42}}
	if request {
		return &oscore.Message{Code: oscore.PUT,
			Options: []oscore.Option{{Number: oscore.URIPath, Value: []byte("provisioned")}, format},
			Payload: []byte("coaptic-edhoc-udp-request\x00\xff")}
	}
	return &oscore.Message{Code: oscore.Changed, Options: []oscore.Option{format},
		Payload: []byte("coaptic-edhoc-udp-response\xff\x00")}
}

func validate(m *oscore.Message, request bool) error {
	want := applicationMessage(request)
	if m.Code != want.Code || !bytes.Equal(m.Payload, want.Payload) || len(m.Options) != len(want.Options) {
		return profile
	}
	for i, option := range m.Options {
		if option.Number != want.Options[i].Number || !bytes.Equal(option.Value, want.Options[i].Value) {
			return profile
		}
	}
	return nil
}

func (p *endpoint) application(c *oscore.Context, initiator bool) error {
	var inner *oscore.Message
	if initiator {
		protected, exchange, err := c.ProtectRequest(applicationMessage(true))
		if err != nil {
			return err
		}
		if err = p.sendOuter(true, protected); err != nil {
			return err
		}
		reply, err := p.receiveOuter(false)
		if err != nil {
			return err
		}
		inner, err = exchange.UnprotectResponse(reply)
		if err != nil {
			return err
		}
		if err = validate(inner, false); err != nil {
			return err
		}
	} else {
		request, err := p.receiveOuter(true)
		if err != nil {
			return err
		}
		var exchange *oscore.Exchange
		inner, exchange, err = c.UnprotectRequest(request)
		if err != nil {
			return err
		}
		if err = validate(inner, true); err != nil {
			return err
		}
		reply, err := exchange.ProtectResponse(applicationMessage(false))
		if err != nil {
			return err
		}
		if err = p.sendOuter(false, reply); err != nil {
			return err
		}
	}
	receipt := record{"code": int(inner.Code), "content_format": 42, "payload": hexText(inner.Payload),
		"mid": p.mid, "token": hexText(p.token)}
	if initiator {
		receipt["response"], receipt["mtype"] = true, 2
	} else {
		receipt["handled"], receipt["mtype"], receipt["count"] = true, 0, 1
		receipt["path"] = string(inner.Options[0].Value)
	}
	return emit(receipt)
}
