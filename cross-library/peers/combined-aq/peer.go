// Test-only RFC 9668 adapter on loopback. Compile with aq-edhoc/udp.go.
// The pinned libraries own credentials, EDHOC, context export and OSCORE.
// The adapter owns the single-request CoAP envelope and application oracle.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/aquilliam/edhoc"
	"github.com/aquilliam/oscore"
)

const capacity = 192

type record map[string]any

var profile = errors.New("outside fixture profile")

func emit(r record) error     { return json.NewEncoder(os.Stdout).Encode(r) }
func hexText(p []byte) string { return hex.EncodeToString(p) }

// Synthetic identities only. Match the public CCS fixtures of edhoc_aiocoap.
func credential(id byte) (*ecdh.PrivateKey, edhoc.Credential, error) {
	var scalar [32]byte
	scalar[31] = id + 1
	k, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		return nil, edhoc.Credential{}, err
	}
	c, err := edhoc.NewCCS("", []byte{id}, k.PublicKey())
	return k, c, err
}

func configuration(id byte) (*edhoc.Config, error) {
	key, own, err := credential(id)
	if err != nil {
		return nil, err
	}
	_, pin, err := credential(1 - id)
	if err != nil {
		return nil, err
	}
	return &edhoc.Config{
		Method: edhoc.MethodStaticStatic, Suites: []edhoc.Suite{edhoc.Suite2}, Credential: own, Key: key,
		PeerCredential: func(_ context.Context, p *edhoc.PeerInfo) (edhoc.Credential, error) {
			if !p.ID.Equal(pin.ID) || len(p.EAD) != 0 {
				return edhoc.Credential{}, edhoc.ErrUnknownCredential
			}
			return pin, nil
		}}, nil
}

func security(s *edhoc.Session, client bool) (*oscore.Context, error) {
	ci, cr := s.ConnIDs()
	if s.Suite() != edhoc.Suite2 || len(ci) != 1 || ci[0] > 23 || !bytes.Equal(cr, []byte{0x37}) {
		return nil, profile
	}
	p, err := s.OSCORE()
	if err != nil {
		return nil, err
	}
	defer clear(p.MasterSecret)
	defer clear(p.MasterSalt)
	sender, recipient := ci, cr
	if client {
		sender, recipient = cr, ci
	}
	if p.AEADAlg != 10 || p.HashAlg != -16 || !bytes.Equal(p.SenderID, sender) || !bytes.Equal(p.RecipientID, recipient) {
		return nil, profile
	}
	return oscore.NewContext(&oscore.Config{MasterSecret: p.MasterSecret, MasterSalt: p.MasterSalt,
		SenderID: p.SenderID, RecipientID: p.RecipientID, AEAD: oscore.AESCCM16_64_128, ReplayWindowSize: 32})
}

// Accept absent handshake Content-Format as in aiocoap. Check any supplied
// value. The wire observer reports explicit-format coverage independently.
func handshakeRead(p *endpoint, request bool) ([]byte, error) {
	raw, err := p.receive(request)
	if err != nil {
		return nil, err
	}
	if request {
		path := []byte("\xbb.well-known\x05edhoc")
		if !bytes.HasPrefix(raw, path) {
			return nil, profile
		}
		raw = bytes.TrimPrefix(raw, path)
		raw = bytes.TrimPrefix(raw, []byte{0x11, 65})
	} else {
		raw = bytes.TrimPrefix(raw, []byte{0xc1, 64})
	}
	if len(raw) < 2 || raw[0] != 0xff {
		return nil, profile
	}
	return raw[1:], nil
}

func application(request bool, challenge []byte) *oscore.Message {
	m := applicationMessage(request)
	m.Payload = append(m.Payload, challenge...)
	return m
}

func exact(m *oscore.Message, request bool, challenge []byte) bool {
	want := application(request, challenge)
	if !bytes.Equal(m.Payload, want.Payload) {
		return false
	}
	// Reuse the reviewed method, URI, format and binary application checks.
	copy := *m
	copy.Payload = m.Payload[:len(m.Payload)-len(challenge)]
	return validate(&copy, request) == nil
}

func client(p *endpoint, combined bool, challenge []byte) string {
	cfg, err := configuration(0)
	if err != nil {
		return "config"
	}
	i, err := edhoc.NewInitiator(cfg, []byte{0})
	if err != nil {
		return "initiator"
	}
	defer i.Close()
	m1, err := i.WriteMessage1()
	if err != nil || p.write(1, m1) != nil {
		return "send1"
	}
	m2, err := handshakeRead(p, false)
	if err != nil {
		return "receive2"
	}
	ead, err := i.ReadMessage2(context.Background(), m2)
	if err != nil || len(ead) > 0 {
		return "verify2"
	}
	m3, err := i.WriteMessage3()
	if err != nil || len(m3) != 19 || m3[0] != 0x52 {
		return "prepare3"
	}
	if !combined {
		if p.send(true, requestOptions, edhoc.CoAPRequest([]byte{0x37}, m3)) != nil {
			return "send3"
		}
		m4, err := handshakeRead(p, false)
		if err != nil {
			return "receive4"
		}
		ead, err = i.ReadMessage4(m4)
		if err != nil || len(ead) > 0 {
			return "verify4"
		}
	}
	s, err := i.Session()
	if err != nil {
		return "session"
	}
	defer s.Close()
	c, err := security(s, true)
	if err != nil {
		return "context"
	}
	msg, exchange, err := c.ProtectRequest(application(true, challenge))
	if err != nil {
		return "protect"
	}
	if combined {
		if msg.Code != oscore.POST || len(msg.Options) != 1 || msg.Options[0].Number != oscore.OSCORE ||
			!bytes.Equal(msg.Options[0].Value, []byte{9, 0, 0x37}) {
			return "option"
		}
		// Delta 9 (OSCORE), then 12 (EDHOC with a zero-length value).
		opts := append([]byte{0x93}, msg.Options[0].Value...)
		err = p.send(true, append(opts, 0xc0), append(bytes.Clone(m3), msg.Payload...))
	} else {
		err = p.sendOuter(true, msg)
	}
	if err != nil {
		return "send-application"
	}
	reply, err := p.receiveOuter(false)
	if err != nil {
		return "receive-response"
	}
	actual, err := exchange.UnprotectResponse(reply)
	if err != nil || !exact(actual, false, challenge) {
		return "verify-response"
	}
	return "complete"
}

// The selected method, suite, CCS references and absent EAD imply 19
// encoded bytes for message_3. The EDHOC library verifies the entire item.
func split(raw []byte) ([]byte, *oscore.Message, error) {
	prefix := []byte{0x93, 9, 0, 0x37, 0xc0, 0xff}
	if len(raw) <= len(prefix)+19 || !bytes.HasPrefix(raw, prefix) || raw[len(prefix)] != 0x52 {
		return nil, nil, profile
	}
	body := raw[len(prefix):]
	return body[:19], &oscore.Message{Code: oscore.POST,
		Options: []oscore.Option{{Number: oscore.OSCORE, Value: raw[1:4]}}, Payload: body[19:]}, nil
}

func server(p *endpoint, combined bool, challenge []byte) string {
	cfg, err := configuration(1)
	if err != nil {
		return "config"
	}
	r, err := edhoc.NewResponder(cfg)
	if err != nil {
		return "responder"
	}
	defer r.Close()
	body, err := handshakeRead(p, true)
	if err != nil {
		return "receive1"
	}
	_, m1, first, err := edhoc.ParseCoAPRequest(body)
	if err != nil || !first {
		return "parse1"
	}
	info, err := r.ReadMessage1(context.Background(), m1)
	if err != nil || info.Method != edhoc.MethodStaticStatic || info.Suite != edhoc.Suite2 || len(info.EAD) > 0 ||
		len(info.PeerConnID) != 1 || info.PeerConnID[0] > 23 {
		return "verify1"
	}
	m2, err := r.WriteMessage2([]byte{0x37})
	if err != nil || p.write(2, m2) != nil {
		return "send2"
	}
	var m3 []byte
	var outer *oscore.Message
	if combined {
		raw, err := p.receive(true)
		if err != nil {
			return "receive-combined"
		}
		m3, outer, err = split(raw)
		if err != nil {
			return "split"
		}
	} else {
		raw, err := handshakeRead(p, true)
		if err != nil {
			return "receive3"
		}
		var cid []byte
		cid, m3, first, err = edhoc.ParseCoAPRequest(raw)
		if err != nil || first || !bytes.Equal(cid, []byte{0x37}) {
			return "parse3"
		}
	}
	ead, err := r.ReadMessage3(context.Background(), m3)
	if err != nil || len(ead) != 0 {
		return "verify3"
	}
	if !combined {
		m4, err := r.WriteMessage4()
		if err != nil || p.write(4, m4) != nil {
			return "send4"
		}
	}
	s, err := r.Session()
	if err != nil {
		return "session"
	}
	defer s.Close()
	c, err := security(s, false)
	if err != nil {
		return "context"
	}
	if !combined {
		outer, err = p.receiveOuter(true)
		if err != nil {
			return "receive-application"
		}
	}
	actual, exchange, err := c.UnprotectRequest(outer)
	if err != nil || !exact(actual, true, challenge) {
		return "verify-request"
	}
	reply, err := exchange.ProtectResponse(application(false, challenge))
	if err != nil || p.sendOuter(false, reply) != nil {
		return "respond"
	}
	return "complete"
}

func main() {
	if len(os.Args) != 5 || (os.Args[1] != "client" && os.Args[1] != "server") ||
		(os.Args[2] != "combined" && os.Args[2] != "sequential") {
		os.Exit(2)
	}
	challenge, err := hex.DecodeString(os.Args[4])
	if err != nil || len(challenge) != 16 {
		os.Exit(2)
	}
	p, err := dial("127.0.0.1:0", os.Args[3])
	if err != nil {
		os.Exit(2)
	}
	defer p.conn.Close()
	timer := time.AfterFunc(10*time.Second, func() { os.Exit(2) })
	defer timer.Stop()
	if emit(record{"local": p.conn.LocalAddr().String()}) != nil {
		os.Exit(2)
	}
	run := server
	if os.Args[1] == "client" {
		run = client
	}
	stage := run(p, os.Args[2] == "combined", challenge)
	if emit(record{"stage": stage, "role": os.Args[1], "mode": os.Args[2], "challenge": os.Args[4]}) != nil {
		os.Exit(2)
	}
	if stage != "complete" {
		os.Exit(1)
	}
}
