// Test-only peer for Coaptic's public scalar-1/scalar-2 identities. Never deploy.
// The aquilliam libraries own EDHOC, peer proof, exporter and OSCORE. This
// fixture owns only the profile, I/O, UDP envelope and application checks.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/aquilliam/edhoc"
	"github.com/aquilliam/oscore"
)

const capacity = 192

type record map[string]any

var output = json.NewEncoder(os.Stdout)
var profile = errors.New("out of profile")

func emit(r record) error { return output.Encode(r) }

func hexText(data []byte) string { return hex.EncodeToString(data) }

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hexText(sum[:])
}

func version() error {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return profile
	}
	versions := record{}
	for _, dep := range info.Deps {
		if dep.Replace != nil {
			return profile
		}
		for _, name := range []string{"edhoc", "oscore"} {
			if dep.Path == "github.com/aquilliam/"+name {
				if dep.Version != "v1.0.2" || dep.Sum == "" {
					return profile
				}
				versions[name] = dep.Version
			}
		}
	}
	if len(versions) != 2 {
		return profile
	}
	return emit(versions)
}

// Public test points G and 2G from tools/interop/edhoc.py, in SEC1 form.
// Never decode a caller-supplied identity or trust the connection ID alone.
var public = [2]string{
	"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
		"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
	"047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978" +
		"07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
}

func credential(id byte) (edhoc.Credential, error) {
	raw, err := hex.DecodeString(public[id])
	if err != nil {
		return edhoc.Credential{}, err
	}
	key, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return edhoc.Credential{}, err
	}
	return edhoc.NewCCS("", []byte{id}, key)
}

func config(id byte, pin edhoc.Credential) (*edhoc.Config, error) {
	var scalar [32]byte
	scalar[31] = id + 1
	key, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		return nil, err
	}
	local, err := credential(id)
	if err != nil {
		return nil, err
	}
	return &edhoc.Config{
		Method: edhoc.MethodStaticStatic, Suites: []edhoc.Suite{edhoc.Suite2},
		Credential: local, Key: key,
		PeerCredential: func(_ context.Context, p *edhoc.PeerInfo) (edhoc.Credential, error) {
			if !p.ID.Equal(pin.ID) || !bytes.Equal(p.ConnID, []byte{id}) ||
				!bytes.Equal(p.PeerConnID, []byte{1 - id}) || len(p.EAD) != 0 {
				return edhoc.Credential{}, edhoc.ErrUnknownCredential
			}
			return pin, nil
		},
	}, nil
}

type messages interface {
	write(int, []byte) error
	read(int) ([]byte, error)
}

type pipe struct{ in *bufio.Scanner }

func (p pipe) read(_ int) ([]byte, error) {
	if !p.in.Scan() {
		return nil, errors.New("pipe closed")
	}
	line := p.in.Text()
	raw, err := hex.DecodeString(line)
	if err != nil || hexText(raw) != line || len(raw) == 0 || len(raw) > capacity {
		return nil, profile
	}
	return raw, nil
}

func (pipe) write(n int, raw []byte) error {
	if len(raw) == 0 || len(raw) > capacity {
		return profile
	}
	return emit(record{"message": n, "hex": hexText(raw)})
}

func initiate(cfg *edhoc.Config, link messages) (*edhoc.Session, string, error) {
	i, err := edhoc.NewInitiator(cfg, []byte{0})
	if err != nil {
		return nil, "init", err
	}
	defer i.Close()
	m1, err := i.WriteMessage1()
	if err != nil {
		return nil, "message_1", err
	}
	if err = link.write(1, m1); err != nil {
		return nil, "message_1", err
	}
	m2, err := link.read(2)
	if err != nil {
		return nil, "message_2", err
	}
	ead, err := i.ReadMessage2(context.Background(), m2)
	if err != nil {
		return nil, "message_2", err
	}
	if len(ead) != 0 {
		return nil, "message_2", profile
	}
	m3, err := i.WriteMessage3()
	if err != nil {
		return nil, "message_3", err
	}
	if err = link.write(3, m3); err != nil {
		return nil, "message_3", err
	}
	m4, err := link.read(4)
	if err != nil {
		return nil, "message_4", err
	}
	ead, err = i.ReadMessage4(m4)
	if err != nil {
		return nil, "message_4", err
	}
	if len(ead) != 0 {
		return nil, "message_4", profile
	}
	session, err := i.Session()
	return session, "session", err
}

func respond(cfg *edhoc.Config, link messages) (*edhoc.Session, string, error) {
	r, err := edhoc.NewResponder(cfg)
	if err != nil {
		return nil, "init", err
	}
	defer r.Close()
	m1, err := link.read(1)
	if err != nil {
		return nil, "message_1", err
	}
	info, err := r.ReadMessage1(context.Background(), m1)
	if err != nil {
		return nil, "message_1", err
	}
	if info.Method != edhoc.MethodStaticStatic || info.Suite != edhoc.Suite2 ||
		len(info.Suites) != 1 || len(info.EAD) != 0 || !bytes.Equal(info.PeerConnID, []byte{0}) ||
		len(m1) != 37 || !bytes.HasPrefix(m1, []byte{3, 2, 0x58, 0x20}) || m1[36] != 0 {
		return nil, "message_1", profile
	}
	m2, err := r.WriteMessage2([]byte{1})
	if err != nil {
		return nil, "message_2", err
	}
	if err = link.write(2, m2); err != nil {
		return nil, "message_2", err
	}
	m3, err := link.read(3)
	if err != nil {
		return nil, "message_3", err
	}
	ead, err := r.ReadMessage3(context.Background(), m3)
	if err != nil {
		return nil, "message_3", err
	}
	if len(ead) != 0 {
		return nil, "message_3", profile
	}
	m4, err := r.WriteMessage4()
	if err != nil {
		return nil, "message_4", err
	}
	if err = link.write(4, m4); err != nil {
		return nil, "message_4", err
	}
	session, err := r.Session()
	return session, "session", err
}

// Match the five label/context/length combinations of examples/edhoc_peer.rs.
// Use only as temporary comparison material in the parent process.
func exports(s *edhoc.Session) ([]record, error) {
	var data [256]byte
	for i := range data {
		data[i] = byte(i)
	}
	var receipts []record
	for _, params := range [][3]int{{32768, 0, 16}, {65535, 23, 33}, {32768, 24, 64}, {32768, 255, 16}, {32768, 256, 16}} {
		label, ctx, length := params[0], data[:params[1]], params[2]
		value, err := s.Exporter(label, ctx, length)
		if err != nil {
			return nil, err
		}
		receipts = append(receipts, record{"label": label, "context": hexText(ctx), "length": length, "sha256": digest(value)})
		clear(value)
	}
	return receipts, nil
}

func finish(s *edhoc.Session, id byte, pin edhoc.Credential, udp *endpoint) (string, error) {
	defer s.Close()
	ci, cr := s.ConnIDs()
	peer := s.PeerCredential()
	if s.Suite() != edhoc.Suite2 || !bytes.Equal(ci, []byte{0}) || !bytes.Equal(cr, []byte{1}) ||
		!peer.ID.Equal(pin.ID) || !bytes.Equal(peer.Raw, pin.Raw) {
		return "session", profile
	}
	params, err := s.OSCORE()
	if err != nil {
		return "export", err
	}
	defer clear(params.MasterSecret)
	defer clear(params.MasterSalt)
	if params.AEADAlg != 10 || params.HashAlg != -16 ||
		len(params.MasterSecret) != 16 || len(params.MasterSalt) != 8 ||
		!bytes.Equal(params.SenderID, []byte{1 - id}) || !bytes.Equal(params.RecipientID, []byte{id}) {
		return "export", profile
	}
	r := record{"complete": true, "method": 3, "suite": int(s.Suite()), "message4": true,
		"sender_id": hexText(params.SenderID), "recipient_id": hexText(params.RecipientID),
		"peer_ccs_sha256": digest(peer.Raw)}
	if udp == nil {
		items, err := exports(s)
		if err != nil {
			return "export", err
		}
		r["exports"] = items
		return "complete", emit(r)
	}
	sec, err := oscore.NewContext(&oscore.Config{
		MasterSecret: params.MasterSecret, MasterSalt: params.MasterSalt,
		SenderID: params.SenderID, RecipientID: params.RecipientID,
		AEAD: oscore.AESCCM16_64_128, ReplayWindowSize: 64,
	})
	if err != nil {
		return "context", err
	}
	if err = emit(r); err != nil {
		return "complete", err
	}
	return "application", udp.application(sec, id == 0)
}

func run(args []string) (string, error) {
	if len(args) == 1 && args[0] == "version" {
		return "version", version()
	}
	if (len(args) != 1 && len(args) != 3) || (args[0] != "initiator" && args[0] != "responder") {
		return "arguments", profile
	}
	id, handshake := byte(0), initiate
	if args[0] == "responder" {
		id, handshake = 1, respond
	}
	pin, err := credential(1 - id)
	if err != nil {
		return "pin", err
	}
	cfg, err := config(id, pin)
	if err != nil {
		return "config", err
	}
	var udp *endpoint
	var link messages
	if len(args) == 3 {
		udp, err = dial(args[1], args[2])
		if err != nil {
			return "socket", err
		}
		defer udp.conn.Close()
		link = udp
		if err = emit(record{"ready": true, "local": udp.conn.LocalAddr().String()}); err != nil {
			return "ready", err
		}
	} else {
		in := bufio.NewScanner(os.Stdin)
		in.Buffer(make([]byte, capacity*2+2), capacity*2+2)
		link = pipe{in}
		if id == 1 {
			if err = emit(record{"ready": true}); err != nil {
				return "ready", err
			}
		}
	}
	s, stage, err := handshake(cfg, link)
	if err != nil {
		return stage, err
	}
	return finish(s, id, pin, udp)
}

// Never echo peer-provided diagnostic text or cryptographic material.
func classify(err error) string {
	var failure *edhoc.Error
	switch {
	case errors.Is(err, oscore.ErrDecrypt):
		return "decrypt"
	case errors.Is(err, oscore.ErrReplay):
		return "replay"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.Is(err, profile):
		return "profile"
	case errors.As(err, &failure):
		if failure.Info == "authentication failed" {
			return "authentication"
		}
		if failure.Code == edhoc.ErrCodeUnknownCredential {
			return "credential"
		}
		return "protocol"
	default:
		return "other"
	}
}

func main() {
	watchdog := time.AfterFunc(9*time.Second, func() {
		fmt.Fprintln(os.Stderr, "ERROR watchdog timeout")
		os.Exit(1)
	})
	defer watchdog.Stop()
	if stage, err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR %s %s\n", stage, classify(err))
		os.Exit(1)
	}
}
