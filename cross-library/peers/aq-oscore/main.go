// A loopback fixture combining a UDP codec and a separate OSCORE provider.
// Public RFC 8613 Appendix C.1 inputs only. Never use it for real traffic.
// The application owns UDP, resource state, Echo retry and CON/ACK correlation.
// It does not implement CON retransmission, persistence or a duplicate cache.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/aquilliam/oscore"
	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/codes"
	"github.com/plgd-dev/go-coap/v3/udp/coder"
)

const (
	stack       = "aquilliam/oscore v1.0.2 + plgd/go-coap v3.6.0 codec"
	maxDatagram = 1152
	maxBody     = 64
)

var loopback = net.IPv4(127, 0, 0, 1)

type config struct {
	server    bool
	transport string
	address   *net.UDPAddr
	path      string
	method    oscore.Code
	timeout   time.Duration
	payload   []byte
	context   *oscore.Context
}

func pinned() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	versions := map[string]string{
		"github.com/aquilliam/oscore":    "v1.0.2",
		"github.com/plgd-dev/go-coap/v3": "v3.6.0",
	}
	for _, dep := range info.Deps {
		if dep.Replace != nil {
			return false
		}
		if want, ok := versions[dep.Path]; ok && dep.Version == want {
			delete(versions, dep.Path)
		}
	}
	return len(versions) == 0
}

// The fixture has only the public C.1 association and one negative control.
// The runner chooses disjoint sequence ranges for fresh clients of one server.
func fixture(server, wrong bool, sequence uint64) (*oscore.Context, error) {
	secret := make([]byte, 16)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if wrong {
		secret[0] = 0xfe
	}
	sender, recipient := []byte{}, []byte{1}
	if server {
		sender, recipient = recipient, sender
	}
	return oscore.NewContext(&oscore.Config{
		MasterSecret: secret,
		MasterSalt:   []byte{0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40},
		SenderID:     sender, RecipientID: recipient,
		AEAD: oscore.AESCCM16_64_128, SenderSequence: sequence, ReplayWindowSize: 64,
	})
}

func parse(a []string) (*config, error) {
	invalid := errors.New("invalid fixture arguments")
	if len(a) != 9 && len(a) != 10 {
		return nil, invalid
	}
	c := &config{server: a[0] == "server", transport: a[1], path: a[4]}
	if (!c.server && a[0] != "client") || a[7] != "ipv4" ||
		(a[3] != "sesame" && a[3] != "incorrect") ||
		(c.transport != "oscore" && c.transport != "udp") ||
		(c.server && (a[3] != "sesame" || c.transport != "oscore")) ||
		(c.transport == "udp" && a[3] != "sesame") {
		return nil, invalid
	}
	port, err := strconv.ParseUint(a[2], 10, 16)
	if err != nil || port == 0 {
		return nil, invalid
	}
	c.address = &net.UDPAddr{IP: loopback, Port: int(port)}
	ms, err := strconv.ParseUint(a[6], 10, 16)
	if err != nil || ms == 0 || ms > 60000 || len(a[8]) > 2*maxBody {
		return nil, invalid
	}
	c.timeout = time.Duration(ms) * time.Millisecond
	c.payload, err = hex.DecodeString(a[8])
	if err != nil {
		return nil, invalid
	}
	switch {
	case a[5] == "GET" && len(c.payload) == 0 && (c.path == "test" || c.path == "methods"):
		c.method = oscore.GET
	case !c.server && c.path == "methods" && a[5] == "PUT":
		c.method = oscore.PUT
	default:
		return nil, invalid
	}
	var seq uint64
	if len(a) == 10 {
		seq, err = strconv.ParseUint(a[9], 10, 40)
		if err != nil || c.transport != "oscore" {
			return nil, invalid
		}
	}
	if c.transport == "oscore" {
		c.context, err = fixture(c.server, a[3] == "incorrect", seq)
		if err != nil {
			return nil, errors.New("context initialization failed")
		}
	}
	return c, nil
}

type event map[string]any

func (c *config) emit(kind string, e event) error {
	e["schema"], e["event"] = "coaptic-peer/2", kind
	e["peer"], e["stack"], e["transport"] = "aq-oscore", stack, c.transport
	return json.NewEncoder(os.Stdout).Encode(e)
}

func encode(buf []byte, kind message.Type, mid int32, token message.Token, data *oscore.Message) (int, error) {
	frame := message.Message{Type: kind, MessageID: mid, Token: token, Code: codes.Code(data.Code), Payload: data.Payload}
	for _, opt := range data.Options {
		frame.Options = append(frame.Options, message.Option{ID: message.OptionID(opt.Number), Value: opt.Value})
	}
	return coder.DefaultCoder.Encode(frame, buf)
}

func send(conn *net.UDPConn, addr *net.UDPAddr, kind message.Type, mid int32, token message.Token, data *oscore.Message) error {
	var raw [maxDatagram]byte
	n, err := encode(raw[:], kind, mid, token, data)
	if err != nil {
		return err
	}
	written, err := conn.WriteToUDP(raw[:n], addr)
	if err == nil && written != n {
		return io.ErrShortWrite
	}
	return err
}

func receive(conn *net.UDPConn) (message.Message, *net.UDPAddr, error) {
	var raw [maxDatagram + 1]byte
	frame := message.Message{Options: make(message.Options, 0, 16)}
	n, from, err := conn.ReadFromUDP(raw[:])
	if err != nil {
		return frame, nil, err
	}
	if !from.IP.Equal(loopback) || n > maxDatagram {
		return frame, nil, errors.New("datagram outside fixture")
	}
	used, err := coder.DefaultCoder.Decode(raw[:n], &frame)
	if err != nil || used != n {
		return frame, nil, errors.New("invalid datagram")
	}
	return frame, from, nil
}

func outer(frame message.Message) *oscore.Message {
	m := &oscore.Message{Code: oscore.Code(frame.Code), Payload: frame.Payload}
	for _, opt := range frame.Options {
		m.Options = append(m.Options, oscore.Option{Number: oscore.OptionNumber(opt.ID), Value: opt.Value})
	}
	return m
}

type resource struct {
	value   []byte
	updates int
}

// Only authenticated requests reach the application. Match the test/methods
// GETs and PUTs in the process fixture, including the C peer's Request-Tag.
func (r *resource) handle(m *oscore.Message) (*oscore.Message, string) {
	var path string
	hasFormat := false
	for _, o := range m.Options {
		switch {
		case o.Number == oscore.URIPath && path == "" && len(o.Value) > 0:
			path = string(o.Value)
		case o.Number == oscore.ContentFormat && !hasFormat && bytes.Equal(o.Value, []byte{42}):
			hasFormat = true
		case o.Number == oscore.RequestTag && len(o.Value) <= 8:
		default:
			return &oscore.Message{Code: oscore.BadOption}, "option"
		}
	}
	switch {
	case m.Code == oscore.GET && path == "test":
		return &oscore.Message{Code: oscore.Content, Payload: []byte("core-test-payload")}, "read"
	case m.Code == oscore.GET && path == "methods" && r.updates > 0:
		return &oscore.Message{Code: oscore.Content, Payload: r.value}, "read"
	case m.Code == oscore.PUT && path == "methods" && hasFormat && len(m.Payload) <= maxBody:
		code := oscore.Created
		if r.updates > 0 {
			code = oscore.Changed
		}
		r.value = bytes.Clone(m.Payload)
		r.updates++
		return &oscore.Message{Code: code}, "write"
	default:
		return &oscore.Message{Code: oscore.NotFound}, "unsupported"
	}
}

func refusal(err error) string {
	switch {
	case errors.Is(err, oscore.ErrDecrypt):
		return "decrypt"
	case errors.Is(err, oscore.ErrReplay):
		return "replay"
	case errors.Is(err, oscore.ErrNotProtected):
		return "plaintext"
	default:
		return "invalid"
	}
}

func (r *resource) dispatch(ctx *oscore.Context, m *oscore.Message) (*oscore.Message, oscore.Code, string, error) {
	req, x, err := ctx.UnprotectRequest(m)
	if err != nil {
		response := oscore.ErrorResponse(err)
		if response == nil {
			return nil, 0, "", errors.New("no provider error response")
		}
		return response, response.Code, refusal(err), nil
	}
	reply, op := r.handle(req)
	response, err := x.ProtectResponse(reply)
	return response, reply.Code, op, err
}

func (c *config) serve() error {
	conn, err := net.ListenUDP("udp4", c.address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(5 * time.Minute)); err != nil {
		return err
	}
	if err = c.emit("ready", event{"port": c.address.Port}); err != nil {
		return err
	}
	var resourceState resource
	for i := 1; i <= 128; i++ {
		frame, from, err := receive(conn)
		if err != nil {
			return err
		}
		if frame.Type != message.Confirmable {
			return errors.New("expected CON")
		}
		response, code, outcome, err := resourceState.dispatch(c.context, outer(frame))
		if err != nil {
			return err
		}
		if err = c.emit("handled", event{"ordinal": i, "mid": frame.MessageID,
			"token_hex": hex.EncodeToString(frame.Token), "outcome": outcome,
			"updates": resourceState.updates, "code": int(code)}); err != nil {
			return err
		}
		if err = send(conn, from, message.Acknowledgement, frame.MessageID, frame.Token, response); err != nil {
			return err
		}
	}
	return errors.New("server operation limit")
}

func (c *config) request(echo []byte) (*oscore.Message, *oscore.Exchange, error) {
	req := &oscore.Message{Code: c.method, Payload: c.payload,
		Options: []oscore.Option{{Number: oscore.URIPath, Value: []byte(c.path)}}}
	if c.method == oscore.PUT {
		req.Options = append(req.Options, oscore.Option{Number: oscore.ContentFormat, Value: []byte{42}})
	}
	if len(echo) > 0 {
		req.Options = append(req.Options, oscore.Option{Number: oscore.Echo, Value: echo})
	}
	if c.context == nil {
		return req, nil, nil
	}
	return c.context.ProtectRequest(req)
}

// A missing response is a timeout only when the socket read deadline expires.
// An unprotected error, even from the expected address, cannot end an OSCORE call.
func (c *config) wait(conn *net.UDPConn, mid int32, token message.Token, x *oscore.Exchange, rejected *int) (*oscore.Message, error) {
	for range 16 {
		frame, from, err := receive(conn)
		if err != nil {
			return nil, err
		}
		if from.Port != c.address.Port {
			continue
		}
		switch frame.Type {
		case message.Acknowledgement:
			if frame.MessageID != mid {
				continue
			}
			if frame.Code == 0 && len(frame.Token) == 0 && len(frame.Payload) == 0 && len(frame.Options) == 0 {
				continue
			}
		case message.Confirmable:
			// libcoap can send a separate CON after an empty ACK.
		default:
			continue
		}
		if !bytes.Equal(frame.Token, token) || frame.Code < 64 || frame.Code >= 192 {
			continue
		}
		reply := outer(frame)
		if x != nil {
			reply, err = x.UnprotectResponse(reply)
			if err != nil {
				(*rejected)++
				continue
			}
		}
		if frame.Type == message.Confirmable {
			if err = send(conn, from, message.Acknowledgement, frame.MessageID, nil, &oscore.Message{}); err != nil {
				return nil, err
			}
		}
		return reply, nil
	}
	return nil, errors.New("client datagram limit")
}

// Only an authenticated Echo challenge can trigger a new protected request.
// The provider issues the next sequence number on the original context.
func challenge(reply *oscore.Message) []byte {
	if reply.Code == oscore.Unauthorized && len(reply.Payload) == 0 && len(reply.Options) == 1 {
		o := reply.Options[0]
		if o.Number == oscore.Echo && len(o.Value) > 0 && len(o.Value) <= 40 {
			return o.Value
		}
	}
	return nil
}

func (c *config) client() (event, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var id [2]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, err
	}
	start := time.Now()
	deadline := start.Add(c.timeout)
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	var echo []byte
	rejected := 0
	for attempt := 0; attempt <= 1; attempt++ {
		token := make(message.Token, 8)
		if _, err = rand.Read(token); err != nil {
			return nil, err
		}
		mid := int32(binary.BigEndian.Uint16(id[:]) + uint16(attempt))
		request, x, err := c.request(echo)
		if err != nil {
			return nil, err
		}
		if err = send(conn, c.address, message.Confirmable, mid, token, request); err != nil {
			return nil, err
		}
		reply, err := c.wait(conn, mid, token, x, &rejected)
		result := event{"elapsed_ns": time.Since(start).Nanoseconds(),
			"clock":        event{"name": "time.Since", "resolution_ns": nil},
			"echo_retries": attempt, "rejected_responses": rejected}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(deadline) {
				result["message"] = "request timed out"
			}
			return result, err
		}
		if x != nil && attempt == 0 {
			if echo = challenge(reply); echo != nil {
				continue
			}
		}
		result["code"], result["payload_hex"] = int(reply.Code), hex.EncodeToString(reply.Payload)
		return result, nil
	}
	return nil, errors.New("Echo retry limit")
}

func run() int {
	if !pinned() {
		return 2
	}
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(stack)
		return 0
	}
	cfg, err := parse(os.Args[1:])
	if err != nil {
		return 2
	}
	if cfg.server {
		if cfg.serve() != nil {
			_ = cfg.emit("error", event{"message": "server fixture stopped"})
			return 2
		}
		return 0
	}
	result, err := cfg.client()
	if err != nil {
		if result != nil && result["message"] == "request timed out" {
			if cfg.emit("error", result) == nil {
				return 1
			}
		} else {
			_ = cfg.emit("error", event{"message": "client fixture failed"})
		}
		return 2
	}
	if cfg.emit("response", result) != nil {
		return 2
	}
	return 0
}

func main() { os.Exit(run()) }
