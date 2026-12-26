// Command securepeer uses stock plgd UDP + OSCORE for three positive loopback
// operations. The public RFC 8613 C.1 inputs and volatile state are test-only.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/codes"
	"github.com/plgd-dev/go-coap/v3/message/pool"
	coapNet "github.com/plgd-dev/go-coap/v3/net"
	"github.com/plgd-dev/go-coap/v3/net/oscore"
	"github.com/plgd-dev/go-coap/v3/net/responsewriter"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
	"github.com/plgd-dev/go-coap/v3/udp/client"
)

const version = "v3.9.2"

func stock() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/plgd-dev/go-coap/v3" {
				return d.Replace == nil && d.Version == version &&
					d.Sum == "h1:NpUyvKnmA68Wa27D/QvP9MG5Cpv6ZfSDT4kps6kuCs4="
			}
		}
	}
	return false
}

func processor(server bool, sequence uint64) (*oscore.Processor, error) {
	sender, recipient := []byte{}, []byte{1}
	if server {
		sender, recipient = recipient, sender
	}
	security, err := oscore.NewContext(oscore.ContextConfig{
		Algorithm:    oscore.AEADAlgorithmAESCCM16_64_128,
		MasterSecret: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		MasterSalt:   []byte{0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40},
		SenderID:     sender, RecipientID: recipient,
		SenderSequenceNumber: sequence, ReplayWindowSize: 32,
		UnsafeVolatileSenderSequence: true, AcceptReplayStateLoss: true,
	})
	if err != nil {
		return nil, err
	}
	return oscore.NewProcessor(oscore.ProcessorConfig{
		Contexts:        []*oscore.Context{security},
		PlaintextPolicy: oscore.PlaintextDisabled,
	})
}

// Server results describe application dispatch. Only the client and independent
// relay can establish delivery. Keep the empty hex field for the 2.01 response.
func result(step int, code codes.Code, payload []byte) error {
	want := [...]struct {
		code codes.Code
		body string
	}{
		{codes.Content, "core-test-payload"}, {codes.Created, ""}, {codes.Content, "alpha"},
	}
	if code != want[step].code || string(payload) != want[step].body {
		return fmt.Errorf("unexpected response at step %d (code %d, %d bytes)", step, code, len(payload))
	}
	_, err := fmt.Printf("RESULT %d %d %x\n", step, code, payload)
	return err
}

func exchange(ctx context.Context, cc *client.Conn, step int) (*pool.Message, error) {
	switch step {
	case 1:
		return cc.Put(ctx, "/methods", message.AppOctets, bytes.NewReader([]byte("alpha")))
	case 2:
		return cc.Get(ctx, "/methods")
	}
	reply, err := cc.Get(ctx, "/test")
	if err != nil || reply.Code() != codes.Unauthorized {
		return reply, err
	}
	// libcoap may issue one protected Echo challenge. The application passes
	// it back via the normal GET API. The stack owns protection and sequence.
	defer cc.ReleaseMessage(reply)
	echo, err := reply.Echo()
	if err != nil || len(echo) != 8 {
		return nil, errors.New("unexpected Echo challenge")
	}
	return cc.Get(ctx, "/test", message.Option{ID: message.Echo, Value: echo})
}

func request(addr string, step int) error {
	peer, err := netip.ParseAddrPort(addr)
	if err != nil || peer.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || peer.Port() == 0 {
		return errors.New("expected IPv4 loopback and nonzero port")
	}
	p, err := processor(false, [...]uint64{0, 100, 300}[step])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := udp.Dial(peer.String(), options.WithNetwork("udp4"), options.WithOSCORE(p), options.WithContext(ctx))
	if err != nil {
		return err
	}
	defer cc.Close()
	reply, err := exchange(ctx, cc, step)
	if err != nil {
		return err
	}
	defer cc.ReleaseMessage(reply)
	body, err := reply.ReadBody()
	if err != nil {
		return err
	}
	return result(step, reply.Code(), body)
}

type resource struct {
	mu    sync.Mutex
	value []byte
}

func (s *resource) handle(w *responsewriter.ResponseWriter[*client.Conn], req *pool.Message) {
	info, ok := oscore.RequestInfoFromContext(req.Context())
	if !ok || !info.Protected || len(info.RecipientID) != 0 || info.IDContextSet {
		fmt.Fprintln(os.Stderr, "missing authenticated fixture identity")
		return
	}
	path, err := req.Path()
	if err != nil {
		fmt.Fprintln(os.Stderr, "missing resource")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var body []byte
	step, code := 0, codes.Content
	switch {
	case req.Code() == codes.GET && path == "/test":
		body = []byte("core-test-payload")
	case req.Code() == codes.PUT && path == "/methods":
		format, formatErr := req.ContentFormat()
		incoming, readErr := req.ReadBody()
		if formatErr != nil || format != message.AppOctets || readErr != nil {
			fmt.Fprintln(os.Stderr, "unexpected PUT representation")
			return
		}
		step, code = 1, codes.Created
		s.value = bytes.Clone(incoming)
	case req.Code() == codes.GET && path == "/methods":
		step, body = 2, s.value
	default:
		fmt.Fprintln(os.Stderr, "unexpected operation")
		return
	}
	// Match the Python application fixture: no explicit response Content-Format.
	if err := w.SetResponse(code, message.AppOctets, nil); err != nil {
		fmt.Fprintln(os.Stderr, "response setup failed")
		return
	}
	if len(body) > 0 {
		w.Message().SetBody(bytes.NewReader(body))
	}
	if err := result(step, code, body); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func serve() error {
	p, err := processor(true, 0)
	if err != nil {
		return err
	}
	listener, err := coapNet.NewListenUDP("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	var s resource
	server := udp.NewServer(options.WithOSCORE(p), options.WithHandlerFunc(s.handle))
	timer := time.AfterFunc(time.Minute, server.Stop)
	defer timer.Stop()
	if _, err := fmt.Printf("READY %d\n", listener.LocalAddr().(*net.UDPAddr).Port); err != nil {
		return err
	}
	return server.Serve(listener)
}

func run(args []string) error {
	if !stock() {
		return errors.New("expected stock go-coap v3.9.2 with pinned module checksum")
	}
	switch {
	case len(args) == 1 && args[0] == "version":
		_, err := fmt.Println(version)
		return err
	case len(args) == 1 && args[0] == "server":
		return serve()
	case len(args) == 3 && args[0] == "client" && (args[2] == "0" || args[2] == "1" || args[2] == "2"):
		return request(args[1], int(args[2][0]-'0'))
	}
	return errors.New("usage: securepeer version | server | client 127.0.0.1:PORT 0|1|2")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
