// Command observe-server runs a loopback-only unprotected counter on go-coap.
// Like examples/observe/server in go-coap v3.6.0, the application owns the
// subscriptions and calls WriteMessage. The two slots and scheduler below
// are fixture policy. go-coap owns UDP, message IDs, retransmission and ACKs.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/codes"
	"github.com/plgd-dev/go-coap/v3/message/pool"
	coapNet "github.com/plgd-dev/go-coap/v3/net"
	"github.com/plgd-dev/go-coap/v3/net/blockwise"
	"github.com/plgd-dev/go-coap/v3/net/responsewriter"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
	"github.com/plgd-dev/go-coap/v3/udp/client"
)

type relation struct {
	conn    *client.Conn
	token   string
	last    uint64
	pending int32
}

type counter struct {
	mu      sync.Mutex
	value   uint64
	slots   [2]relation
	changed chan struct{}
}

// register is called under the lock. A full table still serves an ordinary
// GET without Observe. Re-registration by the same owner replaces its slot.
func (c *counter) register(cc *client.Conn, token string, cancel bool) bool {
	free := -1
	for i, r := range c.slots {
		if r.conn == cc && r.token == token {
			if cancel {
				c.slots[i] = relation{}
				return false
			}
			free = i
			break
		}
		if r.conn == nil && free < 0 {
			free = i
		}
	}
	if free < 0 || cancel {
		return false
	}
	c.slots[free] = relation{conn: cc, token: token, last: c.value, pending: -1}
	return true
}

func content(m *pool.Message, value uint64, observed bool) {
	m.SetCode(codes.Content)
	m.SetBody(bytes.NewReader(strconv.AppendUint(nil, value, 10)))
	if observed {
		m.SetObserve(uint32(value & 0xffffff))
	}
}

func (c *counter) handle(w *responsewriter.ResponseWriter[*client.Conn], r *pool.Message) {
	if r.Code() == codes.Empty {
		return
	}
	path, err := r.Options().Path()
	if err != nil || path != "/counter" {
		w.Message().SetCode(codes.NotFound)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch r.Code() {
	case codes.GET:
		observed := false
		if r.HasOption(message.Observe) {
			v, err := r.Observe()
			if err != nil || v > 1 {
				w.Message().SetCode(codes.BadOption)
				return
			}
			observed = c.register(w.Conn(), string(r.Token()), v == 1)
		}
		content(w.Message(), c.value, observed)
	case codes.POST:
		c.value++
		w.Message().SetCode(codes.Changed)
		// One pending wakeup suffices. A rapid burst can coalesce to the
		// latest representation while the worker waits for an ACK.
		select {
		case c.changed <- struct{}{}:
		default:
		}
	default:
		w.Message().SetCode(codes.MethodNotAllowed)
	}
}

// The monitor runs before WriteMessage wakes. Preserve go-coap processing
// of the RST and revoke only the relation that sent the matching CON.
func (c *counter) monitor(cc *client.Conn, r *pool.Message) (bool, error) {
	if r.Type() == message.Reset && r.Code() == codes.Empty && len(r.Token()) == 0 && len(r.Options()) == 0 && r.Body() == nil {
		c.mu.Lock()
		for i, slot := range c.slots {
			if slot.conn == cc && slot.pending == r.MessageID() {
				c.slots[i] = relation{}
			}
		}
		c.mu.Unlock()
	}
	return false, nil
}

func (c *counter) opened(cc *client.Conn) {
	cc.AddOnClose(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		for i, slot := range c.slots {
			if slot.conn == cc {
				c.slots[i] = relation{}
			}
		}
	})
}

func (c *counter) notify(i int) {
	c.mu.Lock()
	slot := c.slots[i]
	if slot.conn == nil || slot.last == c.value {
		c.mu.Unlock()
		return
	}
	cc := slot.conn
	slot.pending = cc.GetMessageID()
	slot.last = c.value
	c.slots[i] = slot
	c.mu.Unlock()

	// Never hold the table lock across the blocking confirmable send.
	ctx, cancel := context.WithTimeout(cc.Context(), 5*time.Second)
	defer cancel()
	m := cc.AcquireMessage(ctx)
	defer cc.ReleaseMessage(m)
	m.SetType(message.Confirmable)
	m.SetMessageID(slot.pending)
	m.SetToken([]byte(slot.token))
	content(m, slot.last, true)
	err := cc.WriteMessage(m)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.slots[i] == slot {
		if err != nil {
			c.slots[i] = relation{}
			fmt.Fprintln(os.Stderr, "notification:", err)
		} else {
			c.slots[i].pending = -1
		}
	}
}

func serve() error {
	socket, err := coapNet.NewListenUDP("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer socket.Close()
	c := &counter{changed: make(chan struct{}, 1)}
	// This counter fits one datagram. In v3.6.0, the optional blockwise
	// writer copies the message without the supplied MID, preventing the
	// monitor from correlating an incoming Reset to this notification.
	server := udp.NewServer(
		options.WithBlockwise(false, blockwise.SZX1024, 0),
		options.WithHandlerFunc(c.handle),
		options.WithRequestMonitor(c.monitor),
		options.WithOnNewConn(c.opened),
	)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-c.changed:
				for i := range c.slots {
					c.notify(i)
				}
			}
		}
	}()
	fmt.Println("READY", socket.LocalAddr().(*net.UDPAddr).Port)
	return server.Serve(socket)
}

func version() error {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/plgd-dev/go-coap/v3" && dep.Replace == nil && dep.Sum != "" {
				fmt.Println(strings.TrimPrefix(dep.Version, "v"))
				return nil
			}
		}
	}
	return errors.New("missing go-coap version or replaced dependency")
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "version":
		err = version()
	case len(os.Args) == 2 && os.Args[1] == "serve":
		err = serve()
	default:
		err = errors.New("usage: observe-server version | serve")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
