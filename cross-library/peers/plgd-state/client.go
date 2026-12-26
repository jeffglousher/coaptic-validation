// Native plgd client for the public, volatile C.1 state fixture only.
// No credential, request target or payload is accepted from outside the suite.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/pool"
	"github.com/plgd-dev/go-coap/v3/net/oscore"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
)

func stock() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/plgd-dev/go-coap/v3" {
				return d.Version == "v3.9.2" && d.Replace == nil && d.Sum == "h1:NpUyvKnmA68Wa27D/QvP9MG5Cpv6ZfSDT4kps6kuCs4="
			}
		}
	}
	return false
}

func processor(step int) (*oscore.Processor, error) {
	secret := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if step == 2 {
		secret[0] = 0xfe
	} // Public negative-control fixture.
	c, err := oscore.NewContext(oscore.ContextConfig{
		Algorithm:    oscore.AEADAlgorithmAESCCM16_64_128,
		MasterSecret: secret, MasterSalt: []byte{0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40},
		SenderID: []byte{}, RecipientID: []byte{1},
		SenderSequenceNumber: uint64(step) * 100, ReplayWindowSize: 32,
		UnsafeVolatileSenderSequence: true, AcceptReplayStateLoss: true,
	})
	if err != nil {
		return nil, err
	}
	return oscore.NewProcessor(oscore.ProcessorConfig{
		Contexts: []*oscore.Context{c}, PlaintextPolicy: oscore.PlaintextDisabled,
	})
}

type result struct {
	Step  int
	Event string
	Code  uint8
	Body  []byte
}

func exchange(peer netip.AddrPort, step int) result {
	r := result{Step: step, Event: "setup"}
	duration := 5 * time.Second
	if step == 2 {
		duration = 1500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	var p *oscore.Processor
	if step != -1 {
		var err error
		p, err = processor(step)
		if err != nil {
			return r
		}
	}
	opts := []udp.Option{options.WithNetwork("udp4"), options.WithContext(ctx)}
	if p != nil {
		opts = append(opts, options.WithOSCORE(p))
	}
	cc, err := udp.Dial(peer.String(), opts...)
	if err != nil {
		return r
	}
	defer cc.Close()
	var response *pool.Message
	switch step {
	case 0:
		response, err = cc.Get(ctx, "/test")
	case 1:
		response, err = cc.Put(ctx, "/methods", message.AppOctets, bytes.NewReader([]byte("alpha")))
	case -1, 2:
		response, err = cc.Put(ctx, "/methods", message.AppOctets, bytes.NewReader([]byte("poison")))
	case 3, 4:
		response, err = cc.Get(ctx, "/methods")
	}
	if err != nil {
		r.Event = "error"
		if errors.Is(err, context.DeadlineExceeded) {
			r.Event = "deadline"
		}
		return r
	}
	defer cc.ReleaseMessage(response)
	body, err := response.ReadBody()
	if err != nil || len(body) > 64 {
		r.Event = "body"
		return r
	}
	r.Event = "response"
	r.Code = uint8(response.Code())
	r.Body = append([]byte{}, body...)
	return r
}

func main() {
	if !stock() || len(os.Args) != 3 {
		os.Exit(2)
	}
	peer, err := netip.ParseAddrPort(os.Args[1])
	if err != nil || peer.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || peer.Port() == 0 {
		os.Exit(2)
	}
	step, err := strconv.Atoi(os.Args[2])
	if err != nil || step < -1 || step > 4 {
		os.Exit(2)
	}
	if json.NewEncoder(os.Stdout).Encode(exchange(peer, step)) != nil {
		os.Exit(2)
	}
}
