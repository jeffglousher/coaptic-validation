// Command qpeer exercises the stock plgd Q-Block engine on IPv4 loopback.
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
	"sync"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/codes"
	"github.com/plgd-dev/go-coap/v3/message/pool"
	"github.com/plgd-dev/go-coap/v3/mux"
	coapNet "github.com/plgd-dev/go-coap/v3/net"
	"github.com/plgd-dev/go-coap/v3/net/blockwise"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
)

var body = func() []byte {
	b := make([]byte, 2000)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}()

func checkVersion() error {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/plgd-dev/go-coap/v3" &&
				dep.Replace == nil && dep.Version == "v3.9.2" &&
				dep.Sum == "h1:NpUyvKnmA68Wa27D/QvP9MG5Cpv6ZfSDT4kps6kuCs4=" {
				return nil
			}
		}
	}
	return errors.New("expected stock go-coap v3.9.2 with pinned module checksum")
}

func client(port, operation string) error {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return errors.New("invalid UDP port")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	// Match the reference suite's ordinary control GETs. Both transfers
	// require Q-only mode and independent confirmation on the wire.
	mode := options.QBlockwiseOnly
	if operation == "before" || operation == "after" {
		mode = options.QBlockwiseDisabled
	}
	conn, err := udp.Dial("127.0.0.1:"+strconv.Itoa(int(n)),
		options.WithContext(ctx),
		options.WithBlockwise(true, blockwise.SZX1024, 15*time.Second),
		options.WithQBlockwise(mode))
	if err != nil {
		return err
	}
	defer conn.Close()

	var req *pool.Message
	switch operation {
	case "before", "after":
		req, err = conn.NewGetRequest(ctx, "/upload")
	case "upload":
		req, err = conn.NewPostRequest(ctx, "/upload", message.AppOctets, bytes.NewReader(body))
	case "large":
		req, err = conn.NewGetRequest(ctx, "/large")
	default:
		return errors.New("unknown operation")
	}
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(req)
	req.SetType(message.Confirmable)
	reply, err := conn.Do(req)
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(reply)
	payload, err := reply.ReadBody()
	if err != nil {
		return err
	}
	_, err = fmt.Printf("RESULT %d %x\n", reply.Code(), payload)
	return err
}

type uploadState struct {
	mu       sync.Mutex
	accepted uint64
	calls    uint64
}

func (s *uploadState) upload(w mux.ResponseWriter, r *mux.Message) error {
	switch r.Code() {
	case codes.GET:
		s.mu.Lock()
		text := fmt.Sprintf("%d:%d", s.accepted, s.calls)
		s.mu.Unlock()
		return w.SetResponse(codes.Content, message.TextPlain, bytes.NewReader([]byte(text)))
	case codes.POST:
		s.mu.Lock()
		s.calls++
		format, fmtErr := r.ContentFormat()
		data, err := r.ReadBody()
		valid := fmtErr == nil && format == message.AppOctets && err == nil && bytes.Equal(data, body)
		if valid {
			s.accepted++
		}
		s.mu.Unlock()
		if !valid {
			return w.SetResponse(codes.BadRequest, message.TextPlain, nil)
		}
		return w.SetResponse(codes.Created, message.TextPlain, nil)
	default:
		return w.SetResponse(codes.MethodNotAllowed, message.TextPlain, nil)
	}
}

func server() error {
	router := mux.NewRouter()
	var state uploadState
	router.HandleFunc("/upload", func(w mux.ResponseWriter, r *mux.Message) {
		if err := state.upload(w, r); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	})
	for path, data := range map[string][]byte{
		"/large":            body,
		"/.well-known/core": []byte("</upload>,</large>;ct=42"),
	} {
		router.HandleFunc(path, func(w mux.ResponseWriter, r *mux.Message) {
			var err error
			switch {
			case r.Code() != codes.GET:
				err = w.SetResponse(codes.MethodNotAllowed, message.TextPlain, nil)
			case path == "/large":
				err = w.SetResponse(codes.Content, message.AppOctets, bytes.NewReader(data),
					message.Option{ID: message.ETag, Value: []byte("large")})
			default:
				err = w.SetResponse(codes.Content, message.AppLinkFormat, bytes.NewReader(data))
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		})
	}
	socket, err := coapNet.NewListenUDP("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer socket.Close()
	srv := udp.NewServer(options.WithMux(router),
		options.WithBlockwise(true, blockwise.SZX1024, 15*time.Second),
		options.WithQBlockwise(options.QBlockwiseOnly))
	fmt.Println("READY", socket.LocalAddr().(*net.UDPAddr).Port)
	return srv.Serve(socket)
}

func run(args []string) error {
	if err := checkVersion(); err != nil {
		return err
	}
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Println("3.9.2")
		return nil
	case len(args) == 1 && args[0] == "server":
		return server()
	case len(args) == 3 && args[0] == "client":
		return client(args[1], args[2])
	}
	return errors.New("usage: qpeer version | server | client PORT before|upload|after|large")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
