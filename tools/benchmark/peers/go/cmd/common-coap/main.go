// Command common-coap exposes the pinned go-coap endpoint to the wire benchmark.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/codes"
	"github.com/plgd-dev/go-coap/v3/mux"
	coapNet "github.com/plgd-dev/go-coap/v3/net"
	"github.com/plgd-dev/go-coap/v3/net/blockwise"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
)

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

func serve() error {
	large := make([]byte, 1024)
	for i := range large {
		large[i] = byte(i + 53*(i/256))
	}
	routes := mux.NewRouter()
	for path, body := range map[string][]byte{
		"/test":             []byte("qualification"),
		"/nested/test":      []byte("nested"),
		"/large":            large,
		"/.well-known/core": []byte("</test>,</nested/test>,</large>"),
	} {
		routes.HandleFunc(path, func(w mux.ResponseWriter, r *mux.Message) {
			var err error
			switch {
			case r.Code() != codes.GET:
				err = w.SetResponse(codes.MethodNotAllowed, message.TextPlain, nil)
			case path == "/.well-known/core":
				err = w.SetResponse(codes.Content, message.AppLinkFormat, bytes.NewReader(body))
			case path == "/large":
				err = w.SetResponse(codes.Content, message.AppOctets, bytes.NewReader(body), message.Option{ID: message.ETag, Value: []byte("large")})
			default:
				err = w.SetResponse(codes.Content, message.TextPlain, bytes.NewReader(body))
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
	server := udp.NewServer(options.WithMux(routes), options.WithBlockwise(true, blockwise.SZX64, 15*time.Second))
	fmt.Println("READY", socket.LocalAddr().(*net.UDPAddr).Port)
	return server.Serve(socket)
}

func get(addr, path string) error {
	conn, err := udp.Dial(addr, options.WithBlockwise(true, blockwise.SZX64, 15*time.Second))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var opts []message.Option
	if path == "large" {
		opts = append(opts, message.Option{ID: message.Block2, Value: []byte{byte(blockwise.SZX64)}})
	}
	reply, err := conn.Get(ctx, "/"+path, opts...)
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(reply)
	body, err := reply.ReadBody()
	if err != nil {
		return err
	}
	fmt.Printf("RESULT %d %x\n", reply.Code(), body)
	return nil
}

func run(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		return version()
	case len(args) == 1 && args[0] == "benchmark-serve":
		return serve()
	case len(args) == 3 && args[0] == "benchmark-get":
		return get(args[1], args[2])
	case len(args) == 2 && args[0] == "benchmark-oscore-kat":
		fmt.Fprintln(os.Stderr, "go-coap UDP adapter has no OSCORE context")
		os.Exit(77)
	}
	return errors.New("usage: common-coap version | benchmark-serve | benchmark-get HOST:PORT PATH")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
