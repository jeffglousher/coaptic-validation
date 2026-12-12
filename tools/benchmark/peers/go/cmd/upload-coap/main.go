// Command upload-coap exercises stock go-coap Block1 assembly on IPv4 loopback.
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
	"sync/atomic"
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

func serve(body []byte) error {
	var effects atomic.Uint64
	routes := mux.NewRouter()
	routes.HandleFunc("/sink", func(w mux.ResponseWriter, r *mux.Message) {
		code, text := codes.MethodNotAllowed, ""
		switch r.Code() {
		case codes.GET:
			code, text = codes.Content, strconv.FormatUint(effects.Load(), 10)
		case codes.PUT:
			data, err := r.ReadBody()
			if err != nil || !bytes.Equal(data, body) {
				code = codes.BadRequest
				break
			}
			// Count every successful dispatch. The application never hides duplicates.
			effects.Add(1)
			code, text = codes.Changed, "stored"
		}
		if err := w.SetResponse(code, message.TextPlain, strings.NewReader(text)); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	})
	socket, err := coapNet.NewListenUDP("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer socket.Close()
	server := udp.NewServer(options.WithMux(routes), options.WithBlockwise(true, blockwise.SZX64, 15*time.Second))
	fmt.Println("READY", socket.LocalAddr().(*net.UDPAddr).Port)
	return server.Serve(socket)
}

func put(addr string, body []byte) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("expected an IPv4 loopback address")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	conn, err := udp.Dial(addr, options.WithBlockwise(true, blockwise.SZX64, 15*time.Second))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	reply, err := conn.Put(ctx, "/sink", message.AppOctets, bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(reply)
	data, err := reply.ReadBody()
	if err != nil {
		return err
	}
	fmt.Printf("RESULT %d %x\n", reply.Code(), data)
	return nil
}

func run(args []string) error {
	body := make([]byte, 1024)
	for i := range body {
		body[i] = byte(i + 53*(i/256))
	}
	switch {
	case len(args) == 1 && args[0] == "version":
		return version()
	case len(args) == 1 && args[0] == "serve":
		return serve(body)
	case len(args) == 2 && args[0] == "put":
		return put(args[1], body)
	}
	return errors.New("usage: upload-coap version | serve | put 127.0.0.1:PORT")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
