// Command discovery-coap sends one unicast discovery GET with the common peer settings.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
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

func get(addr, target string) error {
	host, port, err := net.SplitHostPort(addr)
	value, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || value == 0 || host != "127.0.0.1" {
		return errors.New("expected 127.0.0.1:PORT")
	}
	path, query, filtered := strings.Cut(target, "?")
	if path != ".well-known/core" {
		return errors.New("expected .well-known/core")
	}
	var opts []message.Option
	if filtered {
		switch query {
		case "href=/nested/test", "href=/nested*", "href=/nested":
			// The slash and wildcard are literal bytes in one Uri-Query option.
			opts = append(opts, message.Option{ID: message.URIQuery, Value: []byte(query)})
		default:
			return errors.New("unsupported discovery filter")
		}
	}
	conn, err := udp.Dial(addr, options.WithBlockwise(true, blockwise.SZX64, 15*time.Second))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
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
	case len(args) == 3 && args[0] == "benchmark-get":
		return get(args[1], args[2])
	}
	return errors.New("usage: discovery-coap version | benchmark-get 127.0.0.1:PORT .well-known/core[?href=VALUE]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
