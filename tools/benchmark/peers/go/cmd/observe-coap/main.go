// Command observe-coap exposes go-coap's native UDP observation client.
// The server example in v3.6.0 supplies its own notification transmitter.
// This adapter implements no server-side observation policy.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/message/pool"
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

func receipt(label string, reply *pool.Message) error {
	body, err := reply.ReadBody()
	if err != nil {
		return err
	}
	serial := "None"
	if reply.HasOption(message.Observe) {
		n, err := reply.Observe()
		if err != nil {
			return err
		}
		serial = strconv.FormatUint(uint64(n), 10)
	}
	_, err = fmt.Printf("%s %d %x %s %x\n", label, reply.Code(), []byte(reply.Token()), serial, body)
	return err
}

func watch(port string) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	conn, err := udp.Dial("127.0.0.1:" + port)
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var delivered atomic.Uint32
	ready := make(chan error, 1)
	obs, err := conn.Observe(ctx, "/counter", func(reply *pool.Message) {
		// Report every native callback, including any stale or late deliveries.
		n := delivered.Add(1)
		label := "UPDATE"
		if n == 1 {
			label = "INITIAL"
		}
		if err := receipt(label, reply); err != nil || n == 3 {
			select {
			case ready <- err:
			default:
			}
		}
	})
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-ready:
		if err != nil {
			return err
		}
	}

	// go-coap sends Observe=1 and waits for the response before returning.
	if err := obs.Cancel(ctx); err != nil {
		return err
	}
	if !obs.Canceled() {
		return errors.New("unconfirmed cancellation")
	}
	fmt.Println("CANCEL", delivered.Load()-1)
	if line, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil || strings.TrimSpace(line) != "READ" {
		return errors.New("missing readback command")
	}
	final, err := conn.Get(ctx, "/counter")
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(final)
	if err := receipt("FINAL", final); err != nil {
		return err
	}
	fmt.Println("COUNT", delivered.Load()-1)
	return nil
}

func run(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		return version()
	case len(args) == 2 && args[0] == "watch":
		return watch(args[1])
	}
	return errors.New("usage: observe-coap version | watch PORT")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
