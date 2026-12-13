// Command soak-client runs sequential go-coap GETs on one loopback connection.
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
	"time"

	"github.com/plgd-dev/go-coap/v3/net/blockwise"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
	"github.com/plgd-dev/go-coap/v3/udp/client"
)

func version() error {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/plgd-dev/go-coap/v3" && dep.Replace == nil && dep.Sum != "" {
				_, err := fmt.Println(strings.TrimPrefix(dep.Version, "v"))
				return err
			}
		}
	}
	return errors.New("missing go-coap version or replaced dependency")
}

func get(conn *client.Conn, n int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	reply, err := conn.Get(ctx, "/test")
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(reply)
	body, err := reply.ReadBody()
	if err != nil {
		return err
	}
	// Report the native result, including error responses, for the external oracle.
	_, err = fmt.Printf("RESULT %d %d %x\n", n, reply.Code(), body)
	return err
}

func read(port string) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	conn, err := udp.Dial("127.0.0.1:"+port,
		options.WithBlockwise(true, blockwise.SZX64, 15*time.Second),
		// The default logger writes to stdout, reserved here for control records.
		options.WithErrors(func(err error) { fmt.Fprintln(os.Stderr, err) }),
	)
	if err != nil {
		return err
	}
	defer conn.Close()
	input := bufio.NewScanner(os.Stdin)
	if _, err := fmt.Println("READY"); err != nil {
		return err
	}
	for n := 1; input.Scan(); n++ {
		line := input.Text()
		if line == "STOP" {
			return nil
		}
		if n > 4096 || line != "GET "+strconv.Itoa(n) {
			return errors.New("expected consecutive GET 1 through GET 4096 or STOP")
		}
		if err := get(conn, n); err != nil {
			return fmt.Errorf("GET %d: %w", n, err)
		}
	}
	return input.Err()
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "version":
		err = version()
	case len(os.Args) == 3 && os.Args[1] == "read":
		err = read(os.Args[2])
	default:
		err = errors.New("usage: soak-client version | read PORT")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
