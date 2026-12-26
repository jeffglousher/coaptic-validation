// Command tagged-client exercises two native go-coap PUTs on one connection.
// The loopback origin controls their start times and validates all responses.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/net/blockwise"
	"github.com/plgd-dev/go-coap/v3/options"
	"github.com/plgd-dev/go-coap/v3/udp"
	"github.com/plgd-dev/go-coap/v3/udp/client"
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

func put(conn *client.Conn, round int, tag byte) error {
	var mask byte
	if round == 1 {
		mask ^= 0xaa
	}
	if tag == 'B' {
		mask ^= 0x55
	}
	body := make([]byte, 1024)
	for i := range body {
		body[i] = byte(i+53*(i/256)) ^ mask
	}

	// v3.6.0 exposes arbitrary options through Put. The caller supplies only
	// Request-Tag (RFC 9175 section 3). Tokens and blocks belong to go-coap.
	requestTag := message.Option{ID: 292, Value: []byte{tag}}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	reply, err := conn.Put(ctx, "/sink", message.AppOctets, bytes.NewReader(body), requestTag)
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(reply)
	data, err := reply.ReadBody()
	if err != nil {
		return err
	}
	// One unbuffered stdout write per native completion, including non-2.xx.
	_, err = fmt.Printf("RESULT %d %c %d %x\n", round, tag, reply.Code(), data)
	return err
}

func watch(port string, pair bool) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	opts := []udp.Option{options.WithBlockwise(true, blockwise.SZX64, 15*time.Second)}
	if pair {
		// The default limits serialize complete calls even after an empty
		// ACK. Let two PUTs proceed while retaining the default NSTART=1.
		opts = append(opts,
			options.WithLimitClientParallelRequest(2),
			options.WithLimitClientEndpointParallelRequest(2),
		)
	}
	conn, err := udp.Dial("127.0.0.1:"+port, opts...)
	if err != nil {
		return err
	}
	defer conn.Close()

	input := bufio.NewScanner(os.Stdin)
	for round := range 2 {
		done := make(chan error, 2)
		for _, tag := range []byte{'A', 'B'} {
			start := fmt.Sprintf("START %d %c", round, tag)
			if !input.Scan() || input.Text() != start {
				return fmt.Errorf("expected %q", start)
			}
			go func() {
				err := put(conn, round, tag)
				if err != nil {
					err = fmt.Errorf("PUT %d %c: %w", round, tag, err)
				}
				done <- err
			}()
		}
		// Drain both operations before the next round reuses their tags.
		if err := errors.Join(<-done, <-done); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "version":
		err = version()
	case len(os.Args) == 3 && (os.Args[1] == "watch" || os.Args[1] == "watch-pair"):
		err = watch(os.Args[2], os.Args[1] == "watch-pair")
	default:
		err = errors.New("usage: tagged-client version | watch PORT | watch-pair PORT")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
