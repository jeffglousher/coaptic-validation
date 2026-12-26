// Command limit-client exercises go-coap's two native request limits on one
// loopback connection. The origin sends Empty ACKs before the next GET (RFC
// 7252 section 4.7). Two calls can await separate responses with NSTART=1.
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
	"sync"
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

// v3.6.0 net/client/limitParallelRequests.Do checks the Uri-Path hash
// before the per-connection semaphore. Both wait for capacity. A caller's
// deadline expiring in a queue is distinct from immediate refusal and from
// a timeout waiting for the peer. Keep unknown errors visible to the runner.
func queue(err error) string {
	if !errors.Is(err, context.DeadlineExceeded) {
		return ""
	}
	switch {
	case strings.HasSuffix(err.Error(), " for client endpoint limit: context deadline exceeded"):
		return "endpoint"
	case strings.HasSuffix(err.Error(), " for client limit: context deadline exceeded"):
		return "client"
	}
	return ""
}

func get(parent context.Context, conn *client.Conn, n int) error {
	// Hold 1 and 2 on /test. Probe that path with 3 and a new path with 4.
	// Repeat the pair with 5 and 6, then verify /other with 7.
	path, budget := "/test", 8*time.Second
	if n == 4 || n == 7 {
		path = "/other"
	}
	if n == 3 || n == 4 {
		budget = 400 * time.Millisecond
	}
	req, err := conn.NewGetRequest(parent, path)
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(req)

	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	req.SetContext(ctx)
	reply, err := conn.Do(req)
	elapsed := time.Since(start).Microseconds()
	if err != nil {
		if limit := queue(err); limit != "" && ctx.Err() == context.DeadlineExceeded {
			_, err = fmt.Printf("TIMEOUT %d %s %x %d\n", n, limit, []byte(req.Token()), elapsed)
		}
		return err
	}
	defer conn.ReleaseMessage(reply)
	body, err := reply.ReadBody()
	if err != nil {
		return err
	}
	// Include unexpected successful probes and non-2.xx responses.
	_, err = fmt.Printf("RESULT %d %d %x %x\n", n, reply.Code(), []byte(reply.Token()), body)
	return err
}

func read(port string) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	conn, err := udp.Dial("127.0.0.1:"+port,
		options.WithLimitClientParallelRequest(2),
		options.WithLimitClientEndpointParallelRequest(2),
		options.WithBlockwise(true, blockwise.SZX64, 15*time.Second),
		options.WithErrors(func(err error) { fmt.Fprintln(os.Stderr, err) }),
	)
	if err != nil {
		return err
	}
	defer conn.Close()
	var workers sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		workers.Wait()
	}()

	input := bufio.NewScanner(os.Stdin)
	if _, err := fmt.Println("READY"); err != nil {
		return err
	}
	// The external origin controls the schedule. Dispatch every command
	// immediately so only go-coap can gate admission to the socket.
	var failed [7]bool
	for i := range failed {
		n := i + 1
		if !input.Scan() || input.Text() != "GET "+strconv.Itoa(n) {
			return fmt.Errorf("expected GET %d", n)
		}
		workers.Go(func() {
			if err := get(ctx, conn, n); err != nil {
				// The driver may be waiting for this receipt before sending STOP.
				fmt.Fprintf(os.Stderr, "GET %d: %v\n", n, err)
				failed[i] = true
			}
		})
	}
	if !input.Scan() || input.Text() != "STOP" {
		return errors.New("expected STOP")
	}
	workers.Wait()
	for _, failure := range failed {
		if failure {
			return errors.New("one or more GETs failed")
		}
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "version":
		err = version()
	case len(os.Args) == 3 && os.Args[1] == "read":
		err = read(os.Args[2])
	default:
		err = errors.New("usage: limit-client version | read PORT")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
