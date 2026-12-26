// Command extended-client exercises the stock go-coap UDP request path.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/udp"
)

func get(port string, length int) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	switch length {
	case 8, 9, 12, 13, 32:
	default:
		return errors.New("invalid fixture length")
	}
	conn, err := udp.Dial("127.0.0.1:" + port)
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := conn.NewGetRequest(ctx, "/test")
	if err != nil {
		return err
	}
	defer conn.ReleaseMessage(req)
	token := make(message.Token, length)
	for i := range token {
		token[i] = byte(i + 1)
	}
	req.SetToken(token)
	reply, err := conn.Do(req)
	if err != nil {
		// Only a typed native rejection can establish a local length limit.
		if errors.Is(err, message.ErrInvalidTokenLen) {
			_, err = fmt.Println("REJECT", message.ErrInvalidTokenLen)
		}
		return err
	}
	defer conn.ReleaseMessage(reply)
	body, err := reply.ReadBody()
	if err != nil {
		return err
	}
	_, err = fmt.Printf("RESULT %d %x\n", reply.Code(), body)
	return err
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: extended-client PORT LENGTH")
		os.Exit(2)
	}
	length, err := strconv.Atoi(os.Args[2])
	if err == nil {
		err = get(os.Args[1], length)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
