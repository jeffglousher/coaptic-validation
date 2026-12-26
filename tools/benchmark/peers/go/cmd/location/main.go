// Report the native client result. The fixture never parses Location options.
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/udp"
)

func main() {
	port, err := strconv.ParseUint(os.Args[1], 10, 16)
	if err != nil {
		panic(err)
	}
	client, err := udp.Dial(fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		panic(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reply, err := client.Post(ctx, "/create", message.TextPlain, nil)
	if err != nil {
		fmt.Println("NO_RESULT")
		return
	}
	defer client.ReleaseMessage(reply)
	body, err := reply.ReadBody()
	if err != nil {
		panic(err)
	}
	fmt.Printf("RESULT %d %x\n", reply.Code(), body)
}
