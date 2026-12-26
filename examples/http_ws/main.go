package main

import (
	"context"
	"fmt"
	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/http1"
	"github.com/oarkflow/sutra/protocols/websocket"
	"log"
)

func main() {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation == "stream.message" {
			return kernel.TextReply("echo: " + string(in.Body)), nil
		}
		return kernel.TextReply("hello from " + in.Target), nil
	})
	ln, err := http1.Serve("127.0.0.1:0", h)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	status, _, body, err := http1.Do(ln.Addr().String(), "GET", "/sutra", nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("HTTP %d %s\n", status, body)
	wl, err := websocket.Serve("127.0.0.1:0", h)
	if err != nil {
		log.Fatal(err)
	}
	defer wl.Close()
	cl, err := websocket.Dial(wl.Addr().String(), "/ws")
	if err != nil {
		log.Fatal(err)
	}
	defer cl.Close()
	if err := cl.Send("namaste"); err != nil {
		log.Fatal(err)
	}
	msg, err := cl.Recv()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("WS %s\n", msg)
	fmt.Println("OK http_ws")
}
