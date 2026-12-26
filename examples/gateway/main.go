package main

import (
	"context"
	"fmt"
	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/http1"
	"github.com/oarkflow/sutra/protocols/mqtt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

func main() {
	kv := kernel.NewKVStore()
	received := make(chan string, 1)
	hook := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		received <- string(in.Body)
		return kernel.TextReply("ok"), nil
	})
	hl, err := http1.Serve("127.0.0.1:0", hook)
	if err != nil {
		log.Fatal(err)
	}
	defer hl.Close()
	// The gateway handler: one canonical operation, two effects.
	gw := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		kv.Set(in.Target, in.Body)
		resp, err := http.Post("http://"+hl.Addr().String()+"/hook", "text/plain", strings.NewReader(in.Target+"="+string(in.Body)))
		if err != nil {
			return nil, err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return kernel.TextReply("OK"), nil
	})
	ml, err := mqtt.Serve("127.0.0.1:0", gw)
	if err != nil {
		log.Fatal(err)
	}
	defer ml.Close()
	pub, err := mqtt.Dial(ml.Addr().String(), "sensor")
	if err != nil {
		log.Fatal(err)
	}
	defer pub.Close()
	if err := pub.Publish("sensors/temp", []byte("24.5"), 1, false); err != nil {
		log.Fatal(err)
	}
	select {
	case got := <-received:
		fmt.Println("webhook received:", got)
	case <-time.After(3 * time.Second):
		log.Fatal("timeout")
	}
	v, _ := kv.Get("sensors/temp")
	fmt.Printf("kv[sensors/temp]=%s\n", v)
	fmt.Println("OK gateway")
}
