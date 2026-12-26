package main

import (
	"context"
	"fmt"
	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/resp"
	"log"
	"net"
)

func main() {
	kv := kernel.NewKVStore()
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "kv.put":
			kv.Set(in.Target, in.Body)
			return kernel.TextReply("OK"), nil
		case "kv.get":
			v, ok := kv.Get(in.Target)
			if !ok {
				return nil, kernel.ErrNotFound
			}
			return kernel.OKReply(v), nil
		case "kv.del":
			kv.Del(in.Target)
			return kernel.TextReply("OK"), nil
		}
		return nil, kernel.ErrUnknownOperation
	})
	ln, err := resp.Serve("127.0.0.1:0", h)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	if _, err := resp.Do(addr, "SET", "greeting", "namaste"); err != nil {
		log.Fatal(err)
	}
	v, err := resp.Do(addr, "GET", "greeting")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("GET greeting = %v\n", v)
	c, _ := net.Dial("tcp", addr)
	fmt.Fprintf(c, "PING\r\n")
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	fmt.Printf("PING -> %s", buf[:n])
	c.Close()
	fmt.Println("OK resp_kv")
}
