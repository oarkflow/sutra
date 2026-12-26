// Command harness starts Sutra servers on loopback for oracle testing
// with real external clients (curl, dig, openssl, Python stdlib, ...).
//
// Usage:
//
//	go run ./compliance/harness [-base-port 19000]
//
// Ports: -base-port flag, else $SUTRA_BASE_PORT, else ephemeral.
// Prints one "name=addr" line per protocol, then READY. Shuts down
// cleanly on SIGINT/SIGTERM.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/oarkflow/sutra/compliance"
)

func main() {
	base := flag.Int("base-port", 0, "first port to bind sequentially (0 = ephemeral)")
	flag.Parse()
	port := *base
	if port == 0 {
		if v := os.Getenv("SUTRA_BASE_PORT"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				fmt.Fprintf(os.Stderr, "invalid SUTRA_BASE_PORT %q: %v\n", v, err)
				os.Exit(2)
			}
			port = n
		}
	}
	servers, err := compliance.StartAll(port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness: %v\n", err)
		os.Exit(1)
	}
	for _, name := range servers.Names() {
		fmt.Printf("%s=%s\n", name, servers.Addr(name))
	}
	fmt.Println("READY")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	servers.Close()
	fmt.Println("SHUTDOWN")
}
