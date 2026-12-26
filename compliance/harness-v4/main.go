// Command harness-v4 starts every Sutra oracle server (StartAll +
// StartExtra: kafka, mongodb, grpc, http3) on loopback for the
// external-tool checks in compliance/oracle-tools.sh.
//
// Usage:
//
//	go run ./compliance/harness-v4 [-base-port 19100]
//
// Ports: -base-port flag, else $SUTRA_BASE_PORT, else ephemeral.
// StartExtra binds sequentially after the StartAll block when a base
// port is given. Prints one "name=addr" line per protocol, then
// READY. Shuts down cleanly on SIGINT/SIGTERM.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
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
	main, err := compliance.StartAll(port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness-v4: %v\n", err)
		os.Exit(1)
	}
	extraBase := 0
	if port != 0 {
		extraBase = port + len(main.Names())
	}
	extra, err := compliance.StartExtra(extraBase)
	if err != nil {
		main.Close()
		fmt.Fprintf(os.Stderr, "harness-v4: %v\n", err)
		os.Exit(1)
	}
	addrs := map[string]string{}
	for _, name := range main.Names() {
		addrs[name] = main.Addr(name)
	}
	for _, name := range extra.Names() {
		addrs[name] = extra.Addr(name)
	}
	names := make([]string, 0, len(addrs))
	for name := range addrs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("%s=%s\n", name, addrs[name])
	}
	fmt.Println("READY")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	extra.Close()
	main.Close()
	fmt.Println("SHUTDOWN")
}
