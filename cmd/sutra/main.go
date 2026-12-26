// Command sutra is the Sutra protocol toolkit CLI: browse the definition
// catalog, check and compile BCL definitions, and serve demo protocols.
//
//	sutra list
//	sutra explain <protocol>
//	sutra check <file.bcl>
//	sutra compile <file.bcl> [package]
//	sutra serve <resp|mqtt|modbus|http1> <addr>
//	sutra new protocol <name> --recipe <recipe> [--dir <dir>]
//	sutra recipes
//	sutra simulate <protocol|file.bcl> [event...]
//	sutra fuzz <file.bcl> [rounds]
//	sutra doctor [--json]
//	sutra bench [--budget <duration>] [--json]
//	sutra version
//
// help/--help/version exit 0 with no side effects. compile prints to
// stdout only; the CLI never overwrites files.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/oarkflow/sutra/definitions"
	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/http1"
	"github.com/oarkflow/sutra/protocols/modbus"
	"github.com/oarkflow/sutra/protocols/mqtt"
	"github.com/oarkflow/sutra/protocols/resp"
)

const version = "v0.5.1"

const usage = `sutra — universal protocol toolkit

Usage:
  sutra list                              list catalog protocols
  sutra explain <protocol>                show a protocol definition
  sutra check <file.bcl>                  validate a definition file
  sutra compile <file.bcl> [package]      print generated Go adapter
  sutra serve <resp|mqtt|modbus|http1> <addr>
                                          serve a demo handler
  sutra new protocol <name> --recipe <r> [--dir <dir>]
                                          scaffold a definition (never overwrites)
  sutra recipes                           list definition recipes
  sutra simulate <protocol|file.bcl> [event...]
                                          virtual state-machine run
  sutra fuzz <file.bcl> [rounds]          grammar-fuzz a definition
  sutra doctor [--json]                   environment/oracle/catalog health
  sutra bench [--budget <d>] [--json]     in-process kernel micro-benchmarks
  sutra version                           print version
  sutra help                              this help
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "sutra %s\n", version)
		return 0
	case "list":
		for _, d := range definitions.All() {
			fmt.Fprintf(stdout, "%-16s tier %-2s bearer %s\n", d.Name, d.Tier, d.Bearer)
		}
		return 0
	case "explain":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: sutra explain <protocol>")
			return 2
		}
		d, ok := definitions.Get(args[1])
		if !ok {
			fmt.Fprintf(stderr, "sutra: unknown protocol %q (try: sutra list)\n", args[1])
			return 2
		}
		fmt.Fprintf(stdout, "%s %s — tier %s, oracle: %s\n", d.Name, d.Version, d.Tier, d.Oracle)
		if d.AST != nil {
			fmt.Fprintf(stdout, "messages: %d, transitions: %d, errors: %d, maps: %d\n",
				len(d.AST.Messages), len(d.AST.Session.Transitions), len(d.AST.Errors), len(d.AST.Maps))
			if len(d.AST.Knobs) > 0 {
				fmt.Fprintln(stdout, "knobs (name = default):")
				for _, k := range d.AST.Knobs {
					typ := k.Type
					if typ == "" {
						typ = "-"
					}
					fmt.Fprintf(stdout, "  %-24s %-10s = %s  (%s)\n", k.Name, typ, k.Default, k.Source)
				}
			}
		}
		fmt.Fprintf(stdout, "\n%s", d.Raw)
		if !strings.HasSuffix(d.Raw, "\n") {
			fmt.Fprintln(stdout)
		}
		return 0
	case "check":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: sutra check <file.bcl>")
			return 2
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintf(stderr, "sutra: %v\n", err)
			return 1
		}
		issues := kernel.CheckDefinition(string(raw))
		if len(issues) > 0 {
			for _, issue := range issues {
				fmt.Fprintf(stdout, "%s: %s\n", args[1], issue)
			}
			return 1
		}
		fmt.Fprintf(stdout, "%s: ok\n", args[1])
		return 0
	case "compile":
		if len(args) < 2 || len(args) > 3 {
			fmt.Fprintln(stderr, "usage: sutra compile <file.bcl> [package]")
			return 2
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintf(stderr, "sutra: %v\n", err)
			return 1
		}
		d, err := kernel.ParseDefinition(string(raw))
		if err != nil {
			fmt.Fprintf(stderr, "sutra: %v\n", err)
			return 1
		}
		if issues := d.Validate(); len(issues) > 0 {
			for _, issue := range issues {
				fmt.Fprintf(stderr, "sutra: %s\n", issue)
			}
			return 1
		}
		pkg := d.Name
		if len(args) == 3 {
			pkg = args[2]
		}
		fmt.Fprint(stdout, kernel.GenerateGo(d, pkg))
		return 0
	case "recipes":
		for _, r := range kernel.Recipes() {
			gen := ""
			if r.Generatable {
				gen = " [generates working adapter]"
			}
			fmt.Fprintf(stdout, "%-22s %s%s\n", r.Name, r.Description, gen)
		}
		return 0
	case "new":
		return cmdNew(args[1:], stdout, stderr)
	case "simulate":
		return cmdSimulate(args[1:], stdout, stderr)
	case "fuzz":
		return cmdFuzz(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "bench":
		return cmdBench(args[1:], stdout, stderr)
	case "serve":
		if len(args) != 3 {
			fmt.Fprintln(stderr, "usage: sutra serve <resp|mqtt|modbus|http1> <addr>")
			return 2
		}
		return serve(args[1], args[2], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "sutra: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func serve(proto, addr string, stdout, stderr io.Writer) int {
	handler := demoHandler()
	var (
		ln  net.Listener
		err error
	)
	switch proto {
	case "resp":
		ln, err = resp.Serve(addr, handler)
	case "mqtt":
		ln, err = mqtt.Serve(addr, handler)
	case "modbus":
		ln, err = modbus.Serve(addr, handler)
	case "http1":
		ln, err = http1.Serve(addr, handler)
	default:
		fmt.Fprintf(stderr, "sutra: cannot serve %q (want resp|mqtt|modbus|http1)\n", proto)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "sutra: serve %s %s: %v\n", proto, addr, err)
		return 1
	}
	defer ln.Close()
	fmt.Fprintf(stdout, "sutra: serving %s demo on %s (Ctrl-C to stop)\n", proto, ln.Addr())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	fmt.Fprintln(stdout, "sutra: stopped")
	return 0
}

// demoHandler is one application handler served over every demo wire:
// kv.* against a KVStore, pubsub.publish against a Broker, everything
// else echoed. This is the Sutra point in miniature.
func demoHandler() kernel.Handler {
	kv := kernel.NewKVStore()
	broker := kernel.NewBroker()
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "kv.get":
			v, ok := kv.Get(in.Target)
			if !ok {
				return nil, kernel.ErrNotFound
			}
			return kernel.OKReply(v), nil
		case "kv.put", "kv.set":
			value := in.Body
			if len(value) == 0 && len(in.Args) > 1 {
				value = []byte(in.Args[1])
			}
			kv.Set(in.Target, value)
			return kernel.TextReply("OK"), nil
		case "kv.del":
			if kv.Del(in.Target) {
				return &kernel.Reply{Status: 200, Args: []string{"1"}, Body: []byte("1")}, nil
			}
			return &kernel.Reply{Status: 200, Args: []string{"0"}, Body: []byte("0")}, nil
		case "kv.keys":
			keys := kv.Keys()
			sort.Strings(keys)
			return &kernel.Reply{Status: 200, Args: keys, Body: []byte(strings.Join(keys, "\n"))}, nil
		case "pubsub.publish":
			n := broker.Publish(in.Target, in.Body)
			return kernel.TextReply(fmt.Sprintf("delivered to %d subscribers", n)), nil
		case "pubsub.subscribe":
			_, unsub := broker.Subscribe(in.Target)
			_ = unsub // demo: subscription lives for the process
			return kernel.TextReply("subscribed to " + in.Target), nil
		default:
			// Echo: rpc.call, device.*, anything else.
			body := in.Body
			if len(body) == 0 {
				body = []byte(fmt.Sprintf("%s %s %s", in.Protocol, in.Operation, in.Target))
			}
			return kernel.OKReply(body), nil
		}
	})
}
