package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/definitions"
	"github.com/oarkflow/sutra/kernel"
)

// sutra bench: in-process kernel micro-benchmarks. No sockets, no
// external tools, no files. Numbers are indicative (shared machine,
// loop overhead included), not wire throughput claims.

const benchUsage = `usage: sutra bench [--budget <duration>] [--json]

Run in-process kernel micro-benchmarks (definition parse, topic
match, KV set/get, broker publish, adapter dispatch, codegen).
--budget is the total wall-time budget across all benchmarks
(default 3s, e.g. --budget 500ms).
`

type benchResult struct {
	Name      string  `json:"name"`
	NsPerOp   float64 `json:"ns_per_op"`
	Ops       int64   `json:"ops"`
	ElapsedMs float64 `json:"elapsed_ms"`
	Sink      int64   `json:"sink"` // accumulated result; defeats dead-code elimination
}

type benchReport struct {
	SutraVersion string        `json:"sutra_version"`
	GoVersion    string        `json:"go_version"`
	OS           string        `json:"os"`
	Arch         string        `json:"arch"`
	BudgetMs     float64       `json:"budget_ms"`
	Results      []benchResult `json:"results"`
}

// benchCase runs fn(n) = n iterations, returning a sink value.
type benchCase struct {
	name string
	fn   func(n int) int64
	done func() // optional cleanup (e.g. stop broker drainer)
}

func cmdBench(args []string, stdout, stderr io.Writer) int {
	budget := 3 * time.Second
	jsonOut := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json":
			jsonOut = true
		case a == "--help" || a == "-h" || a == "help":
			fmt.Fprint(stdout, benchUsage)
			return 0
		case a == "--budget" || a == "-budget":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "sutra: --budget needs a duration (e.g. --budget 500ms)")
				return 2
			}
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil {
				fmt.Fprintf(stderr, "sutra: bad --budget %q: %v\n", args[i], err)
				return 2
			}
			budget = d
		case strings.HasPrefix(a, "--budget="):
			d, err := time.ParseDuration(strings.TrimPrefix(a, "--budget="))
			if err != nil {
				fmt.Fprintf(stderr, "sutra: bad --budget %q: %v\n", a, err)
				return 2
			}
			budget = d
		default:
			fmt.Fprintf(stderr, "sutra: unknown bench flag %q\n%s", a, benchUsage)
			return 2
		}
	}
	if budget <= 0 || budget > 5*time.Minute {
		fmt.Fprintf(stderr, "sutra: --budget must be > 0 and <= 5m (got %s)\n", budget)
		return 2
	}

	rep := runBenches(budget)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "sutra: bench: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "sutra bench — sutra %s, %s, %s/%s, budget %s (in-process, indicative)\n\n",
		rep.SutraVersion, rep.GoVersion, rep.OS, rep.Arch, budget)
	fmt.Fprintf(stdout, "  %-34s %14s %14s %12s\n", "benchmark", "ns/op", "ops", "elapsed")
	for _, r := range rep.Results {
		fmt.Fprintf(stdout, "  %-34s %14.1f %14d %10.1fms\n",
			r.Name, r.NsPerOp, r.Ops, r.ElapsedMs)
	}
	return 0
}

func runBenches(budget time.Duration) benchReport {
	cases := benchCases()
	slice := budget / time.Duration(len(cases))
	if slice < time.Millisecond {
		slice = time.Millisecond
	}
	rep := benchReport{
		SutraVersion: version,
		GoVersion:    runtime.Version(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		BudgetMs:     float64(budget) / float64(time.Millisecond),
	}
	for _, c := range cases {
		rep.Results = append(rep.Results, measureBench(c, slice))
		if c.done != nil {
			c.done()
		}
	}
	return rep
}

// measureBench warms up, then runs growing batches until the slice is
// spent; ns/op is total elapsed / total ops across measured batches.
func measureBench(c benchCase, slice time.Duration) benchResult {
	_ = c.fn(3) // warmup: caches, alloc pools, broker drainer
	var ops int64
	var elapsed time.Duration
	var sink int64
	n := 1
	for {
		start := time.Now()
		sink += c.fn(n)
		batch := time.Since(start)
		ops += int64(n)
		elapsed += batch
		if elapsed >= slice || n >= 1<<31 {
			break
		}
		// Size the next batch to roughly fill the remaining slice,
		// but grow at most 2x per batch: on a contended machine a
		// batch sized from a fast sample can otherwise overshoot
		// the budget by an order of magnitude.
		remaining := slice - elapsed
		next := n * 2
		if batch > 0 {
			next = int(float64(n) * float64(remaining) / float64(batch))
		}
		if next > n*2 {
			next = n * 2
		}
		if next < 1 {
			next = 1
		}
		n = next
	}
	ns := 0.0
	if ops > 0 {
		ns = float64(elapsed) / float64(ops)
	}
	return benchResult{
		Name:      c.name,
		NsPerOp:   ns,
		Ops:       ops,
		ElapsedMs: float64(elapsed) / float64(time.Millisecond),
		Sink:      sink,
	}
}

func benchCases() []benchCase {
	// Definition parse / codegen / dispatch use a real catalog entry.
	def, ok := definitions.Get("mqtt")
	if !ok {
		if all := definitions.All(); len(all) > 0 {
			def = all[0]
		}
	}
	raw := ""
	if def != nil {
		raw = def.Raw
	}

	kv := kernel.NewKVStore()
	value := []byte("21.5")
	kv.Set("sensors/kitchen/temp", value)

	broker := kernel.NewBroker()
	ch, unsub := broker.Subscribe("sensors/#")
	done := make(chan struct{})
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		for {
			select {
			case <-ch:
			case <-done:
				return
			}
		}
	}()

	// Adapter dispatch mirrors a generated line adapter's core without
	// the socket: wire name -> canonical operation via the definition's
	// map table, build the Interaction, call the handler.
	dispatch := map[string]string{}
	wire := "PUBLISH"
	if def != nil && def.AST != nil {
		for _, m := range def.AST.Maps {
			dispatch[strings.ToUpper(m.Wire)] = m.Target
		}
		if len(def.AST.Maps) > 0 {
			wire = strings.ToUpper(def.AST.Maps[0].Wire)
		}
	}
	if len(dispatch) == 0 {
		dispatch[wire] = "pubsub.publish"
	}
	handler := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply(in.Body), nil
	})
	ctx := context.Background()
	body := []byte("21.5")

	return []benchCase{
		{
			name: "definition_parse",
			fn: func(n int) int64 {
				var sink int64
				for i := 0; i < n; i++ {
					d, err := kernel.ParseDefinition(raw)
					if err == nil {
						sink += int64(len(d.Name) + len(d.Maps))
					}
				}
				return sink
			},
		},
		{
			name: "topic_match",
			fn: func(n int) int64 {
				var sink int64
				for i := 0; i < n; i++ {
					if kernel.TopicMatch("sensors/+/temp", "sensors/kitchen/temp") {
						sink++
					}
				}
				return sink
			},
		},
		{
			name: "kv_set_get",
			fn: func(n int) int64 {
				var sink int64
				for i := 0; i < n; i++ {
					kv.Set("sensors/kitchen/temp", value)
					if v, ok := kv.Get("sensors/kitchen/temp"); ok {
						sink += int64(len(v))
					}
				}
				return sink
			},
		},
		{
			name: "broker_publish_1sub",
			fn: func(n int) int64 {
				var sink int64
				for i := 0; i < n; i++ {
					sink += int64(broker.Publish("sensors/kitchen/temp", body))
				}
				return sink
			},
			done: func() {
				unsub()
				close(done)
				drainWG.Wait()
			},
		},
		{
			name: "adapter_dispatch_map_handler",
			fn: func(n int) int64 {
				var sink int64
				for i := 0; i < n; i++ {
					op := dispatch[wire]
					r, err := handler.Handle(ctx, &kernel.Interaction{
						Protocol:  "bench",
						Operation: op,
						Target:    "sensors/kitchen/temp",
						Body:      body,
					})
					if err == nil {
						sink += int64(r.Status + len(r.Body))
					}
				}
				return sink
			},
		},
		{
			name: "generate_go_adapter",
			fn: func(n int) int64 {
				var sink int64
				for i := 0; i < n; i++ {
					sink += int64(len(kernel.GenerateGo(def, "benchadapter")))
				}
				return sink
			},
		},
	}
}
