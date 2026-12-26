// Define your own protocol in real BCL (github.com/oarkflow/bcl,
// edition 2 strict — the same schema as definitions/*.bcl), validate
// it through the kernel, and generate Go from it.
package main

import (
	"fmt"
	"log"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

const def = `
bcl { edition 2 strict true }

protocol acme_telemetry {
  version "1.0"
  tier "A"
  oracle "acme clients"
  bearer "tcp | tls"
  security "none"
  framing "length_prefixed(u32be)"
  reliability "delivery: at_least_once, ordering: per_connection"
  compliance {
    max_packet "64kb"
    unknown_fields "ignore"
  }
}

map publish {
  wire "publish"
  target "pubsub.publish"
  args "topic, value"
}

option max_message {
  type "bytes"
  default 65536
}

message publish {
  field topic { wire "string" }
  field value { wire "f64" }
  field unit { wire "string" optional true }
}

message subscribe {
  field topic { wire "string" }
  field qos { wire "u8" constraint "in 0..2" }
}

session main {
  states ["await_connect", "connected", "closed"]
  transitions [
    { from "await_connect" event "CONNECT" to "connected" args "" action "" },
    { from "connected" event "PUBLISH" to "connected" args "" action "" },
    { from "any" event "CLOSE" to "closed" args "" action "" },
  ]
}

errors {
  entries [
    { name "malformed" wire "protocol_error" },
    { name "unauthorized" wire "auth_error" },
    { name "too_large" wire "message_too_large" },
  ]
}
`

func main() {
	d, err := kernel.ParseDefinition(def)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("protocol=%s version=%s bearer=%s tier=%s\n", d.Name, d.Version, d.Bearer, d.Tier)
	if issues := d.Validate(); len(issues) > 0 {
		log.Fatalf("invalid: %v", issues)
	}
	gen := kernel.GenerateGo(d, "acme")
	fmt.Printf("generated %d bytes of Go, compilable skeleton: %v\n", len(gen), strings.Contains(gen, "package acme"))
	sm := kernel.NewStateMachine("await_connect")
	sm.Add("await_connect", "CONNECT", "connected")
	sm.Add("connected", "PUBLISH", "connected")
	sm.Fire("CONNECT")
	st, _ := sm.Fire("PUBLISH")
	fmt.Println("state machine now:", st)
	fmt.Println("OK custom_protocol")
}
