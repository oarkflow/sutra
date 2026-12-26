# Sutra — Universal Protocol Architecture for Go

*Working name: **Sutra** (सूत्र — a rule/thread). A protocol definition is a sutra:
one declarative source from which server, client, codec, validator, fuzzer,
docs and conformance tests are generated. Name is a proposal, not decided.*

Status: design only, v2 — expanded with future-proofing/extensibility model,
authoring ergonomics, definition-language reference, pseudocode, and a
per-protocol BCL definition catalog (§18). Nothing built or benchmarked yet.
Date: 2026-12-25

---

## 1. Thesis

One Go library can house **every class of protocol that exists to date** —
web, messaging, storage, database wire, IoT, industrial, telecom, email,
P2P, legacy financial, serial/hardware — **if** it is built as a
*protocol compiler + kernel*, not as a pile of hand-written protocol packages.

The honest boundary, stated up front:

> Per-protocol knowledge cannot be eliminated. It can be moved out of
> hand-written Go into a declarative definition (BCL), where it becomes
> auditable, reusable, and able to generate both sides of the wire plus
> the compliance tests. A definition that encodes the spec **is** the
> protocol implementation — relocated, not removed.

Three tiers result, and the architecture must admit all three:

| Tier | Meaning | Examples |
|---|---|---|
| **A. Fully declarative** | Definition only, zero protocol-specific Go | RESP, line protocols, TLV/binary, Modbus, NMEA, FIX |
| **B. Declarative + primitives** | Definition plus shared native primitives (signing, compression, dual-connection, credits) | HTTP/1.1, MQTT, WebSocket, FTP, SMTP, S3, DNS, CoAP, AMQP |
| **C. Native core, same interface** | Crypto/flow-control state too intertwined to declare; hand-written Go behind the identical kernel interface | TLS, DTLS, QUIC/HTTP3, SSH/SFTP, HTTP/2, WireGuard, SMB, Kerberos |

From the application's side, all three tiers look identical. That is the
product: **one API, one handler model, one middleware/auth/observability
stack — any wire.**

---

## 2. The decomposition: every protocol is the same nine planes

Every protocol ever shipped decomposes into the same nine concerns. Protocols
differ in the *values* on each plane, not in the planes themselves. That is
what makes a universal library possible.

```text
protocol = bearer
         + security association
         + framing / multiplexing
         + syntax (codec grammar)
         + session state machine(s)
         + semantics (operations -> capabilities)
         + reliability / QoS
         + identity, policy, compliance profile
         + observability / conformance evidence
```

| Plane | Question it answers | Range of values in the wild |
|---|---|---|
| **Bearer** | What carries the bytes? | TCP, UDP, SCTP, QUIC, raw IP, Ethernet, serial/UART, CAN bus, Bluetooth LE, USB, shared memory, file, in-process |
| **Security** | Who is the peer, is it confidential/integral? | none, TLS, DTLS, SSH, IPsec, WireGuard, Noise, Kerberos, SigV4 signing, OAuth bearer, mTLS, PSK |
| **Framing** | Where does one message end? How are channels multiplexed? | length-prefix, delimiter, chunked, fixed-size, TLV, varint, bit-packed, streams (H2/QUIC/SSH channels), dual connection (FTP), credits (SMB) |
| **Syntax** | How are fields encoded? | text lines, headers, binary structs, bitfields, ASN.1, XDR, Protobuf, Thrift, Avro, CBOR, MessagePack, BSON, JSON, XML, ISO 8583 bitmaps, HL7v2 segments |
| **State machine** | What may happen next? | stateless (DNS), handshake+session (MQTT), transaction (SMTP), negotiation (TLS/SMB), subscription, lease, gossip, consensus |
| **Semantics** | What does the operation mean? | request/reply, RPC, pub/sub, queue, object/file, query, register read/write, media flow, routing update, document |
| **Reliability/QoS** | What delivery is promised? | at-most/at-least/exactly-once, ordering, dedup, retransmit timers, windows, flow-control credits, fragmentation, FEC, priority, deadlines |
| **Policy/compliance** | What is allowed, what errors, what limits? | versions, capability negotiation, error taxonomy, size/rate limits, MUST/SHOULD rules, certification profiles |
| **Evidence** | How do we prove it works? | test vectors, oracle clients, fuzz corpora, interop matrix, pcap decode, state-transition coverage |

**Design rule:** each plane is an independent, composable engine in the
kernel. A protocol definition *selects and configures* plane behaviours; it
never re-implements them.

---

## 3. Architecture diagram

```text
┌────────────────────────────────────────────────────────────────────┐
│                        AUTHORING (human)                            │
│   protocol definitions in BCL  ·  compliance profiles  ·  vectors  │
└──────────────────────────────┬─────────────────────────────────────┘
                               │  sutra compile
┌──────────────────────────────▼─────────────────────────────────────┐
│                          COMPILER                                   │
│  validate → type-check → state-machine analysis → code generation  │
│  outputs: Go server · Go client · codec · validator · fuzzer       │
│           conformance tests · docs · Wireshark dissector · SDKs    │
└──────────────────────────────┬─────────────────────────────────────┘
                               │ generated Go (no reflection hot path)
┌──────────────────────────────▼─────────────────────────────────────┐
│                        RUNTIME KERNEL                               │
│                                                                     │
│  Reactor (io_uring/epoll/kqueue/IOCP) · buffer pools · zero-copy    │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┐          │
│  │ Bearer   │ Security │ Framing/ │ Codec    │ State    │          │
│  │ providers│ assoc.   │ mux      │ grammar  │ machines │          │
│  └──────────┴──────────┴──────────┴──────────┴──────────┘          │
│  Reliability/QoS · timers · backpressure · session/channel table    │
│                                                                     │
│              canonical Interaction model (see §4)                   │
│     middleware · auth · policy · tracing · metrics · replay         │
└──────────────────────────────┬─────────────────────────────────────┘
                               │
┌──────────────────────────────▼─────────────────────────────────────┐
│                        APPLICATION                                  │
│   capability handlers written once: KV · Queue · PubSub · Object    │
│   File · RPC · Query · Device · Media · Routing · custom            │
└────────────────────────────────────────────────────────────────────┘

   Escape hatches at every plane: native Go primitive · WASM module ·
   generated code — all behind the same plane interfaces, capability-
   sandboxed, never a fork of the kernel.
```

Two execution modes, same definition:

- **Compiled** (production): BCL → generated Go. Zero-alloc parsers,
  transition tables, no interpreter in the hot path. This is how it can
  approach hand-written performance.
- **Interpreted** (development / dynamic loading): definition loaded at
  runtime for prototyping, protocol sniffing, and gateways that must learn
  a protocol without redeploy. Slower, explicitly labelled as such.

---

## 4. Canonical interaction model — not just request/response

The common failure of "universal protocol" libraries is forcing everything
into an HTTP-shaped request. MQTT publish, a Modbus register read, a BGP
update and an RTP media flow are not HTTP requests. The kernel therefore
speaks in **interactions**, of which request/reply is only one:

```go
type Interaction struct {
    ID          ID              // correlation across the wire
    Kind        Kind            // RequestReply | Datagram | Stream |
                                // PubSub | Transaction | Session |
                                // MediaFlow | Control | Watch | Lease
    Operation   string          // canonical verb: get, put, publish, ...
    Target      Target          // path / topic / key / register / route
    Principal   Principal       // authenticated identity, from security plane
    Metadata    Metadata        // headers/properties, typed, zero-copy views
    Body        Stream          // bytes, possibly chunked/backpressured
    Deadline    time.Time
    Capabilities CapabilitySet  // what this wire can/cannot express
    Reply       ReplyChannel    // how answers/errors travel back
}
```

Semantics map wire operations onto **capabilities** — small interfaces the
application implements once:

| Capability | Wire examples that map onto it |
|---|---|
| `KV` | RESP, Memcached, etcd, CoAP resources |
| `Queue` | AMQP, STOMP, Kafka produce/consume, SQS-style |
| `PubSub` | MQTT, NATS, XMPP pubsub, WebSocket topics |
| `Object` | S3, WebDAV, GCS-style, IPFS blocks |
| `File` | FTP, SFTP, NFS, SMB, 9P, TFTP |
| `RPC` | gRPC, Thrift, JSON-RPC, XML-RPC, ONC RPC |
| `Query` | PostgreSQL/MySQL wire, CQL, MongoDB wire, TDS |
| `Device` | Modbus, BACnet, OPC UA, KNX, Matter clusters |
| `Media` | RTP/RTCP, RTSP, WebRTC, SIP |
| `Routing/Control` | BGP, OSPF, DHCP, DNS, SNMP, LDAP |
| `Document/Message` | SMTP/IMAP, HL7v2, FIX, ISO 8583, SWIFT MT |
| custom | any operation set, declared in BCL |

**Lossy-mapping rule:** when a wire cannot express a capability feature
(e.g. MQTT has no request/reply correlation natively, FTP has no atomic
rename everywhere), the definition must declare the loss explicitly.
The compiler rejects silent loss. Translation between protocols (§9)
inherits the same rule.

---

## 5. The definition language (BCL)

One definition carries syntax, state, semantics, errors and compliance.
Three deliberately different examples — if these three fit one language,
the language is real.

### 5.1 RESP (Tier A — framing + commands)

```bcl
protocol resp {
  version "3"
  bearer tcp
  framing inline_or_bulk        // *<n>\r\n$<len>\r\n<bytes>\r\n

  message command { name: word, args: bulk[] }
  message reply   { kind: simple|error|int|bulk|array, value: any }

  map command.name -> operation   // GET -> kv.get, SET -> kv.put, ...
  errors { unknown_command: "-ERR unknown command" }
  compliance { max_inline: 512, max_bulk: 512mb, max_array: 1m }
}
```

### 5.2 MQTT (Tier B — stateful session, QoS, will, retained)

```bcl
protocol mqtt {
  version "5.0"
  bearer tcp | tls | websocket
  framing fixed_header { type: bits(4), flags: bits(4), length: varint }

  session {
    states [await_connect, connected, closing]
    await_connect -- CONNECT(auth) --> connected
    connected     -- PUBLISH(qos)  --> connected   // qos 1/2 sub-machines
    connected     -- SUBSCRIBE     --> connected
    any           -- timeout(keepalive * 1.5) --> closing
    on_disconnect_ungraceful -> publish(will)
  }

  map PUBLISH   -> pubsub.publish(topic, payload, qos, retain)
  map SUBSCRIBE -> pubsub.subscribe(topic_filter)
  compliance {
    max_packet: 256mb
    topic_wildcards: ["+", "#"]
    reason_codes: mqtt5_table
  }
}
```

### 5.3 Modbus TCP (Tier A — binary register protocol, industrial)

```bcl
protocol modbus_tcp {
  bearer tcp
  framing mbap { txn: u16be, proto: u16be == 0, length: u16be, unit: u8 }

  message pdu { function: u8, data: bytes[length - 2] }
  map function 0x03 -> device.read_registers(address, count)
  map function 0x10 -> device.write_registers(address, values)
  errors { illegal_function: exception(0x01), illegal_address: exception(0x02) }
  compliance { max_pdu: 253, register_count: 1..125 }
}
```

### 5.4 S3 fragment (Tier B — signing primitive + compliance surface)

```bcl
protocol s3 {
  bearer http1 | http2
  security sigv4 { canonicalize: aws_v4, clock_skew: 15m }
  map PUT /{bucket}/{key...}    -> object.put
  map POST /{bucket}/{key...}?uploads -> object.multipart_begin
  errors { no_such_key: xml(404, "NoSuchKey"), ... }
  compliance { presigned: true, chunked_signing: true, ... }
}
```

Note what is *not* in these definitions: socket code, buffer management,
timers, retransmission loops, auth plumbing, metrics. The kernel owns those
once.

---

## 6. The plane engines

### 6.1 Bearer providers
Stream (TCP, Unix, serial), datagram (UDP, raw IP), message (SCTP, CAN,
Bluetooth LE, USB bulk), packet (Ethernet/TUN/TAP, pcap replay),
shared-memory, in-process, file. One `Bearer` interface; addressing by URI
(`mqtt://`, `modbus-tcp://`, `serial:///dev/ttyUSB0?baud=9600`,
`can://can0`). Raw/kernel bearers require privileges — declared in the
definition, refused loudly without them, never silently degraded.

### 6.2 Security associations
Composable, negotiated, resumable: TLS 1.2/1.3, DTLS, SSH transport,
WireGuard, Noise, IPsec, Kerberos/GSSAPI, SigV4-style request signing,
bearer tokens, PSK. Output is always the same: an authenticated
`Principal` + channel properties (confidential? integral? forward-secret?)
that policy can require per operation.

### 6.3 Framing & multiplexing
Length-prefix, delimiter, chunked, fixed, TLV, varint, bit-packed,
self-delimiting (ASN.1), header+body. Multiplexing models: streams
(HTTP/2, QUIC, SSH channels, SCTP), sub-connections (FTP data, SMB tree
connects), transaction IDs (DNS, Modbus, SNMP), credits/windows.
Incremental and resumable: a parser must suspend mid-message on partial
input and resume without re-scanning — this is a compiler requirement,
not a per-protocol trick.

### 6.4 Codec grammar
Declarative field grammar compiled to zero-copy parsers/encoders:
integers (endian, signed, varint, zigzag), bitfields, floats, strings
(length/delimiter/fixed, charset), nested/repeated/optional/union,
checksums/CRCs (declared, verified by kernel), compression hooks,
schema-driven formats (Protobuf/Thrift/Avro/ASN.1/XDR imported, not
re-authored). Grammar-aware fuzzing falls out of the same definition.

### 6.5 State-machine engine
Hierarchical state machines with parallel regions (e.g. MQTT QoS flows
inside a connected session; TLS handshake inside QUIC), timers,
retransmission with backoff, sequence windows, negotiation and version
fallback, capability exchange. Compiled to transition tables; statically
analysed for unreachable states, missing error transitions, and
non-terminating handshakes. Deterministic simulation with a virtual clock
and virtual network (loss/delay/reorder/duplication) for testing.

### 6.6 Reliability & QoS
Delivery semantics declared, kernel-enforced: ack modes, dedup windows,
ordering scopes (none/per-key/per-session/global), flow-control credits,
congestion hooks, fragmentation/reassembly, priority lanes, deadlines.
A definition states `delivery: at_least_once, ordering: per_topic`;
the kernel supplies the machinery.

### 6.7 Policy & compliance profiles
Versioned profiles per protocol (`mqtt 3.1.1`, `mqtt 5.0`, `s3 aws`,
`s3 minio-compat`): limits, error taxonomy mapping from canonical errors
to wire errors, MUST/SHOULD rules as executable assertions, deprecated
behaviour switches. Compliance is a *profile + evidence*, never a claim.

### 6.8 Observability & evidence
Every state transition, frame and interaction is traceable; pcap
import/export; deterministic replay of a captured session against a new
build; generated Wireshark dissector from the definition; interop matrix
recorded per profile (which oracle client, which version, pass/fail).

---

## 7. Compliance: how "compliant" is earned

```text
definition ──► generated conformance suite
           ──► grammar-aware fuzzing (malformed input must error, never crash/hang)
           ──► oracle interop (real clients: curl, OpenSSH, aws-cli,
           │    mosquitto, psql, redis-cli, rclone, Wireshark decode)
           ──► state-transition coverage report
           ──► signed evidence bundle per profile/version
```

Rules:

1. No profile is called compliant on the strength of its own tests.
   An independent oracle must pass.
2. Malformed input behaviour is part of the spec surface: every
   definition declares error behaviour for truncation, oversize,
   out-of-state messages, and invalid fields.
3. Interop results name exact oracle versions. "Works with S3 clients"
   is not a statement; "aws-cli 2.x + rclone 1.x, profile s3-aws,
   2026-12-25" is.

---

## 8. Coverage: every protocol family to date

| Family | Examples | Tier | What the kernel must supply |
|---|---|---|---|
| Web/API | HTTP/1.1, HTTP/2, HTTP/3, WebSocket, SSE, WebTransport, gRPC, GraphQL-over-HTTP | B/C | header codecs (HPACK/QPACK native), streams, trailers |
| Messaging | MQTT, AMQP 0-9-1/1.0, Kafka, NATS, STOMP, XMPP, ZeroMQ | A/B | sessions, ack/QoS, topic matching |
| Storage/file | S3, WebDAV, FTP, SFTP, NFS, SMB, 9P, TFTP, rsync, iSCSI | B/C | signing, dual-connection, credits, range/streaming |
| Database wire | PostgreSQL, MySQL, RESP, MongoDB, CQL, TDS, Memcached | A/B | auth handshakes (SCRAM etc.), prepared statements, cursors |
| Email/directory | SMTP, IMAP, POP3, JMAP, LDAP, Kerberos, RADIUS, Diameter | A/B/C | line/state machines, SASL, ASN.1 |
| Network/control | DNS, DHCP, NTP, SNMP, BGP, OSPF, ICMP, ARP | A/B | datagram, TLV, timers, raw bearers |
| Security | TLS, DTLS, SSH, WireGuard, IPsec/IKE, Noise, ACME, OCSP | C | native crypto state machines, same interface |
| Realtime/media | SIP, RTP/RTCP, RTSP, WebRTC (ICE/STUN/TURN/DTLS-SRTP), HLS/DASH signalling | B/C | datagram media, NAT traversal, jitter/deadlines |
| IoT/industrial | CoAP, LwM2M, Modbus, OPC UA, BACnet, KNX, Matter, Zigbee, DNP3, IEC 61850 | A/B | register/device capability, serial/bus bearers, discovery |
| Legacy/financial/health | FIX, ISO 8583, SWIFT MT, HL7v2, DICOM, X12 | A | bitmap/segment grammars, strict profiles |
| P2P/distributed | BitTorrent, libp2p, Kademlia DHT, gossip, Raft wire, Kafka replication | B | peer sessions, gossip/consensus state machines |
| Hardware/serial | UART/AT commands, NMEA GPS, AIS, CAN, Bluetooth LE GATT, USB, NFC | A/B | serial/bus bearers, checksums, timing declarations |
| Serialization | ASN.1, XDR, Protobuf, Thrift, Avro, CBOR, MessagePack, BSON | A | schema import into codec grammar |

Nothing in this table needs a new *kind* of machinery beyond §6. That is
the test of the architecture: a new protocol is a new definition plus,
rarely, a new primitive — never a new subsystem.

---

## 9. Protocol translation (gateway mode)

Because semantics land on canonical capabilities, the same kernel can
front one wire and speak another:

```text
MQTT publish ──► pubsub.publish ──► HTTP webhook / Kafka / AMQP
FTP upload   ──► object.put     ──► S3
RESP GET     ──► kv.get         ──► cQlite / PostgreSQL
Modbus read  ──► device.read    ──► HTTP/JSON, MQTT telemetry
```

Translation is only offered where the capability mapping is declared;
lossy edges (QoS downgrade, metadata drop, ordering change) are explicit
in configuration and surfaced in metrics, never silent.

---

## 10. Go API shape

```go
app := sutra.New()

// capabilities implemented once
app.Handle(pubsub.Publish, handler)
app.Handle(object.Put, store)

// wires declared, generated adapters registered
app.Listen("mqtt://:1883", mqtt.Definition)
app.Listen("s3://:9000", s3.Definition)
app.Listen("modbus-tcp://:502", modbus.Definition)

// client side is symmetric, from the same definitions
client := sutra.Dial("mqtt://broker:1883", mqtt.Definition)
client.Publish(ctx, "sensors/temp", payload)

// custom protocol: definition file, no Go protocol code
app.ListenDefinition(":7777", "protocols/acme.bcl")
```

Packaging rules (learned from Vayu/cQlite):

- **One module, many subpackages.** Housing all protocols in the library
  must not bloat binaries: only imported/generated adapters link in.
  Build tags and codegen inclusion enforce this; binary size is a
  release metric.
- **Every parameter configurable** via options; no hardcoded limits,
  timeouts or buffer sizes in adapters.
- **Zero-dependency core**; native primitives (crypto) from Go stdlib
  where possible, declared where not.
- `--help`/`version` side-effect-free; no command overwrites user files;
  non-loopback binds without auth refused by default.

---

## 11. Performance strategy

- Compiled definitions only in production hot paths; interpreter is a
  development tool and labelled as such.
- Zero-copy field views into pooled buffers; arena allocation per
  interaction; no reflection, no `interface{}` boxing on the fast path.
- Transition tables and parser state machines generated as plain Go
  `switch` code the compiler can optimize.
- Benchmark discipline: every adapter benchmarked against the best
  hand-written Go implementation of that protocol, same hardware, exact
  versions named. Target: within noise of hand-written for Tier A/B;
  where generated code loses, the loss is published, not hidden.
- Reactor shared with Vayu (io_uring/epoll/kqueue/IOCP), so protocol
  work does not re-litigate event-loop engineering.

---

## 12. Security model

- Definitions are code: signed, versioned, capability-scoped. A
  definition may not request raw sockets, filesystem or network egress
  beyond its declared bearers without explicit grant.
- WASM/native primitives run under the same capability sandbox.
- Parser hardening is kernel-level: size/depth/rate limits, slow-loris
  deadlines, decompression bombs, and state-machine timeouts apply to
  every protocol uniformly — a new definition inherits the hardening.
- Auth is never optional-by-accident: a definition that maps operations
  without a security association must say `security none` explicitly,
  and non-loopback serving then requires an operator override.

---

## 13. Build plan (phases with proof gates)

| Phase | Deliverable | Proof gate |
|---|---|---|
| 0 | Definition language spec + compiler skeleton; RESP + Modbus + MQTT definitions | All three compile; no escape hatches used |
| 1 | Kernel: bearers (TCP/UDP/serial), framing, codec grammar, state machines, Interaction model | redis-cli, mosquitto, Modbus simulator oracles pass |
| 2 | Compliance harness: vectors, grammar fuzzing, oracle runner, evidence bundle | Malformed-input suite green; interop matrix published |
| 3 | Tier B primitives: signing, compression, dual-connection, credits; S3 + FTP + SMTP definitions | aws-cli/rclone/curl oracles pass |
| 4 | Tier C integration: TLS/SSH/QUIC native cores behind kernel interface (reuse Vayu/cQlite work) | OpenSSH/curl HTTP3 oracles pass |
| 5 | Gateway/translation mode + protocol registry + sniffing | MQTT→webhook, FTP→S3 lossy-edge reports verified |
| 6 | SDK/doc/dissector generation; definition registry with signed profiles | Generated client passes same conformance suite as server |

Each phase ships a single ZIP with examples (README + test script each),
benchmarks against hand-written baselines, and stated limits — the
standing delivery discipline.

---

## 14. Honest limits

1. **Undocumented/proprietary protocols** cannot be housed until someone
   writes the definition; the architecture makes that a definition task,
   not a subsystem task, but reverse-engineering remains real work.
2. **Physical-layer and hard-real-time protocols** (EtherCAT cycle times,
   CAN arbitration, RF timing) exceed what a Go userspace library can
   guarantee; they need kernel/native drivers, with Sutra speaking to
   them through a bearer provider.
3. **Certification** (Matter, OPC UA, payment schemes) is an external
   process; Sutra can produce evidence, not grant certification.
4. **Lossless universal translation is impossible.** Semantics differ;
   the architecture's job is to make every loss explicit and chosen.
5. **Tier C stays hand-written.** TLS/QUIC/SSH-class protocols will not
   become pure definitions; pretending otherwise would repeat the
   claim-then-correction pattern.
6. Performance parity with hand-written adapters is a target to be
   measured per protocol, not a promise made in advance.

---

## 15. Decisions for Sujit

1. Name: Sutra, or part of Vayu (`vayu/proto`)? Standalone library vs
   Vayu subsystem affects module path and reuse by cQlite/Mancha.
2. Definition language: BCL dialect (consistent with Mancha) — assumed
   yes unless directed otherwise.
3. First proof trio: RESP + MQTT + Modbus (framing / stateful / binary),
   or swap Modbus for S3 to prove signing+compliance earlier?
4. Interpreter in v1, or compiled-only with faster iteration tooling?
5. License and module path, before any public release.

*Assumptions made where silent: BCL definitions, zero-dependency core,
Go 1.24+, MIT, compiled-first. All reversible at design stage.*


---

# Part II — Future-proofing, extensibility, and ease of authoring

## 16. Future-proof by construction

A protocol library is future-proof only if a protocol that does not exist
yet can be added **without changing the kernel**. Sutra guarantees this by
making every plane an extension point with a stable interface, and by
treating novelty as data first, code last.

### 16.1 The extension ladder — cheapest first

When a future protocol arrives, you climb only as high as necessary:

| Rung | What you add | Kernel change? | Example |
|---|---|---|---|
| 1 | A new **definition** (BCL only) | No | A new line/TLV/binary protocol |
| 2 | A new **profile** of an existing definition | No | MQTT 6.0, S3-compatible variant |
| 3 | A new **recipe/template** composing existing primitives | No | "Signed chunked upload" pattern |
| 4 | A new **primitive** (Go or WASM) behind a plane interface | No — plugin | Post-quantum KEX, new checksum, new compression |
| 5 | A new **bearer provider** | No — plugin | Satellite DTN, LoRa, optical, quantum link |
| 6 | A new **capability** (semantics) | No — registered type | Agent-to-agent tasking, spatial anchors |
| 7 | A new **interaction kind** | Rare, versioned kernel release | Something not request/pubsub/stream/datagram/transaction/session/media/control/watch/lease |

Rungs 1–6 cover everything that has appeared in the last 40 years of
protocols. Rung 7 is deliberately hard: interaction kinds are the kernel's
physics, changed only with a major version and migration tooling.

### 16.2 Evolution scenarios, pre-answered

| Future arrives as… | Sutra answer |
|---|---|
| New transport (e.g. delay-tolerant bundle networking, LEO satellite) | Bearer provider plugin; definitions change one line: `bearer dtn` |
| New crypto (post-quantum, new AEAD) | Security primitive plugin; `security tls { kex: ml_kem_768 }` |
| New serialization (successor to Protobuf/CBOR) | Codec grammar import; schema compiled like the others |
| New interaction pattern (AI-agent protocols: MCP, A2A-style tasking) | Capability registration (`agent.task`) over existing request/stream kinds |
| New addressing (content addressing, identity-based routing) | Target type registration; routing is a plane value |
| Extreme constraints (µW sensors, 100-byte MTU) | Profile with fragmentation/compression primitives; same definition, tighter compliance block |
| Regulation-driven variants (regional payment/health profiles) | Compliance profile fork with evidence bundle; wire definition shared |
| A protocol that is mostly an existing one | Definition inheritance: `protocol acme_mqtt extends mqtt { ... }` with explicit overrides |

### 16.3 Versioning and compatibility rules

1. **Definitions are semver-versioned and signed.** A definition declares
   `protocol mqtt { version "5.0"  sutra ">=1.0" }`. The compiler refuses
   definitions requiring a newer kernel than is present — loudly, at
   build time, never at 3 a.m. on the wire.
2. **Unknown-field tolerance is declared, not assumed.** Every message
   grammar states `unknown_fields: ignore | preserve | reject`. This is
   the single most important forward-compatibility decision in protocol
   design, so the language forces you to make it.
3. **Capability negotiation is a first-class state-machine pattern**:
   offer → select → fallback, with GREASE-style reserved values so peers
   that choke on unknown extensions are detected in testing, not
   production.
4. **Deprecation is data.** `deprecated field 7 since "2.0" removed "4.0"`
   generates warnings, migration checks, and conformance tests for both
   behaviours during the overlap window.
5. **Plugin ABI is versioned per plane.** A bearer plugin built for
   bearer-ABI 1 keeps working across kernel 1.x; breaking ABI changes
   ship with an automated migration tool, not a changelog apology.
6. **Registry governance.** Definitions live in a registry with
   namespaces (`sutra/mqtt`, `acme/telemetry`), provenance, oracle
   evidence, and a conformance badge that expires when oracle versions
   move. Private definitions never need registry permission.

### 16.4 What future-proof does *not* mean

It does not mean the kernel predicts the future. It means the cost of the
future is a definition, a profile, or a plugin — measured in hours to
days — instead of a new subsystem measured in months. Any architecture
promising more than that is lying.

---

## 17. Easy to understand, easy to write

### 17.1 Five levels of use — most users never leave level 1

| Level | User does | Example |
|---|---|---|
| 0 | Use a built-in protocol | `app.Listen("mqtt://:1883", mqtt.Definition)` |
| 1 | Tune a profile (limits, auth, timeouts) | `mqtt.Profile{MaxPacket: 1<<20, Auth: ...}` |
| 2 | Define a simple protocol from a recipe | Pick `recipe request_reply_lines`, fill 10 lines of BCL |
| 3 | Write a full definition | State machines, custom grammar, compliance block |
| 4 | Write a native primitive/plugin | New crypto, bearer, or codec in Go/WASM |

Every parameter at every level is configurable; nothing is hardcoded in
an adapter. Defaults are documented in the definition itself, so
`sutra explain mqtt` prints every knob, its default, and its spec source.

### 17.2 Recipes — the 12 shapes that cover most protocols

New protocols are almost always a known shape with new field names.
Recipes are parameterized definition templates:

```text
recipe line_commands        SMTP / POP3 / FTP-control / AT commands
recipe length_prefixed_rpc  PostgreSQL / MySQL / MongoDB wire
recipe tlv_datagram         DHCP / SNMP / CoAP options / LDAP
recipe header_body_http     HTTP/1.1 / SIP / RTSP / WebDAV / S3
recipe pubsub_session       MQTT / NATS / STOMP
recipe register_device      Modbus / BACnet / KNX
recipe object_store         S3 / WebDAV / GCS-style
recipe file_transfer        FTP / SFTP / TFTP / 9P
recipe query_wire           SQL/CQL wire protocols
recipe media_flow           RTP / WebRTC data
recipe gossip_peer          DHT / BitTorrent / cluster membership
recipe document_message     FIX / HL7v2 / ISO 8583 / SWIFT
```

```bcl
// Level 2: a complete custom protocol in ~12 lines
protocol acme_telemetry {
  use recipe pubsub_session
  bearer tcp | tls
  framing length_prefixed(u32be)
  message publish { topic: string, value: f64, unit: string, ts: timestamp }
  map publish -> pubsub.publish(topic, value)
  compliance { max_packet: 64kb, unknown_fields: ignore }
}
```

### 17.3 Tooling that makes definitions writable by humans

- **CLI**: `sutra new protocol acme --recipe pubsub_session` scaffolds
  definition + example + test script; `sutra check` validates;
  `sutra compile` generates Go; `sutra explain <protocol>` documents
  every knob; `sutra simulate` runs the state machine against a virtual
  network; `sutra fuzz` grammar-fuzzes; `sutra oracle` runs real clients.
  All commands side-effect-safe: `--help` never writes files, scaffolding
  never overwrites.
- **LSP/editor support**: completion for plane keywords, hover showing
  spec references, inline errors, state-machine diagram preview rendered
  from the definition (illustrative, not text-only).
- **Playground**: paste bytes → see decoded message + state transitions;
  paste a definition → see generated Go, client, and tests.
- **Errors that teach**:

```text
acme.bcl:14:3  state "connected" has no transition for PINGREQ
               MQTT-style sessions usually answer PINGREQ with PINGRESP.
               Add:  connected -- PINGREQ --> connected { reply PINGRESP }
               or declare:  on_unexpected: disconnect
```

### 17.4 Definition language reference (summary)

```text
protocol <name> [extends <base>] {
  version "<spec version>"          sutra ">=<kernel>"
  bearer   <bearer> (| <bearer>)*   // tcp udp tls dtls quic serial can ...
  security <association> { ... }    // tls ssh sigv4 kerberos none ...
  framing  <framing> { ... }        // length_prefixed delimiter chunked
                                    // tlv fixed varint header_body ...
  message <name> { <field>: <type> [constraints], ... }
  session { states [...];  <from> -- <EVENT>(args) --> <to> { actions } }
  map <wire op> -> <capability>.<operation>(args)
  errors { <canonical>: <wire error>, ... }
  reliability { delivery: ...  ordering: ...  ack: ... }
  compliance { limits..., unknown_fields: ..., profile: ... }
}
```

Field types: `u8 u16be u32le i64 varint zigzag f32 f64 bool bits(n)
bytes[n] bytes[len] string charset(...) timestamp enum(...) union(...)
repeated(...) optional(...) nested message references, checksum(crc32)
over <range>`. Constraints are expressions: `count: u16 in 1..125`.

### 17.5 Pseudocode — compiler and runtime

```text
compile(definition):
  ast        = parse_bcl(definition)
  check      = typecheck(ast)               // fields, maps, errors complete?
  machines   = analyse_state_machines(ast)   // unreachable? missing error paths?
  if check.errors or machines.errors: report with fixes; stop
  emit Go: parser (incremental, zero-copy), encoder, transition tables,
           server adapter, client, validator, fuzzer corpus,
           conformance tests, docs, Wireshark dissector

serve(definition, handler):
  listener = bearer.open(definition.bearer, security)
  for each connection:
    session = state_machine.start()
    loop:
      frame   = framing.next(connection)        // suspends on partial input
      message = codec.decode(frame)             // zero-copy field views
      event   = session.transition(message)     // illegal -> declared error
      interaction = semantics.map(message)      // -> canonical Interaction
      reply   = middleware(handler)(interaction)
      send(codec.encode(errors.map(reply)))
```

The application handler never sees wire bytes; the definition never sees
business logic. That separation is the whole design.


---

## 18. Protocol catalog — each protocol defined

How to read this catalog: each entry is a **definition sketch** — the
complete plane mapping and the load-bearing BCL — not the full compliance
definition (which runs to hundreds of lines with every error code and
limit). Tier and oracle are stated per protocol. The point is to prove
that one language expresses all of them, and to show exactly where native
primitives are required.

### 18.1 Web & API

```bcl
protocol http1 {                       // Tier B · oracle: curl, browsers
  bearer tcp | tls
  framing header_body { start_line, headers, body: chunked | length }
  message request  { method: token, target: uri, version, headers, body: stream }
  message response { status: u16, headers, body: stream, trailers }
  map request -> rpc.call(method, target, headers, body)
  compliance { keep_alive: true, pipelining: false, max_headers: 64kb,
               unknown_fields: preserve }
}

protocol http2 {                       // Tier C core (HPACK, flow control)
  bearer tls(alpn: "h2") | tcp(h2c)
  framing frames { length: u24be, type: u8, flags: u8, stream: u31be }
  multiplex streams { window: credits, priority: tree }
  native hpack, flow_control
  map HEADERS+DATA(stream) -> rpc.call   // same semantics as http1
}

protocol http3 {                       // Tier C core (QUIC, QPACK)
  bearer quic(alpn: "h3")
  framing quic_streams + datagrams
  native quic_transport, qpack
  map HEADERS+DATA(stream) -> rpc.call   // semantics unchanged again
}

protocol websocket {                   // Tier B · oracle: browsers, websocat
  bearer http1_upgrade | http2_connect | http3_connect
  framing frames { fin: bits(1), opcode: bits(4), mask: bits(1),
                   length: varint7_16_64, payload: bytes[length] ^ mask_key }
  session { open -- CLOSE --> closing -- CLOSE --> closed
            any -- PING --> any { reply PONG } }
  map TEXT|BINARY -> stream.message
  compliance { client_masking: required, max_frame: configurable }
}

protocol sse {                         // Tier A
  bearer http1 | http2 | http3
  framing lines { field: ("data"|"event"|"id"|"retry") ":" value }
  map event -> pubsub.subscribe(stream)   // server-push only
}

protocol grpc {                        // Tier B · oracle: grpcurl, official SDKs
  bearer http2 | http3
  framing length_prefixed(u8 compressed_flag + u32be)
  codec protobuf(schema: imported)
  map method -> rpc.call(service, method, message)  // unary + 3 streaming kinds
  errors { canonical -> grpc_status_table, trailers: true }
}

protocol webtransport {                // Tier C core (QUIC datagrams/streams)
  bearer quic
  session { connect(extended) -> streams + datagrams }
  map datagram -> datagram.send ; map stream -> stream.bidirectional
}
```

Note the pattern: HTTP/1, /2, /3 and gRPC differ in bearer/framing/codec
planes and share the semantics plane. An application handler written once
serves all four.

### 18.2 Messaging

```bcl
protocol mqtt { /* full sketch in §5.2 */ }        // Tier B · mosquitto oracle

protocol amqp_091 {                    // Tier B · oracle: RabbitMQ clients
  bearer tcp | tls
  framing frames { type: u8, channel: u16be, size: u32be, payload, end: 0xCE }
  multiplex channels
  session { handshake -> open -> channels{ exchange/queue/bind/consume } }
  map basic.publish -> queue.publish(exchange, routing_key)
  map basic.consume -> queue.consume(queue, ack_mode)
  reliability { delivery: at_least_once, publisher_confirms: optional }
}

protocol kafka {                       // Tier B · oracle: kcat, official clients
  bearer tcp | tls
  framing length_prefixed(i32be) { api_key: i16be, api_version, correlation_id }
  message record_batch { base_offset: i64, records: compressed[] }
  map Produce -> queue.append(topic, partition, records)
  map Fetch   -> queue.read(topic, partition, offset)
  session { metadata -> coordinator -> group_join -> heartbeat loop }
}

protocol nats {                        // Tier A · oracle: nats CLI
  bearer tcp | tls
  framing lines + bulk   // PUB <subject> <bytes>\r\n<payload>\r\n
  map PUB -> pubsub.publish(subject) ; map SUB -> pubsub.subscribe(subject)
  compliance { max_payload: 1mb, subject_wildcards: ["*", ">"] }
}

protocol stomp {                       // Tier A
  bearer tcp | websocket
  framing headers + body + NUL
  map SEND -> queue.publish(destination) ; map SUBSCRIBE -> queue.consume
}

protocol xmpp {                        // Tier B · oracle: Prosody interop
  bearer tcp | tls | websocket
  framing xml_stream { stanza: message | presence | iq }
  session { stream_open -> tls -> sasl -> bind -> session }
  map message -> pubsub.message(jid) ; map iq -> rpc.call
}
```


### 18.3 Storage & file

```bcl
protocol s3 { /* sketch in §5.4 */ }   // Tier B · oracle: aws-cli, rclone

protocol webdav {                      // Tier B · oracle: rclone, cadaver
  bearer http1 | http2
  map PROPFIND -> file.stat ; map PUT -> file.write ; map MKCOL -> file.mkdir
  map LOCK/UNLOCK -> file.lease
  codec xml(properties)
}

protocol ftp {                         // Tier B · oracle: curl, lftp, FileZilla
  bearer tcp(control) + tcp(data, active|passive)   // dual-connection primitive
  framing lines { code: u16, text }
  session { greeting -> auth -> type/binary -> transfer loop }
  map RETR -> file.read ; map STOR -> file.write ; map MLSD -> file.list
  compliance { resume: REST, tls: explicit AUTH TLS }
}

protocol sftp {                        // Tier C core (SSH) · oracle: OpenSSH
  bearer ssh { subsystem: "sftp" }
  framing length_prefixed(u32be) { type: u8, request_id: u32be }
  map OPEN/READ/WRITE/CLOSE -> file.*(handle-based)
  map RENAME -> file.rename(atomicity: posix_extension)
}

protocol nfs_v4 {                      // Tier B
  bearer tcp
  codec xdr(schema: imported)
  session { compound_operations[], lease_renewal timer }
  map OPEN/READ/WRITE -> file.* ; map delegation -> file.watch
}

protocol smb2 {                        // Tier C-leaning · oracle: Windows, Samba
  bearer tcp(445)
  framing length_prefixed(u32be) { magic: 0xFE 'S' 'M' 'B', command, credits }
  multiplex credits { charge per request }        // credit primitive
  session { negotiate -> session_setup(spnego) -> tree_connect -> files }
  map CREATE/READ/WRITE -> file.* ; map CHANGE_NOTIFY -> file.watch
}

protocol tftp {                        // Tier A
  bearer udp
  framing fixed { opcode: u16be, block: u16be, data: bytes[512] }
  reliability { ack: stop_and_wait, retransmit: timer }
  map RRQ -> file.read ; map WRQ -> file.write
}

protocol ninep {                       // Tier A (Plan 9 / virtio-fs heritage)
  bearer tcp | unix | virtio
  framing length_prefixed(u32le) { type: u8, tag: u16le }
  map Twalk/Topen/Tread/Twrite -> file.*(fid-based)
}
```

### 18.4 Database wire

```bcl
protocol resp { /* sketch in §5.1 */ } // Tier A · oracle: redis-cli

protocol postgresql {                  // Tier B · oracle: psql, pgbench
  bearer tcp | tls | unix
  framing length_prefixed(u32be) { type: u8 }
  session { startup -> auth(scram_sha256|md5|trust) -> ready
            simple_query | extended(parse/bind/describe/execute/sync) }
  map Query -> query.execute(sql, params)
  map CopyIn/CopyOut -> stream.bulk
  errors { sqlstate: preserved }
}

protocol mysql {                       // Tier B · oracle: mysql client
  bearer tcp | tls | unix
  framing length_prefixed(u24le + u8 sequence)
  session { handshake -> auth(caching_sha2) -> command loop }
  map COM_QUERY -> query.execute ; map COM_STMT_PREPARE -> query.prepare
}

protocol mongodb {                     // Tier B · oracle: mongosh
  bearer tcp | tls
  framing length_prefixed(i32le) { request_id, response_to, opcode }
  codec bson
  map OP_MSG -> query.command(database, command_document)
}

protocol cassandra_cql {               // Tier B
  bearer tcp | tls
  framing fixed_header { version: u8, flags, stream: i16be, opcode, length }
  multiplex streams
  map QUERY/PREPARE/EXECUTE -> query.*
  consistency: declared per request (ONE|QUORUM|ALL)
}

protocol memcached {                   // Tier A
  bearer tcp | udp
  framing lines + bulk
  map get/set/delete -> kv.* ; compliance { max_value: 1mb }
}
```


### 18.5 Email, directory & network control

```bcl
protocol smtp {                        // Tier B · oracle: swaks, postfix interop
  bearer tcp | tls(starttls)
  framing lines { code: u16, enhanced_status, text }
  session { greeting -> EHLO(capabilities) -> MAIL -> RCPT+ -> DATA -> QUIT }
  map DATA -> document.submit(message)
  compliance { max_line: 1000, extensions: negotiated }
}

protocol imap {                        // Tier B
  bearer tcp | tls
  framing tagged_lines { tag, command | response, literal: {n}\r\n bytes[n] }
  session { greeting -> login -> select(mailbox) -> fetch/store/idle }
  map FETCH -> document.read ; map IDLE -> watch.mailbox
}

protocol pop3 {                        // Tier A
  bearer tcp | tls
  framing lines { "+OK" | "-ERR" }
  session { auth -> transaction(list/retr/dele) -> update }
}

protocol ldap {                        // Tier B · oracle: ldapsearch
  bearer tcp | tls(starttls)
  codec asn1_ber(schema: imported)
  framing tlv { message_id, operation: application_tag }
  map searchRequest -> query.search(base_dn, filter)
  map bindRequest -> security.authenticate
}

protocol dns {                         // Tier B · oracle: dig, delv
  bearer udp | tcp | tls(DoT) | https(DoH) | quic(DoQ)
  framing fixed_header + labels { name_compression: pointer primitive }
  map query -> control.resolve(name, type)
  reliability { udp: retry+truncate_to_tcp, edns0: negotiated }
}

protocol dhcp {                        // Tier A/B (broadcast bearer)
  bearer udp_broadcast
  framing fixed_struct + tlv_options { magic_cookie: 0x63825363 }
  session { discover -> offer -> request -> ack ; lease timer + renew }
  map -> control.lease_address
}

protocol ntp {                         // Tier A
  bearer udp
  framing fixed { leap: bits(2), version: bits(3), mode: bits(3),
                  timestamps: fixed_point[4] }
  map -> control.time_sync   // clock discipline is application policy
}

protocol snmp {                        // Tier B
  bearer udp
  codec asn1_ber
  map Get/GetNext/GetBulk -> device.read(oid) ; map Trap -> pubsub.publish
  security v3_usm { auth + privacy } | v2c_community(legacy, warn)
}

protocol bgp {                         // Tier B · oracle: GoBGP/FRR interop
  bearer tcp(179)
  framing fixed { marker: bytes[16], length: u16be, type: u8 }
  session { open -> keepalive -> update/withdraw loop, hold_timer }
  map UPDATE -> routing.announce(prefixes, attributes)
}
```

### 18.6 Security associations (Tier C cores, same interface)

```bcl
protocol tls {                         // native core · oracle: openssl, browsers
  bearer tcp
  framing records { type: u8, version: u16be, length: u16be }
  session { client_hello -> server_hello -> key_schedule -> finished
            -> application_data ; resumption tickets ; 0_rtt: profile-gated }
  provides security_association { principal: cert|psk, alpn: negotiated }
  // definition declares versions/ciphers/profiles; handshake math is native
}

protocol dtls { extends tls { bearer udp ; framing records + epoch/sequence
                              reliability { handshake_retransmit: timer } } }

protocol ssh {                         // native core · oracle: OpenSSH
  bearer tcp
  framing length_prefixed(u32be) { padding, mac|aead }
  session { version_exchange -> kex -> newkeys -> auth -> channels }
  multiplex channels { session | direct_tcpip | subsystem }
  provides bearer_for(sftp, exec, forwarding)
}

protocol wireguard {                   // native core
  bearer udp
  framing fixed { type: u32le, sender_index, encrypted_payload }
  session { handshake(noise_ik) -> transport, rekey timers }
  provides bearer ip_tunnel { cryptokey_routing: allowed_ips }
}
```

### 18.7 Realtime & media

```bcl
protocol sip {                         // Tier B · oracle: baresip, Asterisk
  bearer udp | tcp | tls | websocket
  framing header_body   // HTTP-like start line + headers + SDP body
  session { invite -> ringing -> ok -> ack -> bye ; transaction timers }
  map INVITE -> media.session_offer(sdp)
}

protocol rtp {                         // Tier B
  bearer udp | dtls_srtp
  framing fixed { version: bits(2), payload_type: bits(7),
                  sequence: u16be, timestamp: u32be, ssrc: u32be }
  reliability { delivery: at_most_once, jitter_buffer: application,
                rtcp_reports: companion_channel }
  map packet -> media.frame
}

protocol rtsp {                        // Tier B
  bearer tcp | udp
  framing header_body
  session { options -> describe -> setup -> play -> teardown }
  map PLAY -> media.play(stream)
}

protocol webrtc {                      // Tier C composition
  compose ice(stun, turn) + dtls_srtp + sctp_datachannel + rtp
  session { signaling: external (websocket/http), connectivity checks,
            consent freshness timers }
  map datachannel -> stream.message ; map track -> media.frame
}
```


### 18.8 IoT & industrial

```bcl
protocol coap {                        // Tier B · oracle: libcoap, aiocoap
  bearer udp | dtls | tcp
  framing fixed { version: bits(2), type: bits(2), token_length: bits(4),
                  code: u8, message_id: u16be, options: delta_tlv }
  reliability { confirmable: ack + exponential retransmit, dedup: message_id }
  map GET/PUT/POST/DELETE -> kv.*(uri_path) ; map Observe -> watch.resource
}

protocol modbus_tcp { /* sketch in §5.3 */ }   // Tier A
protocol modbus_rtu {                  // Tier A · serial bearer
  bearer serial(rs485, baud: configurable)
  framing silence_delimited(3.5_chars) { unit: u8, function: u8,
                                         data, crc: crc16_modbus }
  map function -> device.*   // identical semantics to modbus_tcp
}

protocol opc_ua {                      // Tier B/C · oracle: open62541 interop
  bearer tcp | https
  framing chunked_messages { type: bytes[3], final: char, size: u32le }
  session { hello -> secure_channel -> session -> subscriptions }
  codec binary(schema: imported) | xml
  map Read/Write -> device.* ; map Publish -> watch.values
}

protocol bacnet {                      // Tier B
  bearer udp_broadcast | mstp_serial
  framing tlv { apdu_type, service_choice, tagged_values }
  map ReadProperty -> device.read(object, property)
  map Who_Is -> control.discover
}

protocol matter {                      // Tier B/C · certification external
  bearer udp(ipv6) | thread | wifi | ble(commissioning)
  session { pase_commissioning -> case_session -> interactions }
  map read/write/subscribe(cluster, attribute) -> device.*
  compliance { profile: csa, evidence: certification_lab }
}
```

### 18.9 Legacy, financial & health documents

```bcl
protocol fix {                         // Tier A
  bearer tcp | tls
  framing tag_value { delimiter: SOH, checksum: sum_mod_256 }
  session { logon -> heartbeat/test_request -> resend(gap_fill) -> logout }
  map NewOrderSingle(35=D) -> document.submit(order)
  reliability { sequence_numbers: persistent, recovery: resend }
}

protocol iso8583 {                     // Tier A
  bearer tcp
  framing length_prefixed { mti: digits(4), bitmap: bits(64|128),
                            fields: bitmap_selected }
  map 0200 -> document.submit(financial_txn)
  compliance { profile: scheme_specific }   // Visa/MC/ RuPay variants = profiles
}

protocol hl7v2 {                       // Tier A
  bearer tcp(mllp)   // 0x0B ... 0x1C 0x0D framing
  framing segments { name: bytes[3], fields: "|"-separated, components: "^" }
  map ADT/ORM/ORU -> document.submit(clinical_event)
  errors { ack: MSA segment, accept vs application ack declared }
}

protocol dicom {                       // Tier B
  bearer tcp
  framing pdu { type: u8, length: u32be, items: tlv }
  session { association_negotiation(presentation_contexts) -> dimse }
  map C_STORE -> document.submit(image) ; map C_FIND -> query.search
}
```

### 18.10 P2P, hardware & serialization

```bcl
protocol bittorrent {                  // Tier B
  bearer tcp | utp(udp)
  framing length_prefixed(u32be) { id: u8 }
  session { handshake(info_hash, peer_id) -> bitfield -> choke/unchoke
            -> request/piece loop }
  map piece -> object.read_block(hash_verified)
  discovery dht(kademlia) + tracker(http|udp)
}

protocol libp2p {                      // Tier B/C composition
  compose multistream_select + noise|tls + yamux|mplex + protocols[]
  map stream(protocol_id) -> stream.bidirectional
  discovery mdns | dht | rendezvous
}

protocol nmea {                        // Tier A · GPS receivers
  bearer serial | tcp | udp
  framing lines { "$" talker sentence "," fields "*" checksum_xor }
  map GGA/RMC -> device.telemetry(position)
}

protocol can_bus {                     // Tier B · bearer provider (SocketCAN)
  bearer can(interface)
  framing fixed { id: bits(11|29), dlc, data: bytes[0..8|64 fd] }
  map frame -> device.message(id)   // arbitration/timing = hardware plane
}

protocol ble_gatt {                    // Tier B · bearer provider (OS Bluetooth)
  bearer bluetooth_le
  framing att { opcode: u8, handle: u16le, value }
  map read/write/notify(characteristic) -> device.*
}

protocol at_commands {                 // Tier A · modems
  bearer serial
  framing lines { "AT" command, response: OK|ERROR|+XXX }
  session { command -> response, unsolicited: +URC events }
}

codec asn1 {                           // serialization planes, imported schemas
  formats ber | der | per ; schema: imported(.asn)
}
codec protobuf { formats wire_varint ; schema: imported(.proto) }
codec cbor     { formats rfc8949 ; deterministic: profile }
```

### 18.11 A protocol from the future, defined today-style

Suppose 2032 brings **agent-to-agent tasking over a delay-tolerant bearer**
with post-quantum security. Nothing in the kernel changes:

```bcl
protocol agent_tasking {               // hypothetical future protocol
  version "1.0"  sutra ">=1.0"
  bearer dtn_bundle | quic | websocket        // rung 5 plugin + existing
  security noise { kex: ml_kem_768 }          // rung 4 primitive
  framing length_prefixed(varint)
  message task { id: uuid, capability: string, input: cbor,
                 deadline: timestamp, budget: decimal }
  session { offer -> accept|decline -> progress* -> result|failed }
  map task -> agent.task(capability, input)   // rung 6 capability
  reliability { delivery: at_least_once, dedup: id, ordering: none }
  compliance { unknown_fields: preserve, max_task: 1mb }
}
```

That is the future-proofing test in one page: new bearer, new crypto, new
semantics — definition plus two plugins, zero kernel surgery.

---

## 19. Adding a new protocol — the checklist

```text
1. Pick a recipe (§17.2) or the nearest existing definition; extend it.
2. Fill the nine planes (§2). The compiler refuses incomplete planes.
3. Declare unknown-field behaviour, limits, and every error mapping.
4. sutra check     -> static analysis: states, errors, lossy mappings
5. sutra simulate  -> virtual network: loss, delay, reorder, malformed
6. sutra fuzz      -> grammar-aware fuzzing until clean
7. sutra oracle    -> real clients/servers interop, versions recorded
8. Publish definition + evidence bundle to the registry (or keep private)
9. Generated for free: Go server, Go client, SDKs, docs, dissector,
   conformance suite, gateway mappings to every capability-compatible wire
```

Estimated effort, honestly: Tier A protocol — hours to days. Tier B —
days to weeks, mostly oracle interop. Tier C — weeks to months of native
work, unchanged from today; Sutra's win there is the uniform interface
and inherited hardening/observability, not the handshake math.

---

## 20. Updated decisions for Sujit

1. Name: Sutra, or part of Vayu (`vayu/proto`)? (unchanged)
2. Definition language: BCL dialect — assumed yes.
3. Phase 0 proof trio: RESP + MQTT + Modbus, or RESP + MQTT + S3?
4. Interpreter in v1, or compiled-only?
5. Catalog priority: which five protocols after the proof trio matter
   first — S3/FTP/SFTP (cQlite reuse), HTTP family (Vayu reuse), or
   PostgreSQL/RESP (Setu/data reuse)?
6. License and module path.
