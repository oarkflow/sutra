# Sutra — one Go library for every protocol

Sutra (सूत्र) houses **64 protocol definitions** and **60 protocol packages**
behind one canonical model: wire bytes become `kernel.Interaction`s, your
handler answers once, and the same handler serves RESP, MQTT, HTTP,
WebSocket, Modbus, S3, FTP, SMTP, PostgreSQL wire, and dozens more.

One dependency: github.com/oarkflow/bcl (vendored, offline build). Go 1.25.5+. MIT.

```bash
go run ./examples/all_protocols   # list + validate all 64 definitions
go run ./examples/gateway         # MQTT publish -> handler -> HTTP webhook + KV
go run ./cmd/sutra list           # every protocol, tier, oracle
go run ./cmd/sutra explain mqtt
go run ./cmd/sutra serve resp 127.0.0.1:6379
```

## The idea in 30 seconds

Every protocol decomposes into the same nine planes — bearer, security,
framing/multiplexing, codec grammar, state machine, semantics,
reliability/QoS, compliance profile, evidence. Sutra implements each plane
once in the kernel; a protocol is a **BCL definition** selecting plane
behaviours, plus a generated/hand-written adapter translating wire ↔
canonical `Interaction`. Full design: [docs/architecture.md](docs/architecture.md).

```go
kv := kernel.NewKVStore()
handler := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
    switch in.Operation {
    case "kv.put": kv.Set(in.Target, in.Body); return kernel.TextReply("OK"), nil
    case "kv.get": v, ok := kv.Get(in.Target); if !ok { return nil, kernel.ErrNotFound }
                   return kernel.OKReply(v), nil
    }
    return nil, kernel.ErrUnknownOperation
})
resp.Serve(":6379", handler)      // Redis wire
memcached.Serve(":11211", handler) // same handler, another wire
```

Define your own protocol in BCL, validate it, generate the Go skeleton:

```bash
go run ./cmd/sutra check definitions/mqtt.bcl
go run ./cmd/sutra compile definitions/mqtt.bcl
go run ./examples/custom_protocol
```

## What's inside

| Area | Packages |
|---|---|
| Kernel | Interaction model, middleware, definition parser/validator/codegen, registry, state machines, framing, KV/pubsub stores, fuzz/compliance helpers |
| Web/API | http1, websocket, sse, grpc (framing), quic (HTTP/3), native (TLS + HTTP/2) |
| Security/native | ssh, dtls, wireguard, webrtc |
| Messaging | mqtt, nats, stomp, xmpp, coap, dns, amqp, kafka |
| Storage/file | s3 (SigV4), webdav, ftp, sftp, nfs, smb2, tftp, ninep |
| Database wire | resp, memcached, postgresql, mysql, mongodb (BSON), cassandra |
| Email/directory/network | smtp, pop3, imap, ldap, dhcp, ntp, snmp, bgp |
| Media | sip, rtp, rtsp |
| IoT/industrial | modbus (TCP+RTU), opcua, bacnet, matter |
| Legacy/financial/health | fix, iso8583, hl7, dicom |
| P2P/hardware | bittorrent, libp2p, nmea, canbus, ble, atcommands |
| Codecs | asn1, protobufwire, cbor |
| Definitions | 64 embedded `.bcl` definitions (`definitions/`), parsed catalog |

Examples (each self-contained, README + test.sh): `resp_kv`, `mqtt_pubsub`,
`modbus_device`, `http_ws`, `s3_objects`, `custom_protocol`, `gateway`,
`all_protocols`, `ssh_sftp` (real OpenSSH client).

## Honest scope

v0.5.1: protocol definitions are **real BCL in natural form** (`map`,
`errors`, nested `field` blocks, expression option defaults), parsed
and compiled by [github.com/oarkflow/bcl](https://github.com/oarkflow/bcl)
(Strict, edition 2). The v0.5.0 workarounds (`mapping`/`error_map`/
fields lists) are dropped now that BCL handles the natural forms; they
remain accepted as aliases. All 64 definitions converted with counts
preserved exactly (396 messages, 1,248 fields, 446 transitions),
garbage/duplicates/unknown types/undeclared states error with BCL
diagnostics (code + line:column). The fixed BCL is vendored pending its
upstream release (go.mod `replace` points at the local fixed tree;
vendored build is offline/standalone — `go mod tidy` needs the replace
target or the upstream release). Go 1.25.5+ required (bcl's floor). v0.4.0 scope stands: ~246k LOC, oracle matrix 27/0 here.
External certification and oracle interop needing tools absent here
remain open — [docs/limitations.md](docs/limitations.md).

## Verify

```bash
go vet ./...
go test ./...
for d in examples/*/; do bash "$d/test.sh"; done
go test -run=NONE -bench=. ./kernel/ .
```
