# grpc_h2

gRPC over HTTP/2 (h2c, prior-knowledge cleartext):
`ServeH2WithOptions` with a service `Registry`, a unary `CallH2`
round-trip, and a NOT_FOUND status-trailer check.

The gzip leg sends a raw h2c POST whose message frame is built with
`EncodeGzipFrame` (`grpc-encoding: gzip`); the server decompresses it
transparently and the reply is decoded with `DecodeGzipFrame`. This is
by hand because `CallH2`/`CallOptions` expose no compression option —
the server accepts gzip frames, the client helper cannot send them.

```bash
go run ./examples/grpc_h2
```

Self-contained: loopback only, prints `OK grpc_h2` and exits.
