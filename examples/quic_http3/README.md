# quic_http3

QUIC handshake + HTTP/3 GETs (200, query path, 404) against
`quic.Server`, with a throwaway self-signed certificate generated at
startup and `DialContext` performing the QUIC + TLS 1.3 handshake.

Transport is the package's in-memory `quic.Pipe()`, so the example
runs anywhere without UDP sockets. `Server.Serve` also accepts a
real UDP `net.PacketConn`, and `Server.ServeAddr` listens on UDP
directly.

```bash
go run ./examples/quic_http3
```

Self-contained: in-memory transport, prints `OK quic_http3` and exits.
