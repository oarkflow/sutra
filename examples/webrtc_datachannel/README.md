# webrtc_datachannel

Two `PeerConnection`s exchanging datachannel messages in both
directions, with offer/answer signaling round-tripped through SDP
text (`ParseSDP`) as a real signaling channel would carry it.

Transport is the package's in-memory `NewMemPacketConnPair`, so the
example runs anywhere without UDP sockets. The same flow runs over
UDP by passing a UDP `net.PacketConn` as
`PeerConnectionConfig.PacketConn` (or leaving it nil, which binds
`:0`).

```bash
go run ./examples/webrtc_datachannel
```

Self-contained: in-memory transport, prints
`OK webrtc_datachannel` and exits.
