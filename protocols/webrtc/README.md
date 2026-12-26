# webrtc

WebRTC subset: STUN (RFC 8489, MESSAGE-INTEGRITY + FINGERPRINT,
XOR-MAPPED-ADDRESS v4/v6), ICE agent (RFC 8445: host + server-reflexive
gathering via STUN binding, pair priorities, connectivity checks with
ICE-CONTROLLING/CONTROLLED tie-breakers and 487 role-conflict handling,
peer-reflexive learning, regular + aggressive nomination, trickle
candidates, RFC 7675 consent freshness with expiry), SDP offer/answer
parse/build, DTLS-SRTP (RFC 5764, below), SCTP association (RFC 4960
INIT/INIT-ACK/COOKIE-ECHO/COOKIE-ACK with HMAC state cookie, DATA/SACK
with gap blocks, fragmentation/reassembly, ordered + unordered
delivery, RTO + fast retransmit, RE-CONFIG stream reset) with DCEP
data channels (RFC 8832), SRTP/SRTCP media (RFC 3711
AES128_CM_HMAC_SHA1_80 transforms via `protocols/rtp`, plus per-SSRC
ROC estimation and a 64-packet replay window), a PeerConnection API
(CreateOffer/CreateAnswer/SetRemoteDescription/AddICECandidate/
CreateDataChannel/AddTrack/OnDataChannel/OnTrack), RFC 7983
STUN/DTLS/RTP demultiplexing on one socket, and JSON signaling helpers
(generic `Signaler`, in-memory pair, WebSocket client via
`protocols/websocket`, `SignalPump`).

DTLS-SRTP keying (RFC 5764): each PeerConnection owns an ECDSA P-256
certificate (generated, or supplied via
`PeerConnectionConfig.Certificate`; `GenerateCertificate` exposes the
generator). Its SHA-256 fingerprint is signaled in SDP
(`a=fingerprint`, RFC 5763) and the certificate is presented in the
DTLS handshake in both roles (server certificate, and client
certificate answering the CertificateRequest). Each side pins the
presented leaf against the remote SDP fingerprint — the DTLS client
during the handshake, the DTLS server immediately after it, before
any SCTP/media (the `protocols/dtls` server API has no in-handshake
verify hook) — and a mismatch or missing fingerprint fails the
connection. `a=setup` is negotiated per RFC 4145/5763: offers are
`actpass`, answers resolve to `active` (answerer = DTLS client) or
`passive` when the offer was `active`; SCTP stream parity follows
the DTLS role (client even, server odd, RFC 8832). The `use_srtp`
extension negotiates SRTP_AES128_CM_HMAC_SHA1_80 (0x0001, the only
profile implemented) and SRTP master key/salt per direction come
from the RFC 5705 exporter with label `EXTRACTOR-dtls_srtp`.
Session resumption is disabled (an abbreviated handshake presents
no certificate to pin). The old ICE-password PSK derivation helpers
remain only as a deprecated compatibility surface; PeerConnection
does not use them and offers no PSK cipher suites.

Still unproven / not included: browser/pion interop has not been
tested against any such oracle and is not claimed. The known blocker
is SCTP transport mapping: packets are length-framed over the
`protocols/dtls` stream `Conn` (whose Write chunks at 1200 bytes and
whose Read merges/splits records) rather than mapped one SCTP packet
per DTLS record as RFC 8831 requires; removing the framing needs a
record-boundary API in `protocols/dtls`. Also not included:
TURN/relay, TCP/mDNS candidates, ICE restart, renegotiation,
simulcast/SVC, codec negotiation beyond payload-type echo, SCTP
congestion control / partial reliability / multihoming, SRTCP replay
window, SRTP profiles other than AES128_CM_HMAC_SHA1_80 (no AEAD
AES-GCM profiles).

Tests use an in-memory PacketConn pair (`NewMemPacketConnPair`, with
drop-filter loss injection) because the development sandbox blocks UDP
loopback delivery; `TestPeerConnectionUDPLoopback` covers real UDP and
skips in that sandbox. DTLS-SRTP coverage: two-peer loopback
datachannel + RTP both directions with certificate handshake,
fingerprint mismatch rejected in both directions (and missing
fingerprint), SRTP keys differing per direction and matching the
exporter output, and active-offer/passive-answer role flip.
