# DTLS 1.3 (RFC 9147) — status: opt-in subset implemented

DTLS 1.3 is **opt-in**: set `Config.MaxVersion = VersionDTLS13` on
both endpoints. A 1.3-capable client still falls back to DTLS 1.2
with a 1.2-only server (its ClientHello offers both versions and
both suite families, and it answers a HelloVerifyRequest cookie in
the legacy cookie field). `Config.MinVersion = VersionDTLS13`
refuses 1.2 entirely. The default (`MaxVersion` zero) remains
DTLS 1.2 only, so existing peers see no change.

**Validation limit, stated plainly:** no DTLS 1.3 oracle was
available in the development sandbox (OpenSSL 3.0.13 has no
DTLS 1.3), so this subset is validated own-client/own-server only,
plus the RFC 8439 ChaCha20-Poly1305 vector and the existing
OpenSSL DTLS 1.2 oracle tests. Interop with OpenSSL ≥ 3.5 /
wolfSSL DTLS 1.3 is **not** verified; treat wire-format details
that only an oracle can confirm (below) as unproven.

## What is implemented

- **Record layer.** Unified header (`001CSLEE`), always sent with
  16-bit sequence number and length present; 8-bit sequence numbers
  and absent length are accepted on receipt. Sequence-number
  reconstruction from the truncated form, record-number encryption
  (AES-ECB sample mask for AES-GCM suites, ChaCha20 mask for
  ChaCha20-Poly1305; AAD is the header with the sequence number
  unmasked), per-epoch replay windows, epochs 0 (plaintext
  ClientHello/ServerHello/HelloRetryRequest in DTLS 1.2 record
  format, plus a compatibility ChangeCipherSpec), 2 (handshake),
  3 (application) and 4+ after KeyUpdate. Epoch 1 (early data) is
  never used.
- **Key schedule.** Full TLS 1.3 HKDF schedule: early / handshake /
  master secrets, per-direction traffic secrets, Finished keys,
  exporter master secret (`Conn.ExportKeyingMaterial` uses the
  RFC 8446 §7.5 exporter in 1.3; a nil context is the empty
  context), KeyUpdate secret rotation (`traffic upd`).
- **Handshake.** ClientHello with `supported_versions`,
  `key_share` (x25519 and secp256r1 shares sent by default;
  secp384r1 supported), `supported_groups`,
  `signature_algorithms`, SNI, ALPN, `connection_id`,
  `status_request`, and — with a configured PSK —
  `psk_key_exchange_modes` + `pre_shared_key` with a binder over
  the truncated ClientHello. HelloRetryRequest with stateless
  cookie (on by default; `Config.DisableHelloRetryCookie` turns
  it off) and/or group retry, with `message_hash` transcript
  substitution. ServerHello, EncryptedExtensions (SNI/ALPN),
  optional CertificateRequest (mTLS), Certificate,
  CertificateVerify (ECDSA, RSA-PSS, Ed25519; TLS 1.3 context
  strings), Finished — encrypted under handshake keys.
- **Authentication.** Certificate auth (ECDSA / RSA / Ed25519
  server certificates, optional mTLS) or external-PSK auth in
  both `psk_dhe_ke` and `psk_ke` modes. PSK selection is
  restricted to the SHA-256 suites (`TLS_AES_128_GCM_SHA256`,
  `TLS_CHACHA20_POLY1305_SHA256`), matching the binder hash;
  `TLS_AES_256_GCM_SHA384` is certificate-auth only here. When
  both a usable PSK and a certificate are configured, the server
  prefers PSK auth if the client offered a matching identity.
- **Reliability.** ACK records (content type 26; the client ACKs
  the server handshake flight under epoch-2 keys, the server ACKs
  the client flight under epoch-3 keys) and selective
  retransmission of unacknowledged handshake records with new
  record sequence numbers, timer backoff, and duplicate-flight
  triggered resends. Loss of the server flight and of the client
  ACK+Finished are both covered by tests.
- **Post-handshake.** `Conn.KeyUpdate(requestUpdate)` and
  transparent processing of peer KeyUpdates (including buffering
  records that arrive under a future epoch before the KeyUpdate
  record). Connection IDs: negotiation in ClientHello/ServerHello,
  CID-stamped unified-header records, verified address change
  (NAT rebinding, including Listener CID routing),
  `Conn.SendNewConnectionID` (immediate usage) and
  `Conn.RequestConnectionID` with transparent
  NewConnectionId/RequestConnectionId handling. Encrypted
  `close_notify` on `Conn.Close`; peer `close_notify` yields
  `io.EOF` from Read.
- **OCSP stapling.** `status_request` in ClientHello; the staple
  travels in the leaf CertificateEntry extension and is parsed
  and validated (signature, CertID, validity window, revoked
  status) — see `Conn.OCSPResponse` / `Conn.OCSPStatus` /
  `ParseOCSPResponse`. `Config.RequireOCSPStapling` fails the
  handshake without a valid staple.

## What is not implemented

- **0-RTT / early data** and the `early_data` extension.
- **Resumption**: no NewSessionTicket issuance, no resumption PSK;
  received NewSessionTicket messages are accepted and ignored.
  `Config.ClientSession` resumption is DTLS 1.2-only (a 1.3
  ClientHello carries no session ID/ticket, so even a fallback
  1.2 handshake from a 1.3-capable client is a full handshake).
- **Post-handshake client authentication.**
- **Heartbeat and use_srtp in 1.3** (both are negotiated in 1.2
  only; `Conn.SRTPKeyingMaterial` therefore errors on 1.3).
- **Renegotiation** does not exist in 1.3 (`Conn.Renegotiate`
  errors; use KeyUpdate).
- Signature algorithms beyond ECDSA/RSA-PSS/Ed25519, groups beyond
  x25519/secp256r1/secp384r1, and PSK identities beyond the first
  offered identity. `signature_algorithms_cert` is not sent.
- Old epoch keys are retained for the life of the connection
  (handshake epoch plus every KeyUpdate epoch), so a peer that
  forces very many KeyUpdates grows memory linearly in the number
  of updates. There is no KeyUpdate rate limit.

## Unproven against an external peer

These follow the RFC text as understood here but have only been
exercised against this package's own peer:

- Transcript hashing over the DTLS handshake header in canonical
  (unfragmented) form, including the `message_hash` substitution
  after HelloRetryRequest.
- PSK binder computation over the truncated ClientHello in the
  same canonical form.
- ACK epoch choice (client epoch 2, server epoch 3) and ACK
  contents (every encrypted handshake record received).
- Record-number-encryption mask derivation for ChaCha20-Poly1305.

## Remaining work, in dependency order

1. Interop oracle: OpenSSL ≥ 3.5 or wolfSSL `s_client`/`s_server
   -dtls1_3` (certificate, PSK, CID, KeyUpdate), fixing whatever
   the unproven list above gets wrong.
2. Resumption tickets + resumption PSK (and only then consider
   0-RTT, with replay defenses).
3. Epoch-key pruning and a KeyUpdate rate limit.
4. `signature_algorithms_cert`, post-handshake client auth if a
   consumer needs it.
