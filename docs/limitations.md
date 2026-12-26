# Sutra v0.5.1 — honest limits

v0.5.1 drops the v0.5.0 BCL workarounds: definitions use natural `map`/`errors`/nested `field` blocks and expression option defaults, against the fixed github.com/oarkflow/bcl (vendored pending upstream release; go.mod replace -> local fixed tree, vendored build offline/standalone, `go mod tidy` needs replace target or upstream release; Go 1.25.5+). v0.4.0 worked every v0.3.0 remaining item (~246k LOC incl. tests).
What remains is external or explicitly subset; evidence in
docs/compliance.md. Run on unrestricted hardware for UDP + oracle tools:
`bash compliance/run.sh && bash compliance/oracle-tools.sh && go test ./...`

## External (cannot close from this VM)
- Matter/OPC UA certification (CSA/OPC Foundation labs).
- Oracle interop absent here: redis-cli, mosquitto, aws-cli, psql, mysql,
  mongosh, kcat, grpcurl, wg/kernel, curl-HTTP/3/quic-go, browser/pion
  WebRTC, OpenSSL>=3.5/wolfSSL for DTLS 1.3. Harness ready:
  compliance/oracle-tools.sh (skip-clean, brew hints).
- UDP loopback sandbox-blocked; privileged fwmark/netlink/TUN skip-verified.

## Subsets still named (detail in package comments)
- Kafka replication in-process (no inter-broker wire/controller), zstd
  FSE/Huffman frames undecodable, no Kafka disk persistence; JetStream
  snapshot-rewrite not WAL, no JS replication; AMQP clustering in-process
  state copy, no consensus.
- RESP snapshot is Sutra format (not Redis RDB), no cluster-bus/quorum/
  auto-failover, Lua no coroutines; S3 no DSSE/real KMS; Mongo
  transactions no isolation; Cassandra LWT single-column-PK keying.
- DTLS 1.3 own-peer only, no 0-RTT/resumption/post-handshake auth;
  QUIC v2 frame codepoints not remapped, BBR subset; SSH GSSAPI framing
  only (no Kerberos); WebRTC TURN UDP only, mDNS hook only, renegotiation
  helpers not full JSEP.
- OPC UA no CRL/OCSP/GDS/alarms; Matter resumption not byte-exact
  Sigma2_Resume, no discovery/fail-safe; SMB2 AES etypes only, no
  PAC/preauth/KDC; NFS no pNFS/backchannel; FIXP template IDs subset;
  DICOM in-memory associations; NTP AEAD 15 only.
- Generated adapters: 7 shapes; codec encoding canonical, not each
  protocol's native framing. Definitions are real BCL (Strict-compiled,
  semantically validated) but content is still spec sketches, not
  spec-complete grammars.
