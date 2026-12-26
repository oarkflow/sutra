# Sutra compliance evidence (v0.4.0)

Compliance is earned per protocol against independent oracles, never
claimed from Sutra's own tests alone. This file records what has actually
been run, where, and what remains owed.

## Oracle matrix — run on the build VM (2026-12-25)

Tools: curl 8.5.0, Python 3.12.3, DiG 9.18.39, OpenSSL 3.0.13,
OpenSSH 9.6. Reproduce: `bash compliance/run.sh` (**27 pass / 0 fail**, UDP/tool skips explicit) and `bash compliance/oracle-tools.sh` for redis-cli/mosquitto/aws/psql/mysql/mongosh/kcat/grpcurl/wg/curl-HTTP3/dig when installed (brew hints printed). Added: OpenSSH ssh/sftp in-suite, curl S3 Range+multipart, Python RESP pub/sub, MQTT 5 raw, PostgreSQL extended protocol. Matrix generated to compliance/matrix.json + matrix.md.

| Oracle | Protocols | Result |
|---|---|---|
| curl | HTTP/1.1 chunked, WebDAV, S3 unsigned + `--aws-sigv4` signed (unsigned correctly 403), FTP, SMTP, POP3, IMAP | 8/8 pass |
| Python stdlib | ftplib, smtplib, poplib, imaplib, http.client, raw RESP, Memcached, MQTT, Modbus, PostgreSQL, MySQL handshake | 11/11 pass |
| openssl | `s_client` vs Sutra TLS; Go client vs `openssl s_server`; DTLS 1.2 PSK `s_client` vs Sutra DTLS (both suites), Sutra DTLS client vs `openssl s_server` (manual, connect-shim) | pass |
| OpenSSH ssh/sftp/ssh-keygen | exec (stdout/stderr/exit code), password + keyboard-interactive + wrong-password rejection, rekey under load byte-identical, shell+PTY, ControlMaster multiplexing, sftp put/ls/get 3 MiB byte-identical | pass |
| dig | DNS A query | **skip** — sandbox blocks UDP replies; owed on unrestricted hardware |
| RFC test vectors | QUIC Initial protection (RFC 9001 App. A), QPACK static table (RFC 9204), SRTP key derivation (RFC 3711 B.3), SNMPv3 USM (RFC 3414), ChaCha20-Poly1305/BLAKE2s (RFC 8439 + hashlib cross-check), CBOR (RFC 8949 App. A), AIS (gpsd), SMS PDU, SIP/RTSP digest (RFC 2617/7616), WebSocket deflate (RFC 7692), MQTT/Modbus CRC vectors | pass |

## Owed oracle runs (not installed on build VM)

- redis-cli, mosquitto_pub/sub, aws-cli, psql, mysql, mongosh, kcat,
  websocat, `wg` (WireGuard), curl --http3 / quic-go (QUIC/HTTP3),
  pion/browser (WebRTC), dig + CoAP/DTLS-client UDP loopback.
- Run `bash compliance/run.sh` on a Mac/Linux host with those tools;
  the suite skips missing tools cleanly and logs versions.

## What "complete" means here, honestly

Every protocol package implements the load-bearing spec surface with
raw-wire tests; remaining gaps are listed per protocol in
[limitations.md](limitations.md) and in package comments. Full-spec
compliance for all 64 — Matter/OPC UA certification (external labs),
SMB2 with real Windows authentication, complete QUIC congestion
control/migration, full WebRTC ICE/SCTP/media — is **not** claimed.
