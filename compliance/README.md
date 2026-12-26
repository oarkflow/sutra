# Sutra compliance — oracle interop

Real external clients against Sutra servers on loopback. This is the
evidence layer: a protocol is not "compliant" because Sutra's own tests
pass, but because independent implementations can talk to it.

## Run

```bash
bash compliance/run.sh            # full suite + matrix (writes compliance/matrix.json + matrix.md)
bash compliance/oracle-tools.sh   # heavyweight external tools vs harness-v4 (skip-clean)
go test -count=1 -v ./compliance/   # same, raw
go run ./compliance/harness -base-port 19000   # servers for manual oracle use
go run ./compliance/harness-v4    # + kafka/mongodb/grpc/http3 fixtures (ephemeral)
```

The harness prints `name=addr` per protocol then `READY`, and shuts down
cleanly on SIGINT/SIGTERM. Ports come from `-base-port`,
`$SUTRA_BASE_PORT`, or ephemeral (default). Example manual checks:

```bash
curl http://127.0.0.1:19000/oracle
curl -T - ftp://127.0.0.1:19005/file.txt
dig @127.0.0.1 -p 19010 example.test A
openssl s_client -connect 127.0.0.1:19016 -quiet
```

(Port order is the order in `servers.go`; read the harness output rather
than assuming.)

## What each oracle proves

| Oracle | Protocols | Proves |
|---|---|---|
| curl | HTTP/1.1 (incl. chunked upload), WebDAV (PUT/GET/PROPFIND), S3 (PUT/GET/LIST, `--aws-sigv4` signed + unsigned rejection), FTP upload/download, SMTP send, POP3 fetch, IMAP fetch | Independent, widely-deployed client accepts Sutra's wire behaviour |
| Python stdlib | ftplib, smtplib, poplib, imaplib, http.client (incl. chunked), raw-socket RESP, Memcached, MQTT CONNECT/SUBSCRIBE/PUBLISH/PING, Modbus read, PostgreSQL startup+simple query, MySQL handshake | Standard-library clients and hand-built spec bytes interop |
| dig | DNS A query | Real resolver tool accepts Sutra's DNS answers |
| openssl | `s_client` handshake + echo vs Sutra TLS; Go TLS client vs `openssl s_server -rev`; `s_client -dtls1_2 -psk` vs Sutra DTLS echo | TLS/DTLS stack interop |
| OpenSSH | `ssh` exec (publickey), `sftp` get/put round-trip | SSH transport + SFTP subsystem interop |
| curl (extended) | S3 Range GET, multipart create/part/complete | S3 range + multipart wire behaviour |
| Python raw (extended) | RESP SUBSCRIBE/PUBLISH, MQTT 5 CONNECT/SUBSCRIBE/PUBLISH, PostgreSQL Parse/Bind/Describe/Execute/Sync | Pub/sub, MQTT 5, extended query protocol |
| redis-cli | RESP PING/SET/GET | Real Redis client accepts Sutra's RESP |
| mosquitto_pub/sub | MQTT publish/subscribe round-trip | Reference MQTT clients interop |
| aws-cli | S3 `mb`/`ls`/`cp` up+down vs the SigV4 server (dummy test creds, `--endpoint-url`) | AWS SDK signing + S3 wire behaviour |
| psql / mysql | `SELECT 42` | Real SQL clients complete auth + query |
| mongosh | `db.runCommand({ping: 1})` | MongoDB shell handshake + OP_MSG |
| kcat | Kafka metadata, produce, consume from beginning | librdkafka interop |
| grpcurl | Reflection `list` + `sutra.Echo/Ping` invoke (`compliance/oracle.proto`) | gRPC reflection + unary call |
| wg | `genkey`/`pubkey` round-trip + generated config render (`showconf` needs a live interface + root, so it is not run) | WireGuard key format |
| curl `--http3-only` | GET vs QUIC/HTTP3 server (self-signed, `-k`) | HTTP/3 interop; needs a curl built with HTTP3 |
| UDP loopback | Raw UDP echo + hand-built DNS A query, sandbox-probed | UDP path itself; skips explicitly when the sandbox blocks UDP |

Missing tools skip cleanly (`t.Skip`), never fail. Tool versions are
logged per subtest. Subtests are named `oracle/<tool>/<protocol>`.

## Known sandbox limits

- **UDP replies may be blocked** in restricted sandboxes (unconnected
  `sendto` returns EPERM). The DNS/dig subtest then **skips with an
  explicit message** instead of failing — that is an environment limit,
  not evidence about the DNS server. The same applies to other UDP
  protocols (CoAP, NTP, SNMP, SIP, DHCP, TFTP), which is why they are
  not in this oracle matrix yet.
- The heavyweight tools (redis-cli, aws-cli, mosquitto, psql, mysql,
  mongosh, kcat, grpcurl, wg) are not assumed present: their tests
  skip with the install hint, and `oracle-tools.sh` exits 0 on skips.
  They only become evidence where they actually ran — check the
  pass/skip counts, not just the exit code.

## Full matrix on a Mac (unrestricted hardware)

```bash
brew install curl python3 bind openssl redis mosquitto awscli \
  libpq mysql-client mongosh kcat grpcurl wireguard-tools
# dig comes with bind; ssh/sftp ship with macOS; brew curl has HTTP/3,
# stock /usr/bin/curl does not — put brew curl first on PATH for http3.
brew link --force libpq   # puts psql on PATH
cd sutra
bash compliance/run.sh          # Go oracle suite + matrix.json/matrix.md
bash compliance/oracle-tools.sh # same tools, shell-driven, vs harness-v4
```

Both commands are skip-clean: missing tools print their
`brew install …` hint and skip, and the exit code is nonzero only on
a real failure. On unrestricted hardware the dig/DNS, UDP-loopback
and curl `--http3` checks must **pass**, not skip — a skip there is a
finding (the sandbox UDP excuse does not apply on a Mac). Record the
matrix output (tool versions included) as the compliance evidence
bundle for the release.
