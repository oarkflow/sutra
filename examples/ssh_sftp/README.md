# ssh_sftp

SSH transport (curve25519-sha256, aes256-gcm, ed25519 publickey auth) with
an SFTP subsystem, exercised by the real OpenSSH `sftp` client: put + get
round-trip, byte-identical.

```bash
go run ./examples/ssh_sftp
```
