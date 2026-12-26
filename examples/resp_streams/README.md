# resp_streams

RESP (Redis) streams with a consumer group, spoken as raw RESP over
one TCP connection to `resp.Serve`: `XGROUP CREATE ... MKSTREAM`,
two `XADD`s with server-assigned IDs, `XREADGROUP` delivery to
consumer `alice`, `XPENDING` showing both entries pending, `XACK`
draining the pending list, and a final empty `XREADGROUP`.

```bash
go run ./examples/resp_streams
```

Self-contained: loopback only, prints `OK resp_streams` and exits.
