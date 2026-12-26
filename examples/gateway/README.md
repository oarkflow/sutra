# gateway

Gateway: MQTT publish -> canonical handler -> HTTP webhook + KV.

Run:

```bash
go run ./examples/gateway
```

Self-contained: starts servers on loopback, exercises them with real wire clients, prints `OK gateway` and exits.
