# kafka_groups

Kafka produce + consumer-group flow against the in-memory broker
(`kafka.ServeWithOptions` with an explicit `kafka.Broker`).

`protocols/kafka` has no client API, so the example is a raw-wire
client (non-flexible API versions): Produce v8 of a 3-record batch,
FindCoordinator v2, JoinGroup v4 (sole member = leader), SyncGroup v2
with a leader assignment, Fetch v11 + `DecodeRecordBatch`,
OffsetCommit v5, OffsetFetch v5 read-back, and Heartbeat v2.

```bash
go run ./examples/kafka_groups
```

Self-contained: loopback only, prints `OK kafka_groups` and exits.
