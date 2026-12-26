# custom_protocol

Define your own protocol in real BCL (`github.com/oarkflow/bcl`, edition 2
strict — the same natural-form schema as `definitions/*.bcl`: `protocol`,
`map`, `option`, `message` (with nested `field <name> { wire ... }`
blocks), `session`, `errors` blocks), validate it through
the kernel, and generate Go from it.

Run:

```bash
go run ./examples/custom_protocol
```

Self-contained: parses and validates the BCL definition, generates a Go
adapter skeleton, exercises the session state machine, prints
`OK custom_protocol` and exits.
