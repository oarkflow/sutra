# Sutra implementation contract (integrator-owned, do not edit)

Module: github.com/oarkflow/sutra, Go 1.25.5, one dependency: github.com/oarkflow/bcl v0.0.38 (vendored) for definition parsing; protocol packages stdlib-only.
Go toolchain: ~/workspace/tools/go125/bin/go

## Kernel API (kernel/types.go, frozen)
Interaction, Reply, Handler, HandlerFunc, Middleware, Chain, Error,
ErrUnknownOperation/NotFound/Unauthorized/Malformed/TooLarge/ErrNativeCore,
Definition, Kind constants, OKReply, TextReply.

Worker A implements in kernel/ (new files only, not types.go):
- ParseDefinition(text string) (*Definition, error)
- (d *Definition) Validate() []string   // missing-plane issues, empty = ok
- GenerateGo(d *Definition, pkg string) string
- Registry: NewRegistry(), Register(*Definition), Get(name) (*Definition,bool), List() []*Definition
- StateMachine: NewStateMachine(initial string) *StateMachine;
  Add(from, event, to string); Fire(event string) (string, error); State() string
- Framing: ReadLengthPrefixed(r io.Reader, max int) ([]byte, error);
  WriteLengthPrefixed(w io.Writer, b []byte) error  // u32be
  ReadLine(r *bufio.Reader, max int) (string, error)
- Stores: KVStore (NewKVStore, Get/Set/Del/Keys, thread-safe),
  Broker (NewBroker, Subscribe(topic) (<-chan []byte, func()), Publish(topic string, body []byte) int)
  with MQTT-style +/# wildcard matching: TopicMatch(pattern, topic string) bool
- Compliance: CheckDefinition(text string) []string (parse+validate),
  FuzzBytes(seed []byte, rounds int, fn func([]byte) error) (panics int)
- Tests + benchmarks for all of the above.

## Protocol package convention
Each protocols/<name>/ is package <name>, stdlib only, imports kernel as
"github.com/oarkflow/sutra/kernel". Every package exports:
  const Definition = `protocol <name> { ... }`  // BCL sketch
Server protocols additionally export:
  func Serve(addr string, h kernel.Handler) (net.Listener, error)
  // binds, serves in goroutine, returns listener; caller closes.
Codec-only protocols export Encode/Decode-style functions with clear names.
Every package has raw-wire tests (net.Pipe or loopback listener, real bytes).
Configurable limits via package-level Options struct where sensible;
sensible defaults; no hardcoded tiny limits that break tests.
Malformed input must error, never panic or hang (set deadlines in tests).

## Rules
- Disjoint scopes only; do not edit outside your assigned directories.
- gofmt your files; run `go vet` + `go test` for your packages; report results.
- No fake compliance claims in code comments: state subset/limits honestly.
- No file overwrites outside your scope; no --help side effects in CLI.
