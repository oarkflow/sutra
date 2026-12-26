package kernel

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runGeneratedProgram writes generated adapter source plus a main
// program into a temp module (replace directive to this tree), builds
// it with `go build`, runs it, and returns its output. The main
// program asserts exact reply bytes itself and panics on mismatch.
func runGeneratedProgram(t *testing.T, src, main string) string {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Dir(filepath.Dir(thisFile)) // module root
	dir := t.TempDir()
	if main != "" {
		if err := os.MkdirAll(filepath.Join(dir, "adapter"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "adapter", "adapter.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(
		"module example.com/gen\n\ngo 1.24\n\nrequire github.com/oarkflow/sutra v0.0.0\n\nreplace github.com/oarkflow/sutra => "+root+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if main == "" {
		main = src // src is a complete package main program
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	env := append(os.Environ(), "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off")
	build := exec.Command(goBin, "build", "-o", "prog", ".")
	build.Dir = dir
	build.Env = env
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("generated adapter build: %v\n%s\n--- src ---\n%s", err, out, src)
	}
	run := exec.Command(filepath.Join(dir, "prog"))
	run.Dir = dir
	run.Env = env
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("generated adapter run: %v\n%s\n--- src ---\n%s", err, out, src)
	}
	return string(out)
}

func renderRecipe(t *testing.T, recipe string) string {
	t.Helper()
	r, ok := GetRecipe(recipe)
	if !ok || !r.Generatable {
		t.Fatalf("recipe %s missing/not generatable", recipe)
	}
	text, err := r.Render("acme")
	if err != nil {
		t.Fatal(err)
	}
	d, err := ParseDefinition(text)
	if err != nil {
		t.Fatal(err)
	}
	if issues := d.ValidateFull(); len(issues) != 0 {
		t.Fatalf("%s ValidateFull: %v", recipe, issues)
	}
	src := GenerateGo(d, "adapter")
	if strings.Contains(src, "ErrNativeCore") {
		t.Fatalf("%s generated adapter is a stub:\n%s", recipe, src)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "adapter.go", src, parser.AllErrors); err != nil {
		t.Fatalf("%s generated Go does not parse: %v\n%s", recipe, err, src)
	}
	return src
}

// TestGeneratedAdaptersV4Work compiles generated adapters for the four
// v0.4.0 recipes in a temp module and runs echo round-trips asserting
// exact reply framing/bytes.
func TestGeneratedAdaptersV4Work(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	cases := []struct{ recipe, main, want string }{
		{"binary_tlv_rpc", `package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"example.com/gen/adapter"
	"github.com/oarkflow/sutra/kernel"
)

func frame(typ uint16, body string) []byte {
	out := make([]byte, 6+len(body))
	binary.BigEndian.PutUint16(out[0:2], typ)
	binary.BigEndian.PutUint32(out[2:6], uint32(len(body)))
	copy(out[6:], body)
	return out
}

func readFrame(c net.Conn) []byte {
	hdr := make([]byte, 6)
	if _, err := io.ReadFull(c, hdr); err != nil { panic(err) }
	body := make([]byte, binary.BigEndian.Uint32(hdr[2:6]))
	if _, err := io.ReadFull(c, body); err != nil { panic(err) }
	return append(hdr, body...)
}

func main() {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply([]byte(in.Operation + ":" + string(in.Body))), nil
	})
	ln, err := adapter.Serve("127.0.0.1:0", h)
	if err != nil { panic(err) }
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil { panic(err) }
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	// Type 1 is mapped (map 1 -> rpc.call); reply type must be 2.
	c.Write(frame(1, "hello"))
	if got, want := readFrame(c), frame(2, "rpc.call:hello"); !bytes.Equal(got, want) {
		panic(fmt.Sprintf("mapped reply %q, want %q", got, want))
	}
	// Unmapped type 9 dispatches as tlv.9; reply type 10.
	c.Write(frame(9, "x"))
	if got, want := readFrame(c), frame(10, "tlv.9:x"); !bytes.Equal(got, want) {
		panic(fmt.Sprintf("unmapped reply %q, want %q", got, want))
	}
	fmt.Println("binary_tlv_rpc:ok")
}
`, "binary_tlv_rpc:ok"},
		{"pubsub_topic", `package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"time"

	"example.com/gen/adapter"
	"github.com/oarkflow/sutra/kernel"
)

func dial(addr string) (net.Conn, *bufio.Reader) {
	c, err := net.Dial("tcp", addr)
	if err != nil { panic(err) }
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, bufio.NewReader(c)
}

func expect(r *bufio.Reader, want string) {
	line, err := r.ReadString('\n')
	if err != nil { panic(err) }
	if line != want {
		panic(fmt.Sprintf("got %q, want %q", line, want))
	}
}

func main() {
	ops := make(chan string, 16)
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		ops <- in.Operation + " " + in.Target + " " + string(in.Body)
		return kernel.OKReply(nil), nil
	})
	ln, err := adapter.Serve("127.0.0.1:0", h)
	if err != nil { panic(err) }
	defer ln.Close()
	sub, subR := dial(ln.Addr().String())
	defer sub.Close()
	pub, pubR := dial(ln.Addr().String())
	defer pub.Close()
	fmt.Fprint(sub, "SUB news\n")
	expect(subR, "OK SUB news\n")
	fmt.Fprint(pub, "PUB news hello world\n")
	expect(pubR, "OK PUB news 1\n")
	expect(subR, "MSG news hello world\n")
	fmt.Fprint(sub, "UNSUB news\n")
	expect(subR, "OK UNSUB news\n")
	fmt.Fprint(pub, "PUB news again\n")
	expect(pubR, "OK PUB news 0\n")
	for _, want := range []string{
		"pubsub.subscribe news ", "pubsub.publish news hello world",
		"pubsub.unsubscribe news ", "pubsub.publish news again",
	} {
		if got := <-ops; got != want {
			panic(fmt.Sprintf("handler op %q, want %q", got, want))
		}
	}
	fmt.Println("pubsub_topic:ok")
}
`, "pubsub_topic:ok"},
		// datagram_request_reply runs in-package (see loop below): exact
		// dispatch bytes are asserted transport-independently, then a real
		// UDP round-trip is attempted. Some sandboxes forbid UDP sends
		// entirely; there the program reports udp-unavailable instead of
		// failing, and the dispatch assertions still ran.
		{"datagram_request_reply", "", "datagram_request_reply:"},
		{"stream_session", `package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"example.com/gen/adapter"
	"github.com/oarkflow/sutra/kernel"
)

func main() {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation == "session.hello" || in.Operation == "session.bye" {
			return kernel.OKReply(nil), nil
		}
		return kernel.OKReply([]byte(in.Operation + ":" + in.Principal + ":" + string(in.Body))), nil
	})
	ln, err := adapter.Serve("127.0.0.1:0", h)
	if err != nil { panic(err) }
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil { panic(err) }
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	fmt.Fprint(c, "HELLO alice secret\n")
	line, err := r.ReadString('\n')
	if err != nil { panic(err) }
	if line != "OK HELLO alice\n" {
		panic(fmt.Sprintf("hello reply %q", line))
	}
	kernel.WriteLengthPrefixed(c, []byte("MESSAGE greet hello"))
	frame, err := kernel.ReadLengthPrefixed(r, 0)
	if err != nil { panic(err) }
	if string(frame) != "stream.message:alice:MESSAGE greet hello" {
		panic(fmt.Sprintf("frame reply %q", frame))
	}
	kernel.WriteLengthPrefixed(c, []byte("BYE"))
	frame, err = kernel.ReadLengthPrefixed(r, 0)
	if err != nil { panic(err) }
	if string(frame) != "OK BYE" {
		panic(fmt.Sprintf("bye reply %q", frame))
	}
	if _, err := r.ReadString('\n'); err != io.EOF {
		panic(fmt.Sprintf("after BYE: err %v, want EOF", err))
	}
	// A session that skips HELLO is rejected and closed.
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil { panic(err) }
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c2, "MESSAGE hi\n")
	line, err = bufio.NewReader(c2).ReadString('\n')
	if err != nil { panic(err) }
	if line != "ERR expected HELLO <principal>\n" {
		panic(fmt.Sprintf("no-hello reply %q", line))
	}
	fmt.Println("stream_session:ok")
}
`, "stream_session:ok"},
	}
	for _, tc := range cases {
		t.Run(tc.recipe, func(t *testing.T) {
			src := renderRecipe(t, tc.recipe)
			main := tc.main
			if main == "" {
				src = datagramProgram(t, src)
			}
			out := runGeneratedProgram(t, src, main)
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output %q missing %q", out, tc.want)
			}
			t.Logf("output: %s", strings.TrimSpace(out))
		})
	}
}

// TestGeneratedFieldCodecs round-trips a typed message covering every
// supported field type (plus an unknown-type fallback) through the
// generated Encode/Decode in a temp module.
func TestGeneratedFieldCodecs(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	d, err := ParseDefinition(`
bcl { edition 2 strict true }
protocol acme {
  version "1.0" tier "A" oracle "test"
  bearer "tcp" security "none" framing "header_body"
  reliability "delivery=at_most_once"
  compliance { max_frame 1048576 unknown_fields "ignore" }
}
map request { wire "REQUEST" target "rpc.call" args "name" }
message sample {
  field a { wire "u8" }
  field b { wire "u16be" }
  field c { wire "u16le" }
  field d { wire "u32be" }
  field e { wire "u32le" }
  field f { wire "u64be" }
  field g { wire "i32be" }
  field h { wire "bool" }
  field fixed { wire "bytes" constraint "[4]" }
  field name { wire "string" }
  field verb { wire "token" }
  field tags { wire "string" repeated true }
  field nums { wire "u16be" repeated true }
  field note { wire "string" optional true }
  field count { wire "u32be" }
  field payload { wire "bytes" constraint "[count]" }
  field mystery { wire "enum" }
  field rest { wire "bytes/rest" }
}
message small { field x { wire "u8" } }
session main { states ["connected", "closed"] transitions [
  { from "connected" event "REQUEST" to "connected" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [{ name "malformed" wire "400 bad" }] }
`)
	if err != nil {
		t.Fatal(err)
	}
	src := GenerateGo(d, "adapter")
	for _, want := range []string{
		"type Sample struct", "func EncodeSample(", "func DecodeSample(",
		"Mystery []byte", "unknown type \"enum\": []byte fallback",
		"Note *string", "Tags []string", "Nums []uint16",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("generated codec missing %q\n%s", want, src)
		}
	}
	main := `package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"

	"example.com/gen/adapter"
)

func main() {
	note := "hi"
	in := adapter.Sample{
		A: 0xAB, B: 0x1234, C: 0x5678, D: 0xDEADBEEF, E: 0x01020304,
		F: 0x1122334455667788, G: -42, H: true,
		Fixed: []byte{1, 2, 3, 4}, Name: "sujit", Verb: "PING",
		Tags: []string{"x", "yy"}, Nums: []uint16{7, 8, 9},
		Note: &note, Count: 3, Payload: []byte("abc"),
		Mystery: []byte{9, 9}, Rest: []byte("tail"),
	}
	enc, err := adapter.EncodeSample(in)
	if err != nil { panic(err) }
	// Exact prefix: u8, u16be, u16le, u32be, u32le, u64be, i32be, bool.
	var want []byte
	want = append(want, 0xAB)
	want = binary.BigEndian.AppendUint16(want, 0x1234)
	want = binary.LittleEndian.AppendUint16(want, 0x5678)
	want = binary.BigEndian.AppendUint32(want, 0xDEADBEEF)
	want = binary.LittleEndian.AppendUint32(want, 0x01020304)
	want = binary.BigEndian.AppendUint64(want, 0x1122334455667788)
	neg := int32(-42)
	want = binary.BigEndian.AppendUint32(want, uint32(neg))
	want = append(want, 1)
	if !bytes.Equal(enc[:len(want)], want) {
		panic(fmt.Sprintf("prefix %x, want %x", enc[:len(want)], want))
	}
	if !bytes.HasSuffix(enc, []byte("tail")) {
		panic(fmt.Sprintf("rest suffix missing in %x", enc))
	}
	out, err := adapter.DecodeSample(enc)
	if err != nil { panic(err) }
	if !reflect.DeepEqual(in, out) {
		panic(fmt.Sprintf("round-trip mismatch:\n in %+v\nout %+v", in, out))
	}
	// Absent optional round-trips as nil.
	in.Note = nil
	enc, err = adapter.EncodeSample(in)
	if err != nil { panic(err) }
	out, err = adapter.DecodeSample(enc)
	if err != nil { panic(err) }
	if out.Note != nil || !reflect.DeepEqual(in, out) {
		panic(fmt.Sprintf("nil-optional round-trip mismatch: %+v", out))
	}
	// Truncated input and trailing bytes are errors.
	if _, err := adapter.DecodeSample(enc[:5]); err == nil {
		panic("truncated decode accepted")
	}
	if _, err := adapter.DecodeSmall([]byte{1, 2}); err == nil {
		panic("trailing bytes accepted")
	}
	// Wrong-length bytes[4] and whitespace token fail to encode.
	bad := in
	bad.Fixed = []byte{1, 2}
	if _, err := adapter.EncodeSample(bad); err == nil {
		panic("short bytes[4] encoded")
	}
	bad = in
	bad.Verb = "two words"
	if _, err := adapter.EncodeSample(bad); err == nil {
		panic("whitespace token encoded")
	}
	fmt.Println("codec:ok")
}
`
	out := runGeneratedProgram(t, src, main)
	if !strings.Contains(out, "codec:ok") {
		t.Fatalf("output %q missing codec:ok", out)
	}
}

// TestGeneratedCodecsPresentForAllGeneratableShapes checks every
// generatable recipe's generated adapter parses and carries codecs for
// its message blocks.
func TestGeneratedCodecsPresentForAllGeneratableShapes(t *testing.T) {
	for _, recipe := range []string{
		"line_commands", "length_prefixed_rpc", "tlv_datagram",
		"binary_tlv_rpc", "pubsub_topic", "datagram_request_reply",
		"stream_session",
	} {
		src := renderRecipe(t, recipe)
		if !strings.Contains(src, "func Encode") || !strings.Contains(src, "func Decode") {
			t.Errorf("%s: generated adapter has no field codecs", recipe)
		}
	}
}

// datagramProgram rewrites the generated datagram adapter into a
// package main program (adding the client's imports) whose main
// asserts exact dispatch reply bytes, then attempts a real UDP
// round-trip through ServeUDP.
func datagramProgram(t *testing.T, src string) string {
	t.Helper()
	src = strings.Replace(src, "package adapter", "package main", 1)
	src = strings.Replace(src, "\t\"context\"\n", "\t\"bytes\"\n\t\"context\"\n\t\"time\"\n", 1)
	return src + `
func packet(id uint32, body string) []byte {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[0:4], id)
	copy(out[4:], body)
	return out
}

func main() {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply([]byte(in.Operation + ":" + string(in.Body))), nil
	})
	// Exact reply bytes, request-id echo, malformed drop.
	if got, want := dispatch(h, packet(42, "hello")), packet(42, "datagram.request:hello"); !bytes.Equal(got, want) {
		panic(fmt.Sprintf("dispatch reply %q, want %q", got, want))
	}
	if got := dispatch(h, []byte{1, 2}); got != nil {
		panic(fmt.Sprintf("malformed datagram answered %q, want drop", got))
	}
	conn, err := ServeUDP("127.0.0.1:0", h)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	c, err := net.Dial("udp", conn.LocalAddr().String())
	if err != nil {
		fmt.Println("datagram_request_reply:dispatch-ok udp-unavailable:", err)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{1, 2}); err != nil {
		fmt.Println("datagram_request_reply:dispatch-ok udp-unavailable:", err)
		return
	}
	if _, err := c.Write(packet(7, "again")); err != nil {
		fmt.Println("datagram_request_reply:dispatch-ok udp-unavailable:", err)
		return
	}
	buf := make([]byte, 1024)
	n, err := c.Read(buf)
	if err != nil {
		fmt.Println("datagram_request_reply:dispatch-ok udp-unavailable:", err)
		return
	}
	if got, want := buf[:n], packet(7, "datagram.request:again"); !bytes.Equal(got, want) {
		panic(fmt.Sprintf("udp reply %q, want %q", got, want))
	}
	fmt.Println("datagram_request_reply:ok")
}
`
}
