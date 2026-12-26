package grpc

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Options configures the codec helpers. The zero value uses
// MaxMessageBytes as the message size limit.
type Options struct {
	// MaxMessageBytes caps one message (wire payload for plain frames;
	// both wire payload and decompressed size for gzip frames).
	// Values <= 0 mean the package default MaxMessageBytes.
	MaxMessageBytes int
}

func (o Options) limit() int {
	if o.MaxMessageBytes <= 0 {
		return MaxMessageBytes
	}
	return o.MaxMessageBytes
}

// EncodeFrameChecked is EncodeFrame with a size limit: it errors with
// kernel.ErrTooLarge (wrapped) when len(msg) exceeds max. A max <= 0
// means MaxMessageBytes.
func EncodeFrameChecked(msg []byte, compressed bool, max int) ([]byte, error) {
	if max <= 0 {
		max = MaxMessageBytes
	}
	if len(msg) > max {
		return nil, fmt.Errorf("%w: grpc message %d bytes exceeds limit %d", kernel.ErrTooLarge, len(msg), max)
	}
	return EncodeFrame(msg, compressed), nil
}

// EncodeFrame is Options.EncodeFrameChecked with the configured limit.
func (o Options) EncodeFrame(msg []byte, compressed bool) ([]byte, error) {
	return EncodeFrameChecked(msg, compressed, o.limit())
}

// DecodeFrameLimit is DecodeFrame with a caller-chosen size limit: a
// frame declaring more than max payload bytes errors with
// kernel.ErrTooLarge (wrapped) before any payload is read or allocated.
// A max <= 0 means MaxMessageBytes.
func DecodeFrameLimit(r io.Reader, max int) ([]byte, bool, error) {
	if max <= 0 {
		max = MaxMessageBytes
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false, err
	}
	if hdr[0] > 1 {
		return nil, false, kernel.ErrMalformed
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if uint64(n) > uint64(max) {
		return nil, false, fmt.Errorf("%w: grpc message %d bytes exceeds limit %d", kernel.ErrTooLarge, n, max)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, false, err
	}
	return msg, hdr[0] == 1, nil
}

// DecodeFrame is Options.DecodeFrameLimit with the configured limit.
func (o Options) DecodeFrame(r io.Reader) ([]byte, bool, error) {
	return DecodeFrameLimit(r, o.limit())
}

// CompressMessage gzip-compresses one message payload (the bytes carried
// inside a frame whose compressed flag is set).
func CompressMessage(msg []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(msg); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecompressMessage gunzips one message payload, refusing output larger
// than max bytes (kernel.ErrTooLarge) so a small frame cannot expand
// without bound. A max <= 0 means MaxMessageBytes.
func DecompressMessage(msg []byte, max int) ([]byte, error) {
	if max <= 0 {
		max = MaxMessageBytes
	}
	r, err := gzip.NewReader(bytes.NewReader(msg))
	if err != nil {
		return nil, fmt.Errorf("%w: grpc gzip message: %v", kernel.ErrMalformed, err)
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: grpc gzip message: %v", kernel.ErrMalformed, err)
	}
	if len(out) > max {
		return nil, fmt.Errorf("%w: grpc decompressed message exceeds limit %d", kernel.ErrTooLarge, max)
	}
	return out, nil
}

// EncodeGzipFrame gzip-compresses msg and frames it with the compressed
// flag set. The compressed payload must fit MaxMessageBytes.
func EncodeGzipFrame(msg []byte) ([]byte, error) {
	return Options{}.EncodeGzipFrame(msg)
}

// EncodeGzipFrame is EncodeGzipFrame with the configured limit applied
// to the compressed payload.
func (o Options) EncodeGzipFrame(msg []byte) ([]byte, error) {
	comp, err := CompressMessage(msg)
	if err != nil {
		return nil, err
	}
	return EncodeFrameChecked(comp, true, o.limit())
}

// DecodeGzipFrame reads one frame and returns the plain message: frames
// with the compressed flag set are gunzipped, plain frames pass through.
// Both the wire payload and the decompressed size are capped at
// MaxMessageBytes.
func DecodeGzipFrame(r io.Reader) ([]byte, error) {
	return DecodeGzipFrameLimit(r, MaxMessageBytes)
}

// DecodeGzipFrameLimit is DecodeGzipFrame with a caller-chosen limit
// applied to both the wire payload and the decompressed size. A max
// <= 0 means MaxMessageBytes.
func DecodeGzipFrameLimit(r io.Reader, max int) ([]byte, error) {
	msg, compressed, err := DecodeFrameLimit(r, max)
	if err != nil {
		return nil, err
	}
	if !compressed {
		return msg, nil
	}
	return DecompressMessage(msg, max)
}

// DecodeGzipFrame is DecodeGzipFrameLimit with the configured limit.
func (o Options) DecodeGzipFrame(r io.Reader) ([]byte, error) {
	return DecodeGzipFrameLimit(r, o.limit())
}

// ---- grpc-timeout deadline metadata ----

// timeoutUnits maps the grpc-timeout unit suffix to its duration. Note
// the spec's casing: M is minutes, m is milliseconds.
var timeoutUnits = []struct {
	suffix byte
	d      time.Duration
}{
	{'H', time.Hour},
	{'M', time.Minute},
	{'S', time.Second},
	{'m', time.Millisecond},
	{'u', time.Microsecond},
	{'n', time.Nanosecond},
}

// ParseTimeout parses a grpc-timeout header value: 1-8 decimal digits
// followed by one unit suffix (H hours, M minutes, S seconds,
// m milliseconds, u microseconds, n nanoseconds), per the gRPC HTTP/2
// spec. Values too large for time.Duration saturate at the maximum
// duration instead of overflowing.
func ParseTimeout(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || len(s) > 9 {
		return 0, kernel.ErrMalformed
	}
	unit := s[len(s)-1]
	digits := s[:len(s)-1]
	var mult time.Duration
	for _, u := range timeoutUnits {
		if u.suffix == unit {
			mult = u.d
			break
		}
	}
	if mult == 0 {
		return 0, kernel.ErrMalformed
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, kernel.ErrMalformed
	}
	if n > uint64(math.MaxInt64)/uint64(mult) {
		return time.Duration(math.MaxInt64), nil
	}
	return time.Duration(n) * mult, nil
}

// FormatTimeout renders d as a grpc-timeout header value. It picks the
// largest unit that represents d exactly within the spec's 8-digit
// limit; when no exact form fits, it rounds up to the smallest unit
// that fits, so the encoded deadline is never shorter than d. A
// non-positive d formats as "0n".
func FormatTimeout(d time.Duration) string {
	if d <= 0 {
		return "0n"
	}
	for _, u := range timeoutUnits {
		if d%u.d == 0 {
			if q := d / u.d; q <= 99999999 {
				return strconv.FormatInt(int64(q), 10) + string(u.suffix)
			}
		}
	}
	// No exact form fits in 8 digits: round up in the finest unit that
	// fits (iterating coarse-to-fine keeps the last fitting unit).
	best := ""
	for _, u := range timeoutUnits {
		q := (d + u.d - 1) / u.d
		if q <= 99999999 {
			best = strconv.FormatInt(int64(q), 10) + string(u.suffix)
		}
	}
	return best
}

// EncodeTimeoutMetadata builds the grpc-timeout metadata entry for d.
func EncodeTimeoutMetadata(d time.Duration) map[string]string {
	return map[string]string{"grpc-timeout": FormatTimeout(d)}
}

// ParseTimeoutMetadata extracts and parses grpc-timeout from metadata.
// The bool reports whether the header was present at all.
func ParseTimeoutMetadata(md map[string]string) (time.Duration, bool, error) {
	v, ok := md["grpc-timeout"]
	if !ok {
		return 0, false, nil
	}
	d, err := ParseTimeout(v)
	if err != nil {
		return 0, true, err
	}
	return d, true, nil
}

// ---- service registry (reflection-style listing, codec level only) ----

// Service is one registered service and its method names.
type Service struct {
	Name    string
	Methods []string
}

// Registry is a concurrency-safe catalogue of services and file
// descriptors. ServeH2WithOptions uses it for grpc.reflection.v1
// (list_services, file_by_filename, file_containing_symbol) and for
// rejecting unregistered services/methods.
type Registry struct {
	mu       sync.RWMutex
	services map[string][]string
	files    map[string]FileDescriptor
	symbols  map[string]string // symbol (service) -> filename
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{services: map[string][]string{}}
}

// RegisterService adds (or replaces) a service and its methods. Names
// must be non-empty and contain no whitespace or '/'; method names are
// deduplicated, order preserved.
func (r *Registry) RegisterService(name string, methods ...string) error {
	if !validName(name) {
		return fmt.Errorf("%w: grpc service name %q", kernel.ErrMalformed, name)
	}
	seen := map[string]bool{}
	ms := make([]string, 0, len(methods))
	for _, m := range methods {
		if !validName(m) {
			return fmt.Errorf("%w: grpc method name %q", kernel.ErrMalformed, m)
		}
		if !seen[m] {
			seen[m] = true
			ms = append(ms, m)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.services == nil {
		r.services = map[string][]string{}
	}
	r.services[name] = ms
	return nil
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	return !strings.ContainsAny(s, " \t\r\n/")
}

// ListServices returns the registered services sorted by name, with
// method lists copied so callers cannot mutate the registry.
func (r *Registry) ListServices() []Service {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.services))
	for name := range r.services {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Service, 0, len(names))
	for _, name := range names {
		out = append(out, Service{Name: name, Methods: append([]string(nil), r.services[name]...)})
	}
	return out
}

// LookupService returns one registered service by name.
func (r *Registry) LookupService(name string) (Service, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ms, ok := r.services[name]
	if !ok {
		return Service{}, false
	}
	return Service{Name: name, Methods: append([]string(nil), ms...)}, true
}

// EncodeListServices encodes the service names (sorted) as a sequence of
// length-prefixed strings: [u32be length][name bytes] repeated. This is
// a documented codec-level format, not the grpc.reflection.v1 protobuf.
func (r *Registry) EncodeListServices() []byte {
	services := r.ListServices()
	names := make([]string, len(services))
	for i, s := range services {
		names[i] = s.Name
	}
	return EncodeServiceList(names)
}

// EncodeServiceList encodes names as [u32be length][bytes] repeated.
func EncodeServiceList(names []string) []byte {
	var buf bytes.Buffer
	var lenBuf [4]byte
	for _, name := range names {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(name)))
		buf.Write(lenBuf[:])
		buf.WriteString(name)
	}
	return buf.Bytes()
}

// DecodeServiceList parses EncodeServiceList output. Truncated or
// oversized entries error instead of allocating on trust.
func DecodeServiceList(b []byte) ([]string, error) {
	var names []string
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, kernel.ErrMalformed
		}
		n := binary.BigEndian.Uint32(b[:4])
		b = b[4:]
		if uint64(n) > uint64(len(b)) || n > MaxMessageBytes {
			return nil, kernel.ErrMalformed
		}
		names = append(names, string(b[:n]))
		b = b[n:]
	}
	return names, nil
}

// FileDescriptor is one registered .proto file for reflection:
// Proto is the serialized google.protobuf.FileDescriptorProto
// (opaque to this package — produced by protoc or hand-encoded by
// the caller), Dependencies are filenames of imported files, and
// Services are the fully-qualified service names defined in it
// (used for file_containing_symbol).
type FileDescriptor struct {
	Filename     string
	Proto        []byte
	Dependencies []string
	Services     []string
}

// RegisterFile adds (or replaces) a file descriptor for reflection.
// The proto bytes are copied.
func (r *Registry) RegisterFile(fd FileDescriptor) error {
	if fd.Filename == "" || strings.ContainsAny(fd.Filename, " \t\r\n") {
		return fmt.Errorf("%w: grpc descriptor filename %q", kernel.ErrMalformed, fd.Filename)
	}
	if len(fd.Proto) == 0 {
		return fmt.Errorf("%w: grpc descriptor %q has empty proto bytes", kernel.ErrMalformed, fd.Filename)
	}
	for _, svc := range fd.Services {
		if !validName(svc) {
			return fmt.Errorf("%w: grpc service name %q", kernel.ErrMalformed, svc)
		}
	}
	fd.Proto = append([]byte(nil), fd.Proto...)
	fd.Dependencies = append([]string(nil), fd.Dependencies...)
	fd.Services = append([]string(nil), fd.Services...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.files == nil {
		r.files = map[string]FileDescriptor{}
	}
	if r.symbols == nil {
		r.symbols = map[string]string{}
	}
	r.files[fd.Filename] = fd
	for _, svc := range fd.Services {
		r.symbols[svc] = fd.Filename
	}
	return nil
}

// RegisterFileDescriptor is RegisterFile without dependencies.
func (r *Registry) RegisterFileDescriptor(filename string, proto []byte, services ...string) error {
	return r.RegisterFile(FileDescriptor{Filename: filename, Proto: proto, Services: services})
}

// LookupFile returns a registered file descriptor by filename.
func (r *Registry) LookupFile(filename string) (FileDescriptor, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	fd, ok := r.files[filename]
	if !ok {
		return FileDescriptor{}, false
	}
	fd.Proto = append([]byte(nil), fd.Proto...)
	fd.Dependencies = append([]string(nil), fd.Dependencies...)
	fd.Services = append([]string(nil), fd.Services...)
	return fd, true
}

// FileForSymbol returns the descriptor defining a symbol (service
// name, or service.method whose service is registered).
func (r *Registry) FileForSymbol(symbol string) (FileDescriptor, bool) {
	r.mu.RLock()
	filename, ok := r.symbols[symbol]
	if !ok {
		if i := strings.LastIndex(symbol, "."); i > 0 {
			filename, ok = r.symbols[symbol[:i]]
		}
	}
	r.mu.RUnlock()
	if !ok {
		return FileDescriptor{}, false
	}
	return r.LookupFile(filename)
}

// descriptorClosure returns the serialized descriptors for filename
// plus its transitive registered dependencies (breadth-first,
// deduplicated; unregistered dependencies are skipped, not invented).
func (r *Registry) descriptorClosure(filename string) ([][]byte, bool) {
	if _, ok := r.LookupFile(filename); !ok {
		return nil, false
	}
	var out [][]byte
	seen := map[string]bool{}
	queue := []string{filename}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		fd, ok := r.LookupFile(name)
		if !ok {
			continue
		}
		out = append(out, fd.Proto)
		queue = append(queue, fd.Dependencies...)
	}
	return out, true
}
