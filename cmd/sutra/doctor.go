package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/definitions"
)

// sutra doctor: environment + oracle-tool + catalog health report.
//
// It only ever runs version/help flags on oracle tools (never a network
// operation), probes UDP on 127.0.0.1, and validates the embedded
// definition catalog with ValidateFull. Missing oracle tools are
// reported, not fatal: exit is 0 unless the catalog itself is invalid.

const doctorUsage = `usage: sutra doctor [--json]

Report Go/OS/arch, oracle tool presence+version, a UDP loopback
echo probe, and definition-catalog ValidateFull health.
Exit 0 unless the catalog is invalid; missing oracle tools are
reported but not fatal.
`

type doctorTool struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"` // e.g. curl HTTP/3 support
}

type doctorCatalog struct {
	Definitions int                 `json:"definitions"`
	Valid       int                 `json:"valid"`
	Invalid     int                 `json:"invalid"`
	Issues      int                 `json:"issues"`
	Problems    map[string][]string `json:"problems,omitempty"` // name -> ValidateFull issues
}

type doctorReport struct {
	SutraVersion         string        `json:"sutra_version"`
	GoVersion            string        `json:"go_version"`
	OS                   string        `json:"os"`
	Arch                 string        `json:"arch"`
	NumCPU               int           `json:"num_cpu"`
	Catalog              doctorCatalog `json:"catalog"`
	ProtocolPackages     *int          `json:"protocol_packages"` // null if not determinable
	ProtocolPackagesNote string        `json:"protocol_packages_note,omitempty"`
	UDPLoopback          string        `json:"udp_loopback"` // "ok" | "blocked"
	UDPLoopbackDetail    string        `json:"udp_loopback_detail,omitempty"`
	OracleTools          []doctorTool  `json:"oracle_tools"`
	OracleToolsPresent   int           `json:"oracle_tools_present"`
	OracleToolsTotal     int           `json:"oracle_tools_total"`
	CatalogValid         bool          `json:"catalog_valid"`
}

// oracleToolSpec: candidates are tried in order (first found wins);
// versionArgs must be side-effect-free (version/help only).
type oracleToolSpec struct {
	name       string
	candidates []string
	versionArg []string
}

var oracleTools = []oracleToolSpec{
	{"redis-cli", []string{"redis-cli"}, []string{"--version"}},
	{"mosquitto_pub", []string{"mosquitto_pub"}, []string{"--help"}},
	{"aws", []string{"aws"}, []string{"--version"}},
	{"psql", []string{"psql"}, []string{"--version"}},
	{"mysql", []string{"mysql"}, []string{"--version"}},
	{"mongosh", []string{"mongosh"}, []string{"--version"}},
	{"kcat", []string{"kcat", "kafkacat"}, []string{"-V"}},
	{"grpcurl", []string{"grpcurl"}, []string{"-version"}},
	{"wg", []string{"wg"}, []string{"--version"}},
	{"curl", []string{"curl"}, []string{"--version"}},
	{"dig", []string{"dig"}, []string{"-v"}},
	{"openssl", []string{"openssl"}, []string{"version"}},
	{"ssh", []string{"ssh"}, []string{"-V"}},
	{"sftp", []string{"sftp"}, []string{"-h"}},
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	for _, a := range args {
		switch a {
		case "--json", "-json":
			jsonOut = true
		case "--help", "-h", "help":
			fmt.Fprint(stdout, doctorUsage)
			return 0
		default:
			fmt.Fprintf(stderr, "sutra: unknown doctor flag %q\n%s", a, doctorUsage)
			return 2
		}
	}
	rep := collectDoctor()
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "sutra: doctor: %v\n", err)
			return 1
		}
	} else {
		printDoctor(stdout, rep)
	}
	if !rep.CatalogValid {
		return 1
	}
	return 0
}

func collectDoctor() doctorReport {
	rep := doctorReport{
		SutraVersion: version,
		GoVersion:    runtime.Version(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		NumCPU:       runtime.NumCPU(),
	}

	// Catalog: count + ValidateFull summary.
	defs := definitions.All()
	rep.Catalog.Definitions = len(defs)
	for _, d := range defs {
		if issues := d.ValidateFull(); len(issues) > 0 {
			rep.Catalog.Invalid++
			rep.Catalog.Issues += len(issues)
			if rep.Catalog.Problems == nil {
				rep.Catalog.Problems = map[string][]string{}
			}
			rep.Catalog.Problems[d.Name] = issues
		} else {
			rep.Catalog.Valid++
		}
	}
	rep.CatalogValid = len(defs) > 0 && rep.Catalog.Invalid == 0

	if n, note, ok := countProtocolPackages(); ok {
		rep.ProtocolPackages = &n
		rep.ProtocolPackagesNote = note
	} else {
		rep.ProtocolPackagesNote = note
	}

	rep.UDPLoopback, rep.UDPLoopbackDetail = probeUDPLoopback()
	rep.OracleTools = probeOracleTools()
	rep.OracleToolsTotal = len(rep.OracleTools)
	for _, t := range rep.OracleTools {
		if t.Present {
			rep.OracleToolsPresent++
		}
	}
	return rep
}

// probeUDPLoopback sends one datagram to an echo socket it binds itself
// on 127.0.0.1 and waits briefly for the reply. "blocked" covers bind
// refusal, send failure, and reply timeout (sandbox/firewall UDP drops
// usually surface as the last of these).
func probeUDPLoopback() (status, detail string) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "blocked", "listen 127.0.0.1: " + err.Error()
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 64)
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := server.ReadFrom(buf)
		if err == nil {
			_, _ = server.WriteTo(buf[:n], addr)
		}
	}()

	client, err := net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		return "blocked", "dial " + server.LocalAddr().String() + ": " + err.Error()
	}
	defer client.Close()
	payload := []byte("sutra-doctor")
	start := time.Now()
	_ = client.SetDeadline(start.Add(500 * time.Millisecond))
	if _, err := client.Write(payload); err != nil {
		return "blocked", "send: " + err.Error()
	}
	buf := make([]byte, 64)
	n, err := client.Read(buf)
	if err != nil {
		return "blocked", "no echo within 500ms: " + err.Error()
	}
	if string(buf[:n]) != string(payload) {
		return "blocked", fmt.Sprintf("echo mismatch: got %q", buf[:n])
	}
	return "ok", fmt.Sprintf("echo on %s in %s", server.LocalAddr(), time.Since(start).Round(time.Microsecond))
}

// probeOracleTools checks presence via PATH and runs each tool's
// version flag with a short timeout, in parallel so a hanging tool
// cannot stall the report. Version commands that exit non-zero
// (ssh -V, mosquitto_pub --help on some builds) still count: only
// their output is read.
func probeOracleTools() []doctorTool {
	out := make([]doctorTool, len(oracleTools))
	var wg sync.WaitGroup
	for i, spec := range oracleTools {
		wg.Add(1)
		go func(i int, spec oracleToolSpec) {
			defer wg.Done()
			out[i] = probeOracleTool(spec)
		}(i, spec)
	}
	wg.Wait()
	return out
}

func probeOracleTool(spec oracleToolSpec) doctorTool {
	t := doctorTool{Name: spec.name}
	var path string
	for _, cand := range spec.candidates {
		if p, err := exec.LookPath(cand); err == nil {
			path = p
			if cand != spec.name {
				t.Detail = "found as " + cand
			}
			break
		}
	}
	if path == "" {
		return t
	}
	t.Present = true
	t.Path = path

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, _ := exec.CommandContext(ctx, path, spec.versionArg...).CombinedOutput()
	text := string(raw)
	if ctx.Err() != nil {
		t.Version = "unknown (version probe timed out)"
		return t
	}
	t.Version = extractVersionLine(text)
	if spec.name == "curl" {
		if curlHasHTTP3(text) {
			t.Detail = joinDetail(t.Detail, "http3: yes")
		} else {
			t.Detail = joinDetail(t.Detail, "http3: no (not in curl --version features)")
		}
	}
	if spec.name == "sftp" && (t.Version == "" || strings.HasPrefix(strings.ToLower(t.Version), "usage")) {
		// sftp has no version flag; it ships with OpenSSH (see ssh row).
		t.Version = "OpenSSH (no sftp version flag; see ssh)"
	}
	return t
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// extractVersionLine picks the most version-like line from the first
// few lines of version/help output.
func extractVersionLine(text string) string {
	lines := strings.Split(text, "\n")
	first := ""
	for i, line := range lines {
		if i >= 8 {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if first == "" {
			first = line
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "version") || hasVersionNumber(line) {
			return truncate(line, 120)
		}
	}
	return truncate(first, 120)
}

func hasVersionNumber(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' && s[i+1] == '.' && s[i+2] >= '0' && s[i+2] <= '9' {
			return true
		}
	}
	return false
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}

// curlHasHTTP3 reads `curl --version` output: the Features line lists
// HTTP3 when built with an HTTP/3 backend (ngtcp2/quiche names also
// appear in the Protocols/libraries lines on some builds).
func curlHasHTTP3(versionOutput string) bool {
	upper := strings.ToUpper(versionOutput)
	return strings.Contains(upper, "HTTP3") ||
		strings.Contains(upper, "NGTCP2") ||
		strings.Contains(upper, "QUICHE")
}

// countProtocolPackages counts protocols/<pkg> directories holding Go
// source, but only when a Sutra source tree is discoverable from the
// working directory or the executable location. A standalone binary
// cannot know the count, so it reports not-determinable rather than a
// stale hardcoded number.
func countProtocolPackages() (int, string, bool) {
	var starts []string
	if cwd, err := os.Getwd(); err == nil {
		starts = append(starts, cwd)
	}
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	seen := map[string]bool{}
	for _, start := range starts {
		dir := start
		for depth := 0; depth < 10; depth++ {
			if !seen[dir] {
				seen[dir] = true
				if n, ok := countProtocolPackagesAt(dir); ok {
					return n, "counted in source tree at " + dir, true
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return 0, "not determinable from the binary alone (run inside the sutra source tree)", false
}

func countProtocolPackagesAt(root string) (int, bool) {
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil || !strings.Contains(string(gomod), "module github.com/oarkflow/sutra") {
		return 0, false
	}
	entries, err := os.ReadDir(filepath.Join(root, "protocols"))
	if err != nil {
		return 0, false
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, "protocols", e.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			if strings.HasSuffix(f.Name(), ".go") && !strings.HasSuffix(f.Name(), "_test.go") {
				n++
				break
			}
		}
	}
	return n, true
}

func printDoctor(w io.Writer, rep doctorReport) {
	fmt.Fprintf(w, "sutra doctor — sutra %s\n\n", rep.SutraVersion)

	fmt.Fprintln(w, "environment")
	fmt.Fprintf(w, "  %-22s %s\n", "go", rep.GoVersion)
	fmt.Fprintf(w, "  %-22s %s/%s (%d cpu)\n", "os/arch", rep.OS, rep.Arch, rep.NumCPU)
	fmt.Fprintf(w, "  %-22s %s (%s)\n", "udp loopback", rep.UDPLoopback, rep.UDPLoopbackDetail)

	fmt.Fprintln(w, "\ncatalog")
	fmt.Fprintf(w, "  %-22s %d (%d valid, %d invalid, %d issues)\n",
		"definitions", rep.Catalog.Definitions, rep.Catalog.Valid, rep.Catalog.Invalid, rep.Catalog.Issues)
	if rep.ProtocolPackages != nil {
		fmt.Fprintf(w, "  %-22s %d (%s)\n", "protocol packages", *rep.ProtocolPackages, rep.ProtocolPackagesNote)
	} else {
		fmt.Fprintf(w, "  %-22s unknown (%s)\n", "protocol packages", rep.ProtocolPackagesNote)
	}
	if len(rep.Catalog.Problems) > 0 {
		names := make([]string, 0, len(rep.Catalog.Problems))
		for name := range rep.Catalog.Problems {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, issue := range rep.Catalog.Problems[name] {
				fmt.Fprintf(w, "  INVALID %-16s %s\n", name, issue)
			}
		}
	}

	fmt.Fprintf(w, "\noracle tools (%d/%d present; missing is not fatal)\n",
		rep.OracleToolsPresent, rep.OracleToolsTotal)
	for _, t := range rep.OracleTools {
		if !t.Present {
			fmt.Fprintf(w, "  %-16s missing\n", t.Name)
			continue
		}
		line := t.Version
		if line == "" {
			line = "present (version unknown)"
		}
		if t.Detail != "" {
			line += "  [" + t.Detail + "]"
		}
		fmt.Fprintf(w, "  %-16s %s\n", t.Name, line)
	}

	fmt.Fprintln(w)
	if rep.CatalogValid {
		fmt.Fprintln(w, "doctor: catalog valid")
	} else {
		fmt.Fprintln(w, "doctor: CATALOG INVALID (see above)")
	}
}
