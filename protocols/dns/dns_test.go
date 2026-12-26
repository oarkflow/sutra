package dns

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func handler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation != "control.resolve" || len(in.Args) == 0 || in.Args[0] != "A" {
			panic("bad interaction")
		}
		if in.Target == "example.test" {
			return kernel.TextReply("192.0.2.7"), nil
		}
		return nil, kernel.ErrNotFound
	})
}

func buildQuery(id uint16, name string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	return append(pkt, 0, 0, TypeA, 0, 1)
}

// NOTE: UDP loopback replies are blocked in the build sandbox (EPERM on
// unconnected sendto). Wire bytes are driven through handle() here;
// Serve/QueryA loopback needs verification on unrestricted hardware.
func TestResolveWireBytes(t *testing.T) {
	resp := handle(buildQuery(0x1234, "example.test"), handler())
	if resp == nil || binary.BigEndian.Uint16(resp[0:2]) != 0x1234 {
		t.Fatal("bad response id")
	}
	if resp[3]&0xF != 0 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("rcode/ancount %d %d", resp[3]&0xF, binary.BigEndian.Uint16(resp[6:8]))
	}
	ip := net.IP(resp[len(resp)-4:]).String()
	if ip != "192.0.2.7" {
		t.Fatalf("answer ip %s", ip)
	}
	// answer name must be compression pointer 0xC00C
	_, end, err := decodeName(resp, 12)
	if err != nil {
		t.Fatal(err)
	}
	if resp[end+4] != 0xC0 || resp[end+5] != 0x0C {
		t.Fatal("missing compression pointer")
	}
}

func TestNXDOMAINWireBytes(t *testing.T) {
	resp := handle(buildQuery(7, "missing.test"), handler())
	if resp == nil || resp[3]&0xF != 3 {
		t.Fatalf("expected NXDOMAIN rcode 3, got %v", resp)
	}
}

func TestServeBinds(t *testing.T) {
	conn, err := Serve("127.0.0.1:0", handler())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestParseMalformed(t *testing.T) {
	if _, err := parseQuery([]byte{1, 2, 3}); err == nil {
		t.Fatal("short packet should error")
	}
	pkt := make([]byte, 12)
	pkt[5] = 1
	pkt = append(pkt, 0xC0, 0x0C, 0, 1, 0, 1)
	if _, err := parseQuery(pkt); err == nil {
		t.Fatal("pointer loop should error")
	}
}

// ---- v0.2.0: TCP, AAAA/TXT/MX/CNAME/NS, EDNS0, truncation ----

func buildQueryType(id uint16, name string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	encoded, _ := encodeName(name)
	pkt = append(pkt, encoded...)
	return append(pkt, byte(qtype>>8), byte(qtype), 0, 1)
}

func appendOPT(pkt []byte, udpSize, version int) []byte {
	binary.BigEndian.PutUint16(pkt[10:12], binary.BigEndian.Uint16(pkt[10:12])+1)
	rr := []byte{0, 0, TypeOPT, byte(udpSize >> 8), byte(udpSize)}
	var ttl [4]byte
	binary.BigEndian.PutUint32(ttl[:], uint32(version)<<16)
	rr = append(rr, ttl[:]...)
	return append(pkt, append(rr, 0, 0)...)
}

type parsedRR struct {
	typ   uint16
	class uint16
	ttl   uint32
	rdata []byte
}

// parseSections walks question + answer + additional sections of a response.
func parseSections(t *testing.T, resp []byte) (answers, additional []parsedRR) {
	t.Helper()
	if len(resp) < 12 {
		t.Fatal("short response")
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	ar := int(binary.BigEndian.Uint16(resp[10:12]))
	pos := 12
	for i := 0; i < qd; i++ {
		_, end, err := decodeName(resp, pos)
		if err != nil {
			t.Fatal(err)
		}
		pos = end + 4
	}
	read := func(n int) []parsedRR {
		var out []parsedRR
		for i := 0; i < n; i++ {
			_, end, err := decodeName(resp, pos)
			if err != nil || end+10 > len(resp) {
				t.Fatalf("bad RR at %d: %v", pos, err)
			}
			rdlen := int(binary.BigEndian.Uint16(resp[end+8 : end+10]))
			out = append(out, parsedRR{
				typ:   binary.BigEndian.Uint16(resp[end : end+2]),
				class: binary.BigEndian.Uint16(resp[end+2 : end+4]),
				ttl:   binary.BigEndian.Uint32(resp[end+4 : end+8]),
				rdata: resp[end+10 : end+10+rdlen],
			})
			pos = end + 10 + rdlen
		}
		return out
	}
	answers = read(an)
	additional = read(ar)
	if pos != len(resp) {
		t.Fatalf("trailing %d bytes", len(resp)-pos)
	}
	return answers, additional
}

func rcodeOf(resp []byte) int { return int(resp[3] & 0xF) }

// typedHandler answers per qtype from a fixed table.
func typedHandler() kernel.Handler {
	table := map[string]string{
		"A":     "192.0.2.7\n192.0.2.8",
		"AAAA":  "2001:db8::7",
		"CNAME": "real.example.test",
		"NS":    "ns1.example.test\nns2.example.test",
		"MX":    "10 mail.example.test\n20 mail2.example.test",
		"TXT":   "v=spf1 -all\nhello world",
	}
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Target != "example.test" {
			return nil, kernel.ErrNotFound
		}
		body, ok := table[in.Args[0]]
		if !ok {
			return &kernel.Reply{Status: 200}, nil
		}
		return kernel.TextReply(body), nil
	})
}

func TestRecordTypesWireBytes(t *testing.T) {
	h := typedHandler()

	resp := handle(buildQueryType(1, "example.test", TypeA), h)
	answers, _ := parseSections(t, resp)
	if len(answers) != 2 || net.IP(answers[1].rdata).String() != "192.0.2.8" {
		t.Fatalf("multi-A answers %+v", answers)
	}

	resp = handle(buildQueryType(2, "example.test", TypeAAAA), h)
	answers, _ = parseSections(t, resp)
	if len(answers) != 1 || answers[0].typ != TypeAAAA || len(answers[0].rdata) != 16 ||
		net.IP(answers[0].rdata).String() != "2001:db8::7" {
		t.Fatalf("AAAA answer %+v", answers)
	}

	resp = handle(buildQueryType(3, "example.test", TypeCNAME), h)
	answers, _ = parseSections(t, resp)
	// RDATA is an uncompressed name; decode it standalone.
	cname, _, err := decodeName(answers[0].rdata, 0)
	if err != nil || answers[0].typ != TypeCNAME || cname != "real.example.test" {
		t.Fatalf("CNAME %q err %v", cname, err)
	}

	resp = handle(buildQueryType(4, "example.test", TypeMX), h)
	answers, _ = parseSections(t, resp)
	if len(answers) != 2 {
		t.Fatalf("MX answers %d", len(answers))
	}
	if pref := binary.BigEndian.Uint16(answers[0].rdata[:2]); pref != 10 {
		t.Fatalf("MX pref %d", pref)
	}
	host, _, err := decodeName(answers[1].rdata, 2)
	if err != nil || host != "mail2.example.test" ||
		binary.BigEndian.Uint16(answers[1].rdata[:2]) != 20 {
		t.Fatalf("MX2 %q err %v", host, err)
	}

	resp = handle(buildQueryType(5, "example.test", TypeTXT), h)
	answers, _ = parseSections(t, resp)
	if len(answers) != 2 || answers[0].rdata[0] != 11 ||
		string(answers[0].rdata[1:]) != "v=spf1 -all" ||
		string(answers[1].rdata[1:]) != "hello world" {
		t.Fatalf("TXT answers %q %q", answers[0].rdata, answers[1].rdata)
	}

	resp = handle(buildQueryType(6, "example.test", TypeNS), h)
	answers, _ = parseSections(t, resp)
	if len(answers) != 2 || answers[0].typ != TypeNS {
		t.Fatalf("NS answers %+v", answers)
	}
}

func TestBadBodyServfailAndTTL(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Args[0] {
		case "AAAA":
			return kernel.TextReply("192.0.2.7"), nil // v4 for AAAA
		case "MX":
			return kernel.TextReply("notanumber mail.example.test"), nil
		case "A":
			return &kernel.Reply{Status: 200, Body: []byte("192.0.2.9"),
				Metadata: map[string]string{"ttl": "300"}}, nil
		}
		return nil, kernel.ErrNotFound
	})
	if resp := handle(buildQueryType(1, "x.test", TypeAAAA), h); rcodeOf(resp) != rcodeServFail {
		t.Fatalf("bad AAAA rcode %d", rcodeOf(resp))
	}
	if resp := handle(buildQueryType(2, "x.test", TypeMX), h); rcodeOf(resp) != rcodeServFail {
		t.Fatalf("bad MX rcode %d", rcodeOf(resp))
	}
	answers, _ := parseSections(t, handle(buildQueryType(3, "x.test", TypeA), h))
	if len(answers) != 1 || answers[0].ttl != 300 {
		t.Fatalf("ttl override %+v", answers)
	}
}

func TestEDNS0(t *testing.T) {
	h := typedHandler()
	// OPT with 1232: response carries OPT (our size, version 0), answer ok.
	resp := handle(appendOPT(buildQueryType(9, "example.test", TypeA), 1232, 0), h)
	answers, additional := parseSections(t, resp)
	if rcodeOf(resp) != 0 || len(answers) != 2 {
		t.Fatalf("edns answer rcode %d answers %d", rcodeOf(resp), len(answers))
	}
	if len(additional) != 1 || additional[0].typ != TypeOPT ||
		additional[0].class != ourEDNSSize || additional[0].ttl != 0 {
		t.Fatalf("response OPT %+v", additional)
	}
	// Version 1 -> BADVERS: header rcode 0, extended rcode 1 in OPT TTL.
	resp = handle(appendOPT(buildQueryType(10, "example.test", TypeA), 1232, 1), h)
	answers, additional = parseSections(t, resp)
	if rcodeOf(resp) != 0 || len(answers) != 0 || len(additional) != 1 ||
		additional[0].ttl>>24 != extRcodeBadVers {
		t.Fatalf("BADVERS rcode %d answers %d opt %+v", rcodeOf(resp), len(answers), additional)
	}
	// Two OPT records -> FORMERR.
	pkt := appendOPT(buildQueryType(11, "example.test", TypeA), 1232, 0)
	pkt = appendOPT(pkt, 1232, 0)
	if resp := handle(pkt, h); rcodeOf(resp) != rcodeFormErr {
		t.Fatalf("double OPT rcode %d, want FORMERR", rcodeOf(resp))
	}
}

func TestTruncation(t *testing.T) {
	var lines []string
	for i := 0; i < 100; i++ {
		lines = append(lines, "192.0.2.7")
	}
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.TextReply(strings.Join(lines, "\n")), nil
	})
	// No EDNS0: capped at 512, TC set, some answers present.
	resp := handle(buildQueryType(1, "example.test", TypeA), h)
	if len(resp) > 512 {
		t.Fatalf("UDP response %d bytes > 512", len(resp))
	}
	if resp[2]&0x02 == 0 {
		t.Fatal("TC bit not set on truncated response")
	}
	answers, _ := parseSections(t, resp)
	if len(answers) == 0 || len(answers) >= 100 {
		t.Fatalf("truncated answers %d", len(answers))
	}
	// EDNS0 4096: everything fits, no TC, OPT present.
	resp = handle(appendOPT(buildQueryType(2, "example.test", TypeA), 4096, 0), h)
	if resp[2]&0x02 != 0 {
		t.Fatal("TC set despite EDNS0 room")
	}
	answers, additional := parseSections(t, resp)
	if len(answers) != 100 || len(additional) != 1 {
		t.Fatalf("EDNS answers %d additional %d", len(answers), len(additional))
	}
	// TCP path never truncates, even without EDNS0.
	resp = handleTCP(buildQueryType(3, "example.test", TypeA), h)
	if resp[2]&0x02 != 0 {
		t.Fatal("TC set on TCP response")
	}
	answers, _ = parseSections(t, resp)
	if len(answers) != 100 {
		t.Fatalf("TCP answers %d", len(answers))
	}
}

func TestMultipleQuestionsFormErr(t *testing.T) {
	h := typedHandler()
	pkt := buildQueryType(1, "example.test", TypeA)
	binary.BigEndian.PutUint16(pkt[4:6], 2) // claim two questions
	resp := handle(pkt, h)
	if resp == nil || rcodeOf(resp) != rcodeFormErr {
		t.Fatalf("two questions rcode %v, want FORMERR", resp)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 1 {
		t.Fatal("FORMERR must echo ID")
	}
	pkt = buildQueryType(2, "example.test", TypeA)
	binary.BigEndian.PutUint16(pkt[4:6], 0)
	if resp := handle(pkt, h); rcodeOf(resp) != rcodeFormErr {
		t.Fatalf("zero questions rcode %d, want FORMERR", rcodeOf(resp))
	}
}

func TestNotImpAndRefused(t *testing.T) {
	h := typedHandler()
	if resp := handle(buildQueryType(1, "example.test", 99), h); rcodeOf(resp) != rcodeNotImp {
		t.Fatalf("unknown qtype rcode %d, want NOTIMP", rcodeOf(resp))
	}
	pkt := buildQueryType(2, "example.test", TypeA)
	pkt[len(pkt)-1] = 3 // qclass CH
	if resp := handle(pkt, h); rcodeOf(resp) != rcodeRefused {
		t.Fatalf("qclass CH rcode %d, want REFUSED", rcodeOf(resp))
	}
	pkt = buildQueryType(3, "example.test", TypeA)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0900) // opcode 1 + RD
	if resp := handle(pkt, h); rcodeOf(resp) != rcodeNotImp {
		t.Fatalf("opcode 1 rcode %d, want NOTIMP", rcodeOf(resp))
	}
}

// TCP loopback is not blocked in the sandbox (only unconnected UDP sendto
// is), so ServeTCP is exercised over a real connection here.
func TestServeTCP(t *testing.T) {
	ln, err := ServeTCP("127.0.0.1:0", typedHandler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Two sequential queries on one connection.
	for _, q := range []struct {
		id    uint16
		qtype uint16
		typ   uint16
	}{{21, TypeA, TypeA}, {22, TypeTXT, TypeTXT}} {
		pkt := buildQueryType(q.id, "example.test", q.qtype)
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkt)))
		if _, err := conn.Write(append(lenBuf[:], pkt...)); err != nil {
			t.Fatal(err)
		}
		if _, err := readFull(conn, lenBuf[:]); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := readFull(conn, resp); err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(resp[0:2]) != q.id || rcodeOf(resp) != 0 {
			t.Fatalf("TCP response id/rcode %d/%d", binary.BigEndian.Uint16(resp[0:2]), rcodeOf(resp))
		}
		answers, _ := parseSections(t, resp)
		if len(answers) == 0 || answers[0].typ != q.typ {
			t.Fatalf("TCP answers %+v", answers)
		}
	}
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestTXTChunkingMXDefaultPrefSmallEDNS(t *testing.T) {
	long := strings.Repeat("a", 300)
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Args[0] {
		case "TXT":
			return kernel.TextReply(long), nil
		case "MX":
			return kernel.TextReply("mail.example.test"), nil
		default:
			return kernel.TextReply(strings.Repeat("192.0.2.7\n", 100)), nil
		}
	})
	answers, _ := parseSections(t, handleTCP(buildQueryType(1, "x.test", TypeTXT), h))
	if len(answers) != 1 || answers[0].rdata[0] != 255 || answers[0].rdata[256] != 45 {
		t.Fatalf("TXT chunking: first len %d", answers[0].rdata[0])
	}
	answers, _ = parseSections(t, handle(buildQueryType(2, "x.test", TypeMX), h))
	if pref := binary.BigEndian.Uint16(answers[0].rdata[:2]); pref != 10 {
		t.Fatalf("MX default pref %d", pref)
	}
	// Advertised EDNS size below 512 is treated as 512.
	resp := handle(appendOPT(buildQueryType(3, "x.test", TypeA), 256, 0), h)
	if len(resp) > 512 || resp[2]&0x02 == 0 {
		t.Fatalf("small EDNS: %d bytes TC=%v", len(resp), resp[2]&0x02 != 0)
	}
}
