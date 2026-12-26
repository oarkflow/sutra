// Package dns is a DNS subset (RFC 1035 + RFC 6891 EDNS0) over UDP and
// TCP: single-question queries, A/AAAA/CNAME/MX/TXT/NS answers from the
// handler, NXDOMAIN on ErrNotFound, name compression (answer pointer) on
// encode and pointer following on decode, EDNS0 OPT parsing with a
// BADVERS response for unsupported versions, and TC-bit truncation when a
// UDP answer exceeds the negotiated size (512 bytes without EDNS0, the
// client's advertised size with it, capped at 4096). TCP (ServeTCP) uses
// the standard 2-byte length prefix, serves multiple sequential queries
// per connection, and never truncates. Multiple questions, a non-zero
// answer/authority count in a query, or multiple OPT records get FORMERR;
// an unknown opcode or qtype gets NOTIMP; a non-IN qclass gets REFUSED.
//
// Handler convention: the interaction is control.resolve with Target =
// query name and Args[0] = qtype name ("A", "AAAA", ...). Reply.Body holds
// one record per line (blank lines ignored), interpreted per qtype:
//
//	A:     IPv4 address            e.g. "192.0.2.7"
//	AAAA:  IPv6 address            e.g. "2001:db8::7"
//	CNAME: target hostname         e.g. "real.example.test"
//	NS:    nameserver hostname     e.g. "ns1.example.test"
//	MX:    "<preference> <host>"   e.g. "10 mail.example.test"
//	       (preference may be omitted, defaulting to 10)
//	TXT:   text (leading/trailing space trimmed; >255 bytes is split
//	       into multiple character-strings in one record)
//
// Multiple lines produce multiple answer records. A body that does not
// parse for the qtype yields SERVFAIL; an empty body yields NODATA (NOERROR,
// no answers). Reply.Metadata["ttl"] overrides the default TTL of 60
// seconds. The EDNS0 UDP size and DO bit, when present, are passed as
// Metadata["edns_udp_size"] / Metadata["edns_do"].
//
// v0.3.0 adds DoT (ServeTLS, RFC 7858), DoH (HTTPHandler/ServeHTTPS,
// RFC 8484), an AXFR subset over TCP/DoT from Options.Zone, and DNSSEC
// signing (ED25519, algorithm 15: DNSKEY answers plus RRSIGs over answer
// RRsets when the DO bit is set and Options.DNSSECKey is configured; see
// dns_ext.go).
//
// v0.4.0 adds NSEC authenticated denial, DS records in parent
// answers/referrals, double-signature key rollover
// (dnssec_ext.go), IXFR over TCP and TSIG HMAC-SHA256
// (ixfr_tsig.go). Limits: no recursion, no NSEC3, no CDS/CDNSKEY,
// and no additional-section processing beyond OPT/TSIG/DS-glue.
// Answer names use a compression pointer to the question; names
// inside RDATA are uncompressed.
package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol dns {
  version "rfc1035" tier "B" oracle "dig"
  bearer udp
  security none
  framing fixed_header_plus_labels { name_compression: pointer }
  map query -> control.resolve(name, type)
  compliance { unknown_fields: ignore }
}`

const (
	TypeA      = 1
	TypeNS     = 2
	TypeCNAME  = 5
	TypeMX     = 15
	TypeTXT    = 16
	TypeSOA    = 6
	TypeAAAA   = 28
	TypeOPT    = 41
	TypeDNSKEY = 48
	TypeRRSIG  = 46
	TypeAXFR   = 252
	TypeDS     = 43
	TypeNSEC   = 47
	TypeIXFR   = 251
	TypeTSIG   = 250
)

const (
	rcodeNoError  = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeNotImp   = 4
	rcodeRefused  = 5
	// BADVERS is extended rcode 16: header rcode 0, OPT TTL top byte 1.
	extRcodeBadVers = 1
)

const (
	defaultTTL    = 60
	udpSizeNoEDNS = 512
	// ourEDNSSize is advertised in response OPT records (RFC 6891 §6.2.3
	// recommends 1232 to avoid fragmentation).
	ourEDNSSize = 1232
	maxUDPSize  = 4096
)

func typeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeAAAA:
		return "AAAA"
	case TypeCNAME:
		return "CNAME"
	case TypeMX:
		return "MX"
	case TypeSOA:
		return "SOA"
	case TypeTXT:
		return "TXT"
	case TypeNS:
		return "NS"
	case TypeDNSKEY:
		return "DNSKEY"
	case TypeDS:
		return "DS"
	case TypeNSEC:
		return "NSEC"
	case TypeIXFR:
		return "IXFR"
	case TypeTSIG:
		return "TSIG"
	case TypeAXFR:
		return "AXFR"
	}
	return strconv.Itoa(int(t))
}

func supportedType(t uint16) bool {
	switch t {
	case TypeA, TypeAAAA, TypeCNAME, TypeMX, TypeTXT, TypeNS, TypeSOA, TypeDNSKEY, TypeAXFR, TypeDS, TypeNSEC, TypeIXFR:
		return true
	}
	return false
}

type ednsInfo struct {
	udpSize int
	version int
	do      bool
}

type query struct {
	id     uint16
	rd     bool
	opcode int
	name   string
	qtype  uint16
	qclass uint16
	rawQ   []byte // question section bytes for echo
	edns   *ednsInfo
	tsig   *tsigInfo // TSIG RR in additional, if present
	// ixfrSerial is the client SOA serial from the authority
	// section of an IXFR query.
	ixfrSerial *uint32
}

var (
	errFormErr = errors.New("dns: formerr")
	errBadVers = errors.New("dns: bad edns version")
)

func decodeName(data []byte, pos int) (string, int, error) {
	var labels []string
	jumped := false
	end := 0
	for hops := 0; hops < 32; hops++ {
		if pos >= len(data) {
			return "", 0, kernel.ErrMalformed
		}
		l := int(data[pos])
		if l == 0 {
			pos++
			if !jumped {
				end = pos
			}
			return strings.Join(labels, "."), end, nil
		}
		if l&0xC0 == 0xC0 {
			if pos+2 > len(data) {
				return "", 0, kernel.ErrMalformed
			}
			ptr := int(binary.BigEndian.Uint16(data[pos:pos+2]) & 0x3FFF)
			if !jumped {
				end = pos + 2
			}
			jumped = true
			pos = ptr
			continue
		}
		if l > 63 || pos+1+l > len(data) {
			return "", 0, kernel.ErrMalformed
		}
		labels = append(labels, string(data[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return "", 0, kernel.ErrMalformed
}

// encodeName encodes a hostname as length-prefixed labels (no compression).
func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}, nil
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("dns: bad label %q", label)
		}
		for i := 0; i < len(label); i++ {
			if label[i] <= ' ' || label[i] == 0x7F {
				return nil, fmt.Errorf("dns: bad label %q", label)
			}
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, fmt.Errorf("dns: name too long")
	}
	return out, nil
}

// parseQuery decodes a query. On FORMERR/BADVERS it returns the partially
// decoded query (at least the ID) alongside the sentinel error so the
// caller can build the error response.
func parseQuery(data []byte) (*query, error) {
	if len(data) < 12 {
		return nil, kernel.ErrMalformed
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	q := &query{
		id:     binary.BigEndian.Uint16(data[0:2]),
		rd:     flags&0x0100 != 0,
		opcode: int(flags >> 11 & 0xF),
	}
	if flags&0x8000 != 0 { // QR set: not a query
		return q, errFormErr
	}
	qd := binary.BigEndian.Uint16(data[4:6])
	an := binary.BigEndian.Uint16(data[6:8])
	ns := binary.BigEndian.Uint16(data[8:10])
	ar := binary.BigEndian.Uint16(data[10:12])
	if qd != 1 || an != 0 || ns > 1 {
		// Zero or multiple questions (and answers in a query) are
		// not supported; one authority RR is allowed only as the
		// client SOA of an IXFR query (checked below).
		return q, errFormErr
	}
	name, end, err := decodeName(data, 12)
	if err != nil {
		return q, errFormErr
	}
	if end+4 > len(data) {
		return q, errFormErr
	}
	q.name = name
	q.qtype = binary.BigEndian.Uint16(data[end : end+2])
	q.qclass = binary.BigEndian.Uint16(data[end+2 : end+4])
	q.rawQ = append([]byte(nil), data[12:end+4]...)
	pos := end + 4
	if ns == 1 {
		if q.qtype != TypeIXFR {
			return q, errFormErr
		}
		_, next, err := decodeName(data, pos)
		if err != nil || next+10 > len(data) {
			return q, errFormErr
		}
		rrType := binary.BigEndian.Uint16(data[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
		rdataStart := next + 10
		if rrType != TypeSOA || rdataStart+rdlen > len(data) {
			return q, errFormErr
		}
		// SOA RDATA: mname, rname, serial, ...
		_, p1, err1 := decodeName(data, rdataStart)
		_, p2, err2 := decodeName(data, p1)
		if err1 != nil || err2 != nil || p2+4 > rdataStart+rdlen {
			return q, errFormErr
		}
		serial := binary.BigEndian.Uint32(data[p2 : p2+4])
		q.ixfrSerial = &serial
		pos = rdataStart + rdlen
	}
	for i := 0; i < int(ar); i++ {
		rrName, next, err := decodeName(data, pos)
		if err != nil || next+10 > len(data) {
			return q, errFormErr
		}
		rrType := binary.BigEndian.Uint16(data[next : next+2])
		rrClass := binary.BigEndian.Uint16(data[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(data[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(data) {
			return q, errFormErr
		}
		if q.tsig != nil {
			return q, errFormErr // TSIG must be the last RR
		}
		if rrType == TypeTSIG {
			info, tend, terr := parseTSIGAt(data, pos)
			if terr != nil {
				return q, errFormErr
			}
			q.tsig = info
			pos = tend
			continue
		}
		if rrType == TypeOPT {
			if q.edns != nil || rrName != "" {
				return q, errFormErr // multiple OPT, or OPT with a name
			}
			q.edns = &ednsInfo{
				udpSize: int(rrClass),
				version: int(rrTTL >> 16 & 0xFF),
				do:      rrTTL&0x8000 != 0,
			}
		}
		// Non-OPT additional records are skipped.
		pos = rdataStart + rdlen
	}
	if pos != len(data) {
		return q, errFormErr // trailing garbage
	}
	if q.edns != nil && q.edns.version > 0 {
		return q, errBadVers
	}
	return q, nil
}

// answer is one encoded answer RR. name/typ/ttl/rdata are kept for
// DNSSEC canonical signing (dns_ext.go).
type answer struct {
	rr    []byte
	name  string
	typ   uint16
	ttl   uint32
	rdata []byte
}

// makeAnswer encodes one RR with a compression pointer to the question
// when name matches the query name, else the full owner name.
func makeAnswer(qname, name string, typ uint16, ttl uint32, rdata []byte) (answer, error) {
	var rr []byte
	if strings.EqualFold(name, qname) {
		rr = []byte{0xC0, 0x0C}
	} else {
		enc, err := encodeName(name)
		if err != nil {
			return answer{}, err
		}
		rr = enc
	}
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], typ)
	binary.BigEndian.PutUint16(fixed[2:4], 1) // IN
	binary.BigEndian.PutUint32(fixed[4:8], ttl)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
	rr = append(rr, fixed[:]...)
	rr = append(rr, rdata...)
	return answer{rr: rr, name: name, typ: typ, ttl: ttl, rdata: append([]byte(nil), rdata...)}, nil
}

// rdataFor encodes one Reply.Body line as RDATA for qtype.
func rdataFor(qtype uint16, line string) ([]byte, error) {
	switch qtype {
	case TypeA:
		ip := net.ParseIP(line)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("dns: bad A record %q", line)
		}
		return ip.To4(), nil
	case TypeAAAA:
		ip := net.ParseIP(line)
		if ip == nil || !strings.Contains(line, ":") {
			return nil, fmt.Errorf("dns: bad AAAA record %q", line)
		}
		return ip.To16(), nil
	case TypeCNAME, TypeNS:
		return encodeName(line)
	case TypeMX:
		fields := strings.Fields(line)
		pref := 10
		var host string
		switch len(fields) {
		case 1:
			host = fields[0]
		case 2:
			p, err := strconv.Atoi(fields[0])
			if err != nil || p < 0 || p > 65535 {
				return nil, fmt.Errorf("dns: bad MX preference %q", fields[0])
			}
			pref, host = p, fields[1]
		default:
			return nil, fmt.Errorf("dns: bad MX record %q", line)
		}
		name, err := encodeName(host)
		if err != nil {
			return nil, err
		}
		out := []byte{byte(pref >> 8), byte(pref)}
		return append(out, name...), nil
	case TypeSOA:
		// "<mname> <rname> <serial> <refresh> <retry> <expire> <minimum>"
		fields := strings.Fields(line)
		if len(fields) != 7 {
			return nil, fmt.Errorf("dns: bad SOA record %q", line)
		}
		var out []byte
		for _, n := range fields[:2] {
			enc, err := encodeName(n)
			if err != nil {
				return nil, err
			}
			out = append(out, enc...)
		}
		for _, f := range fields[2:] {
			n, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("dns: bad SOA number %q", f)
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(n))
			out = append(out, b[:]...)
		}
		return out, nil
	case TypeDS:
		// "<keytag> <algorithm> <digesttype> <hexdigest>"
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, fmt.Errorf("dns: bad DS record %q", line)
		}
		var out []byte
		for i, max := range []int{65535, 255, 255} {
			n, err := strconv.Atoi(fields[i])
			if err != nil || n < 0 || n > max {
				return nil, fmt.Errorf("dns: bad DS field %q", fields[i])
			}
			if i == 0 {
				out = append(out, byte(n>>8), byte(n))
			} else {
				out = append(out, byte(n))
			}
		}
		digest, err := decodeHex(fields[3])
		if err != nil || len(digest) == 0 {
			return nil, fmt.Errorf("dns: bad DS digest %q", fields[3])
		}
		return append(out, digest...), nil
	case TypeNSEC:
		// "<next-owner> <type> [<type>...]"
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("dns: bad NSEC record %q", line)
		}
		var types []uint16
		for _, f := range fields[1:] {
			typ, ok := typeByName(f)
			if !ok {
				return nil, fmt.Errorf("dns: bad NSEC type %q", f)
			}
			types = append(types, typ)
		}
		return NSECRDATA(fields[0], types), nil
	case TypeTXT:
		var out []byte
		b := []byte(line)
		for len(b) > 255 {
			out = append(out, 255)
			out = append(out, b[:255]...)
			b = b[255:]
		}
		out = append(out, byte(len(b)))
		return append(out, b...), nil
	}
	return nil, fmt.Errorf("dns: unsupported qtype %d", qtype)
}

func decodeHex(s string) ([]byte, error) { return hex.DecodeString(s) }

// answersFor converts a handler Reply into encoded answer RRs.
func answersFor(q *query, reply *kernel.Reply) ([]answer, uint32, error) {
	ttl := uint32(defaultTTL)
	if v := reply.Metadata["ttl"]; v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, 0, fmt.Errorf("dns: bad ttl %q", v)
		}
		ttl = uint32(n)
	}
	var out []answer
	for _, line := range strings.Split(string(reply.Body), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		rdata, err := rdataFor(q.qtype, line)
		if err != nil {
			return nil, 0, err
		}
		a, err := makeAnswer(q.name, q.name, q.qtype, ttl, rdata)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, ttl, nil
}

// optRR encodes the response OPT record (root name, our UDP size, version
// 0, extended rcode in the TTL top byte).
func optRR(extRcode int) []byte { return optRRDO(extRcode, false) }

func optRRDO(extRcode int, do bool) []byte {
	rr := []byte{0}
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], TypeOPT)
	binary.BigEndian.PutUint16(fixed[2:4], ourEDNSSize)
	ttl := uint32(extRcode) << 24
	if do {
		ttl |= 0x8000 // DO bit echoed (RFC 6891)
	}
	binary.BigEndian.PutUint32(fixed[4:8], ttl)
	binary.BigEndian.PutUint16(fixed[8:10], 0)
	return append(rr, fixed[:]...)
}

// buildResponse assembles a response. Answers are added while they fit in
// limit bytes (reserving room for the OPT record when the query had one);
// omitted answers set the TC bit. extRcode is non-zero only for BADVERS.
func buildResponse(q *query, rcode int, answers []answer, limit, extRcode int) []byte {
	return buildResponseOpts(q, rcode, answers, limit, extRcode, Options{})
}

func buildResponseOpts(q *query, rcode int, answers []answer, limit, extRcode int, opts Options) []byte {
	return buildResponseSections(q, rcode, answers, nil, nil, limit, extRcode, opts, false, true)
}

// buildResponseSections assembles a response with answer, authority
// and additional sections. Each section's RRsets are RRSIG-signed
// when DO is set and a signing key is configured. Records are
// added section by section while they fit in limit bytes
// (reserving room for the OPT record when the query had one);
// omitted records set the TC bit.
func buildResponseSections(q *query, rcode int, answers, authority, additional []answer, limit, extRcode int, opts Options, authoritative, signAuthority bool) []byte {
	sign := q.edns != nil && q.edns.do && hasSigningKey(opts)
	if sign {
		if len(answers) > 0 {
			answers = append(append([]answer(nil), answers...), signAnswers(q, answers, opts)...)
		}
		if len(authority) > 0 && signAuthority {
			authority = append(append([]answer(nil), authority...), signAnswers(q, authority, opts)...)
		}
		if len(additional) > 0 {
			// Only DS in additional is signed by the parent;
			// glue is unsigned (RFC 4035 §3.1.4).
			var ds []answer
			for _, a := range additional {
				if a.typ == TypeDS {
					ds = append(ds, a)
				}
			}
			if len(ds) > 0 {
				additional = append(append([]answer(nil), additional...), signAnswers(q, ds, opts)...)
			}
		}
	}
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], q.id)
	flags := uint16(0x8000 | 0x0080) // QR + RA
	if authoritative {
		flags |= 0x0400 // AA
	}
	if q.rd {
		flags |= 0x0100
	}
	flags |= uint16(q.opcode&0xF) << 11
	flags |= uint16(rcode & 0xF)
	binary.BigEndian.PutUint16(out[2:4], flags)
	if q.rawQ != nil {
		binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT
		out = append(out, q.rawQ...)
	}
	reserve := 0
	if q.edns != nil {
		reserve = len(optRR(0))
	}
	truncated := false
	add := func(section []answer) int {
		n := 0
		for _, a := range section {
			if len(out)+len(a.rr)+reserve > limit {
				truncated = true
				break
			}
			out = append(out, a.rr...)
			n++
		}
		if n < len(section) {
			truncated = true
		}
		return n
	}
	ancount := add(answers)
	nscount := add(authority)
	arcount := add(additional)
	binary.BigEndian.PutUint16(out[6:8], uint16(ancount))
	binary.BigEndian.PutUint16(out[8:10], uint16(nscount))
	if truncated {
		binary.BigEndian.PutUint16(out[2:4], flags|0x0200) // TC
	}
	if q.edns != nil {
		arcount++
		out = append(out, optRRDO(extRcode, q.edns.do)...)
	}
	binary.BigEndian.PutUint16(out[10:12], uint16(arcount))
	return out
}

// Serve starts a UDP DNS server; caller closes the returned conn.
func Serve(addr string, h kernel.Handler) (*net.UDPConn, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := append([]byte(nil), buf[:n]...)
			go func() {
				resp := handle(data, h)
				if resp != nil {
					conn.WriteToUDP(resp, src)
				}
			}()
		}
	}()
	return conn, nil
}

// ServeTCP starts a TCP DNS server (2-byte length-prefixed messages, RFC
// 1035 §4.2.2) sharing the same handler as Serve. Multiple sequential
// queries per connection are served; caller closes the returned listener.
func ServeTCP(addr string, h kernel.Handler) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTCPConnOpts(conn, h, Options{})
		}
	}()
	return ln, nil
}

func serveTCPConnOpts(conn net.Conn, h kernel.Handler, opts Options) {
	defer conn.Close()
	var lenBuf [2]byte
	for {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 {
			return
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(conn, data); err != nil {
			return
		}
		for _, resp := range handleAll(data, h, false, opts) {
			var out [2]byte
			binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
			if _, err := conn.Write(append(out[:], resp...)); err != nil {
				return
			}
		}
	}
}

// handle processes one UDP query datagram (512-byte limit, or the EDNS0
// negotiated size).
func handle(data []byte, h kernel.Handler) []byte {
	return handleLimit(data, h, true)
}

// handleTCP processes one TCP query message (no truncation).
func handleTCP(data []byte, h kernel.Handler) []byte {
	return handleLimit(data, h, false)
}

func handleLimit(data []byte, h kernel.Handler, udp bool) []byte {
	all := handleAll(data, h, udp, Options{})
	if len(all) == 0 {
		return nil
	}
	return all[0]
}

// handleAll returns every response message for one query (more than one
// only for AXFR/IXFR). TSIG verification/signing wraps the inner
// handler when keys are configured.
func handleAll(data []byte, h kernel.Handler, udp bool, opts Options) [][]byte {
	if len(opts.TSIGKeys) == 0 && !opts.RequireTSIG {
		return handleAllInner(data, h, udp, opts)
	}
	q, err := parseQuery(data)
	if err != nil || q == nil {
		return handleAllInner(data, h, udp, opts)
	}
	if q.tsig == nil {
		if opts.RequireTSIG {
			return [][]byte{buildResponseOpts(q, rcodeRefused, nil, 65535, 0, Options{})}
		}
		return handleAllInner(data, h, udp, opts)
	}
	mac, errCode, other := verifyTSIG(data, q, opts)
	if errCode != 0 {
		return [][]byte{tsigErrorResponse(q, opts, errCode, other)}
	}
	secret, _ := tsigSecret(opts, q.tsig.keyName)
	resps := handleAllInner(data, h, udp, opts)
	for i, resp := range resps {
		signed, _ := appendTSIG(resp, q.tsig.keyName, secret, mac, time.Now(), q.tsig.fudge, 0, nil)
		resps[i] = signed
	}
	return resps
}

func handleAllInner(data []byte, h kernel.Handler, udp bool, opts Options) [][]byte {
	wrap := func(b []byte) [][]byte {
		if b == nil {
			return nil
		}
		return [][]byte{b}
	}
	_ = wrap
	q, err := parseQuery(data)
	if err != nil {
		if len(data) < 2 {
			return nil
		}
		if q == nil {
			q = &query{id: binary.BigEndian.Uint16(data[0:2])}
		}
		if errors.Is(err, errBadVers) {
			return wrap(buildResponseOpts(q, rcodeNoError, nil, 65535, extRcodeBadVers, opts))
		}
		// FORMERR: header, question echo if it parsed, OPT if one parsed.
		return wrap(buildResponseOpts(q, rcodeFormErr, nil, 65535, 0, opts))
	}
	limit := 65535
	if udp {
		limit = udpSizeNoEDNS
		if q.edns != nil {
			limit = q.edns.udpSize
			if limit < udpSizeNoEDNS {
				limit = udpSizeNoEDNS
			}
			if limit > maxUDPSize {
				limit = maxUDPSize
			}
		}
	}
	if q.opcode != 0 || !supportedType(q.qtype) {
		return wrap(buildResponseOpts(q, rcodeNotImp, nil, limit, 0, opts))
	}
	if q.qclass != 1 {
		return wrap(buildResponseOpts(q, rcodeRefused, nil, limit, 0, opts))
	}
	if q.qtype == TypeAXFR || q.qtype == TypeIXFR {
		if udp {
			return wrap(buildResponseOpts(q, rcodeRefused, nil, limit, 0, opts))
		}
		if q.qtype == TypeIXFR {
			return ixfrResponses(q, opts)
		}
		return axfrResponses(q, opts)
	}
	// Delegation referrals and authenticated denial for a
	// configured zone+origin (dnssec_ext.go).
	if resp, ok := zoneSpecialResponse(q, opts, limit); ok {
		return wrap(resp)
	}
	// DNSKEY from the configured signing key, and zone records, are
	// answered locally before the handler is consulted.
	if local, ok := localAnswers(q, opts); ok {
		return wrap(buildResponseOpts(q, rcodeNoError, local, limit, 0, opts))
	}
	metadata := map[string]string{"qtype": strconv.Itoa(int(q.qtype))}
	if q.edns != nil {
		metadata["edns_udp_size"] = strconv.Itoa(q.edns.udpSize)
		if q.edns.do {
			metadata["edns_do"] = "true"
		}
	}
	reply, herr := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "dns", Kind: kernel.KindControl, Operation: "control.resolve",
		Target: q.name, Args: []string{typeName(q.qtype)},
		Metadata: metadata,
	})
	if herr != nil {
		var ke *kernel.Error
		if errors.As(herr, &ke) && ke.Code == "not_found" {
			return wrap(buildResponseOpts(q, rcodeNXDomain, nil, limit, 0, opts))
		}
		return wrap(buildResponseOpts(q, rcodeServFail, nil, limit, 0, opts))
	}
	if reply == nil || len(reply.Body) == 0 {
		return wrap(buildResponseOpts(q, rcodeNoError, nil, limit, 0, opts)) // NODATA
	}
	answers, _, aerr := answersFor(q, reply)
	if aerr != nil {
		return wrap(buildResponseOpts(q, rcodeServFail, nil, limit, 0, opts))
	}
	return wrap(buildResponseOpts(q, rcodeNoError, answers, limit, 0, opts))
}

// QueryA resolves name to an IPv4 string via the UDP server at addr. A
// truncated (TC) answer is reported as an error; retry over TCP.
func QueryA(addr, name string) (string, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return "", err
	}
	conn, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	encoded, err := encodeName(name)
	if err != nil {
		return "", err
	}
	pkt = append(pkt, encoded...)
	pkt = append(pkt, 0, TypeA, 0, 1)
	if _, err := conn.Write(pkt); err != nil {
		return "", err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	data := buf[:n]
	if len(data) < 12 || binary.BigEndian.Uint16(data[0:2]) != id {
		return "", kernel.ErrMalformed
	}
	if data[2]&0x02 != 0 {
		return "", errors.New("dns: truncated answer (TC set); retry over TCP")
	}
	rcode := int(data[3] & 0xF)
	if rcode == rcodeNXDomain {
		return "", kernel.ErrNotFound
	}
	if rcode != 0 {
		return "", fmt.Errorf("dns: rcode %d", rcode)
	}
	ancount := int(binary.BigEndian.Uint16(data[6:8]))
	if ancount == 0 {
		return "", kernel.ErrNotFound
	}
	_, end, err := decodeName(data, 12)
	if err != nil {
		return "", err
	}
	pos := end + 4
	_, pos, err = decodeName(data, pos)
	if err != nil || pos+10 > len(data) {
		return "", kernel.ErrMalformed
	}
	rdlen := int(binary.BigEndian.Uint16(data[pos+8 : pos+10]))
	pos += 10
	if pos+rdlen > len(data) || rdlen != 4 {
		return "", kernel.ErrMalformed
	}
	return net.IP(data[pos : pos+4]).String(), nil
}
