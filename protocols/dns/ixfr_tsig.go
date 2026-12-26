package dns

// v0.4.0 extensions: IXFR incremental zone transfer (RFC 1995
// subset, TCP) and TSIG message authentication (RFC 8945 subset,
// HMAC-SHA256).
//
// IXFR: the query carries the client's current SOA in the
// authority section. If its serial matches the zone, the reply is
// a single SOA (up to date). If the serial matches an entry in
// Options.ZoneHistory, the reply is the RFC 1995 difference
// sequence: SOA(current), then per version step SOA(old),
// deleted RRs, SOA(new), added RRs, ending SOA(current). Unknown
// serials (or no history) fall back to a full AXFR, as RFC 1995
// allows. Serial comparison is plain equality / history order —
// RFC 1982 serial arithmetic wrap is not modelled.
//
// TSIG: Options.TSIGKeys maps key name -> shared secret.
// Signed requests are verified (HMAC-SHA256, time/fudge checked)
// and responses signed; Options.RequireTSIG rejects unsigned
// requests. Error codes BADSIG/BADKEY/BADTIME are returned in a
// TSIG error RR (BADTIME carries the server time in Other).
// Exported SignTSIG/VerifyTSIG let clients sign requests and
// check responses.
//
// Honest limits: HMAC-SHA256 only (no other algorithms, no
// TKEY), single-message TSIG (TCP multi-message chaining from
// RFC 8945 §5.3.1 is approximated by signing each response
// message against the request MAC, not chained), and TSIG is
// appended after UDP truncation sizing, so a signed UDP response
// can exceed the negotiated size by the TSIG RR length.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TSIG error codes (RFC 8945 §4.3.3, extended rcodes).
const (
	TSIGErrorBadSig  = 16
	TSIGErrorBadKey  = 17
	TSIGErrorBadTime = 18
)

const tsigAlgorithm = "hmac-sha256"

// ZoneVersion is one historical zone snapshot for IXFR diffs,
// oldest first in Options.ZoneHistory. Serial must match the SOA
// serial inside Zone.
type ZoneVersion struct {
	Serial uint32
	Zone   []ZoneRecord
}

func zoneSerial(zone []ZoneRecord, apex string) (uint32, bool) {
	for _, rec := range zone {
		if typ, ok := typeByName(rec.Type); ok && typ == TypeSOA &&
			strings.EqualFold(strings.TrimSuffix(rec.Name, "."), apex) {
			fields := strings.Fields(rec.Data)
			if len(fields) == 7 {
				if n, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
					return uint32(n), true
				}
			}
		}
	}
	return 0, false
}

func zoneRecordAnswers(q *query, zone []ZoneRecord, apex string) []answer {
	var out []answer
	for _, rec := range zone {
		name := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
		if name != apex && !strings.HasSuffix(name, "."+apex) {
			continue
		}
		typ, ok := typeByName(rec.Type)
		if !ok {
			continue
		}
		rdata, err := rdataFor(typ, rec.Data)
		if err != nil {
			continue
		}
		ttl := rec.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		if a, err := makeAnswer(q.name, rec.Name, typ, ttl, rdata); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func soaAnswerOf(q *query, zone []ZoneRecord, apex string) (answer, bool) {
	for _, a := range zoneRecordAnswers(q, zone, apex) {
		if a.typ == TypeSOA && strings.EqualFold(a.name, apex) {
			return a, true
		}
	}
	return answer{}, false
}

type rrKey struct {
	name string
	typ  uint16
	ttl  uint32
	data string
}

func rrSet(answers []answer) map[rrKey]answer {
	out := map[rrKey]answer{}
	for _, a := range answers {
		out[rrKey{strings.ToLower(a.name), a.typ, a.ttl, string(a.rdata)}] = a
	}
	return out
}

func sortedAnswers(in []answer) []answer {
	sort.Slice(in, func(i, j int) bool {
		if in[i].name != in[j].name {
			return canonicalLess(in[i].name, in[j].name)
		}
		if in[i].typ != in[j].typ {
			return in[i].typ < in[j].typ
		}
		return string(in[i].rdata) < string(in[j].rdata)
	})
	return in
}

// ixfrResponses implements RFC 1995 over the configured zone and
// history. See file header for the sequence and fallback.
func ixfrResponses(q *query, opts Options) [][]byte {
	apex := strings.ToLower(strings.TrimSuffix(q.name, "."))
	currentSerial, ok := zoneSerial(opts.Zone, apex)
	if !ok || q.ixfrSerial == nil {
		// No zone SOA, or no client SOA: full transfer fallback.
		return axfrResponses(q, opts)
	}
	soa, ok := soaAnswerOf(q, opts.Zone, apex)
	if !ok {
		return [][]byte{buildResponseOpts(q, rcodeRefused, nil, 65535, 0, opts)}
	}
	if *q.ixfrSerial == currentSerial {
		// Up to date: single SOA.
		return [][]byte{buildResponseOpts(q, rcodeNoError, []answer{soa}, 65535, 0, opts)}
	}
	// Find the client's version in history, then diff forward
	// through each later version to the current zone.
	start := -1
	for i, v := range opts.ZoneHistory {
		if v.Serial == *q.ixfrSerial {
			start = i
		}
	}
	if start < 0 {
		return axfrResponses(q, opts) // unknown serial: AXFR fallback
	}
	versions := append(append([]ZoneVersion(nil), opts.ZoneHistory[start:]...),
		ZoneVersion{Serial: currentSerial, Zone: opts.Zone})
	msgs := [][]byte{buildResponseOpts(q, rcodeNoError, []answer{soa}, 65535, 0, opts)}
	for i := 0; i+1 < len(versions); i++ {
		oldZone, newZone := versions[i], versions[i+1]
		if oldZone.Serial == newZone.Serial {
			continue
		}
		oldSOA, ok1 := soaAnswerOf(q, oldZone.Zone, apex)
		newSOA, ok2 := soaAnswerOf(q, newZone.Zone, apex)
		if !ok1 || !ok2 {
			return axfrResponses(q, opts)
		}
		oldSet := rrSet(zoneRecordAnswers(q, oldZone.Zone, apex))
		newSet := rrSet(zoneRecordAnswers(q, newZone.Zone, apex))
		var deleted, added []answer
		for k, a := range oldSet {
			if _, ok := newSet[k]; !ok && a.typ != TypeSOA {
				deleted = append(deleted, a)
			}
		}
		for k, a := range newSet {
			if _, ok := oldSet[k]; !ok && a.typ != TypeSOA {
				added = append(added, a)
			}
		}
		// Difference sequence: SOA(old) deleted... SOA(new) added...
		seq := []answer{oldSOA}
		seq = append(seq, sortedAnswers(deleted)...)
		seq = append(seq, newSOA)
		seq = append(seq, sortedAnswers(added)...)
		msgs = append(msgs, buildResponseOpts(q, rcodeNoError, seq, 65535, 0, opts))
	}
	msgs = append(msgs, buildResponseOpts(q, rcodeNoError, []answer{soa}, 65535, 0, opts))
	return msgs
}

// IXFR performs an incremental transfer request over TCP and
// returns the raw response messages in order.
func IXFR(addr, apex string, clientSerial uint32) ([][]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	msg, err := BuildIXFRQuery(0x4958, apex, clientSerial)
	if err != nil {
		return nil, err
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(msg)))
	if _, err := conn.Write(append(lb[:], msg...)); err != nil {
		return nil, err
	}
	var out [][]byte
	for {
		if _, err := readFullConn(conn, lb[:]); err != nil {
			if len(out) > 0 {
				return out, nil // server closed after transfer
			}
			return nil, err
		}
		resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := readFullConn(conn, resp); err != nil {
			return out, err
		}
		out = append(out, resp)
		// Stop when the final SOA(current) has arrived twice
		// (first+last) or a single up-to-date SOA: heuristic —
		// count SOA answers; caller can also just read to close.
		if ixfrComplete(out) {
			return out, nil
		}
	}
}

func readFullConn(conn net.Conn, buf []byte) (int, error) {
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

// ixfrComplete reports whether the message sequence looks finished:
// at least two messages and the last is a lone SOA equal to the
// first message's SOA, or a single lone SOA (up to date) — the
// latter is indistinguishable from a start, so only the former
// (and AXFR-style closing SOA) completes early.
func ixfrComplete(msgs [][]byte) bool {
	if len(msgs) < 2 {
		return false
	}
	soaOf := func(msg []byte) []byte {
		// Answer section starts after header+question.
		if len(msg) < 12 || binary.BigEndian.Uint16(msg[6:8]) != 1 {
			return nil
		}
		_, end, err := decodeName(msg, 12)
		if err != nil || end+4 > len(msg) {
			return nil
		}
		return msg[end+4:]
	}
	first, last := soaOf(msgs[0]), soaOf(msgs[len(msgs)-1])
	return first != nil && last != nil && string(first) == string(last)
}

// BuildIXFRQuery builds an IXFR query with the client's SOA
// (serial only; other SOA fields zero-valued placeholders) in the
// authority section.
func BuildIXFRQuery(id uint16, apex string, clientSerial uint32) ([]byte, error) {
	name, err := encodeName(apex)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[4:6], 1)  // QD
	binary.BigEndian.PutUint16(msg[8:10], 1) // NS: client SOA
	msg = append(msg, name...)
	msg = append(msg, byte(TypeIXFR>>8), byte(TypeIXFR), 0, 1)
	// Authority SOA RR.
	msg = append(msg, name...)
	soaRdata, err := rdataFor(TypeSOA,
		"ns."+strings.TrimSuffix(apex, ".")+" hostmaster."+strings.TrimSuffix(apex, ".")+
			" "+strconv.FormatUint(uint64(clientSerial), 10)+" 0 0 0 0")
	if err != nil {
		return nil, err
	}
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], TypeSOA)
	binary.BigEndian.PutUint16(fixed[2:4], 1)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(soaRdata)))
	msg = append(msg, fixed[:]...)
	msg = append(msg, soaRdata...)
	return msg, nil
}

// ---- TSIG (RFC 8945, HMAC-SHA256) ----

type tsigInfo struct {
	keyName    string
	algorithm  string
	timeSigned uint64
	fudge      uint16
	mac        []byte
	originalID uint16
	errorCode  uint16
	other      []byte
	rrStart    int // offset of TSIG RR in the raw message
}

// tsigVariables is the RFC 8945 §4.3.1 TSIG variables block.
func tsigVariables(keyName string, timeSigned uint64, fudge, errorCode uint16, other []byte) []byte {
	out := canonicalName(keyName)
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], 255) // class ANY
	// TTL 0 in fixed[2:6]
	out = append(out, fixed[:6]...)
	out = append(out, canonicalName(tsigAlgorithm)...)
	var t [6]byte
	for i := 0; i < 6; i++ {
		t[5-i] = byte(timeSigned >> (8 * uint(i)))
	}
	out = append(out, t[:]...)
	var f [2]byte
	binary.BigEndian.PutUint16(f[:], fudge)
	out = append(out, f[:]...)
	binary.BigEndian.PutUint16(f[:], errorCode)
	out = append(out, f[:]...)
	binary.BigEndian.PutUint16(f[:], uint16(len(other)))
	out = append(out, f[:]...)
	out = append(out, other...)
	return out
}

// unsignedMessage removes the TSIG RR (at rrStart, assumed last)
// and decrements ARCOUNT, as for MAC computation.
func unsignedMessage(msg []byte, rrStart int) []byte {
	out := append([]byte(nil), msg[:rrStart]...)
	ar := binary.BigEndian.Uint16(out[10:12])
	if ar > 0 {
		binary.BigEndian.PutUint16(out[10:12], ar-1)
	}
	return out
}

func tsigMAC(secret, requestMAC, unsignedMsg []byte, vars []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	if requestMAC != nil {
		// Response MAC includes the request MAC, length-prefixed
		// (RFC 8945 §4.3.2).
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(requestMAC)))
		mac.Write(lb[:])
		mac.Write(requestMAC)
	}
	mac.Write(unsignedMsg)
	mac.Write(vars)
	return mac.Sum(nil)
}

func buildTSIGRR(keyName string, timeSigned uint64, fudge uint16, mac []byte, originalID, errorCode uint16, other []byte) []byte {
	name, err := encodeName(keyName)
	if err != nil {
		name = []byte{0}
	}
	var rdata []byte
	alg, _ := encodeName(tsigAlgorithm)
	rdata = append(rdata, alg...)
	for i := 0; i < 6; i++ {
		rdata = append(rdata, byte(timeSigned>>(8*uint(5-i))))
	}
	var f [2]byte
	binary.BigEndian.PutUint16(f[:], fudge)
	rdata = append(rdata, f[:]...)
	binary.BigEndian.PutUint16(f[:], uint16(len(mac)))
	rdata = append(rdata, f[:]...)
	rdata = append(rdata, mac...)
	binary.BigEndian.PutUint16(f[:], originalID)
	rdata = append(rdata, f[:]...)
	binary.BigEndian.PutUint16(f[:], errorCode)
	rdata = append(rdata, f[:]...)
	binary.BigEndian.PutUint16(f[:], uint16(len(other)))
	rdata = append(rdata, f[:]...)
	rdata = append(rdata, other...)

	rr := append([]byte(nil), name...)
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], TypeTSIG)
	binary.BigEndian.PutUint16(fixed[2:4], 255) // ANY
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
	rr = append(rr, fixed[:]...)
	return append(rr, rdata...)
}

// appendTSIG signs msg (which must not already carry TSIG) and
// returns the signed message plus the MAC. requestMAC is nil for
// requests, the verified request MAC for responses.
func appendTSIG(msg []byte, keyName string, secret, requestMAC []byte, now time.Time, fudge uint16, errorCode uint16, other []byte) ([]byte, []byte) {
	if fudge == 0 {
		fudge = 300
	}
	ts := uint64(now.Unix())
	vars := tsigVariables(keyName, ts, fudge, errorCode, other)
	mac := tsigMAC(secret, requestMAC, msg, vars)
	out := append([]byte(nil), msg...)
	ar := binary.BigEndian.Uint16(out[10:12])
	binary.BigEndian.PutUint16(out[10:12], ar+1)
	originalID := binary.BigEndian.Uint16(msg[0:2])
	out = append(out, buildTSIGRR(keyName, ts, fudge, mac, originalID, errorCode, other)...)
	return out, mac
}

// SignTSIG signs a DNS message as a TSIG request (HMAC-SHA256).
func SignTSIG(msg []byte, keyName string, secret []byte) ([]byte, error) {
	if len(msg) < 12 {
		return nil, errors.New("dns: TSIG message too short")
	}
	signed, _ := appendTSIG(msg, keyName, secret, nil, time.Now(), 300, 0, nil)
	return signed, nil
}

// parseTSIGAt parses a TSIG RR at pos; returns info and end offset.
func parseTSIGAt(data []byte, pos int) (*tsigInfo, int, error) {
	name, next, err := decodeName(data, pos)
	if err != nil || next+10 > len(data) {
		return nil, 0, errFormErr
	}
	rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
	rdata := next + 10
	if rdata+rdlen > len(data) {
		return nil, 0, errFormErr
	}
	end := rdata + rdlen
	alg, p, err := decodeName(data, rdata)
	if err != nil || p+6+2+2 > end {
		return nil, 0, errFormErr
	}
	info := &tsigInfo{keyName: name, algorithm: alg, rrStart: pos}
	for i := 0; i < 6; i++ {
		info.timeSigned = info.timeSigned<<8 | uint64(data[p+i])
	}
	p += 6
	info.fudge = binary.BigEndian.Uint16(data[p : p+2])
	p += 2
	macLen := int(binary.BigEndian.Uint16(data[p : p+2]))
	p += 2
	if p+macLen+2+2+2 > end {
		return nil, 0, errFormErr
	}
	info.mac = append([]byte(nil), data[p:p+macLen]...)
	p += macLen
	info.originalID = binary.BigEndian.Uint16(data[p : p+2])
	info.errorCode = binary.BigEndian.Uint16(data[p+2 : p+4])
	otherLen := int(binary.BigEndian.Uint16(data[p+4 : p+6]))
	p += 6
	if p+otherLen > end {
		return nil, 0, errFormErr
	}
	info.other = append([]byte(nil), data[p:p+otherLen]...)
	return info, end, nil
}

// verifyTSIG checks q's TSIG against opts keys. Returns the
// request MAC on success, or a TSIG error code (0 = ok).
func verifyTSIG(data []byte, q *query, opts Options) (mac []byte, errCode uint16, other []byte) {
	info := q.tsig
	secret, ok := tsigSecret(opts, info.keyName)
	if !ok || !strings.EqualFold(info.algorithm, tsigAlgorithm) {
		return nil, TSIGErrorBadKey, nil
	}
	now := uint64(time.Now().Unix())
	fudge := uint64(info.fudge)
	if info.timeSigned > now+fudge || now > info.timeSigned+fudge {
		// BADTIME: Other carries the server time (48-bit).
		other = make([]byte, 6)
		for i := 0; i < 6; i++ {
			other[5-i] = byte(now >> (8 * uint(i)))
		}
		return nil, TSIGErrorBadTime, other
	}
	vars := tsigVariables(info.keyName, info.timeSigned, info.fudge, info.errorCode, info.other)
	want := tsigMAC(secret, nil, unsignedMessage(data, info.rrStart), vars)
	if subtle.ConstantTimeCompare(info.mac, want) != 1 {
		return nil, TSIGErrorBadSig, nil
	}
	return info.mac, 0, nil
}

func tsigSecret(opts Options, keyName string) ([]byte, bool) {
	for name, secret := range opts.TSIGKeys {
		if strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(keyName, ".")) {
			return secret, true
		}
	}
	return nil, false
}

// VerifyTSIG verifies a signed message against secret (request
// form; for responses pass the request MAC via VerifyTSIGResponse).
// Returns the key name and MAC.
func VerifyTSIG(msg, secret []byte) (string, []byte, error) {
	return verifyTSIGMsg(msg, secret, nil)
}

// VerifyTSIGResponse verifies a TSIG-signed response bound to the
// request MAC returned by SignTSIG-side computation / VerifyTSIG.
func VerifyTSIGResponse(msg, secret, requestMAC []byte) (string, []byte, error) {
	return verifyTSIGMsg(msg, secret, requestMAC)
}

func verifyTSIGMsg(msg, secret, requestMAC []byte) (string, []byte, error) {
	if len(msg) < 12 {
		return "", nil, errors.New("dns: TSIG message too short")
	}
	// Walk sections to find the TSIG RR (last additional).
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := qd + int(binary.BigEndian.Uint16(msg[6:8])) +
		int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	pos := 12
	for i := 0; i < total; i++ {
		start := pos
		_, end, err := decodeName(msg, pos)
		if err != nil {
			return "", nil, fmt.Errorf("dns: bad name in TSIG message")
		}
		if i < qd {
			pos = end + 4
			continue
		}
		if end+10 > len(msg) {
			return "", nil, errors.New("dns: truncated RR in TSIG message")
		}
		typ := binary.BigEndian.Uint16(msg[end : end+2])
		rdlen := int(binary.BigEndian.Uint16(msg[end+8 : end+10]))
		if typ == TypeTSIG {
			info, _, err := parseTSIGAt(msg, start)
			if err != nil {
				return "", nil, err
			}
			if info.errorCode != 0 {
				return info.keyName, nil, fmt.Errorf("dns: TSIG error %d", info.errorCode)
			}
			vars := tsigVariables(info.keyName, info.timeSigned, info.fudge, info.errorCode, info.other)
			want := tsigMAC(secret, requestMAC, unsignedMessage(msg, info.rrStart), vars)
			if subtle.ConstantTimeCompare(info.mac, want) != 1 {
				return info.keyName, nil, errors.New("dns: TSIG BADSIG")
			}
			return info.keyName, info.mac, nil
		}
		pos = end + 10 + rdlen
	}
	return "", nil, errors.New("dns: no TSIG RR in message")
}

// tsigErrorResponse builds an unsigned TSIG error reply
// (RFC 8945 §5.2: error RR with empty MAC for BADKEY/BADSIG;
// BADTIME is signed when the key is known — this subset signs it
// too when possible).
func tsigErrorResponse(q *query, opts Options, errCode uint16, other []byte) []byte {
	resp := buildResponseOpts(q, rcodeNoError, nil, 65535, 0, Options{})
	info := q.tsig
	if secret, ok := tsigSecret(opts, info.keyName); ok && errCode == TSIGErrorBadTime {
		signed, _ := appendTSIG(resp, info.keyName, secret, info.mac, time.Now(), info.fudge, errCode, other)
		return signed
	}
	out := append([]byte(nil), resp...)
	ar := binary.BigEndian.Uint16(out[10:12])
	binary.BigEndian.PutUint16(out[10:12], ar+1)
	out = append(out, buildTSIGRR(info.keyName, uint64(time.Now().Unix()), 300, nil, q.id, errCode, other)...)
	return out
}
