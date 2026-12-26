package memcached

// Binary protocol subset. See the package comment for opcodes/statuses.
// SASL PLAIN (0x20/0x21/0x22) when Options.Users is set; stat accepts
// the same kinds as text stats (key = items/slabs/settings/sizes).
// Limits: no sub-document ops, datatype/vbucket ignored, flush delay
// ignored.

import (
	"bufio"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	binMagicRequest  = 0x80
	binMagicResponse = 0x81

	opGet      = 0x00
	opSet      = 0x01
	opAdd      = 0x02
	opReplace  = 0x03
	opDelete   = 0x04
	opIncr     = 0x05
	opDecr     = 0x06
	opQuit     = 0x07
	opFlush    = 0x08
	opGetQ     = 0x09
	opNoop     = 0x0a
	opVersion  = 0x0b
	opGetK     = 0x0c
	opGetKQ    = 0x0d
	opAppend   = 0x0e
	opPrepend  = 0x0f
	opStat     = 0x10
	opSetQ     = 0x11
	opAddQ     = 0x12
	opReplaceQ = 0x13
	opDeleteQ  = 0x14
	opIncrQ    = 0x15
	opDecrQ    = 0x16
	opQuitQ    = 0x17
	opFlushQ   = 0x18
	opAppendQ  = 0x19
	opPrependQ = 0x1a
	opTouch    = 0x1c
	opGat      = 0x1d
	opGatQ     = 0x1e
	opSASLList = 0x20
	opSASLAuth = 0x21
	opSASLStep = 0x22

	statusOK           = 0x0000
	statusNotFound     = 0x0001
	statusExists       = 0x0002
	statusTooLarge     = 0x0003
	statusInvalid      = 0x0004
	statusNotStored    = 0x0005
	statusNonNumeric   = 0x0006
	statusUnknownCmd   = 0x0081
	statusOutOfMemory  = 0x0082
	statusAuthError    = 0x0020
	statusAuthContinue = 0x0021
)

var statusText = map[uint16]string{
	statusNotFound:   "Not found",
	statusExists:     "Data exists for key.",
	statusTooLarge:   "Value too large.",
	statusInvalid:    "Invalid arguments.",
	statusNotStored:  "Item not stored.",
	statusNonNumeric: "Non-numeric server-side value for incr or decr",
	statusUnknownCmd: "Unknown command",
	statusAuthError:  "Authentication error",
}

type binRequest struct {
	opcode uint8
	key    string
	extras []byte
	value  []byte
	opaque uint32
	cas    uint64
}

func (s *server) writeBinary(w *bufio.Writer, opcode uint8, status uint16,
	key string, extras, value []byte, opaque uint32, cas uint64) {
	var hdr [24]byte
	hdr[0] = binMagicResponse
	hdr[1] = opcode
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(key)))
	hdr[4] = byte(len(extras))
	// hdr[5] datatype = 0
	binary.BigEndian.PutUint16(hdr[6:8], status)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(extras)+len(key)+len(value)))
	binary.BigEndian.PutUint32(hdr[12:16], opaque)
	binary.BigEndian.PutUint64(hdr[16:24], cas)
	w.Write(hdr[:])
	w.Write(extras)
	io.WriteString(w, key)
	w.Write(value)
}

func (s *server) binError(w *bufio.Writer, req *binRequest, status uint16) {
	s.writeBinary(w, req.opcode, status, "", nil,
		[]byte(statusText[status]), req.opaque, 0)
}

func isQuiet(op uint8) bool {
	switch op {
	case opGetQ, opGetKQ, opSetQ, opAddQ, opReplaceQ, opDeleteQ,
		opIncrQ, opDecrQ, opQuitQ, opFlushQ, opAppendQ, opPrependQ, opGatQ:
		return true
	}
	return false
}

// handleBinary reads and executes one binary request; false = close.
func (s *server) handleBinary(r *bufio.Reader, w *bufio.Writer, state *connState) bool {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return false
	}
	if hdr[0] != binMagicRequest {
		return false
	}
	req := &binRequest{
		opcode: hdr[1],
		opaque: binary.BigEndian.Uint32(hdr[12:16]),
		cas:    binary.BigEndian.Uint64(hdr[16:24]),
	}
	keyLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	extrasLen := int(hdr[4])
	bodyLen := int(binary.BigEndian.Uint32(hdr[8:12]))
	if bodyLen < keyLen+extrasLen || bodyLen > 64<<20 {
		// Framing cannot be trusted; reply and close. A merely
		// too-large value with sane framing is drained and answered
		// with statusTooLarge below.
		s.binError(w, req, statusInvalid)
		return false
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return false
	}
	req.extras = body[:extrasLen]
	req.key = string(body[extrasLen : extrasLen+keyLen])
	req.value = body[extrasLen+keyLen:]

	// SASL PLAIN authentication (only when Options.Users is set).
	if !s.authRequired() && req.opcode >= opSASLList && req.opcode <= opSASLStep {
		s.binError(w, req, statusUnknownCmd)
		return true
	}
	switch req.opcode {
	case opSASLList:
		s.writeBinary(w, req.opcode, statusOK, "", nil, []byte("PLAIN"), req.opaque, 0)
		return true
	case opSASLAuth, opSASLStep:
		if state.authed && s.authRequired() {
			s.writeBinary(w, req.opcode, statusOK, "", nil, nil, req.opaque, 0)
			return true
		}
		if !strings.EqualFold(req.key, "PLAIN") {
			s.noteAuth(false)
			s.writeBinary(w, req.opcode, statusAuthError, "", nil,
				[]byte("Unknown mechanism"), req.opaque, 0)
			return true
		}
		// PLAIN payload: authzid NUL authcid NUL passwd
		parts := strings.Split(string(req.value), "\x00")
		if len(parts) != 3 || !s.checkPassword(parts[1], parts[2]) {
			s.noteAuth(false)
			s.writeBinary(w, req.opcode, statusAuthError, "", nil,
				[]byte("Authentication failure"), req.opaque, 0)
			return true
		}
		state.authed, state.user = true, parts[1]
		s.noteAuth(true)
		s.writeBinary(w, req.opcode, statusOK, "", nil, nil, req.opaque, 0)
		return true
	}
	if s.authRequired() && !state.authed {
		s.writeBinary(w, req.opcode, statusAuthError, "", nil,
			[]byte("Authentication required"), req.opaque, 0)
		return true
	}

	quiet := isQuiet(req.opcode)
	replyOK := func(key string, extras, value []byte, cas uint64) {
		if !quiet {
			s.writeBinary(w, req.opcode, statusOK, key, extras, value, req.opaque, cas)
		}
	}

	switch req.opcode {
	case opNoop:
		replyOK("", nil, nil, 0)
		return true
	case opVersion:
		replyOK("", nil, []byte("sutra-0.2.0"), 0)
		return true
	case opQuit, opQuitQ:
		replyOK("", nil, nil, 0)
		return false
	case opFlush, opFlushQ:
		s.mu.Lock()
		s.data = map[string]*item{}
		s.stats.cmdFlush++
		s.mu.Unlock()
		replyOK("", nil, nil, 0)
		return true
	case opStat:
		pairs, ok := s.statsPairs(strings.ToLower(req.key))
		if !ok {
			s.binError(w, req, statusInvalid)
			return true
		}
		for _, kv := range pairs {
			s.writeBinary(w, req.opcode, statusOK, kv[0], nil, []byte(kv[1]), req.opaque, 0)
		}
		s.writeBinary(w, req.opcode, statusOK, "", nil, nil, req.opaque, 0)
		return true
	}

	if !validKey(req.key) {
		s.binError(w, req, statusInvalid)
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch req.opcode {
	case opGet, opGetQ, opGetK, opGetKQ, opGat, opGatQ:
		if req.opcode == opGat || req.opcode == opGatQ {
			if len(req.extras) != 4 {
				s.binError(w, req, statusInvalid)
				return true
			}
		}
		it, data, ok := s.lookup(req.key)
		s.noteGet(len(data), ok)
		if !ok {
			if !quiet {
				s.binError(w, req, statusNotFound)
			}
			return true
		}
		if req.opcode == opGat || req.opcode == opGatQ {
			it.expire = exptimeToTime(int64(binary.BigEndian.Uint32(req.extras)))
			if !it.expire.IsZero() && s.opts.StaleWindow > 0 {
				it.staleUntil = it.expire.Add(s.opts.StaleWindow)
			}
		}
		extras := make([]byte, 4)
		binary.BigEndian.PutUint32(extras, it.flags)
		key := ""
		if req.opcode == opGetK || req.opcode == opGetKQ {
			key = req.key
		}
		// getq/getkq/gatq still reply on a hit.
		s.writeBinary(w, req.opcode, statusOK, key, extras, data, req.opaque, it.cas)

	case opSet, opSetQ, opAdd, opAddQ, opReplace, opReplaceQ,
		opAppend, opAppendQ, opPrepend, opPrependQ:
		appendMode := req.opcode == opAppend || req.opcode == opAppendQ ||
			req.opcode == opPrepend || req.opcode == opPrependQ
		var flags uint32
		var expire time.Time
		if appendMode {
			if len(req.extras) != 0 {
				s.binError(w, req, statusInvalid)
				return true
			}
		} else {
			if len(req.extras) != 8 {
				s.binError(w, req, statusInvalid)
				return true
			}
			flags = binary.BigEndian.Uint32(req.extras[0:4])
			expire = exptimeToTime(int64(binary.BigEndian.Uint32(req.extras[4:8])))
		}
		if len(req.value) > s.opts.MaxValue {
			s.binError(w, req, statusTooLarge)
			return true
		}
		it, old, exists := s.lookup(req.key)
		if req.cas != 0 {
			if !exists {
				s.noteCAS(0, "miss")
				s.binError(w, req, statusNotFound)
				return true
			}
			if it.cas != req.cas {
				s.noteCAS(len(old), "badval")
				s.binError(w, req, statusExists)
				return true
			}
		}
		switch req.opcode {
		case opAdd, opAddQ:
			if exists {
				s.binError(w, req, statusExists)
				return true
			}
		case opReplace, opReplaceQ:
			if !exists {
				s.binError(w, req, statusNotStored)
				return true
			}
		}
		value := req.value
		if appendMode {
			if !exists {
				s.binError(w, req, statusNotStored)
				return true
			}
			flags, expire = it.flags, it.expire
			if req.opcode == opAppend || req.opcode == opAppendQ {
				value = append(append([]byte(nil), old...), req.value...)
			} else {
				value = append(append([]byte(nil), req.value...), old...)
			}
			if len(value) > s.opts.MaxValue {
				s.binError(w, req, statusTooLarge)
				return true
			}
		}
		if req.cas != 0 {
			s.noteCAS(len(old), "hit")
		}
		s.noteSet(len(value))
		cas, err := s.store(req.key, flags, value, expire)
		if err != nil {
			s.writeBinary(w, req.opcode, statusOutOfMemory, "", nil,
				[]byte(sanitize(err.Error())), req.opaque, 0)
			return true
		}
		replyOK("", nil, nil, cas)

	case opDelete, opDeleteQ:
		it, old, exists := s.lookup(req.key)
		s.noteDelete(len(old), exists)
		if !exists {
			if !quiet {
				s.binError(w, req, statusNotFound)
			}
			return true
		}
		if req.cas != 0 && it.cas != req.cas {
			s.binError(w, req, statusExists)
			return true
		}
		s.remove(req.key)
		replyOK("", nil, nil, 0)

	case opTouch:
		if len(req.extras) != 4 {
			s.binError(w, req, statusInvalid)
			return true
		}
		it, old, exists := s.lookup(req.key)
		s.noteTouch(len(old), exists)
		if !exists {
			s.binError(w, req, statusNotFound)
			return true
		}
		it.expire = exptimeToTime(int64(binary.BigEndian.Uint32(req.extras)))
		if !it.expire.IsZero() && s.opts.StaleWindow > 0 {
			it.staleUntil = it.expire.Add(s.opts.StaleWindow)
		}
		replyOK("", nil, nil, it.cas)

	case opIncr, opIncrQ, opDecr, opDecrQ:
		if len(req.extras) != 20 {
			s.binError(w, req, statusInvalid)
			return true
		}
		delta := binary.BigEndian.Uint64(req.extras[0:8])
		initial := binary.BigEndian.Uint64(req.extras[8:16])
		expiry := binary.BigEndian.Uint32(req.extras[16:20])
		it, data, exists := s.lookup(req.key)
		s.noteArith(req.opcode == opIncr || req.opcode == opIncrQ, len(data), exists)
		var cur uint64
		if !exists {
			if expiry == 0xffffffff {
				if !quiet {
					s.binError(w, req, statusNotFound)
				}
				return true
			}
			cur = initial
			cas, err := s.store(req.key, 0,
				[]byte(strconv.FormatUint(cur, 10)), exptimeToTime(int64(expiry)))
			if err != nil {
				s.binError(w, req, statusOutOfMemory)
				return true
			}
			var vb [8]byte
			binary.BigEndian.PutUint64(vb[:], cur)
			replyOK("", nil, vb[:], cas)
			return true
		}
		if req.cas != 0 && it.cas != req.cas {
			s.binError(w, req, statusExists)
			return true
		}
		cur, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err != nil {
			s.binError(w, req, statusNonNumeric)
			return true
		}
		if req.opcode == opIncr || req.opcode == opIncrQ {
			cur += delta
		} else if delta > cur {
			cur = 0
		} else {
			cur -= delta
		}
		cas, err := s.store(req.key, it.flags,
			[]byte(strconv.FormatUint(cur, 10)), it.expire)
		if err != nil {
			s.binError(w, req, statusOutOfMemory)
			return true
		}
		var vb [8]byte
		binary.BigEndian.PutUint64(vb[:], cur)
		replyOK("", nil, vb[:], cas)

	default:
		s.binError(w, req, statusUnknownCmd)
	}
	return true
}
