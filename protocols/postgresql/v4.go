package postgresql

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
)

// v0.4 additions: savepoints, binary COPY, additional binary type
// OIDs (numeric, uuid, json/jsonb, timestamp/timestamptz, date, time,
// 1-D arrays), and LISTEN/NOTIFY/UNLISTEN over an in-process registry.
//
// Honest limits: savepoints track names/status and invoke
// Options.OnSavepoint (statements are also forwarded to the handler
// like BEGIN/COMMIT); there is no server-side data snapshot, so
// rolling back handler state is the handler's job via the hook.
// Binary COPY field bytes are passed to/from the handler as raw cell
// bytes, except COPY OUT columns declared with a type
// (Reply.Args "name:type") are binary-encoded with encodeBinaryValue.
// Notifications are delivered immediately to listening sessions of
// the same server (queued only for the notifying session's own open
// transaction, flushed on COMMIT, dropped on ROLLBACK); there is no
// cross-process delivery and no delivery while a recipient is inside
// COPY. Arrays are 1-D only.

// --- LISTEN/NOTIFY registry ---

// NotifyHub is the in-process LISTEN/NOTIFY registry shared by the
// sessions of one server. Publish delivers a notification to every
// session listening on channel, as if another session had issued
// NOTIFY. Pass a shared hub via Options.Hub to publish from the
// application or to share notifications across servers in-process.
type NotifyHub struct {
	mu        sync.Mutex
	listeners map[string]map[*session]bool
}

// NewNotifyHub returns an empty notification registry.
func NewNotifyHub() *NotifyHub {
	return &NotifyHub{listeners: map[string]map[*session]bool{}}
}

func (hub *NotifyHub) listen(sess *session, channel string) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if hub.listeners[channel] == nil {
		hub.listeners[channel] = map[*session]bool{}
	}
	hub.listeners[channel][sess] = true
}

func (hub *NotifyHub) unlisten(sess *session, channel string) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if channel == "*" {
		for ch := range hub.listeners {
			delete(hub.listeners[ch], sess)
		}
		return
	}
	delete(hub.listeners[channel], sess)
}

func (hub *NotifyHub) removeSession(sess *session) {
	hub.unlisten(sess, "*")
}

// Publish sends a NotificationResponse to every session listening on
// channel and returns how many sessions were notified.
func (hub *NotifyHub) Publish(channel, payload string) int {
	hub.mu.Lock()
	targets := make([]*session, 0, len(hub.listeners[channel]))
	for sess := range hub.listeners[channel] {
		targets = append(targets, sess)
	}
	hub.mu.Unlock()
	for _, sess := range targets {
		sess.deliverNotification(channel, payload)
	}
	return len(targets)
}

// deliverNotification writes one NotificationResponse ('A'):
// backend pid, channel, payload.
func (sess *session) deliverNotification(channel, payload string) {
	p := binary.BigEndian.AppendUint32(nil, 12345)
	p = cstr(p, channel)
	p = cstr(p, payload)
	sess.send('A', p)
}

// parseListenNotify recognizes LISTEN channel, UNLISTEN channel|*,
// NOTIFY channel [, 'payload'], and SELECT pg_notify('ch' [, 'p']).
// It returns kind ("listen"/"unlisten"/"notify"), channel, payload.
func parseListenNotify(sql string) (kind, channel, payload string, ok bool) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))
	upper := strings.ToUpper(trimmed)
	ident := func(s string) string {
		s = strings.TrimSpace(s)
		if i := strings.IndexAny(s, " \t,;("); i >= 0 {
			s = s[:i]
		}
		return strings.Trim(s, "\"")
	}
	literal := func(s string) (string, bool) {
		s = strings.TrimSpace(s)
		if len(s) < 2 || s[0] != '\'' {
			return "", false
		}
		var sb strings.Builder
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					sb.WriteByte('\'')
					i++
					continue
				}
				return sb.String(), true
			}
			sb.WriteByte(s[i])
		}
		return "", false
	}
	switch {
	case strings.HasPrefix(upper, "LISTEN "):
		return "listen", ident(trimmed[len("LISTEN "):]), "", true
	case strings.HasPrefix(upper, "UNLISTEN "):
		rest := strings.TrimSpace(trimmed[len("UNLISTEN "):])
		if rest == "*" {
			return "unlisten", "*", "", true
		}
		return "unlisten", ident(rest), "", true
	case strings.HasPrefix(upper, "NOTIFY "):
		rest := trimmed[len("NOTIFY "):]
		channel = ident(rest)
		if i := strings.Index(rest, ","); i >= 0 {
			payload, _ = literal(rest[i+1:])
		}
		return "notify", channel, payload, true
	case strings.Contains(upper, "PG_NOTIFY("):
		i := strings.Index(upper, "PG_NOTIFY(") + len("PG_NOTIFY(")
		rest := trimmed[i:]
		ch, ok1 := literal(rest)
		if !ok1 {
			return "", "", "", false
		}
		// Skip past the first literal to find the optional second.
		j := strings.Index(rest[1:], "'")
		if j >= 0 {
			tail := rest[1+j+1:]
			if k := strings.Index(tail, ","); k >= 0 {
				payload, _ = literal(tail[k+1:])
			}
		}
		return "notify", ch, payload, true
	}
	return "", "", "", false
}

// --- savepoints ---

// parseSavepoint recognizes SAVEPOINT name, RELEASE [SAVEPOINT] name,
// and ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT] name. action is
// "savepoint", "release", or "rollback_to".
func parseSavepoint(sql string) (action, name string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";")))
	if len(fields) == 0 {
		return "", "", false
	}
	upper := make([]string, len(fields))
	for i, f := range fields {
		upper[i] = strings.ToUpper(strings.Trim(f, ";"))
	}
	ident := func(s string) string { return strings.Trim(s, "\";") }
	switch upper[0] {
	case "SAVEPOINT":
		if len(fields) >= 2 {
			return "savepoint", ident(fields[1]), true
		}
	case "RELEASE":
		rest := fields[1:]
		if len(rest) > 0 && strings.EqualFold(rest[0], "SAVEPOINT") {
			rest = rest[1:]
		}
		if len(rest) >= 1 {
			return "release", ident(rest[0]), true
		}
	case "ROLLBACK", "ABORT":
		rest := fields[1:]
		urest := upper[1:]
		if len(urest) > 0 && (urest[0] == "WORK" || urest[0] == "TRANSACTION") {
			rest, urest = rest[1:], urest[1:]
		}
		if len(urest) > 0 && urest[0] == "TO" {
			rest, urest = rest[1:], urest[1:]
			if len(urest) > 0 && urest[0] == "SAVEPOINT" {
				rest = rest[1:]
			}
			if len(rest) >= 1 {
				return "rollback_to", ident(rest[0]), true
			}
		}
	}
	return "", "", false
}

// applySavepoint validates and applies a savepoint action to the
// session stack, returning a stmtError on misuse. It does not call
// the handler/hook; the caller does that first (so a handler error
// leaves the stack untouched), except rollback_to in a failed
// transaction, which must succeed even though the handler may not
// know the savepoint.
func (sess *session) applySavepoint(action, name string) error {
	find := func() int {
		for i := len(sess.savepoints) - 1; i >= 0; i-- {
			if strings.EqualFold(sess.savepoints[i], name) {
				return i
			}
		}
		return -1
	}
	switch action {
	case "savepoint":
		if sess.txn == 'I' {
			return &stmtError{"25P01", "SAVEPOINT can only be used in transaction blocks"}
		}
		if i := find(); i >= 0 {
			// Redefining a savepoint destroys the old one and any
			// established after it.
			sess.savepoints = sess.savepoints[:i]
		}
		sess.savepoints = append(sess.savepoints, name)
	case "release":
		i := find()
		if i < 0 {
			return &stmtError{"3B001", fmt.Sprintf("savepoint %q does not exist", name)}
		}
		sess.savepoints = sess.savepoints[:i]
	case "rollback_to":
		i := find()
		if i < 0 {
			return &stmtError{"3B001", fmt.Sprintf("savepoint %q does not exist", name)}
		}
		// The named savepoint survives; later ones are destroyed and
		// a failed transaction becomes usable again.
		sess.savepoints = sess.savepoints[:i+1]
		if sess.txn == 'E' {
			sess.txn = 'T'
		}
	}
	return nil
}

// --- binary COPY ---

var pgCopySignature = []byte("PGCOPY\n\xff\r\n\x00")

// copyBinaryRequested reports whether the COPY statement asks for
// binary format: FORMAT binary, WITH (FORMAT binary), or the legacy
// BINARY keyword.
func copyBinaryRequested(sql string) bool {
	upper := strings.ToUpper(sql)
	if strings.Contains(upper, "FORMAT BINARY") || strings.Contains(upper, "FORMAT 'BINARY'") {
		return true
	}
	for _, f := range strings.FieldsFunc(upper, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '(' || r == ')' || r == ',' || r == ';'
	}) {
		if f == "BINARY" {
			return true
		}
	}
	return false
}

// decodeBinaryCopy parses a binary COPY stream into rows of raw field
// bytes (nil = NULL). The header extension area is skipped.
func decodeBinaryCopy(buf []byte) ([][][]byte, error) {
	if len(buf) < len(pgCopySignature)+8 ||
		string(buf[:len(pgCopySignature)]) != string(pgCopySignature) {
		return nil, fmt.Errorf("binary COPY data missing PGCOPY header")
	}
	off := len(pgCopySignature)
	off += 4 // flags
	extLen := int(int32(binary.BigEndian.Uint32(buf[off:])))
	off += 4
	if extLen < 0 || off+extLen > len(buf) {
		return nil, fmt.Errorf("binary COPY header extension truncated")
	}
	off += extLen
	var rows [][][]byte
	for {
		if off+2 > len(buf) {
			return nil, fmt.Errorf("binary COPY stream truncated (no trailer)")
		}
		nFields := int(int16(binary.BigEndian.Uint16(buf[off:])))
		off += 2
		if nFields == -1 {
			return rows, nil
		}
		if nFields < 0 {
			return nil, fmt.Errorf("binary COPY invalid field count %d", nFields)
		}
		row := make([][]byte, nFields)
		for i := range row {
			if off+4 > len(buf) {
				return nil, fmt.Errorf("binary COPY tuple truncated")
			}
			n := int(int32(binary.BigEndian.Uint32(buf[off:])))
			off += 4
			if n == -1 {
				continue // NULL
			}
			if n < 0 || off+n > len(buf) {
				return nil, fmt.Errorf("binary COPY field truncated")
			}
			row[i] = append([]byte(nil), buf[off:off+n]...)
			off += n
		}
		rows = append(rows, row)
	}
}

// encodeBinaryCopy builds a binary COPY stream from text rows.
// Columns declared with a non-text type are binary-encoded; other
// cells are written as their raw bytes. A cell of `\N` is NULL.
func encodeBinaryCopy(cols []colSpec, rows [][]string) ([]byte, error) {
	out := append([]byte(nil), pgCopySignature...)
	out = binary.BigEndian.AppendUint32(out, 0) // flags
	out = binary.BigEndian.AppendUint32(out, 0) // header extension length
	for _, row := range rows {
		out = binary.BigEndian.AppendUint16(out, uint16(len(row)))
		for i, cell := range row {
			if cell == `\N` {
				out = binary.BigEndian.AppendUint32(out, 0xffffffff)
				continue
			}
			var b []byte
			if i < len(cols) && cols[i].oid != oidText && cols[i].oid != 1043 {
				enc, err := encodeBinaryValue(cols[i].oid, cell)
				if err != nil {
					return nil, fmt.Errorf("column %q: %w", cols[i].name, err)
				}
				b = enc
			} else {
				b = []byte(cell)
			}
			out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
			out = append(out, b...)
		}
	}
	out = binary.BigEndian.AppendUint16(out, 0xffff) // trailer
	return out, nil
}

// copyRowsToText renders decoded binary COPY rows in the handler's
// text convention (tab-separated, \N for NULL).
func copyRowsToText(rows [][][]byte) []byte {
	var sb strings.Builder
	for _, row := range rows {
		for i, f := range row {
			if i > 0 {
				sb.WriteByte('\t')
			}
			if f == nil {
				sb.WriteString(`\N`)
			} else {
				sb.Write(f)
			}
		}
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

// --- additional binary type OIDs ---

const (
	oidJSON        = 114
	oidInt4Array   = 1007
	oidTextArray   = 1009
	oidVarcharArr  = 1015
	oidInt8Array   = 1016
	oidBoolArray   = 1000
	oidFloat8Array = 1022
	oidDate        = 1082
	oidTime        = 1083
	oidTimestamp   = 1114
	oidTimestamptz = 1184
	oidNumeric     = 1700
	oidUUID        = 2950
	oidJSONB       = 3802
)

var arrayElemOID = map[uint32]uint32{
	oidBoolArray: 16, oidInt4Array: 23, oidTextArray: 25,
	oidVarcharArr: 1043, oidInt8Array: 20, oidFloat8Array: 701,
}

var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// encodeBinaryValueV4 handles the v0.4 OIDs; handled=false means the
// caller falls back to raw text bytes.
func encodeBinaryValueV4(oid uint32, v string) (b []byte, handled bool, err error) {
	switch oid {
	case oidJSON:
		return []byte(v), true, nil
	case oidJSONB:
		return append([]byte{1}, v...), true, nil
	case oidUUID:
		raw, err := hex.DecodeString(strings.ReplaceAll(strings.Trim(v, "{}"), "-", ""))
		if err != nil || len(raw) != 16 {
			return nil, true, fmt.Errorf("invalid uuid value %q", v)
		}
		return raw, true, nil
	case oidNumeric:
		b, err := encodeNumeric(v)
		return b, true, err
	case oidTimestamp, oidTimestamptz:
		t, err := parseTimestamp(v)
		if err != nil {
			return nil, true, err
		}
		return binary.BigEndian.AppendUint64(nil, uint64(t.Sub(pgEpoch).Microseconds())), true, nil
	case oidDate:
		t, err := time.Parse("2006-01-02", strings.TrimSpace(v))
		if err != nil {
			return nil, true, err
		}
		days := int32(t.Sub(pgEpoch).Hours() / 24)
		return binary.BigEndian.AppendUint32(nil, uint32(days)), true, nil
	case oidTime:
		micros, err := parseTimeOfDay(v)
		if err != nil {
			return nil, true, err
		}
		return binary.BigEndian.AppendUint64(nil, uint64(micros)), true, nil
	default:
		if elem, isArr := arrayElemOID[oid]; isArr {
			b, err := encodeArray(elem, v)
			return b, true, err
		}
	}
	return nil, false, nil
}

func decodeBinaryParamV4(oid uint32, b []byte) (string, bool, error) {
	switch oid {
	case oidJSON:
		return string(b), true, nil
	case oidJSONB:
		if len(b) < 1 || b[0] != 1 {
			return "", true, fmt.Errorf("invalid jsonb binary version")
		}
		return string(b[1:]), true, nil
	case oidUUID:
		if len(b) != 16 {
			return "", true, fmt.Errorf("invalid uuid parameter length %d", len(b))
		}
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), true, nil
	case oidNumeric:
		s, err := decodeNumeric(b)
		return s, true, err
	case oidTimestamp, oidTimestamptz:
		if len(b) != 8 {
			return "", true, fmt.Errorf("invalid timestamp parameter length %d", len(b))
		}
		t := pgEpoch.Add(time.Duration(int64(binary.BigEndian.Uint64(b))) * time.Microsecond)
		if oid == oidTimestamptz {
			return t.Format("2006-01-02 15:04:05.999999+00"), true, nil
		}
		return t.Format("2006-01-02 15:04:05.999999"), true, nil
	case oidDate:
		if len(b) != 4 {
			return "", true, fmt.Errorf("invalid date parameter length %d", len(b))
		}
		t := pgEpoch.AddDate(0, 0, int(int32(binary.BigEndian.Uint32(b))))
		return t.Format("2006-01-02"), true, nil
	case oidTime:
		if len(b) != 8 {
			return "", true, fmt.Errorf("invalid time parameter length %d", len(b))
		}
		micros := int64(binary.BigEndian.Uint64(b))
		return formatTimeOfDay(micros), true, nil
	default:
		if _, isArr := arrayElemOID[oid]; isArr {
			s, err := decodeArray(b)
			return s, true, err
		}
	}
	return "", false, nil
}

func parseTimestamp(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999+00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp value %q", v)
}

func parseTimeOfDay(v string) (int64, error) {
	v = strings.TrimSpace(v)
	parts := strings.Split(v, ":")
	if len(parts) != 3 {
		return 0, fmt.Errorf("invalid time value %q", v)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	sec, err3 := strconv.ParseFloat(parts[2], 64)
	if err1 != nil || err2 != nil || err3 != nil || h > 24 || m > 59 || sec >= 60 {
		return 0, fmt.Errorf("invalid time value %q", v)
	}
	return (int64(h)*3600+int64(m)*60)*1_000_000 + int64(sec*1_000_000+0.5), nil
}

func formatTimeOfDay(micros int64) string {
	h := micros / 3_600_000_000
	m := micros % 3_600_000_000 / 60_000_000
	s := micros % 60_000_000 / 1_000_000
	frac := micros % 1_000_000
	if frac == 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d:%02d.%06d", h, m, s, frac)
}

// --- numeric (base-10000 digits) ---

func encodeNumeric(v string) ([]byte, error) {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "nan":
		return numericHeader(0, 0, 0xC000, 0), nil
	case "infinity", "+infinity", "inf":
		return numericHeader(0, 0, 0xD000, 0), nil
	case "-infinity", "-inf":
		return numericHeader(0, 0, 0xF000, 0), nil
	}
	neg := false
	if strings.HasPrefix(v, "-") {
		neg, v = true, v[1:]
	} else {
		v = strings.TrimPrefix(v, "+")
	}
	// Exponent notation via big.Float-free normalization.
	if i := strings.IndexAny(v, "eE"); i >= 0 {
		exp, err := strconv.Atoi(v[i+1:])
		if err != nil {
			return nil, fmt.Errorf("invalid numeric value %q", v)
		}
		mant := v[:i]
		intPart, fracPart, _ := strings.Cut(mant, ".")
		digits := intPart + fracPart
		point := len(intPart) + exp
		switch {
		case point <= 0:
			v = "0." + strings.Repeat("0", -point) + digits
		case point >= len(digits):
			v = digits + strings.Repeat("0", point-len(digits))
		default:
			v = digits[:point] + "." + digits[point:]
		}
	}
	intPart, fracPart, _ := strings.Cut(v, ".")
	if intPart == "" && fracPart == "" {
		return nil, fmt.Errorf("invalid numeric value %q", v)
	}
	for _, c := range intPart + fracPart {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("invalid numeric value %q", v)
		}
	}
	dscale := len(fracPart)
	// Group into base-10000 digits. Integer groups align right;
	// fraction groups align left (padded right).
	var digits []uint16
	weight := -1
	if trimmed := strings.TrimLeft(intPart, "0"); trimmed != "" {
		groups := (len(trimmed) + 3) / 4
		weight = groups - 1
		padded := strings.Repeat("0", groups*4-len(trimmed)) + trimmed
		for i := 0; i < len(padded); i += 4 {
			n, _ := strconv.Atoi(padded[i : i+4])
			digits = append(digits, uint16(n))
		}
	}
	fracGroups := (len(fracPart) + 3) / 4
	for i := 0; i < fracGroups; i++ {
		chunk := fracPart[i*4:]
		if len(chunk) > 4 {
			chunk = chunk[:4]
		}
		chunk += strings.Repeat("0", 4-len(chunk))
		n, _ := strconv.Atoi(chunk)
		digits = append(digits, uint16(n))
	}
	// Strip leading zero groups (adjusting weight) and trailing ones.
	for len(digits) > 0 && digits[0] == 0 {
		digits = digits[1:]
		weight--
	}
	for len(digits) > 0 && digits[len(digits)-1] == 0 {
		digits = digits[:len(digits)-1]
	}
	if len(digits) == 0 {
		weight = 0
		neg = false
	}
	sign := uint16(0)
	if neg {
		sign = 0x4000
	}
	out := numericHeader(len(digits), weight, sign, dscale)
	for _, d := range digits {
		out = binary.BigEndian.AppendUint16(out, d)
	}
	return out, nil
}

func numericHeader(ndigits, weight int, sign uint16, dscale int) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(ndigits))
	b = binary.BigEndian.AppendUint16(b, uint16(int16(weight)))
	b = binary.BigEndian.AppendUint16(b, sign)
	b = binary.BigEndian.AppendUint16(b, uint16(dscale))
	return b
}

func decodeNumeric(b []byte) (string, error) {
	if len(b) < 8 {
		return "", fmt.Errorf("invalid numeric parameter length %d", len(b))
	}
	ndigits := int(binary.BigEndian.Uint16(b[0:2]))
	weight := int(int16(binary.BigEndian.Uint16(b[2:4])))
	sign := binary.BigEndian.Uint16(b[4:6])
	dscale := int(binary.BigEndian.Uint16(b[6:8]))
	switch sign {
	case 0xC000:
		return "NaN", nil
	case 0xD000:
		return "Infinity", nil
	case 0xF000:
		return "-Infinity", nil
	}
	if len(b) < 8+2*ndigits {
		return "", fmt.Errorf("numeric parameter truncated")
	}
	// Value = sum(digit_i * 10000^(weight-i)); render via big.Int
	// scaled by 10^dscale.
	coeff := new(big.Int)
	for i := 0; i < ndigits; i++ {
		d := int64(binary.BigEndian.Uint16(b[8+2*i:]))
		coeff.Mul(coeff, big.NewInt(10000))
		coeff.Add(coeff, big.NewInt(d))
	}
	// coeff currently = value * 10000^(ndigits-1-weight).
	shift := 4*(ndigits-1-weight) - dscale // decimal digits to remove
	digits := coeff.String()
	if coeff.Sign() == 0 {
		digits = "0"
		shift = -dscale
	}
	var out string
	switch {
	case dscale == 0:
		if shift > 0 {
			digits = strings.TrimRight(digits, "0")
			if len(digits) <= shift {
				out = "0"
			} else {
				out = digits[:len(digits)-shift]
			}
		} else {
			out = digits + strings.Repeat("0", -shift)
		}
	case shift >= 0:
		// Need dscale fraction digits after dropping shift digits.
		keep := len(digits) - shift
		if keep <= 0 {
			out = "0." + strings.Repeat("0", dscale)
		} else {
			intPart := digits[:max(keep-dscale, 0)]
			if intPart == "" {
				intPart = "0"
			}
			frac := digits[max(keep-dscale, 0):keep]
			frac = strings.Repeat("0", dscale-len(frac)) + frac
			out = intPart + "." + frac
		}
	default:
		digits += strings.Repeat("0", -shift)
		intPart := digits[:len(digits)-dscale]
		if intPart == "" {
			intPart = "0"
		}
		out = intPart + "." + digits[len(digits)-dscale:]
	}
	if sign == 0x4000 && coeff.Sign() != 0 {
		out = "-" + out
	}
	return out, nil
}

// --- 1-D arrays ---

// parseArrayText parses the text form {a,"b,c",NULL} into elements
// (nil entry = NULL). Nested arrays are rejected.
func parseArrayText(v string) ([]*string, error) {
	v = strings.TrimSpace(v)
	if v == "{}" {
		return nil, nil
	}
	if len(v) < 2 || v[0] != '{' || v[len(v)-1] != '}' {
		return nil, fmt.Errorf("invalid array value %q", v)
	}
	inner := v[1 : len(v)-1]
	var elems []*string
	i := 0
	for i < len(inner) {
		var sb strings.Builder
		quoted := false
		if inner[i] == '"' {
			quoted = true
			i++
			for i < len(inner) && inner[i] != '"' {
				if inner[i] == '\\' && i+1 < len(inner) {
					i++
				}
				sb.WriteByte(inner[i])
				i++
			}
			if i >= len(inner) {
				return nil, fmt.Errorf("unterminated quoted array element in %q", v)
			}
			i++ // closing quote
		} else {
			for i < len(inner) && inner[i] != ',' {
				if inner[i] == '{' || inner[i] == '}' {
					return nil, fmt.Errorf("nested arrays not supported in %q", v)
				}
				if inner[i] == '\\' && i+1 < len(inner) {
					i++
				}
				sb.WriteByte(inner[i])
				i++
			}
		}
		s := sb.String()
		if !quoted && strings.EqualFold(s, "NULL") {
			elems = append(elems, nil)
		} else {
			elems = append(elems, &s)
		}
		if i < len(inner) {
			if inner[i] != ',' {
				return nil, fmt.Errorf("invalid array value %q", v)
			}
			i++
		}
	}
	return elems, nil
}

func encodeArray(elemOID uint32, v string) ([]byte, error) {
	elems, err := parseArrayText(v)
	if err != nil {
		return nil, err
	}
	hasNull := uint32(0)
	for _, e := range elems {
		if e == nil {
			hasNull = 1
		}
	}
	ndim := uint32(1)
	if len(elems) == 0 {
		ndim = 0
	}
	out := binary.BigEndian.AppendUint32(nil, ndim)
	out = binary.BigEndian.AppendUint32(out, hasNull)
	out = binary.BigEndian.AppendUint32(out, elemOID)
	if ndim == 1 {
		out = binary.BigEndian.AppendUint32(out, uint32(len(elems))) // dimension
		out = binary.BigEndian.AppendUint32(out, 1)                  // lower bound
		for _, e := range elems {
			if e == nil {
				out = binary.BigEndian.AppendUint32(out, 0xffffffff)
				continue
			}
			enc, err := encodeBinaryValue(elemOID, *e)
			if err != nil {
				return nil, err
			}
			out = binary.BigEndian.AppendUint32(out, uint32(len(enc)))
			out = append(out, enc...)
		}
	}
	return out, nil
}

func decodeArray(b []byte) (string, error) {
	if len(b) < 12 {
		return "", fmt.Errorf("invalid array parameter length %d", len(b))
	}
	ndim := int32(binary.BigEndian.Uint32(b[0:4]))
	elemOID := binary.BigEndian.Uint32(b[8:12])
	if ndim == 0 {
		return "{}", nil
	}
	if ndim != 1 {
		return "", fmt.Errorf("only 1-D arrays supported, got %d dimensions", ndim)
	}
	if len(b) < 20 {
		return "", fmt.Errorf("array parameter truncated")
	}
	n := int(int32(binary.BigEndian.Uint32(b[12:16])))
	off := 20
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if off+4 > len(b) {
			return "", fmt.Errorf("array parameter truncated")
		}
		ln := int(int32(binary.BigEndian.Uint32(b[off:])))
		off += 4
		if ln == -1 {
			parts = append(parts, "NULL")
			continue
		}
		if ln < 0 || off+ln > len(b) {
			return "", fmt.Errorf("array element truncated")
		}
		s, err := decodeBinaryParam(elemOID, b[off:off+ln])
		if err != nil {
			return "", err
		}
		off += ln
		if elemOID == 25 || elemOID == 1043 {
			s = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
		}
		parts = append(parts, s)
	}
	return "{" + strings.Join(parts, ",") + "}", nil
}
