package mysql

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Typed result columns, RSA full-auth helpers, and statement cursors.
//
// Handler column convention: Reply.Args entries are column names,
// optionally suffixed with ":type" to declare a wire type, e.g.
// "id:int", "score:double", "created:datetime", "amount:decimal(10,2)".
// Supported types: tinyint, smallint, int, bigint, float, double,
// date, time, datetime, timestamp, year, decimal, varchar/text
// (default), blob, json. The suffix is stripped from the advertised
// column name. Binary resultset rows encode values in the declared
// type; text rows are unchanged. A cell missing from a row (row
// shorter than the column list) is NULL.

type typedCol struct {
	name     string
	typ      byte
	colLen   uint32
	flags    uint16
	decimals byte
}

// MySQL column type codes used by typedCol.
const (
	mysqlTypeTiny       = 0x01
	mysqlTypeShort      = 0x02
	mysqlTypeLong       = 0x03
	mysqlTypeFloat      = 0x04
	mysqlTypeDouble     = 0x05
	mysqlTypeTimestamp  = 0x07
	mysqlTypeLongLong   = 0x08
	mysqlTypeInt24      = 0x09
	mysqlTypeDate       = 0x0a
	mysqlTypeTime       = 0x0b
	mysqlTypeDatetime   = 0x0c
	mysqlTypeYear       = 0x0d
	mysqlTypeJSON       = 0xf5
	mysqlTypeNewDecimal = 0xf6
	mysqlTypeBlob       = 0xfc
	// mysqlTypeVarString = 0xfd (declared in mysql.go)

	flagBlobFlag   = 16
	flagBinaryFlag = 128
	flagNumFlag    = 32768
)

var columnTypes = map[string]typedCol{
	"tinyint":   {typ: mysqlTypeTiny, colLen: 4, flags: flagNumFlag},
	"smallint":  {typ: mysqlTypeShort, colLen: 6, flags: flagNumFlag},
	"short":     {typ: mysqlTypeShort, colLen: 6, flags: flagNumFlag},
	"int":       {typ: mysqlTypeLong, colLen: 11, flags: flagNumFlag},
	"integer":   {typ: mysqlTypeLong, colLen: 11, flags: flagNumFlag},
	"long":      {typ: mysqlTypeLong, colLen: 11, flags: flagNumFlag},
	"mediumint": {typ: mysqlTypeInt24, colLen: 9, flags: flagNumFlag},
	"bigint":    {typ: mysqlTypeLongLong, colLen: 20, flags: flagNumFlag},
	"longlong":  {typ: mysqlTypeLongLong, colLen: 20, flags: flagNumFlag},
	"float":     {typ: mysqlTypeFloat, colLen: 12, flags: flagNumFlag, decimals: 31},
	"double":    {typ: mysqlTypeDouble, colLen: 22, flags: flagNumFlag, decimals: 31},
	"date":      {typ: mysqlTypeDate, colLen: 10},
	"time":      {typ: mysqlTypeTime, colLen: 10},
	"datetime":  {typ: mysqlTypeDatetime, colLen: 19},
	"timestamp": {typ: mysqlTypeTimestamp, colLen: 19},
	"year":      {typ: mysqlTypeYear, colLen: 4, flags: flagNumFlag},
	"decimal":   {typ: mysqlTypeNewDecimal, colLen: 12, flags: flagNumFlag, decimals: 2},
	"varchar":   {typ: mysqlTypeVarString, colLen: 1024},
	"text":      {typ: mysqlTypeVarString, colLen: 1024},
	"string":    {typ: mysqlTypeVarString, colLen: 1024},
	"blob":      {typ: mysqlTypeBlob, colLen: 65535, flags: flagBlobFlag | flagBinaryFlag},
	"json":      {typ: mysqlTypeJSON, colLen: 1024},
}

// parseTypedCols converts Reply.Args into typed columns.
func parseTypedCols(args []string) []typedCol {
	cols := make([]typedCol, len(args))
	for i, arg := range args {
		name, typeSpec, found := strings.Cut(arg, ":")
		if !found {
			cols[i] = typedCol{name: arg, typ: mysqlTypeVarString, colLen: 1024}
			continue
		}
		base := strings.ToLower(strings.TrimSpace(typeSpec))
		precision, scale, hasParams := 0, 0, false
		if open := strings.Index(base, "("); open >= 0 && strings.HasSuffix(base, ")") {
			params := base[open+1 : len(base)-1]
			base = base[:open]
			parts := strings.Split(params, ",")
			if len(parts) >= 1 {
				precision, _ = strconv.Atoi(strings.TrimSpace(parts[0]))
				hasParams = precision > 0
			}
			if len(parts) >= 2 {
				scale, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			}
		}
		tc, ok := columnTypes[base]
		if !ok {
			// Unknown suffix: keep the whole string as the name.
			cols[i] = typedCol{name: arg, typ: mysqlTypeVarString, colLen: 1024}
			continue
		}
		tc.name = name
		if base == "decimal" && hasParams {
			tc.colLen = uint32(precision + 2) // sign + decimal point
			tc.decimals = byte(scale)
		}
		cols[i] = tc
	}
	return cols
}

func (tc typedCol) definition() []byte {
	charset := uint16(33) // utf8_general_ci
	if tc.typ == mysqlTypeBlob {
		charset = 63 // binary
	}
	var def []byte
	def = append(def, lenencStr("def")...)
	def = append(def, lenencStr("")...)
	def = append(def, lenencStr("")...)
	def = append(def, lenencStr("")...)
	def = append(def, lenencStr(tc.name)...)
	def = append(def, lenencStr(tc.name)...)
	def = append(def, lenencInt(0x0c)...)
	def = binary.LittleEndian.AppendUint16(def, charset)
	def = binary.LittleEndian.AppendUint32(def, tc.colLen)
	def = append(def, tc.typ)
	def = binary.LittleEndian.AppendUint16(def, tc.flags)
	def = append(def, tc.decimals)
	def = binary.LittleEndian.AppendUint16(def, 0)
	return def
}

// encodeBinaryRow encodes one binary-protocol row for typed columns.
func encodeBinaryRow(cols []typedCol, row []string) ([]byte, error) {
	bitmapLen := (len(cols) + 7 + 2) / 8
	rb := make([]byte, 1+bitmapLen)
	for i := range cols {
		if i >= len(row) {
			bit := i + 2
			rb[1+bit/8] |= 1 << uint(bit%8)
		}
	}
	for i, col := range cols {
		if i >= len(row) {
			continue
		}
		enc, err := encodeBinaryValue(col, row[i])
		if err != nil {
			return nil, fmt.Errorf("column %q: %w", col.name, err)
		}
		rb = append(rb, enc...)
	}
	return rb, nil
}

func encodeBinaryValue(col typedCol, v string) ([]byte, error) {
	switch col.typ {
	case mysqlTypeTiny:
		n, err := strconv.ParseInt(v, 10, 8)
		if err != nil {
			return nil, err
		}
		return []byte{byte(n)}, nil
	case mysqlTypeShort, mysqlTypeYear:
		n, err := strconv.ParseInt(v, 10, 16)
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.AppendUint16(nil, uint16(n)), nil
	case mysqlTypeLong, mysqlTypeInt24:
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.AppendUint32(nil, uint32(n)), nil
	case mysqlTypeLongLong:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.AppendUint64(nil, uint64(n)), nil
	case mysqlTypeFloat:
		f, err := strconv.ParseFloat(v, 32)
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.AppendUint32(nil, math.Float32bits(float32(f))), nil
	case mysqlTypeDouble:
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.AppendUint64(nil, math.Float64bits(f)), nil
	case mysqlTypeDate, mysqlTypeDatetime, mysqlTypeTimestamp:
		return encodeBinaryDateTime(v)
	case mysqlTypeTime:
		return encodeBinaryTime(v)
	default:
		// VAR_STRING, BLOB, NEWDECIMAL, JSON: length-encoded string.
		return lenencStr(v), nil
	}
}

// encodeBinaryDateTime encodes "2006-01-02[ 15:04:05[.999999]]" in the
// binary date/datetime format: length byte, then year(2 LE), month,
// day, [hour, minute, second, [microseconds(4 LE)]].
func encodeBinaryDateTime(v string) ([]byte, error) {
	layouts := []struct {
		layout string
		length byte
	}{
		{"2006-01-02 15:04:05", 7},
		{"2006-01-02", 4},
	}
	if strings.Contains(v, ".") {
		layouts = []struct {
			layout string
			length byte
		}{{"2006-01-02 15:04:05.999999", 11}}
	}
	for _, l := range layouts {
		t, err := time.Parse(l.layout, v)
		if err != nil {
			continue
		}
		out := []byte{l.length}
		out = binary.LittleEndian.AppendUint16(out, uint16(t.Year()))
		out = append(out, byte(t.Month()), byte(t.Day()))
		if l.length >= 7 {
			out = append(out, byte(t.Hour()), byte(t.Minute()), byte(t.Second()))
		}
		if l.length == 11 {
			out = binary.LittleEndian.AppendUint32(out, uint32(t.Nanosecond()/1000))
		}
		return out, nil
	}
	if v == "0000-00-00" || v == "0000-00-00 00:00:00" {
		return []byte{0}, nil
	}
	return nil, fmt.Errorf("invalid datetime value %q", v)
}

// encodeBinaryTime encodes "[sign]HH:MM:SS[.ffffff]" (hours may exceed
// 24): length byte, sign, days(4 LE), hour, minute, second, [micros].
func encodeBinaryTime(v string) ([]byte, error) {
	neg := false
	s := v
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	micros := 0
	if idx := strings.Index(s, "."); idx >= 0 {
		frac := s[idx+1:]
		s = s[:idx]
		for len(frac) < 6 {
			frac += "0"
		}
		m, err := strconv.Atoi(frac[:6])
		if err != nil {
			return nil, fmt.Errorf("invalid time value %q", v)
		}
		micros = m
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid time value %q", v)
	}
	hours, err1 := strconv.Atoi(parts[0])
	mins, err2 := strconv.Atoi(parts[1])
	secs, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, fmt.Errorf("invalid time value %q", v)
	}
	length := byte(8)
	if micros != 0 {
		length = 12
	}
	out := []byte{length}
	if neg {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(hours/24))
	out = append(out, byte(hours%24), byte(mins), byte(secs))
	if micros != 0 {
		out = binary.LittleEndian.AppendUint32(out, uint32(micros))
	}
	return out, nil
}

// --- RSA full authentication (caching_sha2_password / sha256_password) ---

// rsaPublicKeyPEM returns the PEM encoding of the RSA public key, as
// sent to a client that requests it during full authentication.
func rsaPublicKeyPEM(key *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// rsaDecryptPassword decrypts a client RSA-encrypted password:
// RSA PKCS#1 v1.5 encryption of (password XOR scramble, NUL
// terminated), where the scramble repeats cyclically. This is the
// exact construction MySQL clients use for caching_sha2_password and
// sha256_password full authentication.
func rsaDecryptPassword(key *rsa.PrivateKey, scramble, ciphertext []byte) (string, error) {
	plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, ciphertext)
	if err != nil {
		return "", err
	}
	for i := range plain {
		plain[i] ^= scramble[i%len(scramble)]
	}
	return strings.TrimRight(string(plain), "\x00"), nil
}

// --- statement cursors ---

// stmtCursor is an open read-only cursor over a prepared statement's
// result rows, paged by COM_STMT_FETCH.
type stmtCursor struct {
	cols       []typedCol
	rows       [][]string
	offset     int
	scrollable bool // CURSOR_TYPE_SCROLLABLE: retained + rewindable (see v4.go)
}

// Server status flags used in EOF/OK packets.
const (
	statusAutocommit    = 0x0002
	statusCursorExists  = 0x0040
	statusLastRowSent   = 0x0080
	cursorTypeReadOnly  = 0x01
	cursorTypeForUpdate = 0x02
	cursorTypeScroll    = 0x04
)

func eofPacketStatus(status uint16) []byte {
	b := []byte{0xfe}
	b = binary.LittleEndian.AppendUint16(b, 0) // warnings
	b = binary.LittleEndian.AppendUint16(b, status)
	return b
}
