package postgresql

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Typed columns, binary format codecs, COPY parsing, transaction
// classification, statement splitting, and SCRAM channel-binding data.
//
// Column type convention: handler Reply.Args entries are column names,
// optionally suffixed with ":type" (bool, bytea, int2, int4, int8,
// float4, float8, text, varchar) to declare the wire type OID. In a
// SELECT list, a cast also declares the type for Describe:
// "SELECT id::int4, score::float8 FROM t" describes id as int4 even
// before the handler runs. The two should agree.
//
// Binary parameter convention: Bind parameters with format code 1 are
// decoded using the parameter type OIDs declared in Parse (text when
// the OID is 0 or a text type) into canonical text for the handler:
// integers decimal, floats shortest form, bool "true"/"false", bytea
// as "\x" hex. Binary result columns (result format code 1) encode
// the handler's text cells the same way in reverse; bytea cells may
// be "\x" hex or raw bytes.

type colSpec struct {
	name string
	oid  uint32
}

var typeOIDs = map[string]uint32{
	"bool": 16, "boolean": 16,
	"bytea": 17,
	"int8":  20, "bigint": 20,
	"int2": 21, "smallint": 21,
	"int4": 23, "int": 23, "integer": 23,
	"text":   25,
	"float4": 700, "real": 700,
	"float8": 701, "double": 701,
	"varchar": 1043,
	"json":    114, "jsonb": 3802,
	"numeric": 1700, "decimal": 1700,
	"uuid":      2950,
	"timestamp": 1114, "timestamptz": 1184,
	"date": 1082, "time": 1083,
	"bool[]": 1000, "int4[]": 1007, "int[]": 1007, "integer[]": 1007,
	"text[]": 1009, "varchar[]": 1015, "int8[]": 1016, "bigint[]": 1016,
	"float8[]": 1022,
}

const oidText = 25

// parseColSpecs converts Reply.Args into typed columns.
func parseColSpecs(args []string) []colSpec {
	cols := make([]colSpec, len(args))
	for i, arg := range args {
		name, typeName, found := strings.Cut(arg, ":")
		if found {
			if oid, ok := typeOIDs[strings.ToLower(strings.TrimSpace(typeName))]; ok {
				cols[i] = colSpec{name: name, oid: oid}
				continue
			}
		}
		cols[i] = colSpec{name: arg, oid: oidText}
	}
	return cols
}

func typeLen(oid uint32) int16 {
	switch oid {
	case 16, 17:
		if oid == 16 {
			return 1
		}
		return -1
	case 20, 701:
		return 8
	case 21:
		return 2
	case 23, 700:
		return 4
	}
	return -1
}

// rowDescriptionTyped builds a RowDescription with per-column format
// codes (fmts may be nil/short, defaulting to text).
func rowDescriptionTyped(cols []colSpec, fmts []uint16) []byte {
	var rd []byte
	rd = binary.BigEndian.AppendUint16(rd, uint16(len(cols)))
	for i, col := range cols {
		rd = cstr(rd, col.name)
		rd = binary.BigEndian.AppendUint32(rd, 0) // table OID
		rd = binary.BigEndian.AppendUint16(rd, 0) // attr num
		rd = binary.BigEndian.AppendUint32(rd, col.oid)
		rd = binary.BigEndian.AppendUint16(rd, uint16(typeLen(col.oid)))
		rd = binary.BigEndian.AppendUint32(rd, 0xffffffff) // typmod -1
		rd = binary.BigEndian.AppendUint16(rd, formatAt(fmts, i))
	}
	return rd
}

func formatAt(fmts []uint16, i int) uint16 {
	if len(fmts) == 1 {
		return fmts[0]
	}
	if i < len(fmts) {
		return fmts[i]
	}
	return 0
}

// dataRowTyped encodes one DataRow payload honoring result formats.
func dataRowTyped(cols []colSpec, fmts []uint16, row []string) ([]byte, error) {
	var dr []byte
	dr = binary.BigEndian.AppendUint16(dr, uint16(len(cols)))
	for i, col := range cols {
		if i >= len(row) {
			dr = binary.BigEndian.AppendUint32(dr, 0xffffffff) // NULL
			continue
		}
		var cell []byte
		if formatAt(fmts, i) == 1 {
			enc, err := encodeBinaryValue(col.oid, row[i])
			if err != nil {
				return nil, fmt.Errorf("column %q: %w", col.name, err)
			}
			cell = enc
		} else {
			cell = []byte(row[i])
		}
		dr = binary.BigEndian.AppendUint32(dr, uint32(len(cell)))
		dr = append(dr, cell...)
	}
	return dr, nil
}

// encodeBinaryValue encodes a text cell in the binary format of oid.
func encodeBinaryValue(oid uint32, v string) ([]byte, error) {
	switch oid {
	case 16: // bool
		switch strings.ToLower(v) {
		case "t", "true", "1", "yes", "on":
			return []byte{1}, nil
		case "f", "false", "0", "no", "off":
			return []byte{0}, nil
		}
		return nil, fmt.Errorf("invalid bool value %q", v)
	case 17: // bytea
		if strings.HasPrefix(v, `\x`) {
			return hex.DecodeString(v[2:])
		}
		return []byte(v), nil
	case 20: // int8
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint64(nil, uint64(n)), nil
	case 21: // int2
		n, err := strconv.ParseInt(v, 10, 16)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint16(nil, uint16(n)), nil
	case 23: // int4
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint32(nil, uint32(n)), nil
	case 700: // float4
		f, err := strconv.ParseFloat(v, 32)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint32(nil, math.Float32bits(float32(f))), nil
	case 701: // float8
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint64(nil, math.Float64bits(f)), nil
	default:
		if b, handled, err := encodeBinaryValueV4(oid, v); handled {
			return b, err
		}
		// text/varchar and anything else: raw bytes
		return []byte(v), nil
	}
}

// decodeBinaryParam decodes a binary-format Bind parameter of the
// given type OID into canonical text. Unsupported OIDs are an error
// rather than a silent misread.
func decodeBinaryParam(oid uint32, b []byte) (string, error) {
	switch oid {
	case 0, 25, 1043, 1042: // unspecified/text/varchar/bpchar
		return string(b), nil
	case 16:
		if len(b) != 1 {
			return "", fmt.Errorf("invalid bool parameter length %d", len(b))
		}
		if b[0] != 0 {
			return "true", nil
		}
		return "false", nil
	case 17:
		return `\x` + hex.EncodeToString(b), nil
	case 20:
		if len(b) != 8 {
			return "", fmt.Errorf("invalid int8 parameter length %d", len(b))
		}
		return strconv.FormatInt(int64(binary.BigEndian.Uint64(b)), 10), nil
	case 21:
		if len(b) != 2 {
			return "", fmt.Errorf("invalid int2 parameter length %d", len(b))
		}
		return strconv.FormatInt(int64(int16(binary.BigEndian.Uint16(b))), 10), nil
	case 23:
		if len(b) != 4 {
			return "", fmt.Errorf("invalid int4 parameter length %d", len(b))
		}
		return strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(b))), 10), nil
	case 700:
		if len(b) != 4 {
			return "", fmt.Errorf("invalid float4 parameter length %d", len(b))
		}
		f := math.Float32frombits(binary.BigEndian.Uint32(b))
		return strconv.FormatFloat(float64(f), 'g', -1, 32), nil
	case 701:
		if len(b) != 8 {
			return "", fmt.Errorf("invalid float8 parameter length %d", len(b))
		}
		f := math.Float64frombits(binary.BigEndian.Uint64(b))
		return strconv.FormatFloat(f, 'g', -1, 64), nil
	default:
		if s, handled, err := decodeBinaryParamV4(oid, b); handled {
			return s, err
		}
		return "", fmt.Errorf("binary parameter format not supported for type OID %d", oid)
	}
}

// --- statement classification / splitting ---

// classifyStatement returns the normalized leading verb: BEGIN (also
// START TRANSACTION), COMMIT (also END), ROLLBACK (also ABORT), or the
// upper-case first word.
func classifyStatement(sql string) string {
	fields := strings.Fields(strings.TrimSpace(sql))
	if len(fields) == 0 {
		return ""
	}
	verb := strings.ToUpper(strings.Trim(fields[0], ";("))
	switch verb {
	case "START":
		return "BEGIN"
	case "END":
		return "COMMIT"
	case "ABORT":
		return "ROLLBACK"
	}
	return verb
}

// splitStatements splits a simple-query string on top-level semicolons
// (respecting single/double quotes and dollar-quoting), dropping
// empty pieces.
func splitStatements(sql string) []string {
	var stmts []string
	start := 0
	i := 0
	for i < len(sql) {
		switch sql[i] {
		case '\'':
			i++
			for i < len(sql) {
				if sql[i] == '\'' {
					if i+1 < len(sql) && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		case '"':
			i++
			for i < len(sql) && sql[i] != '"' {
				i++
			}
			i++
		case '$':
			// Dollar quote $tag$ ... $tag$
			if tag, n := dollarTag(sql[i:]); n > 0 {
				end := strings.Index(sql[i+n:], tag)
				if end < 0 {
					i = len(sql)
				} else {
					i += n + end + len(tag)
				}
				continue
			}
			i++
		case ';':
			if stmt := strings.TrimSpace(sql[start:i]); stmt != "" {
				stmts = append(stmts, stmt)
			}
			i++
			start = i
		default:
			i++
		}
	}
	if stmt := strings.TrimSpace(sql[start:]); stmt != "" {
		stmts = append(stmts, stmt)
	}
	return stmts
}

// dollarTag returns the dollar-quote tag at the start of s ("$$" or
// "$tag$") and its length, or ("", 0).
func dollarTag(s string) (string, int) {
	if len(s) < 2 || s[0] != '$' {
		return "", 0
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], i + 1
		}
		if !(s[i] == '_' || s[i] >= 'a' && s[i] <= 'z' ||
			s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9') {
			return "", 0
		}
	}
	return "", 0
}

// --- COPY ---

// parseCopy detects COPY ... FROM STDIN / TO STDOUT and the column
// count from an explicit column list (0 when not stated).
func parseCopy(sql string) (direction string, nCols int, ok bool) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "COPY ") && !strings.HasPrefix(upper, "COPY\t") &&
		!strings.HasPrefix(upper, "COPY(") {
		return "", 0, false
	}
	// Column list: first parenthesized group after the table name,
	// unless the COPY source is a parenthesized query.
	rest := strings.TrimSpace(trimmed[len("COPY"):])
	if !strings.HasPrefix(rest, "(") {
		if open := strings.Index(rest, "("); open >= 0 {
			// Only a column list if it closes before FROM/TO.
			if closeIdx := strings.Index(rest, ")"); closeIdx > open {
				before := strings.ToUpper(rest[:open])
				if !strings.Contains(before, " FROM") && !strings.Contains(before, " TO") {
					list := rest[open+1 : closeIdx]
					if strings.TrimSpace(list) != "" {
						nCols = strings.Count(list, ",") + 1
					}
				}
			}
		}
	}
	switch {
	case strings.Contains(upper, "FROM STDIN"):
		return "in", nCols, true
	case strings.Contains(upper, "TO STDOUT"):
		return "out", nCols, true
	}
	return "", 0, false
}

// copyResponse builds a CopyInResponse/CopyOutResponse payload:
// overall format byte (0 = text), column count, per-column formats.
func copyResponse(nCols int) []byte { return copyResponseFmt(nCols, false) }

// copyResponseFmt builds the response with overall/per-column format
// codes (0 text, 1 binary).
func copyResponseFmt(nCols int, binaryFmt bool) []byte {
	var format uint16
	if binaryFmt {
		format = 1
	}
	p := []byte{byte(format)}
	p = binary.BigEndian.AppendUint16(p, uint16(nCols))
	for i := 0; i < nCols; i++ {
		p = binary.BigEndian.AppendUint16(p, format)
	}
	return p
}

// --- SCRAM channel binding ---

// channelBindingData returns the tls-server-end-point binding data:
// the hash of the server certificate, using the hash algorithm from
// the certificate signature (SHA-256 when the signature uses MD5 or
// SHA-1, per RFC 5929). It reads the first certificate of the first
// configured certificate chain; GetCertificate callbacks are not
// consulted.
func channelBindingData(cfg *tls.Config) ([]byte, error) {
	if cfg == nil || len(cfg.Certificates) == 0 ||
		len(cfg.Certificates[0].Certificate) == 0 {
		return nil, fmt.Errorf("no server certificate configured")
	}
	der := cfg.Certificates[0].Certificate[0]
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		sum := sha512.Sum384(der)
		return sum[:], nil
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		sum := sha512.Sum512(der)
		return sum[:], nil
	default:
		// SHA-256 family, and MD5/SHA-1 signatures upgrade to SHA-256.
		sum := sha256.Sum256(der)
		return sum[:], nil
	}
}
