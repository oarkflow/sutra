package cassandra

import (
	"fmt"
	"strings"
)

// ConsistencyLevel is a CQL consistency level code.
type ConsistencyLevel uint16

// CQL consistency levels.
const (
	ConsistencyAny         ConsistencyLevel = 0x0000
	ConsistencyOne         ConsistencyLevel = 0x0001
	ConsistencyTwo         ConsistencyLevel = 0x0002
	ConsistencyThree       ConsistencyLevel = 0x0003
	ConsistencyQuorum      ConsistencyLevel = 0x0004
	ConsistencyAll         ConsistencyLevel = 0x0005
	ConsistencyLocalQuorum ConsistencyLevel = 0x0006
	ConsistencyEachQuorum  ConsistencyLevel = 0x0007
	ConsistencySerial      ConsistencyLevel = 0x0008
	ConsistencyLocalSerial ConsistencyLevel = 0x0009
	ConsistencyLocalOne    ConsistencyLevel = 0x000A
)

func (l ConsistencyLevel) String() string {
	switch l {
	case ConsistencyAny:
		return "ANY"
	case ConsistencyOne:
		return "ONE"
	case ConsistencyTwo:
		return "TWO"
	case ConsistencyThree:
		return "THREE"
	case ConsistencyQuorum:
		return "QUORUM"
	case ConsistencyAll:
		return "ALL"
	case ConsistencyLocalQuorum:
		return "LOCAL_QUORUM"
	case ConsistencyEachQuorum:
		return "EACH_QUORUM"
	case ConsistencySerial:
		return "SERIAL"
	case ConsistencyLocalSerial:
		return "LOCAL_SERIAL"
	case ConsistencyLocalOne:
		return "LOCAL_ONE"
	}
	return fmt.Sprintf("0x%04x", uint16(l))
}

// consistencyStrength ranks levels for Options.MinConsistency. This is
// an approximation: real levels are not totally ordered (LOCAL_QUORUM
// vs QUORUM differ by datacenter scope, SERIAL is a separate axis).
// SERIAL/LOCAL_SERIAL rank with QUORUM here.
func consistencyStrength(l ConsistencyLevel) int {
	switch l {
	case ConsistencyAny:
		return 0
	case ConsistencyOne, ConsistencyLocalOne:
		return 1
	case ConsistencyTwo:
		return 2
	case ConsistencyThree:
		return 3
	case ConsistencyQuorum, ConsistencyLocalQuorum, ConsistencyEachQuorum,
		ConsistencySerial, ConsistencyLocalSerial:
		return 4
	case ConsistencyAll:
		return 5
	}
	return 0
}

// Role is one entry of Options.Roles, a system_auth-like role.
// Permissions entries are verbs — "SELECT", "MODIFY" (INSERT/UPDATE/
// DELETE), "CREATE", "DROP", "ALTER", "USE", or "ALL" — optionally
// scoped to one keyspace with "@keyspace" (e.g. "SELECT@ks1",
// "ALL@ks1"). An unscoped verb applies to every keyspace. A role with
// no Permissions may authenticate but is authorized for nothing
// (except OPTIONS/REGISTER).
type Role struct {
	Password    string
	Permissions []string
}

// session is per-connection state.
type session struct {
	authed      bool
	username    string
	role        *Role // nil when authenticated via legacy Username/Password (superuser) or no auth
	currentKS   string
	compression string // "", "lz4", "snappy" (negotiated at STARTUP)
	segmented   bool   // v5 segmented framing (auto-detected)
	prepared    map[string]string
}

// checkConsistency enforces Options.MinConsistency and
// Options.ConsistencyCheck for one operation ("query", "execute",
// "batch"). It returns a wire ERROR body, or nil when allowed.
func (s *session) checkConsistency(opts Options, level ConsistencyLevel, op string) []byte {
	if opts.MinConsistency != ConsistencyAny &&
		consistencyStrength(level) < consistencyStrength(opts.MinConsistency) {
		return unavailableBody(level,
			fmt.Sprintf("consistency %s below required minimum %s",
				level, opts.MinConsistency))
	}
	if opts.ConsistencyCheck != nil {
		if err := opts.ConsistencyCheck(level, op); err != nil {
			return unavailableBody(level, err.Error())
		}
	}
	return nil
}

// unavailableBody builds an ERROR body with code 0x1000 (Unavailable):
// code, message, consistency, required replicas, alive replicas.
func unavailableBody(level ConsistencyLevel, msg string) []byte {
	b := errorBody(errUnavailable, msg)
	b = appendUint16(b, uint16(level))
	b = appendUint32(b, 1) // required
	b = appendUint32(b, 0) // alive
	return b
}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// --- authorization subset ---

// statementVerb classifies a CQL statement for permission checks and
// extracts the keyspace it targets ("" when unqualified/unknown, in
// which case the session's current keyspace applies).
func statementVerb(query string) (verb, keyspace string) {
	fields := strings.FieldsFunc(query, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
	if len(fields) == 0 {
		return "", ""
	}
	upper := make([]string, len(fields))
	for i, f := range fields {
		upper[i] = strings.ToUpper(strings.Trim(f, "\""))
	}
	ksOf := func(name string) string {
		name = strings.Trim(name, "\"();,")
		if idx := strings.Index(name, "."); idx > 0 {
			return strings.Trim(name[:idx], "\"")
		}
		return ""
	}
	// tableAfter finds the keyspace of the table name following the
	// first occurrence of keyword (FROM/INTO/UPDATE/TABLE).
	tableAfter := func(keyword string) string {
		for i, f := range upper {
			if f == keyword && i+1 < len(fields) {
				j := i + 1
				// Skip IF EXISTS / IF NOT EXISTS.
				for j < len(upper) && (upper[j] == "IF" || upper[j] == "EXISTS" || upper[j] == "NOT") {
					j++
				}
				if j < len(fields) {
					return ksOf(fields[j])
				}
			}
		}
		return ""
	}
	switch upper[0] {
	case "SELECT":
		return "SELECT", tableAfter("FROM")
	case "INSERT":
		return "MODIFY", tableAfter("INTO")
	case "UPDATE":
		return "MODIFY", tableAfter("UPDATE")
	case "DELETE":
		return "MODIFY", tableAfter("FROM")
	case "CREATE":
		if len(upper) > 1 && (upper[1] == "ROLE" || upper[1] == "USER") {
			return "ALL", ""
		}
		ks := tableAfter("TABLE")
		if ks == "" {
			ks = tableAfter("KEYSPACE")
			if ks == "" && len(fields) > 2 && upper[1] == "KEYSPACE" {
				ks = strings.Trim(fields[2], "\";")
				if strings.EqualFold(ks, "IF") && len(fields) > 5 {
					ks = strings.Trim(fields[5], "\";")
				}
			}
		}
		return "CREATE", ks
	case "DROP", "TRUNCATE":
		ks := tableAfter("TABLE")
		if ks == "" {
			ks = tableAfter("KEYSPACE")
		}
		if upper[0] == "TRUNCATE" && len(fields) > 1 {
			ks = ksOf(fields[1])
		}
		return "DROP", ks
	case "ALTER":
		ks := tableAfter("TABLE")
		if ks == "" {
			ks = tableAfter("KEYSPACE")
		}
		return "ALTER", ks
	case "USE":
		if len(fields) > 1 {
			return "USE", strings.Trim(fields[1], "\";")
		}
		return "USE", ""
	case "GRANT", "REVOKE":
		return "ALL", ""
	default:
		// Unknown statements require ALL (fail closed when roles are
		// configured; unrestricted otherwise).
		return "ALL", ""
	}
}

// authorize checks the session role against one statement. It returns
// a wire ERROR body (0x2100 Unauthorized), or nil when allowed. When
// no roles are configured, or the session authenticated as the legacy
// Username/Password superuser, everything is allowed.
func (s *session) authorize(opts Options, query string) []byte {
	if len(opts.Roles) == 0 || s.role == nil {
		return nil
	}
	verb, ks := statementVerb(query)
	if ks == "" && verb != "USE" {
		ks = s.currentKS
	}
	for _, perm := range s.role.Permissions {
		pVerb, pKS, scoped := strings.Cut(strings.ToUpper(perm), "@")
		if scoped && ks != "" && !strings.EqualFold(pKS, ks) {
			continue
		}
		if scoped && ks == "" && pVerb != "ALL" {
			// Scoped permission does not cover an unqualified
			// statement with no current keyspace.
			continue
		}
		if pVerb == "ALL" || pVerb == verb {
			return nil
		}
		// USE is allowed when the role holds any permission on the
		// keyspace (matching Cassandra, where USE needs no grant
		// beyond access).
		if verb == "USE" && (!scoped || strings.EqualFold(pKS, ks)) {
			return nil
		}
	}
	return errorBody(errUnauthorized,
		fmt.Sprintf("User %s has no %s permission on %s",
			s.username, verb, keyspaceLabel(ks)))
}

func keyspaceLabel(ks string) string {
	if ks == "" {
		return "<all keyspaces>"
	}
	return "keyspace " + ks
}

// --- BATCH ---

// batchStatement is one decoded BATCH entry.
type batchStatement struct {
	query  string
	values []string
}

// parseBatch decodes a BATCH body: type byte, statement count, entries
// (kind 0 = query string, 1 = prepared id; each followed by bound
// values), consistency, flags, optional serial consistency/timestamp.
// It returns the batch type name ("logged"/"unlogged"/"counter"),
// statements, and consistency.
func parseBatch(body []byte, prepared map[string]string) (string, []batchStatement, ConsistencyLevel, error) {
	if len(body) < 3 {
		return "", nil, 0, fmt.Errorf("malformed BATCH")
	}
	var batchType string
	switch body[0] {
	case 0:
		batchType = "logged"
	case 1:
		batchType = "unlogged"
	case 2:
		batchType = "counter"
	default:
		return "", nil, 0, fmt.Errorf("unknown batch type %d", body[0])
	}
	off := 1
	n := int(body[off])<<8 | int(body[off+1])
	off += 2
	stmts := make([]batchStatement, 0, n)
	for i := 0; i < n; i++ {
		if off >= len(body) {
			return "", nil, 0, fmt.Errorf("malformed BATCH statement")
		}
		kind := body[off]
		off++
		var query string
		switch kind {
		case 0:
			q, err := readLongString(body, &off)
			if err != nil {
				return "", nil, 0, err
			}
			query = q
		case 1:
			id, err := readShortBytes(body, &off)
			if err != nil {
				return "", nil, 0, err
			}
			q, ok := prepared[string(id)]
			if !ok {
				return "", nil, 0, errUnpreparedID{id: append([]byte(nil), id...)}
			}
			query = q
		default:
			return "", nil, 0, fmt.Errorf("unknown batch statement kind %d", kind)
		}
		if off+2 > len(body) {
			return "", nil, 0, fmt.Errorf("malformed BATCH values")
		}
		nVals := int(body[off])<<8 | int(body[off+1])
		off += 2
		values := make([]string, 0, nVals)
		for j := 0; j < nVals; j++ {
			v, err := readBytes(body, &off)
			if err != nil {
				return "", nil, 0, err
			}
			values = append(values, decodeBoundValue(v))
		}
		stmts = append(stmts, batchStatement{query: query, values: values})
	}
	if off+3 > len(body) {
		return "", nil, 0, fmt.Errorf("malformed BATCH consistency/flags")
	}
	consistency := ConsistencyLevel(uint16(body[off])<<8 | uint16(body[off+1]))
	off += 2
	flags := body[off]
	off++
	if flags&0x10 != 0 { // serial consistency
		off += 2
	}
	if flags&0x20 != 0 { // default timestamp
		off += 8
	}
	// v5 keyspace flag (0x40) carries a [string]; tolerate it.
	if flags&0x40 != 0 {
		if _, err := readString(body, &off); err != nil {
			return "", nil, 0, err
		}
	}
	return batchType, stmts, consistency, nil
}

type errUnpreparedID struct{ id []byte }

func (e errUnpreparedID) Error() string { return "prepared query not found" }
