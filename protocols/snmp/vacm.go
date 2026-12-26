package snmp

import (
	"strconv"
	"strings"
)

// VACM subset (RFC 3415): view tree families (include/exclude subtree
// with optional mask), security-to-group mapping, and the access table
// (context prefix, security model, minimum security level, read/write/
// notify views). Check implements the isAccessAllowed selection
// algorithm in simplified form.
//
// The vacm MIB tables are exposed read-only via mib.go (VACM.MIB /
// V3Engine.BuildMIB). Honest limits: rows are a snapshot and not
// settable over SNMP (no RowStatus), there
// is no contextEngineID matching (contextName prefix only), no
// vacmSecurityToGroup storage types, and GetNext/GetBulk are checked
// against the requested OID only — a real agent must also ensure the
// *next* OID it returns is in view, which this subset cannot do because
// the handler owns the MIB walk. Denied requests get noAccess.

const (
	// VACM access types.
	VACMAccessRead   = 0
	VACMAccessWrite  = 1
	VACMAccessNotify = 2
)

// VACMSubtree is one vacmViewTreeFamily entry: an OID subtree that is
// included in or excluded from a view. Mask, if set, has one bit per
// arc of OID (MSB of the first octet first); arcs whose mask bit is 0
// are wildcards in the comparison (RFC 3415 §4).
type VACMSubtree struct {
	OID     string
	Exclude bool
	Mask    []byte
}

// VACMView is a named set of subtrees.
type VACMView struct {
	Name     string
	Subtrees []VACMSubtree
}

// VACMGroup maps (securityModel, securityName) to a group name.
// SecurityModel 3 = USM, 1 = v1, 2 = v2c.
type VACMGroup struct {
	SecurityModel int
	SecurityName  string // USM user name or community string
	GroupName     string
}

// VACMAccess is one vacmAccessTable row. SecurityModel 0 matches any
// model. SecurityLevel is the minimum level (LevelNoAuthNoPriv etc.)
// the message must have. Empty view name = no access of that type.
type VACMAccess struct {
	GroupName     string
	ContextPrefix string
	SecurityModel int // 0 = any
	SecurityLevel int // minimum
	ReadView      string
	WriteView     string
	NotifyView    string
}

// VACM is the whole configuration. The zero value denies everything.
type VACM struct {
	Views  []VACMView
	Groups []VACMGroup
	Access []VACMAccess
}

func parseOIDArcs(oid string) ([]uint64, bool) {
	if oid == "" {
		return nil, false
	}
	parts := strings.Split(oid, ".")
	arcs := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, false
		}
		arcs[i] = n
	}
	return arcs, true
}

// subtreeMatch reports whether oid is in the subtree, honoring the
// mask. The OID must have at least as many arcs as the subtree root.
func subtreeMatch(sub VACMSubtree, oidArcs []uint64) bool {
	root, ok := parseOIDArcs(sub.OID)
	if !ok || len(oidArcs) < len(root) {
		return false
	}
	for i, arc := range root {
		if len(sub.Mask) > 0 {
			byteIdx, bit := i/8, uint(7-i%8)
			if byteIdx < len(sub.Mask) && sub.Mask[byteIdx]&(1<<bit) == 0 {
				continue // wildcard arc
			}
		}
		if oidArcs[i] != arc {
			return false
		}
	}
	return true
}

// ViewAllows reports whether oid is in the named view: the longest
// matching subtree decides (RFC 3415); on a length tie an exclude wins
// (fail-closed choice in this subset). Unknown/empty view denies.
func (v *VACM) ViewAllows(viewName, oid string) bool {
	if v == nil || viewName == "" {
		return false
	}
	oidArcs, ok := parseOIDArcs(oid)
	if !ok {
		return false
	}
	for _, view := range v.Views {
		if view.Name != viewName {
			continue
		}
		bestLen := -1
		allowed := false
		for _, sub := range view.Subtrees {
			if !subtreeMatch(sub, oidArcs) {
				continue
			}
			root, _ := parseOIDArcs(sub.OID)
			switch {
			case len(root) > bestLen:
				bestLen, allowed = len(root), !sub.Exclude
			case len(root) == bestLen && sub.Exclude:
				allowed = false
			}
		}
		return bestLen >= 0 && allowed
	}
	return false
}

// groupFor resolves (model, name) to a group name.
func (v *VACM) groupFor(model int, name string) (string, bool) {
	for _, g := range v.Groups {
		if g.SecurityModel == model && g.SecurityName == name {
			return g.GroupName, true
		}
	}
	return "", false
}

// accessRow selects the vacmAccess row for a request: group must match,
// contextName must have the row's context prefix, model must match or
// be "any", and the message level must be at least the row's level.
// Among candidates the longest context prefix wins, then the highest
// security level, then an exact model over "any" (RFC 3415 §3.2).
func (v *VACM) accessRow(model int, name string, level int, contextName string) *VACMAccess {
	group, ok := v.groupFor(model, name)
	if !ok {
		return nil
	}
	var best *VACMAccess
	for i := range v.Access {
		row := &v.Access[i]
		if row.GroupName != group ||
			!strings.HasPrefix(contextName, row.ContextPrefix) ||
			(row.SecurityModel != 0 && row.SecurityModel != model) ||
			level < row.SecurityLevel {
			continue
		}
		if best == nil ||
			len(row.ContextPrefix) > len(best.ContextPrefix) ||
			(len(row.ContextPrefix) == len(best.ContextPrefix) &&
				(row.SecurityLevel > best.SecurityLevel ||
					(row.SecurityLevel == best.SecurityLevel &&
						row.SecurityModel == model && best.SecurityModel == 0))) {
			best = row
		}
	}
	return best
}

// Check reports whether (model, name, level, contextName) may access
// oid for accessType (VACMAccessRead/Write/Notify).
func (v *VACM) Check(model int, name string, level int, contextName, oid string, accessType int) bool {
	if v == nil {
		return false
	}
	row := v.accessRow(model, name, level, contextName)
	if row == nil {
		return false
	}
	view := row.ReadView
	switch accessType {
	case VACMAccessWrite:
		view = row.WriteView
	case VACMAccessNotify:
		view = row.NotifyView
	}
	return v.ViewAllows(view, oid)
}

// deniedIndex returns the index of the first varbind denied for the
// PDU type, or -1 if all are allowed.
func (v *VACM) deniedIndex(model int, name string, level int, contextName string, pduType byte, vbs []VarBind) int {
	accessType := VACMAccessRead
	switch pduType {
	case SetRequest:
		accessType = VACMAccessWrite
	case TrapV2, InformRequest:
		accessType = VACMAccessNotify
	}
	for i, vb := range vbs {
		if !v.Check(model, name, level, contextName, vb.OID, accessType) {
			return i
		}
	}
	return -1
}
