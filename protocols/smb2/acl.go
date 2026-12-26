package smb2

import (
	"encoding/binary"
	"strings"
	"time"
)

// Per-share ACL enforcement + durable-handle bookkeeping helpers.
//
// Share ACL: Options.ShareACL is a list of ACEs (user or group,
// allow/deny, Read/Write/Delete bits). When non-empty, TREE_CONNECT
// requires a net allow for the session user (directly or via
// Options.UserGroups), CREATE/READ/WRITE check the tree's granted
// access, and MaximalAccess in the tree-connect response reflects
// the grant. Deny wins over allow for the same bit (Windows-style
// subset: all deny ACEs are applied after allows, regardless of
// order — documented simplification of canonical ACL ordering).
// With no ACL configured, access is unrestricted (legacy behavior)
// beyond Options.ReadOnly / AllowedUsers / credential checks.
//
// Identity caveat: the ACL is only as strong as session
// authentication. With Passwords/NTHashes or Kerberos configured the
// username is verified; in no-credentials mode it is merely claimed
// and the ACL separates cooperating clients only.
//
// Durable handles: CREATE with DHnC (v1) or DH2C (v2, CreateGuid)
// marks the open durable; if the connection drops, the open is
// retained for the granted timeout and can be reclaimed on a new
// connection/session by the same user via DHNC (persistent FileId)
// or DH2C with the same CreateGuid. CLOSE releases it immediately.
// Honest limits: no persistent (CA) handles / cluster failover, no
// durable-handle scavenger beyond lazy expiry on reclaim/create,
// and lease/oplock state is retained as-is across reclaim.

// ShareAccess bits for ShareACE.Access.
const (
	ShareAccessRead   = 0x00000001 // FILE_READ_DATA | FILE_READ_ATTRIBUTES-ish
	ShareAccessWrite  = 0x00000002
	ShareAccessDelete = 0x00010000
	ShareAccessFull   = ShareAccessRead | ShareAccessWrite | ShareAccessDelete
)

// DesiredAccess bits checked against the ACL.
const (
	DesiredReadData       = 0x00000001
	DesiredWriteData      = 0x00000002
	DesiredAppendData     = 0x00000004
	DesiredDelete         = 0x00010000
	DesiredGenericAll     = 0x10000000
	DesiredGenericExec    = 0x20000000
	DesiredGenericWrite   = 0x40000000
	DesiredGenericRead    = 0x80000000
	DesiredMaximumAllowed = 0x02000000
)

// ShareACE is one share ACL entry. Principal is a username, or a
// group name when Group is true (membership via Options.UserGroups,
// plus the implicit group "Everyone" containing every user).
type ShareACE struct {
	Principal string
	Group     bool
	Access    uint32 // ShareAccess* bits
	Deny      bool
}

// evaluateShareACL returns the net granted ShareAccess bits for
// user. ok is false when the ACL is non-empty and grants nothing
// (tree connect must be denied).
func evaluateShareACL(acl []ShareACE, groups map[string][]string, user string) (granted uint32, ok bool) {
	if len(acl) == 0 {
		return ShareAccessFull, true
	}
	userGroups := map[string]bool{"everyone": true}
	for name, members := range groups {
		for _, m := range members {
			if strings.EqualFold(m, user) {
				userGroups[strings.ToLower(name)] = true
			}
		}
	}
	var allow, deny uint32
	for _, ace := range acl {
		match := false
		if ace.Group {
			match = userGroups[strings.ToLower(ace.Principal)]
		} else {
			match = strings.EqualFold(ace.Principal, user)
		}
		if !match {
			continue
		}
		if ace.Deny {
			deny |= ace.Access
		} else {
			allow |= ace.Access
		}
	}
	granted = allow &^ deny
	return granted, granted != 0
}

// maximalAccessFor maps granted ShareAccess bits to a MaximalAccess
// mask for TREE_CONNECT responses.
func maximalAccessFor(granted uint32) uint32 {
	var mask uint32
	if granted&ShareAccessRead != 0 {
		mask |= 0x00120089 // read data/attrs/ea, synchronize, read control
	}
	if granted&ShareAccessWrite != 0 {
		mask |= 0x00130116 // write/append data, write attrs/ea
	}
	if granted&ShareAccessDelete != 0 {
		mask |= DesiredDelete
	}
	return mask
}

// desiredAccessAllowed checks a CREATE DesiredAccess against the
// tree's granted bits. MAXIMUM_ALLOWED / 0 always pass (the
// operation-level checks still apply).
func desiredAccessAllowed(granted, desired uint32) bool {
	if desired == 0 || desired&DesiredMaximumAllowed != 0 {
		return true
	}
	if desired&(DesiredGenericAll) != 0 {
		return granted&ShareAccessFull == ShareAccessFull
	}
	if desired&(DesiredReadData|DesiredGenericRead|DesiredGenericExec) != 0 &&
		granted&ShareAccessRead == 0 {
		return false
	}
	if desired&(DesiredWriteData|DesiredAppendData|DesiredGenericWrite) != 0 &&
		granted&ShareAccessWrite == 0 {
		return false
	}
	if desired&DesiredDelete != 0 && granted&ShareAccessDelete == 0 &&
		granted&ShareAccessWrite == 0 {
		return false
	}
	return true
}

// durableResponseContext builds the DHnQ/DH2Q response context data
// (Timeout ms, Flags).
func durableResponseContext(version int, timeoutMS uint32) createContext {
	data := make([]byte, 8)
	binary.LittleEndian.PutUint32(data[0:4], timeoutMS)
	name := "DHnQ"
	if version >= 2 {
		name = "DH2Q"
	}
	return createContext{name: name, data: data}
}

// capDurableTimeout bounds the granted durable timeout: client
// request (ms), default 60s, max 300s in this subset.
func capDurableTimeout(requestedMS uint32) time.Duration {
	if requestedMS == 0 {
		return 60 * time.Second
	}
	d := time.Duration(requestedMS) * time.Millisecond
	if d > 300*time.Second {
		return 300 * time.Second
	}
	return d
}
