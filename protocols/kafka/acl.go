package kafka

import (
	"sort"
	"strings"
)

// ACL authorization subset: DescribeAcls (29) v0-v2, CreateAcls (30)
// v0-v2, DeleteAcls (31) v0-v2 (v2 flexible: compact types + tagged
// fields). Enforcement covers Produce (Write on the topic) and Fetch
// (Read on the topic), returning TOPIC_AUTHORIZATION_FAILED (29).
// Other APIs are not authorized in this subset. Enforcement is off
// until ACLs are configured (Options.ACLs/EnableACLs) or created via
// CreateAcls; then deny wins over allow, no match means deny, and
// Options.SuperUsers bypass. Principals are "User:<name>" (or
// "User:*"); unauthenticated connections are "User:ANONYMOUS".

// ACL resource types.
const (
	ACLResourceAny             = 0
	ACLResourceTopic           = 1
	ACLResourceGroup           = 2
	ACLResourceCluster         = 3
	ACLResourceTransactionalID = 4
	ACLResourceDelegationToken = 5
)

// ACL resource pattern types.
const (
	ACLPatternUnknown  = 0
	ACLPatternAny      = 1
	ACLPatternMatch    = 2
	ACLPatternLiteral  = 3
	ACLPatternPrefixed = 4
)

// ACL operations.
const (
	ACLOperationUnknown         = 0
	ACLOperationAny             = 1
	ACLOperationAll             = 2
	ACLOperationRead            = 3
	ACLOperationWrite           = 4
	ACLOperationCreate          = 5
	ACLOperationDelete          = 6
	ACLOperationAlter           = 7
	ACLOperationDescribe        = 8
	ACLOperationClusterAction   = 9
	ACLOperationDescribeConfigs = 10
	ACLOperationAlterConfigs    = 11
	ACLOperationIdempotentWrite = 12
)

// ACL permission types.
const (
	ACLPermissionUnknown = 0
	ACLPermissionDeny    = 1
	ACLPermissionAllow   = 2
)

// ACL is one access-control entry.
type ACL struct {
	ResourceType int8
	ResourceName string
	PatternType  int8 // default literal when 0
	Principal    string
	Host         string // "*" matches any host
	Operation    int8
	Permission   int8
}

func (a ACL) normalized() ACL {
	if a.PatternType == ACLPatternUnknown {
		a.PatternType = ACLPatternLiteral
	}
	if a.Host == "" {
		a.Host = "*"
	}
	return a
}

func (b *Broker) addACLLocked(acl ACL) {
	acl = acl.normalized()
	for _, existing := range b.acls {
		if existing == acl {
			return
		}
	}
	b.acls = append(b.acls, acl)
}

// AddACL adds an ACL and enables enforcement.
func (b *Broker) AddACL(acl ACL) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.aclsEnabled = true
	b.addACLLocked(acl)
}

// ACLs returns a copy of the current ACLs.
func (b *Broker) ACLs() []ACL {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]ACL(nil), b.acls...)
}

func aclMatches(acl ACL, principal, host string, operation, resourceType int8, resourceName string) bool {
	if acl.ResourceType != ACLResourceAny && acl.ResourceType != resourceType {
		return false
	}
	switch acl.PatternType {
	case ACLPatternAny, ACLPatternMatch:
		// Match is a filter-only pattern in Kafka; stored ACLs use
		// literal/prefixed. Treat as any for enforcement.
	case ACLPatternPrefixed:
		if !strings.HasPrefix(resourceName, acl.ResourceName) {
			return false
		}
	default: // literal
		if acl.ResourceName != "*" && acl.ResourceName != resourceName {
			return false
		}
	}
	if acl.Principal != "User:*" && acl.Principal != principal {
		return false
	}
	if acl.Host != "*" && acl.Host != host {
		return false
	}
	if acl.Operation != ACLOperationAny && acl.Operation != ACLOperationAll &&
		acl.Operation != operation {
		return false
	}
	return true
}

// authorizeLocked checks ACLs; caller holds b.mu.
func (b *Broker) authorizeLocked(cs *connState, operation, resourceType int8, resourceName string) bool {
	if !b.aclsEnabled {
		return true
	}
	user := "ANONYMOUS"
	host := "*"
	if cs != nil {
		if cs.user != "" {
			user = cs.user
		}
		if cs.host != "" {
			host = cs.host
		}
	}
	if b.superUsers[user] {
		return true
	}
	principal := "User:" + user
	allowed := false
	for _, acl := range b.acls {
		if !aclMatches(acl, principal, host, operation, resourceType, resourceName) {
			continue
		}
		if acl.Permission == ACLPermissionDeny {
			return false
		}
		if acl.Permission == ACLPermissionAllow {
			allowed = true
		}
	}
	return allowed
}

func (b *Broker) authorize(cs *connState, operation, resourceType int8, resourceName string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.authorizeLocked(cs, operation, resourceType, resourceName)
}

// --- Describe/Create/Delete ACLs wire APIs -----------------------------------

type aclFilter struct {
	resourceType  int8
	resourceName  string
	nameNull      bool
	patternType   int8
	principal     string
	principalNull bool
	host          string
	hostNull      bool
	operation     int8
	permission    int8
}

func (f aclFilter) matches(acl ACL) bool {
	if f.resourceType != ACLResourceAny && f.resourceType != acl.ResourceType {
		return false
	}
	if !f.nameNull {
		switch f.patternType {
		case ACLPatternAny:
		case ACLPatternMatch:
			if acl.PatternType == ACLPatternLiteral &&
				acl.ResourceName != "*" && acl.ResourceName != f.resourceName {
				return false
			}
			if acl.PatternType == ACLPatternPrefixed &&
				!strings.HasPrefix(f.resourceName, acl.ResourceName) {
				return false
			}
		case ACLPatternPrefixed:
			if acl.PatternType != ACLPatternPrefixed || acl.ResourceName != f.resourceName {
				return false
			}
		default: // literal / unknown
			if acl.PatternType != ACLPatternLiteral || acl.ResourceName != f.resourceName {
				return false
			}
		}
	}
	if !f.principalNull && f.principal != acl.Principal {
		return false
	}
	if !f.hostNull && f.host != acl.Host {
		return false
	}
	if f.operation != ACLOperationAny && f.operation != acl.Operation {
		return false
	}
	if f.permission != 0 && f.permission != acl.Permission { // 0 = any in filters
		return false
	}
	return true
}

func validACL(acl ACL) string {
	switch {
	case acl.ResourceType < 0 || acl.ResourceType > ACLResourceDelegationToken:
		return "invalid resource type"
	case acl.PatternType < 0 || acl.PatternType > ACLPatternPrefixed:
		return "invalid resource pattern type"
	case acl.Operation < 0 || acl.Operation > ACLOperationIdempotentWrite:
		return "invalid operation"
	case acl.Permission != ACLPermissionAllow && acl.Permission != ACLPermissionDeny:
		return "invalid permission type"
	case acl.Principal == "":
		return "principal must not be empty"
	case acl.ResourceName == "":
		return "resource name must not be empty"
	}
	return ""
}

func (s *server) handleDescribeACLs(hdr RequestHeader, body []byte) []byte {
	version := hdr.APIVersion
	r := &kreader{b: body, flex: IsFlexibleVersion(APIDescribeACLs, version)}
	var f aclFilter
	f.resourceType = r.i8()
	f.resourceName, f.nameNull = r.nullableStr()
	if version >= 1 {
		f.patternType = r.i8()
	}
	f.principal, f.principalNull = r.nullableStr()
	f.host, f.hostNull = r.nullableStr()
	f.operation = r.i8()
	f.permission = r.i8()
	r.tagged()
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	// Group matching ACLs by resource.
	type resource struct {
		typ     int8
		name    string
		pattern int8
		acls    []ACL
	}
	byKey := map[string]*resource{}
	var order []string
	for _, acl := range b.acls {
		if !f.matches(acl) {
			continue
		}
		key := string(rune(acl.ResourceType)) + "\x00" + acl.ResourceName + "\x00" + string(rune(acl.PatternType))
		res, ok := byKey[key]
		if !ok {
			res = &resource{typ: acl.ResourceType, name: acl.ResourceName, pattern: acl.PatternType}
			byKey[key] = res
			order = append(order, key)
		}
		res.acls = append(res.acls, acl)
	}
	b.mu.Unlock()
	sort.Strings(order)

	w := &kwriter{flex: r.flex}
	w.i32(0) // throttle
	w.i16(ErrNone)
	w.nullableStr("", true)
	w.arrayLen(len(order), false)
	for _, key := range order {
		res := byKey[key]
		w.i8(res.typ)
		w.str(res.name)
		if version >= 1 {
			w.i8(res.pattern)
		}
		w.arrayLen(len(res.acls), false)
		for _, acl := range res.acls {
			w.str(acl.Principal)
			w.str(acl.Host)
			w.i8(acl.Operation)
			w.i8(acl.Permission)
			w.tagged()
		}
		w.tagged()
	}
	w.tagged()
	return w.b
}

func (s *server) handleCreateACLs(hdr RequestHeader, body []byte) []byte {
	version := hdr.APIVersion
	r := &kreader{b: body, flex: IsFlexibleVersion(APICreateACLs, version)}
	n := r.arrayLen(false)
	var creations []ACL
	for i := 0; i < n && r.err == nil; i++ {
		var acl ACL
		acl.ResourceType = r.i8()
		acl.ResourceName = r.str()
		if version >= 1 {
			acl.PatternType = r.i8()
		}
		acl.Principal = r.str()
		acl.Host = r.str()
		acl.Operation = r.i8()
		acl.Permission = r.i8()
		r.tagged()
		creations = append(creations, acl)
	}
	r.tagged()
	if r.err != nil {
		return nil
	}
	type result struct {
		errCode int16
		message string
	}
	results := make([]result, len(creations))
	b := s.broker
	b.mu.Lock()
	for i, acl := range creations {
		if msg := validACL(acl); msg != "" {
			results[i] = result{ErrInvalidRequest, msg}
			continue
		}
		b.aclsEnabled = true
		b.addACLLocked(acl)
	}
	b.mu.Unlock()

	w := &kwriter{flex: r.flex}
	w.i32(0)
	w.arrayLen(len(results), false)
	for _, res := range results {
		w.i16(res.errCode)
		w.nullableStr(res.message, res.message == "")
		w.tagged()
	}
	w.tagged()
	return w.b
}

func (s *server) handleDeleteACLs(hdr RequestHeader, body []byte) []byte {
	version := hdr.APIVersion
	r := &kreader{b: body, flex: IsFlexibleVersion(APIDeleteACLs, version)}
	n := r.arrayLen(false)
	var filters []aclFilter
	for i := 0; i < n && r.err == nil; i++ {
		var f aclFilter
		f.resourceType = r.i8()
		f.resourceName, f.nameNull = r.nullableStr()
		if version >= 1 {
			f.patternType = r.i8()
		}
		f.principal, f.principalNull = r.nullableStr()
		f.host, f.hostNull = r.nullableStr()
		f.operation = r.i8()
		f.permission = r.i8()
		r.tagged()
		filters = append(filters, f)
	}
	r.tagged()
	if r.err != nil {
		return nil
	}
	matched := make([][]ACL, len(filters))
	b := s.broker
	b.mu.Lock()
	for i, f := range filters {
		var kept []ACL
		for _, acl := range b.acls {
			if f.matches(acl) {
				matched[i] = append(matched[i], acl)
			} else {
				kept = append(kept, acl)
			}
		}
		b.acls = kept
	}
	b.mu.Unlock()

	w := &kwriter{flex: r.flex}
	w.i32(0)
	w.arrayLen(len(filters), false)
	for i := range filters {
		w.i16(ErrNone)
		w.nullableStr("", true)
		w.arrayLen(len(matched[i]), false)
		for _, acl := range matched[i] {
			w.i16(ErrNone)
			w.nullableStr("", true)
			w.i8(acl.ResourceType)
			w.str(acl.ResourceName)
			if version >= 1 {
				w.i8(acl.PatternType)
			}
			w.str(acl.Principal)
			w.str(acl.Host)
			w.i8(acl.Operation)
			w.i8(acl.Permission)
			w.tagged()
		}
		w.tagged()
	}
	w.tagged()
	return w.b
}
