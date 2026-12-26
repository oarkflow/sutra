package s3

// Bucket/object configuration subsets: canned ACLs, bucket policies,
// lifecycle expiration, SSE-S3 (AES-GCM at rest), object tagging,
// website hosting, ListMultipartUploads, delete markers and
// ListObjectVersions.
//
// Authorization model: when Options.AccessKey is set, a correctly
// SigV4-signed request is the authenticated owner; an unsigned request
// is anonymous and is allowed only where a canned ACL or bucket policy
// grants it (a badly-signed request is always 403). With no credentials
// configured every request is the owner (dev mode, as before). Bucket
// ACL public-read grants ListBucket; object ACL public-read grants
// GetObject on that object; public-read-write also grants anonymous
// PutObject; authenticated-read grants any authenticated request (with
// this single credential set, that is the owner). An explicit policy
// Deny overrides everything, including the owner. Configuration
// endpoints (?acl/?policy/?lifecycle/?website/?tagging, multipart
// listing) require the authenticated owner.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// --- canned ACLs ---

func validCannedACL(acl string) bool {
	switch acl {
	case "", "private", "public-read", "public-read-write", "authenticated-read":
		return true
	}
	return false
}

type aclOwner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}
type aclGrantee struct {
	Type        string `xml:"xsi:type,attr"`
	URI         string `xml:"URI,omitempty"`
	ID          string `xml:"ID,omitempty"`
	DisplayName string `xml:"DisplayName,omitempty"`
}
type aclGrant struct {
	Grantee    aclGrantee `xml:"Grantee"`
	Permission string     `xml:"Permission"`
}
type aclPolicyXML struct {
	XMLName  xml.Name   `xml:"AccessControlPolicy"`
	Xmlns    string     `xml:"xmlns,attr"`
	XmlnsXsi string     `xml:"xmlns:xsi,attr"`
	Owner    aclOwner   `xml:"Owner"`
	Grants   []aclGrant `xml:"AccessControlList>Grant"`
}

func aclToXML(acl string) aclPolicyXML {
	out := aclPolicyXML{
		Xmlns: xmlns, XmlnsXsi: "http://www.w3.org/2001/XMLSchema-instance",
		Owner: aclOwner{ID: "sutra", DisplayName: "sutra"},
		Grants: []aclGrant{{Grantee: aclGrantee{
			Type: "CanonicalUser", ID: "sutra", DisplayName: "sutra",
		}, Permission: "FULL_CONTROL"}},
	}
	group := func(uri, perm string) {
		out.Grants = append(out.Grants, aclGrant{
			Grantee: aclGrantee{Type: "Group", URI: uri}, Permission: perm})
	}
	switch acl {
	case "public-read":
		group("http://acs.amazonaws.com/groups/global/AllUsers", "READ")
	case "public-read-write":
		group("http://acs.amazonaws.com/groups/global/AllUsers", "READ")
		group("http://acs.amazonaws.com/groups/global/AllUsers", "WRITE")
	case "authenticated-read":
		group("http://acs.amazonaws.com/groups/global/AuthenticatedUsers", "READ")
	}
	return out
}

// aclFromXML derives a canned ACL from an AccessControlPolicy body.
func aclFromXML(body []byte) (string, error) {
	var in aclPolicyXML
	if err := xml.Unmarshal(body, &in); err != nil {
		return "", err
	}
	acl := "private"
	for _, g := range in.Grants {
		switch {
		case strings.Contains(g.Grantee.URI, "AllUsers"):
			if g.Permission == "WRITE" || g.Permission == "FULL_CONTROL" {
				acl = "public-read-write"
			} else if acl == "private" {
				acl = "public-read"
			}
		case strings.Contains(g.Grantee.URI, "AuthenticatedUsers"):
			if acl == "private" {
				acl = "authenticated-read"
			}
		}
	}
	return acl, nil
}

func (s *server) handleACL(w http.ResponseWriter, r *http.Request, bucket, key string, body []byte) {
	if r.Method == http.MethodGet {
		acl := "private"
		s.mu.Lock()
		if key == "" {
			if v := s.bucketACL[bucket]; v != "" {
				acl = v
			}
		} else if obj := s.data[bucket][key]; obj != nil && !obj.deleteMarker {
			if obj.acl != "" {
				acl = obj.acl
			}
		} else {
			s.mu.Unlock()
			writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
			return
		}
		s.mu.Unlock()
		writeXML(w, 200, aclToXML(acl))
		return
	}
	// PUT: canned header wins, else XML body.
	acl := r.Header.Get("X-Amz-Acl")
	if acl == "" && len(body) > 0 {
		v, err := aclFromXML(body)
		if err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		acl = v
	}
	if acl == "" {
		acl = "private"
	}
	if !validCannedACL(acl) {
		writeError(w, 400, "InvalidArgument", "unsupported canned ACL "+acl, r.URL.Path)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data[bucket] == nil {
		s.data[bucket] = map[string]*object{}
	}
	if key == "" {
		s.bucketACL[bucket] = acl
	} else {
		obj := s.data[bucket][key]
		if obj == nil || obj.deleteMarker {
			writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
			return
		}
		obj.acl = acl
	}
	w.WriteHeader(200)
}

// --- bucket policy ---

type policyStatement struct {
	Effect    string
	Principal []string
	Action    []string
	Resource  []string
	// Condition: operator -> condition key -> values (v040.go eval).
	Condition map[string]map[string][]string
}
type bucketPolicy struct {
	raw        string
	statements []policyStatement
}

// flexStrings accepts a JSON string, array of strings, or (for
// Principal) an object like {"AWS": "..."} / {"AWS": [...]}.
func flexStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			out = append(out, flexStrings(e)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, e := range t {
			out = append(out, flexStrings(e)...)
		}
		return out
	}
	return nil
}

func parsePolicy(raw string) (*bucketPolicy, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	p := &bucketPolicy{raw: raw}
	var stmts []any
	switch st := doc["Statement"].(type) {
	case []any:
		stmts = st
	case map[string]any:
		stmts = []any{st}
	default:
		return nil, fmt.Errorf("policy has no Statement")
	}
	for _, sv := range stmts {
		m, ok := sv.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("statement is not an object")
		}
		effect, _ := m["Effect"].(string)
		if !strings.EqualFold(effect, "Allow") && !strings.EqualFold(effect, "Deny") {
			return nil, fmt.Errorf("statement Effect must be Allow or Deny")
		}
		cond, err := parseCondition(m["Condition"])
		if err != nil {
			return nil, err
		}
		p.statements = append(p.statements, policyStatement{
			Effect:    effect,
			Principal: flexStrings(m["Principal"]),
			Action:    flexStrings(m["Action"]),
			Resource:  flexStrings(m["Resource"]),
			Condition: cond,
		})
	}
	return p, nil
}

// globMatch matches pattern with '*' wildcards (the only wildcard in
// S3 policy resources/actions).
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func (s *server) principalMatches(principals []string, authenticated bool) bool {
	for _, pr := range principals {
		if pr == "*" {
			return true
		}
		if authenticated && s.opts.AccessKey != "" &&
			(pr == s.opts.AccessKey || strings.HasSuffix(pr, "/"+s.opts.AccessKey) ||
				strings.Contains(pr, s.opts.AccessKey)) {
			return true
		}
	}
	return false
}

// policyDecision returns "Deny", "Allow", or "" for an action on a
// resource ("bucket" or "bucket/key").
func (s *server) policyDecision(bucket, action, resource string, authenticated bool, ctx policyContext) string {
	s.mu.Lock()
	p := s.policies[bucket]
	s.mu.Unlock()
	if p == nil {
		return ""
	}
	decision := ""
	for _, st := range p.statements {
		if !s.principalMatches(st.Principal, authenticated) {
			continue
		}
		actionOK := false
		for _, a := range st.Action {
			if globMatch(strings.ToLower(a), strings.ToLower(action)) {
				actionOK = true
			}
		}
		if !actionOK {
			continue
		}
		resourceOK := false
		for _, res := range st.Resource {
			pat := strings.TrimPrefix(res, "arn:aws:s3:::")
			if globMatch(pat, resource) ||
				(action == "s3:ListBucket" && pat == bucket+"/*") {
				resourceOK = true
			}
		}
		if !resourceOK {
			continue
		}
		if !evalCondition(st.Condition, ctx) {
			continue
		}
		if strings.EqualFold(st.Effect, "Deny") {
			return "Deny" // explicit deny wins outright
		}
		decision = "Allow"
	}
	return decision
}

func (s *server) handlePolicy(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	switch r.Method {
	case http.MethodPut:
		p, err := parsePolicy(string(body))
		if err != nil {
			writeError(w, 400, "MalformedPolicy", err.Error(), r.URL.Path)
			return
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		s.policies[bucket] = p
		s.mu.Unlock()
		w.WriteHeader(204)
	case http.MethodGet:
		s.mu.Lock()
		p := s.policies[bucket]
		s.mu.Unlock()
		if p == nil {
			writeError(w, 404, "NoSuchBucketPolicy", "The bucket policy does not exist", r.URL.Path)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		io.WriteString(w, p.raw)
	case http.MethodDelete:
		s.mu.Lock()
		delete(s.policies, bucket)
		s.mu.Unlock()
		w.WriteHeader(204)
	}
}

// --- authorization gate ---

// authorize decides whether the request may proceed, writing a 403
// when not. See the package-level model comment above.
func (s *server) authorize(w http.ResponseWriter, r *http.Request, bucket, key string, authenticated bool) bool {
	q := r.URL.Query()
	_, hasACL := q["acl"]
	_, hasPolicy := q["policy"]
	_, hasLifecycle := q["lifecycle"]
	_, hasWebsite := q["website"]
	_, hasTagging := q["tagging"]
	_, hasVersioning := q["versioning"]
	_, hasUploads := q["uploads"]
	_, hasVersions := q["versions"]
	_, hasDelete := q["delete"]
	_, hasObjectLock := q["object-lock"]
	_, hasRetention := q["retention"]
	_, hasLegalHold := q["legal-hold"]
	_, hasReplication := q["replication"]
	_, hasInventory := q["inventory"]

	// Configuration endpoints: owner only (policy Deny still applies
	// via the generic path below for data actions only).
	configOp := hasACL || hasPolicy || hasLifecycle || hasWebsite ||
		hasTagging || hasVersioning || hasObjectLock || hasRetention ||
		hasLegalHold || hasReplication || hasInventory ||
		(hasUploads && r.Method == http.MethodGet && key == "")
	if configOp {
		if authenticated {
			return true
		}
		writeError(w, 403, "AccessDenied", "Access Denied", r.URL.Path)
		return false
	}

	// Map the request to a policy action + resource.
	action, resource := "", bucket
	switch {
	case key != "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		action, resource = "s3:GetObject", bucket+"/"+key
	case key != "" && r.Method == http.MethodPut:
		action, resource = "s3:PutObject", bucket+"/"+key
	case key != "" && r.Method == http.MethodDelete && q.Get("uploadId") == "":
		action, resource = "s3:DeleteObject", bucket+"/"+key
	case key != "" && r.Method == http.MethodPost: // create/complete multipart
		action, resource = "s3:PutObject", bucket+"/"+key
	case key != "" && r.Method == http.MethodDelete: // abort multipart
		action, resource = "s3:PutObject", bucket+"/"+key
	case key == "" && r.Method == http.MethodPost && hasDelete:
		action, resource = "s3:DeleteObject", bucket+"/*"
	case key == "" && r.Method == http.MethodGet && hasVersions:
		action = "s3:ListBucket"
	case key == "" && r.Method == http.MethodGet:
		// Website index serving is a GetObject on the index document.
		s.mu.Lock()
		ws, hasWS := s.website[bucket]
		s.mu.Unlock()
		if hasWS && !isListQuery(q) {
			action, resource = "s3:GetObject", bucket+"/"+ws.index
		} else {
			action = "s3:ListBucket"
		}
	case key == "" && r.Method == http.MethodHead:
		action = "s3:ListBucket"
	case key == "" && r.Method == http.MethodPut:
		// Create bucket / set bucket ACL: owner only.
		if authenticated {
			return true
		}
		writeError(w, 403, "AccessDenied", "Access Denied", r.URL.Path)
		return false
	default:
		if authenticated {
			return true
		}
		writeError(w, 403, "AccessDenied", "Access Denied", r.URL.Path)
		return false
	}

	pctx := policyContext{secure: r.TLS != nil, prefix: q.Get("prefix"),
		hasPrefix: action == "s3:ListBucket"}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		pctx.sourceIP = net.ParseIP(host)
	}
	if authenticated {
		pctx.principalTags = s.opts.PrincipalTags
	}
	switch s.policyDecision(bucket, action, resource, authenticated, pctx) {
	case "Deny":
		writeError(w, 403, "AccessDenied", "Access Denied by bucket policy", r.URL.Path)
		return false
	case "Allow":
		return true
	}
	if authenticated {
		return true
	}
	// Anonymous: canned ACL grants.
	s.mu.Lock()
	bucketACL := s.bucketACL[bucket]
	var objectACL string
	if key != "" {
		if obj := s.data[bucket][key]; obj != nil {
			objectACL = obj.acl
		}
	}
	_, hasPolicyDoc := s.policies[bucket]
	s.mu.Unlock()
	granted := false
	switch action {
	case "s3:ListBucket":
		granted = bucketACL == "public-read" || bucketACL == "public-read-write"
	case "s3:GetObject":
		granted = objectACL == "public-read" || objectACL == "public-read-write"
	case "s3:PutObject":
		granted = objectACL == "public-read-write" || bucketACL == "public-read-write"
	}
	if granted {
		return true
	}
	// Preserve the historical unsigned-request rejection when nothing
	// public is configured at all; with grants configured, this is a
	// plain authorization failure.
	if !hasPolicyDoc && (bucketACL == "" || bucketACL == "private") &&
		(objectACL == "" || objectACL == "private") {
		writeError(w, 403, "SignatureDoesNotMatch",
			"missing SigV4 Authorization header", r.URL.Path)
	} else {
		writeError(w, 403, "AccessDenied", "Access Denied", r.URL.Path)
	}
	return false
}

func isListQuery(q map[string][]string) bool {
	for _, k := range []string{"list-type", "prefix", "continuation-token",
		"max-keys", "start-after", "delimiter", "versions", "uploads"} {
		if _, ok := q[k]; ok {
			return true
		}
	}
	return false
}

// --- lifecycle ---

type lifecycleRule struct {
	ID     string
	Status string
	Prefix string
	Days   *int // nil = no expiration in this rule
}

type lifecycleXML struct {
	XMLName xml.Name `xml:"LifecycleConfiguration"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Rules   []struct {
		ID     string `xml:"ID"`
		Status string `xml:"Status"`
		Filter *struct {
			Prefix string `xml:"Prefix"`
		} `xml:"Filter"`
		Prefix     string `xml:"Prefix"`
		Expiration *struct {
			Days *int `xml:"Days"`
		} `xml:"Expiration"`
	} `xml:"Rule"`
}

func (s *server) handleLifecycle(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	switch r.Method {
	case http.MethodPut:
		var in lifecycleXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		var rules []lifecycleRule
		for _, ru := range in.Rules {
			rule := lifecycleRule{ID: ru.ID, Status: ru.Status, Prefix: ru.Prefix}
			if ru.Filter != nil && ru.Filter.Prefix != "" {
				rule.Prefix = ru.Filter.Prefix
			}
			if ru.Expiration != nil {
				rule.Days = ru.Expiration.Days
			}
			rules = append(rules, rule)
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		s.lifecycle[bucket] = rules
		s.mu.Unlock()
		w.WriteHeader(200)
	case http.MethodGet:
		s.mu.Lock()
		rules, ok := s.lifecycle[bucket]
		s.mu.Unlock()
		if !ok {
			writeError(w, 404, "NoSuchLifecycleConfiguration",
				"The lifecycle configuration does not exist", r.URL.Path)
			return
		}
		out := lifecycleXML{Xmlns: xmlns}
		for _, rule := range rules {
			var ru struct {
				ID     string `xml:"ID"`
				Status string `xml:"Status"`
				Filter *struct {
					Prefix string `xml:"Prefix"`
				} `xml:"Filter"`
				Prefix     string `xml:"Prefix"`
				Expiration *struct {
					Days *int `xml:"Days"`
				} `xml:"Expiration"`
			}
			ru.ID, ru.Status = rule.ID, rule.Status
			ru.Filter = &struct {
				Prefix string `xml:"Prefix"`
			}{Prefix: rule.Prefix}
			if rule.Days != nil {
				ru.Expiration = &struct {
					Days *int `xml:"Days"`
				}{Days: rule.Days}
			}
			out.Rules = append(out.Rules, ru)
		}
		writeXML(w, 200, out)
	case http.MethodDelete:
		s.mu.Lock()
		delete(s.lifecycle, bucket)
		s.mu.Unlock()
		w.WriteHeader(204)
	}
}

// expiredLocked reports whether obj (at key) is past a lifecycle
// expiration. Caller holds s.mu.
func (s *server) expiredLocked(bucket, key string, obj *object, now time.Time) bool {
	if obj == nil || obj.deleteMarker {
		return false
	}
	if s.lockedLocked(obj) {
		return false // object lock wins over lifecycle expiration
	}
	for _, rule := range s.lifecycle[bucket] {
		if !strings.EqualFold(rule.Status, "Enabled") || rule.Days == nil {
			continue
		}
		if !strings.HasPrefix(key, rule.Prefix) {
			continue
		}
		if !obj.modified.Add(time.Duration(*rule.Days) * 24 * time.Hour).After(now) {
			return true
		}
	}
	return false
}

// sweepExpired removes (or delete-marks, when versioning) every expired
// current object in bucket. Called on access paths; there is no
// background goroutine. Returns how many objects expired.
func (s *server) sweepExpired(bucket string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	n := 0
	for key, obj := range s.data[bucket] {
		if s.expiredLocked(bucket, key, obj, now) {
			s.expireLocked(bucket, key)
			n++
		}
	}
	return n
}

// expireLocked expires one object. Caller holds s.mu.
func (s *server) expireLocked(bucket, key string) {
	if s.versioning[bucket] {
		marker := s.newDeleteMarkerLocked(bucket, key)
		s.data[bucket][key] = marker
	} else {
		delete(s.data[bucket], key)
	}
}

// checkExpired expires key if it is past its lifecycle date; reports
// whether it expired (so the caller answers 404).
func (s *server) checkExpired(bucket, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj := s.data[bucket][key]
	if s.expiredLocked(bucket, key, obj, time.Now().UTC()) {
		s.expireLocked(bucket, key)
		return true
	}
	return false
}

// --- SSE-S3 (AES-GCM at rest) ---

func (s *server) encryptSSE(plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.sseKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func (s *server) decryptSSE(stored []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.sseKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(stored) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, stored[:gcm.NonceSize()], stored[gcm.NonceSize():], nil)
}

// plainCopy returns a copy of obj with SSE ciphertext decrypted.
func (s *server) plainCopy(obj *object) (*object, bool) {
	s.mu.Lock()
	cp := *obj
	s.mu.Unlock()
	if obj.sseKMS {
		plain, err := s.decryptKMS(obj)
		if err != nil {
			return nil, false
		}
		cp.data = plain
	} else if obj.sse {
		plain, err := s.decryptSSE(obj.data)
		if err != nil {
			return nil, false
		}
		cp.data = plain
	}
	return &cp, true
}

// sseRequested validates the x-amz-server-side-encryption header:
// "" (none) or "AES256" (SSE-S3). Anything else is rejected.
func sseRequested(w http.ResponseWriter, r *http.Request) (bool, bool) {
	v := r.Header.Get("X-Amz-Server-Side-Encryption")
	switch v {
	case "":
		return false, true
	case "AES256":
		return true, true
	default:
		writeError(w, 400, "InvalidArgument",
			"unsupported server-side encryption "+v+" (subset: AES256)", r.URL.Path)
		return false, false
	}
}

// --- object tagging ---

type taggingXML struct {
	XMLName xml.Name `xml:"Tagging"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Tags    []struct {
		Key   string `xml:"Key"`
		Value string `xml:"Value"`
	} `xml:"TagSet>Tag"`
}

func (s *server) handleTagging(w http.ResponseWriter, r *http.Request, bucket, key string, body []byte) {
	s.mu.Lock()
	obj := s.data[bucket][key]
	s.mu.Unlock()
	if obj == nil || obj.deleteMarker {
		writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var in taggingXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		tags := map[string]string{}
		for _, t := range in.Tags {
			tags[t.Key] = t.Value
		}
		s.mu.Lock()
		obj.tags = tags
		s.mu.Unlock()
		w.WriteHeader(200)
	case http.MethodGet:
		out := taggingXML{Xmlns: xmlns}
		s.mu.Lock()
		keys := make([]string, 0, len(obj.tags))
		for k := range obj.tags {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out.Tags = append(out.Tags, struct {
				Key   string `xml:"Key"`
				Value string `xml:"Value"`
			}{k, obj.tags[k]})
		}
		s.mu.Unlock()
		writeXML(w, 200, out)
	case http.MethodDelete:
		s.mu.Lock()
		obj.tags = nil
		s.mu.Unlock()
		w.WriteHeader(204)
	}
}

// --- website hosting ---

type websiteConfig struct {
	index    string
	errorDoc string
}

type websiteXML struct {
	XMLName xml.Name `xml:"WebsiteConfiguration"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Index   *struct {
		Suffix string `xml:"Suffix"`
	} `xml:"IndexDocument"`
	ErrorDoc *struct {
		Key string `xml:"Key"`
	} `xml:"ErrorDocument"`
}

func (s *server) handleWebsite(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	switch r.Method {
	case http.MethodPut:
		var in websiteXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		cfg := websiteConfig{}
		if in.Index != nil {
			cfg.index = in.Index.Suffix
		}
		if in.ErrorDoc != nil {
			cfg.errorDoc = in.ErrorDoc.Key
		}
		if cfg.index == "" {
			writeError(w, 400, "InvalidArgument", "IndexDocument Suffix required", r.URL.Path)
			return
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		s.website[bucket] = cfg
		s.mu.Unlock()
		w.WriteHeader(200)
	case http.MethodGet:
		s.mu.Lock()
		cfg, ok := s.website[bucket]
		s.mu.Unlock()
		if !ok {
			writeError(w, 404, "NoSuchWebsiteConfiguration",
				"The specified bucket does not have a website configuration", r.URL.Path)
			return
		}
		out := websiteXML{Xmlns: xmlns}
		out.Index = &struct {
			Suffix string `xml:"Suffix"`
		}{Suffix: cfg.index}
		if cfg.errorDoc != "" {
			out.ErrorDoc = &struct {
				Key string `xml:"Key"`
			}{Key: cfg.errorDoc}
		}
		writeXML(w, 200, out)
	case http.MethodDelete:
		s.mu.Lock()
		delete(s.website, bucket)
		s.mu.Unlock()
		w.WriteHeader(204)
	}
}

// --- ListMultipartUploads / ListObjectVersions ---

type listUploadsResult struct {
	XMLName     xml.Name `xml:"ListMultipartUploadsResult"`
	Xmlns       string   `xml:"xmlns,attr"`
	Bucket      string   `xml:"Bucket"`
	IsTruncated bool     `xml:"IsTruncated"`
	Uploads     []struct {
		Key          string `xml:"Key"`
		UploadID     string `xml:"UploadId"`
		Initiated    string `xml:"Initiated"`
		StorageClass string `xml:"StorageClass"`
	} `xml:"Upload"`
}

func (s *server) listMultipartUploads(w http.ResponseWriter, bucket string) {
	res := listUploadsResult{Xmlns: xmlns, Bucket: bucket}
	s.mu.Lock()
	for id, up := range s.uploads {
		if up.bucket != bucket {
			continue
		}
		res.Uploads = append(res.Uploads, struct {
			Key          string `xml:"Key"`
			UploadID     string `xml:"UploadId"`
			Initiated    string `xml:"Initiated"`
			StorageClass string `xml:"StorageClass"`
		}{up.key, id, up.initiated.Format(time.RFC3339), "STANDARD"})
	}
	s.mu.Unlock()
	sort.Slice(res.Uploads, func(i, j int) bool {
		if res.Uploads[i].Key != res.Uploads[j].Key {
			return res.Uploads[i].Key < res.Uploads[j].Key
		}
		return res.Uploads[i].Initiated < res.Uploads[j].Initiated
	})
	writeXML(w, 200, res)
}

type listVersionsResult struct {
	XMLName     xml.Name       `xml:"ListVersionsResult"`
	Xmlns       string         `xml:"xmlns,attr"`
	Name        string         `xml:"Name"`
	IsTruncated bool           `xml:"IsTruncated"`
	Versions    []versionEntry `xml:",any"`
}

// versionEntry marshals as <Version> or <DeleteMarker> via XMLName.
type versionEntry struct {
	XMLName      xml.Name
	Key          string `xml:"Key"`
	VersionID    string `xml:"VersionId"`
	IsLatest     bool   `xml:"IsLatest"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag,omitempty"`
	Size         int    `xml:"Size,omitempty"`
	StorageClass string `xml:"StorageClass,omitempty"`
}

func (s *server) listVersions(w http.ResponseWriter, bucket string) {
	res := listVersionsResult{Xmlns: xmlns, Name: bucket}
	s.mu.Lock()
	keys := make([]string, 0, len(s.versions[bucket]))
	for k := range s.versions[bucket] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		hist := s.versions[bucket][k]
		for i := len(hist) - 1; i >= 0; i-- { // newest first
			v := hist[i]
			e := versionEntry{
				Key: k, VersionID: v.versionID, IsLatest: i == len(hist)-1,
				LastModified: v.modified.Format(time.RFC3339),
			}
			if v.deleteMarker {
				e.XMLName = xml.Name{Local: "DeleteMarker"}
			} else {
				e.XMLName = xml.Name{Local: "Version"}
				e.ETag = v.etagValue()
				e.Size = v.plainSize
				e.StorageClass = "STANDARD"
			}
			res.Versions = append(res.Versions, e)
		}
	}
	s.mu.Unlock()
	writeXML(w, 200, res)
}

// newDeleteMarkerLocked appends a delete marker to the version history.
// Caller holds s.mu and versioning is enabled.
func (s *server) newDeleteMarkerLocked(bucket, key string) *object {
	s.seq++
	marker := &object{
		deleteMarker: true, modified: time.Now().UTC(),
		versionID: fmt.Sprintf("v%d-marker", s.seq),
	}
	if s.versions[bucket] == nil {
		s.versions[bucket] = map[string][]*object{}
	}
	s.versions[bucket][key] = append(s.versions[bucket][key], marker)
	return marker
}

// currentSnapshot returns a copy of the current object taken under
// s.mu (lock/replication fields mutate after store).
func (s *server) currentSnapshot(bucket, key string) *object {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur := s.data[bucket][key]; cur != nil {
		cp := *cur
		return &cp
	}
	return nil
}

// currentObject returns the current (possibly delete-marker) object.
func (s *server) currentObject(bucket, key string) *object {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data[bucket][key]
}
