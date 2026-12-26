package s3

// v0.4.0 subsets: object lock, SSE-KMS envelope encryption, bucket
// policy Condition evaluation, replication rules, inventory.
//
// Honest limits: object lock cannot be disabled once enabled and
// enabling it enables versioning (as in S3); retention shortening
// rules are the subset documented on handleRetention. SSE-KMS keys
// come from Options (resolver/map) or an ephemeral dev KEK; there is
// no real KMS service, no DSSE-KMS, and bucket keys are an
// HMAC-derived wrapping key rather than a KMS-generated bucket key.
// Policy conditions support the operators/keys validated in
// parseCondition; anything else is rejected at PutBucketPolicy time
// rather than silently ignored. Replication is asynchronous,
// best-effort, single-rule-match (first enabled matching rule),
// same-store or Options.ReplicationTarget, with no retry queue,
// no existing-object replication, and no cross-account/Region
// semantics. Inventory has no scheduler: generation is on demand
// (POST ?inventory&id=<id>&generate, a subset extension) writing a
// CSV data file + manifest.json + manifest.checksum to the
// destination bucket in this store; ORC/Parquet are rejected.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	errObjectLocked   = errors.New("s3: object protected by object lock")
	errLockNotEnabled = errors.New("s3: object lock not enabled for bucket")
)

func (s *server) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now()
	}
	return time.Now()
}

// --- object lock ---

type objectLockConfig struct {
	enabled      bool
	defaultMode  string // "", GOVERNANCE, COMPLIANCE
	defaultDays  int
	defaultYears int
}

// lockedLocked reports whether obj is currently protected by legal
// hold or unexpired retention. (Name follows the *Locked convention;
// it reads only obj and the clock.)
func (s *server) lockedLocked(obj *object) bool {
	return obj.legalHold || (obj.lockMode != "" && s.now().UTC().Before(obj.retainUntil))
}

// canDeleteLocked reports whether a permanent delete may proceed.
// Legal hold and COMPLIANCE retention never yield; GOVERNANCE yields
// only to a permission-checked bypass.
func (s *server) canDeleteLocked(obj *object, bypass bool) bool {
	if obj.legalHold {
		return false
	}
	if obj.lockMode == "" || !s.now().UTC().Before(obj.retainUntil) {
		return true
	}
	return obj.lockMode == "GOVERNANCE" && bypass
}

func (s *server) checkBypassHeader(r *http.Request) error {
	if strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true") &&
		!s.opts.AllowBypassGovernance {
		return fmt.Errorf("bypass governance retention not permitted")
	}
	return nil
}

// bypassGovernance resolves the bypass header against the permission
// option, writing 403 when requested but not permitted.
func (s *server) bypassGovernance(w http.ResponseWriter, r *http.Request) (bool, bool) {
	if err := s.checkBypassHeader(r); err != nil {
		writeError(w, 403, "AccessDenied", err.Error(), r.URL.Path)
		return false, false
	}
	return strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true"), true
}

// parseLockHeaders reads x-amz-object-lock-* put headers.
func parseLockHeaders(w http.ResponseWriter, r *http.Request) (mode string, until time.Time, legalHold, ok bool) {
	mode = strings.ToUpper(r.Header.Get("X-Amz-Object-Lock-Mode"))
	untilStr := r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")
	switch r.Header.Get("X-Amz-Object-Lock-Legal-Hold") {
	case "", "OFF":
	case "ON":
		legalHold = true
	default:
		writeError(w, 400, "InvalidArgument", "x-amz-object-lock-legal-hold must be ON or OFF", r.URL.Path)
		return "", until, false, false
	}
	if (mode == "") != (untilStr == "") {
		writeError(w, 400, "InvalidArgument",
			"x-amz-object-lock-mode and x-amz-object-lock-retain-until-date must be set together", r.URL.Path)
		return "", until, false, false
	}
	if mode != "" {
		if mode != "GOVERNANCE" && mode != "COMPLIANCE" {
			writeError(w, 400, "InvalidArgument", "unsupported object lock mode "+mode, r.URL.Path)
			return "", until, false, false
		}
		t, err := time.Parse(time.RFC3339, untilStr)
		if err != nil {
			writeError(w, 400, "InvalidArgument", "bad retain-until date: "+err.Error(), r.URL.Path)
			return "", until, false, false
		}
		until = t.UTC()
	}
	return mode, until, legalHold, true
}

func writeLockHeaders(w http.ResponseWriter, obj *object) {
	if obj.lockMode != "" {
		w.Header().Set("x-amz-object-lock-mode", obj.lockMode)
		w.Header().Set("x-amz-object-lock-retain-until-date", obj.retainUntil.UTC().Format(time.RFC3339))
	}
	if obj.legalHold {
		w.Header().Set("x-amz-object-lock-legal-hold", "ON")
	}
}

type objectLockXML struct {
	XMLName xml.Name `xml:"ObjectLockConfiguration"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Enabled string   `xml:"ObjectLockEnabled,omitempty"`
	Rule    *struct {
		DefaultRetention *struct {
			Mode  string `xml:"Mode"`
			Days  int    `xml:"Days,omitempty"`
			Years int    `xml:"Years,omitempty"`
		} `xml:"DefaultRetention"`
	} `xml:"Rule,omitempty"`
}

func (s *server) handleObjectLock(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		cfg := s.objectLock[bucket]
		s.mu.Unlock()
		if cfg == nil || !cfg.enabled {
			writeError(w, 404, "ObjectLockConfigurationNotFoundError",
				"Object Lock configuration does not exist for this bucket", r.URL.Path)
			return
		}
		out := objectLockXML{Xmlns: xmlns, Enabled: "Enabled"}
		if cfg.defaultMode != "" {
			out.Rule = &struct {
				DefaultRetention *struct {
					Mode  string `xml:"Mode"`
					Days  int    `xml:"Days,omitempty"`
					Years int    `xml:"Years,omitempty"`
				} `xml:"DefaultRetention"`
			}{DefaultRetention: &struct {
				Mode  string `xml:"Mode"`
				Days  int    `xml:"Days,omitempty"`
				Years int    `xml:"Years,omitempty"`
			}{cfg.defaultMode, cfg.defaultDays, cfg.defaultYears}}
		}
		writeXML(w, 200, out)
	case http.MethodPut:
		var in objectLockXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		if !strings.EqualFold(in.Enabled, "Enabled") {
			writeError(w, 400, "InvalidArgument",
				"ObjectLockEnabled must be Enabled (lock cannot be disabled in this subset)", r.URL.Path)
			return
		}
		cfg := &objectLockConfig{enabled: true}
		if in.Rule != nil && in.Rule.DefaultRetention != nil {
			dr := in.Rule.DefaultRetention
			mode := strings.ToUpper(dr.Mode)
			if mode != "GOVERNANCE" && mode != "COMPLIANCE" {
				writeError(w, 400, "InvalidArgument", "bad default retention mode "+dr.Mode, r.URL.Path)
				return
			}
			if (dr.Days > 0) == (dr.Years > 0) {
				writeError(w, 400, "InvalidArgument",
					"default retention needs exactly one of Days/Years > 0", r.URL.Path)
				return
			}
			cfg.defaultMode, cfg.defaultDays, cfg.defaultYears = mode, dr.Days, dr.Years
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		if s.objectLock == nil {
			s.objectLock = map[string]*objectLockConfig{}
		}
		s.objectLock[bucket] = cfg
		s.versioning[bucket] = true // object lock requires versioning
		s.mu.Unlock()
		w.WriteHeader(200)
	default:
		writeError(w, 405, "MethodNotAllowed", r.Method+" not supported for ?object-lock", r.URL.Path)
	}
}

// findVersion returns the addressed object version (current when
// versionID is ""), or nil for missing/delete-marker.
func (s *server) findVersion(bucket, key, versionID string) *object {
	s.mu.Lock()
	defer s.mu.Unlock()
	if versionID != "" {
		for _, v := range s.versions[bucket][key] {
			if v.versionID == versionID && !v.deleteMarker {
				return v
			}
		}
		return nil
	}
	if cur := s.data[bucket][key]; cur != nil && !cur.deleteMarker {
		return cur
	}
	return nil
}

type retentionXML struct {
	XMLName xml.Name `xml:"Retention"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Mode    string   `xml:"Mode"`
	Until   string   `xml:"RetainUntilDate"`
}

// handleRetention: GET/PUT ?retention. Subset rules: extending
// retention is always allowed; shortening or removing COMPLIANCE
// retention is refused; shortening GOVERNANCE needs a permitted
// bypass header; COMPLIANCE cannot be downgraded to GOVERNANCE.
func (s *server) handleRetention(w http.ResponseWriter, r *http.Request, bucket, key string, body []byte) {
	obj := s.findVersion(bucket, key, r.URL.Query().Get("versionId"))
	if obj == nil {
		writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		mode, until := obj.lockMode, obj.retainUntil
		s.mu.Unlock()
		if mode == "" {
			writeError(w, 404, "NoSuchObjectLockConfiguration",
				"The specified object does not have a Retention configuration", r.URL.Path)
			return
		}
		writeXML(w, 200, retentionXML{Xmlns: xmlns, Mode: mode, Until: until.UTC().Format(time.RFC3339)})
	case http.MethodPut:
		s.mu.Lock()
		enabled := s.objectLock[bucket] != nil && s.objectLock[bucket].enabled
		s.mu.Unlock()
		if !enabled {
			writeError(w, 400, "InvalidRequest", "object lock is not enabled for this bucket", r.URL.Path)
			return
		}
		bypass, ok := s.bypassGovernance(w, r)
		if !ok {
			return
		}
		var in retentionXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		mode := strings.ToUpper(in.Mode)
		until, err := time.Parse(time.RFC3339, in.Until)
		if (mode != "GOVERNANCE" && mode != "COMPLIANCE") || err != nil {
			writeError(w, 400, "InvalidArgument", "Retention needs Mode GOVERNANCE/COMPLIANCE and RFC3339 RetainUntilDate", r.URL.Path)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if obj.lockMode != "" && s.now().UTC().Before(obj.retainUntil) {
			if obj.lockMode == "COMPLIANCE" && mode == "GOVERNANCE" {
				writeError(w, 403, "AccessDenied", "cannot downgrade COMPLIANCE retention", r.URL.Path)
				return
			}
			if until.Before(obj.retainUntil) &&
				!(obj.lockMode == "GOVERNANCE" && bypass) {
				writeError(w, 403, "AccessDenied", "cannot shorten retention", r.URL.Path)
				return
			}
		}
		obj.lockMode, obj.retainUntil = mode, until.UTC()
		w.WriteHeader(200)
	default:
		writeError(w, 405, "MethodNotAllowed", r.Method+" not supported for ?retention", r.URL.Path)
	}
}

type legalHoldXML struct {
	XMLName xml.Name `xml:"LegalHold"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Status  string   `xml:"Status"`
}

func (s *server) handleLegalHold(w http.ResponseWriter, r *http.Request, bucket, key string, body []byte) {
	obj := s.findVersion(bucket, key, r.URL.Query().Get("versionId"))
	if obj == nil {
		writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		on := obj.legalHold
		s.mu.Unlock()
		status := "OFF"
		if on {
			status = "ON"
		}
		writeXML(w, 200, legalHoldXML{Xmlns: xmlns, Status: status})
	case http.MethodPut:
		var in legalHoldXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		if in.Status != "ON" && in.Status != "OFF" {
			writeError(w, 400, "InvalidArgument", "LegalHold Status must be ON or OFF", r.URL.Path)
			return
		}
		s.mu.Lock()
		obj.legalHold = in.Status == "ON"
		s.mu.Unlock()
		w.WriteHeader(200)
	default:
		writeError(w, 405, "MethodNotAllowed", r.Method+" not supported for ?legal-hold", r.URL.Path)
	}
}

// --- SSE-KMS envelope encryption ---

type sseSpec struct {
	sseS3     bool
	kms       bool
	keyID     string
	bucketKey bool
}

func (sp sseSpec) writeHeaders(w http.ResponseWriter) {
	switch {
	case sp.kms:
		w.Header().Set("x-amz-server-side-encryption", "aws:kms")
		w.Header().Set("x-amz-server-side-encryption-aws-kms-key-id", sp.keyID)
		if sp.bucketKey {
			w.Header().Set("x-amz-server-side-encryption-bucket-key-enabled", "true")
		}
	case sp.sseS3:
		w.Header().Set("x-amz-server-side-encryption", "AES256")
	}
}

// parseSSE validates x-amz-server-side-encryption: "" | AES256 |
// aws:kms (with optional key id / bucket-key headers).
func (s *server) parseSSE(w http.ResponseWriter, r *http.Request) (sseSpec, bool) {
	var sp sseSpec
	keyID := r.Header.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id")
	switch v := r.Header.Get("X-Amz-Server-Side-Encryption"); v {
	case "":
		if keyID != "" {
			writeError(w, 400, "InvalidArgument", "KMS key id without aws:kms encryption", r.URL.Path)
			return sp, false
		}
		return sp, true
	case "AES256":
		sp.sseS3 = true
		return sp, true
	case "aws:kms":
		sp.kms = true
		sp.keyID = keyID
		if sp.keyID == "" {
			sp.keyID = s.opts.DefaultKMSKeyID
		}
		if sp.keyID == "" {
			sp.keyID = "aws/s3"
		}
		switch bk := r.Header.Get("X-Amz-Server-Side-Encryption-Bucket-Key-Enabled"); bk {
		case "", "false":
		case "true":
			sp.bucketKey = true
		default:
			writeError(w, 400, "InvalidArgument", "bucket-key-enabled must be true or false", r.URL.Path)
			return sp, false
		}
		return sp, true
	default:
		writeError(w, 400, "InvalidArgument",
			"unsupported server-side encryption "+v+" (subset: AES256, aws:kms)", r.URL.Path)
		return sp, false
	}
}

func validAESKey(k []byte) bool {
	return len(k) == 16 || len(k) == 24 || len(k) == 32
}

// kmsKEK resolves a key ID to its KEK: resolver, then KMSKeys, then
// an ephemeral per-server key (dev subset).
func (s *server) kmsKEK(keyID string) ([]byte, error) {
	if s.opts.KMSKeyResolver != nil {
		k, err := s.opts.KMSKeyResolver(keyID)
		if err != nil {
			return nil, err
		}
		if !validAESKey(k) {
			return nil, fmt.Errorf("s3: KMS key %q must be 16, 24 or 32 bytes", keyID)
		}
		return k, nil
	}
	if k, ok := s.opts.KMSKeys[keyID]; ok {
		if !validAESKey(k) {
			return nil, fmt.Errorf("s3: KMS key %q must be 16, 24 or 32 bytes", keyID)
		}
		return k, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kmsEphemeral == nil {
		s.kmsEphemeral = map[string][]byte{}
	}
	if k, ok := s.kmsEphemeral[keyID]; ok {
		return k, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	s.kmsEphemeral[keyID] = k
	return k, nil
}

// wrapKeyFor derives the DEK-wrapping key: the KEK itself, or an
// HMAC-derived bucket key when bucket keys are enabled.
func wrapKeyFor(kek []byte, bucket string, bucketKey bool) []byte {
	if !bucketKey {
		return kek
	}
	m := hmac.New(sha256.New, kek)
	m.Write([]byte("sutra-bucket-key:" + bucket))
	return m.Sum(nil)
}

func aesGCMSeal(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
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

func aesGCMOpen(key, stored []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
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

// encryptKMS envelope-encrypts plain under a fresh DEK wrapped by
// the KMS KEK (or derived bucket key).
func (s *server) encryptKMS(bucket, keyID string, bucketKey bool, plain []byte) (ciphertext, wrappedDEK []byte, err error) {
	kek, err := s.kmsKEK(keyID)
	if err != nil {
		return nil, nil, err
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	ciphertext, err = aesGCMSeal(dek, plain)
	if err != nil {
		return nil, nil, err
	}
	wrappedDEK, err = aesGCMSeal(wrapKeyFor(kek, bucket, bucketKey), dek)
	return ciphertext, wrappedDEK, err
}

func (s *server) decryptKMS(obj *object) ([]byte, error) {
	kek, err := s.kmsKEK(obj.kmsKeyID)
	if err != nil {
		return nil, err
	}
	dek, err := aesGCMOpen(wrapKeyFor(kek, obj.bucket, obj.bucketKey), obj.wrappedDEK)
	if err != nil {
		return nil, err
	}
	return aesGCMOpen(dek, obj.data)
}

// --- bucket policy Condition evaluation ---

type policyContext struct {
	sourceIP      net.IP
	secure        bool
	prefix        string
	hasPrefix     bool // s3:prefix only applies to ListBucket
	principalTags map[string]string
}

var conditionOperators = map[string]bool{
	"StringEquals": true, "StringNotEquals": true,
	"StringLike": true, "StringNotLike": true,
	"IpAddress": true, "NotIpAddress": true, "Bool": true,
}

func validConditionKey(k string) bool {
	switch k {
	case "aws:SourceIp", "aws:SecureTransport", "s3:prefix":
		return true
	}
	return strings.HasPrefix(k, "aws:PrincipalTag/") && len(k) > len("aws:PrincipalTag/")
}

// parseCondition validates the Condition element. Unsupported
// operators/keys are an error (rejected policy), never ignored.
func parseCondition(v any) (map[string]map[string][]string, error) {
	if v == nil {
		return nil, nil
	}
	ops, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("Condition is not an object")
	}
	out := map[string]map[string][]string{}
	for op, kv := range ops {
		if !conditionOperators[op] {
			return nil, fmt.Errorf("unsupported condition operator %q", op)
		}
		keys, ok := kv.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("condition %s is not an object", op)
		}
		out[op] = map[string][]string{}
		for k, vals := range keys {
			if !validConditionKey(k) {
				return nil, fmt.Errorf("unsupported condition key %q", k)
			}
			var strs []string
			for _, e := range flexStrings(vals) {
				strs = append(strs, e)
			}
			if len(strs) == 0 { // bool/number JSON values
				switch t := vals.(type) {
				case bool:
					strs = []string{strconv.FormatBool(t)}
				case []any:
					for _, e := range t {
						if b, ok := e.(bool); ok {
							strs = append(strs, strconv.FormatBool(b))
						}
					}
				}
			}
			if len(strs) == 0 {
				return nil, fmt.Errorf("condition %s/%s has no values", op, k)
			}
			out[op][k] = strs
		}
	}
	return out, nil
}

func (ctx policyContext) value(key string) (string, bool) {
	switch {
	case key == "aws:SourceIp":
		if ctx.sourceIP == nil {
			return "", false
		}
		return ctx.sourceIP.String(), true
	case key == "aws:SecureTransport":
		return strconv.FormatBool(ctx.secure), true
	case key == "s3:prefix":
		return ctx.prefix, ctx.hasPrefix
	case strings.HasPrefix(key, "aws:PrincipalTag/"):
		v, ok := ctx.principalTags[strings.TrimPrefix(key, "aws:PrincipalTag/")]
		return v, ok
	}
	return "", false
}

// globLike matches * (any run) and ? (single char), AWS StringLike.
func globLike(pattern, s string) bool {
	px, sx, star, mark := 0, 0, -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]):
			px, sx = px+1, sx+1
		case px < len(pattern) && pattern[px] == '*':
			star, mark = px, sx
			px++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

func ipInAny(ip net.IP, values []string) bool {
	for _, v := range values {
		if _, cidr, err := net.ParseCIDR(v); err == nil {
			if cidr.Contains(ip) {
				return true
			}
		} else if single := net.ParseIP(v); single != nil && single.Equal(ip) {
			return true
		}
	}
	return false
}

// evalCondition: every operator/key must match (AND), values are OR.
// Negated operators match when the key is absent, as in IAM.
func evalCondition(cond map[string]map[string][]string, ctx policyContext) bool {
	for op, keys := range cond {
		for key, values := range keys {
			actual, present := ctx.value(key)
			matched := false
			switch op {
			case "StringEquals", "Bool":
				for _, v := range values {
					if present && strings.EqualFold(v, actual) {
						matched = true
					}
				}
			case "StringNotEquals":
				matched = true
				for _, v := range values {
					if present && strings.EqualFold(v, actual) {
						matched = false
					}
				}
			case "StringLike":
				for _, v := range values {
					if present && globLike(v, actual) {
						matched = true
					}
				}
			case "StringNotLike":
				matched = true
				for _, v := range values {
					if present && globLike(v, actual) {
						matched = false
					}
				}
			case "IpAddress":
				matched = present && ipInAny(ctx.sourceIP, values)
			case "NotIpAddress":
				matched = !present || !ipInAny(ctx.sourceIP, values)
			}
			if !matched {
				return false
			}
		}
	}
	return true
}

// --- replication ---

type replicationRule struct {
	id           string
	status       string
	prefix       string
	destBucket   string
	deleteMarker bool // replicate delete markers
	storageClass string
}

type replicationConfig struct {
	role  string
	rules []replicationRule
}

type replicationXML struct {
	XMLName xml.Name `xml:"ReplicationConfiguration"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Role    string   `xml:"Role,omitempty"`
	Rules   []struct {
		ID       string `xml:"ID,omitempty"`
		Status   string `xml:"Status"`
		Priority int    `xml:"Priority,omitempty"`
		Filter   *struct {
			Prefix string `xml:"Prefix"`
		} `xml:"Filter,omitempty"`
		Prefix      string `xml:"Prefix,omitempty"`
		Destination struct {
			Bucket       string `xml:"Bucket"`
			StorageClass string `xml:"StorageClass,omitempty"`
		} `xml:"Destination"`
		DeleteMarkerReplication *struct {
			Status string `xml:"Status"`
		} `xml:"DeleteMarkerReplication,omitempty"`
	} `xml:"Rule"`
}

// bucketFromARN accepts "arn:aws:s3:::name" or a plain bucket name.
func bucketFromARN(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "arn:aws:s3:::")
}

func (s *server) handleReplication(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	switch r.Method {
	case http.MethodPut:
		var in replicationXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		if len(in.Rules) == 0 {
			writeError(w, 400, "InvalidArgument", "replication needs at least one Rule", r.URL.Path)
			return
		}
		cfg := &replicationConfig{role: in.Role}
		for _, ru := range in.Rules {
			rule := replicationRule{id: ru.ID, status: ru.Status, prefix: ru.Prefix,
				destBucket:   bucketFromARN(ru.Destination.Bucket),
				storageClass: ru.Destination.StorageClass}
			if ru.Filter != nil {
				rule.prefix = ru.Filter.Prefix
			}
			if ru.DeleteMarkerReplication != nil {
				rule.deleteMarker = strings.EqualFold(ru.DeleteMarkerReplication.Status, "Enabled")
			}
			if !strings.EqualFold(rule.status, "Enabled") && !strings.EqualFold(rule.status, "Disabled") {
				writeError(w, 400, "InvalidArgument", "rule Status must be Enabled or Disabled", r.URL.Path)
				return
			}
			if rule.destBucket == "" {
				writeError(w, 400, "InvalidArgument", "rule Destination Bucket required", r.URL.Path)
				return
			}
			cfg.rules = append(cfg.rules, rule)
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		if s.replication == nil {
			s.replication = map[string]*replicationConfig{}
		}
		s.replication[bucket] = cfg
		s.versioning[bucket] = true // replication requires versioning
		s.mu.Unlock()
		w.WriteHeader(200)
	case http.MethodGet:
		s.mu.Lock()
		cfg := s.replication[bucket]
		s.mu.Unlock()
		if cfg == nil {
			writeError(w, 404, "ReplicationConfigurationNotFoundError",
				"The replication configuration was not found", r.URL.Path)
			return
		}
		out := replicationXML{Xmlns: xmlns, Role: cfg.role}
		for _, rule := range cfg.rules {
			var ru struct {
				ID       string `xml:"ID,omitempty"`
				Status   string `xml:"Status"`
				Priority int    `xml:"Priority,omitempty"`
				Filter   *struct {
					Prefix string `xml:"Prefix"`
				} `xml:"Filter,omitempty"`
				Prefix      string `xml:"Prefix,omitempty"`
				Destination struct {
					Bucket       string `xml:"Bucket"`
					StorageClass string `xml:"StorageClass,omitempty"`
				} `xml:"Destination"`
				DeleteMarkerReplication *struct {
					Status string `xml:"Status"`
				} `xml:"DeleteMarkerReplication,omitempty"`
			}
			ru.ID, ru.Status = rule.id, rule.status
			ru.Filter = &struct {
				Prefix string `xml:"Prefix"`
			}{Prefix: rule.prefix}
			ru.Destination.Bucket = "arn:aws:s3:::" + rule.destBucket
			ru.Destination.StorageClass = rule.storageClass
			dm := "Disabled"
			if rule.deleteMarker {
				dm = "Enabled"
			}
			ru.DeleteMarkerReplication = &struct {
				Status string `xml:"Status"`
			}{Status: dm}
			out.Rules = append(out.Rules, ru)
		}
		writeXML(w, 200, out)
	case http.MethodDelete:
		s.mu.Lock()
		delete(s.replication, bucket)
		s.mu.Unlock()
		w.WriteHeader(204)
	default:
		writeError(w, 405, "MethodNotAllowed", r.Method+" not supported for ?replication", r.URL.Path)
	}
}

// matchingRule returns the first enabled rule matching key. Caller
// must not hold s.mu (it locks).
func (s *server) matchingRule(bucket, key string) *replicationRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.replication[bucket]
	if cfg == nil {
		return nil
	}
	for i := range cfg.rules {
		rule := &cfg.rules[i]
		if strings.EqualFold(rule.status, "Enabled") && strings.HasPrefix(key, rule.prefix) {
			cp := *rule
			return &cp
		}
	}
	return nil
}

// maybeReplicatePut asynchronously replicates a just-stored object,
// tracking PENDING -> COMPLETED/FAILED on the source object.
func (s *server) maybeReplicatePut(bucket, key string, obj *object, plain []byte) {
	rule := s.matchingRule(bucket, key)
	if rule == nil || (rule.destBucket == bucket && s.opts.ReplicationTarget == nil) {
		return
	}
	s.mu.Lock()
	obj.replicationStatus = "PENDING"
	ct, acl := obj.contentType, obj.acl
	var tags map[string]string
	if obj.tags != nil {
		tags = map[string]string{}
		for k, v := range obj.tags {
			tags[k] = v
		}
	}
	s.mu.Unlock()
	body := append([]byte(nil), plain...)
	go func() {
		var err error
		if s.opts.ReplicationTarget != nil {
			err = s.opts.ReplicationTarget.Put(rule.destBucket, key, body, ct)
		} else {
			_, err = s.putObjectOpts(rule.destBucket, key, body, ct, "",
				putOpts{acl: acl, tags: tags, replicationStatus: "REPLICA", skipReplication: true})
		}
		s.mu.Lock()
		if err != nil {
			obj.replicationStatus = "FAILED"
		} else {
			obj.replicationStatus = "COMPLETED"
		}
		s.mu.Unlock()
	}()
}

// maybeReplicateDelete asynchronously replicates a delete. Delete
// markers replicate only when the rule enables it (as in S3);
// permanent version deletes are never replicated by the caller.
func (s *server) maybeReplicateDelete(bucket, key string, marker bool) {
	rule := s.matchingRule(bucket, key)
	if rule == nil || (rule.destBucket == bucket && s.opts.ReplicationTarget == nil) {
		return
	}
	if marker && !rule.deleteMarker {
		return
	}
	go func() {
		if s.opts.ReplicationTarget != nil {
			s.opts.ReplicationTarget.Delete(rule.destBucket, key)
		} else {
			// Bypass: a replica under destination default retention
			// must not block delete-marker replication (subset).
			s.deleteObjectSkip(rule.destBucket, key, true, true)
		}
	}()
}

// --- inventory ---

type inventoryConfig struct {
	id             string
	enabled        bool
	destBucket     string
	destPrefix     string
	format         string // CSV only in this subset
	frequency      string // Daily | Weekly (stored; no scheduler)
	included       string // All | Current
	filterPrefix   string
	optionalFields []string
}

type inventoryXML struct {
	XMLName     xml.Name `xml:"InventoryConfiguration"`
	Xmlns       string   `xml:"xmlns,attr,omitempty"`
	ID          string   `xml:"Id"`
	IsEnabled   bool     `xml:"IsEnabled"`
	Destination struct {
		S3BucketDestination struct {
			Bucket string `xml:"Bucket"`
			Prefix string `xml:"Prefix,omitempty"`
			Format string `xml:"Format"`
		} `xml:"S3BucketDestination"`
	} `xml:"Destination"`
	Schedule struct {
		Frequency string `xml:"Frequency"`
	} `xml:"Schedule"`
	IncludedObjectVersions string `xml:"IncludedObjectVersions"`
	Filter                 *struct {
		Prefix string `xml:"Prefix"`
	} `xml:"Filter,omitempty"`
	OptionalFields *struct {
		Fields []string `xml:"Field"`
	} `xml:"OptionalFields,omitempty"`
}

func inventoryToXML(cfg *inventoryConfig) inventoryXML {
	out := inventoryXML{Xmlns: xmlns, ID: cfg.id, IsEnabled: cfg.enabled,
		IncludedObjectVersions: cfg.included}
	out.Destination.S3BucketDestination.Bucket = "arn:aws:s3:::" + cfg.destBucket
	out.Destination.S3BucketDestination.Prefix = cfg.destPrefix
	out.Destination.S3BucketDestination.Format = cfg.format
	out.Schedule.Frequency = cfg.frequency
	if cfg.filterPrefix != "" {
		out.Filter = &struct {
			Prefix string `xml:"Prefix"`
		}{Prefix: cfg.filterPrefix}
	}
	if len(cfg.optionalFields) > 0 {
		out.OptionalFields = &struct {
			Fields []string `xml:"Field"`
		}{Fields: cfg.optionalFields}
	}
	return out
}

func (s *server) handleInventory(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	id := r.URL.Query().Get("id")
	_, generate := r.URL.Query()["generate"]
	switch {
	case r.Method == http.MethodPut && id != "":
		var in inventoryXML
		if err := xml.Unmarshal(body, &in); err != nil {
			writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
			return
		}
		cfg := &inventoryConfig{
			id: id, enabled: in.IsEnabled,
			destBucket: bucketFromARN(in.Destination.S3BucketDestination.Bucket),
			destPrefix: in.Destination.S3BucketDestination.Prefix,
			format:     strings.ToUpper(in.Destination.S3BucketDestination.Format),
			frequency:  in.Schedule.Frequency,
			included:   in.IncludedObjectVersions,
		}
		if in.ID != "" && in.ID != id {
			writeError(w, 400, "InvalidArgument", "Id does not match ?id=", r.URL.Path)
			return
		}
		if cfg.format == "" {
			cfg.format = "CSV"
		}
		if cfg.format != "CSV" {
			writeError(w, 400, "InvalidArgument",
				"inventory format "+cfg.format+" not supported in subset (CSV only)", r.URL.Path)
			return
		}
		if cfg.destBucket == "" {
			writeError(w, 400, "InvalidArgument", "destination bucket required", r.URL.Path)
			return
		}
		if cfg.frequency == "" {
			cfg.frequency = "Daily"
		}
		if cfg.frequency != "Daily" && cfg.frequency != "Weekly" {
			writeError(w, 400, "InvalidArgument", "Frequency must be Daily or Weekly", r.URL.Path)
			return
		}
		if cfg.included == "" {
			cfg.included = "Current"
		}
		if cfg.included != "All" && cfg.included != "Current" {
			writeError(w, 400, "InvalidArgument", "IncludedObjectVersions must be All or Current", r.URL.Path)
			return
		}
		if in.Filter != nil {
			cfg.filterPrefix = in.Filter.Prefix
		}
		if in.OptionalFields != nil {
			cfg.optionalFields = in.OptionalFields.Fields
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		if s.inventory == nil {
			s.inventory = map[string]map[string]*inventoryConfig{}
		}
		if s.inventory[bucket] == nil {
			s.inventory[bucket] = map[string]*inventoryConfig{}
		}
		s.inventory[bucket][id] = cfg
		s.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == http.MethodGet && id != "":
		s.mu.Lock()
		cfg := s.inventory[bucket][id]
		s.mu.Unlock()
		if cfg == nil {
			writeError(w, 404, "NoSuchConfiguration", "inventory configuration not found", r.URL.Path)
			return
		}
		writeXML(w, 200, inventoryToXML(cfg))
	case r.Method == http.MethodGet: // list configurations
		s.mu.Lock()
		var cfgs []*inventoryConfig
		for _, cfg := range s.inventory[bucket] {
			cfgs = append(cfgs, cfg)
		}
		s.mu.Unlock()
		sort.Slice(cfgs, func(i, j int) bool { return cfgs[i].id < cfgs[j].id })
		var b strings.Builder
		b.WriteString(xml.Header)
		fmt.Fprintf(&b, `<ListInventoryConfigurationsResult xmlns=%q><IsTruncated>false</IsTruncated>`, xmlns)
		for _, cfg := range cfgs {
			raw, _ := xml.Marshal(inventoryToXML(cfg))
			b.Write(raw)
		}
		b.WriteString(`</ListInventoryConfigurationsResult>`)
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(200)
		w.Write([]byte(b.String()))
	case r.Method == http.MethodDelete && id != "":
		s.mu.Lock()
		delete(s.inventory[bucket], id)
		s.mu.Unlock()
		w.WriteHeader(204)
	case r.Method == http.MethodPost && id != "" && generate:
		s.generateInventory(w, r, bucket, id)
	default:
		writeError(w, 400, "InvalidRequest",
			"inventory needs ?id= (PUT/GET/DELETE) or POST ?id=&generate", r.URL.Path)
	}
}

const inventorySchema = "Bucket, Key, VersionId, IsLatest, IsDeleteMarker, Size, LastModifiedDate, ETag, StorageClass, EncryptionStatus"

// generateInventory writes the CSV data file, manifest.json and
// manifest.checksum to the destination bucket (subset layout:
// <destPrefix><sourceBucket>/<id>/<timestamp>/{data.csv,manifest.json,
// manifest.checksum}). Keys are URL-encoded in the CSV, as in S3.
func (s *server) generateInventory(w http.ResponseWriter, r *http.Request, bucket, id string) {
	s.mu.Lock()
	cfg := s.inventory[bucket][id]
	s.mu.Unlock()
	if cfg == nil {
		writeError(w, 404, "NoSuchConfiguration", "inventory configuration not found", r.URL.Path)
		return
	}
	if !cfg.enabled {
		writeError(w, 400, "InvalidRequest", "inventory configuration is disabled", r.URL.Path)
		return
	}
	type row struct {
		key    string
		obj    *object
		latest bool
	}
	var rows []row
	s.mu.Lock()
	keys := make([]string, 0, len(s.data[bucket]))
	for k := range s.data[bucket] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !strings.HasPrefix(k, cfg.filterPrefix) {
			continue
		}
		// Do not inventory our own output when dest == source.
		if cfg.destBucket == bucket && cfg.destPrefix != "" &&
			strings.HasPrefix(k, strings.TrimSuffix(cfg.destPrefix, "/")+"/") {
			continue
		}
		if cfg.included == "All" && len(s.versions[bucket][k]) > 0 {
			hist := s.versions[bucket][k]
			for i, v := range hist {
				rows = append(rows, row{k, v, i == len(hist)-1})
			}
		} else if cur := s.data[bucket][k]; cur != nil && !cur.deleteMarker {
			rows = append(rows, row{k, cur, true})
		}
	}
	s.mu.Unlock()

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	for _, rw := range rows {
		enc := "NOT-SSE"
		if rw.obj.sseKMS {
			enc = "SSE-KMS"
		} else if rw.obj.sse {
			enc = "SSE-S3"
		}
		vid := rw.obj.versionID
		if vid == "" {
			vid = "null"
		}
		cw.Write([]string{
			bucket, url.QueryEscape(rw.key), vid,
			strconv.FormatBool(rw.latest), strconv.FormatBool(rw.obj.deleteMarker),
			strconv.Itoa(rw.obj.plainSize),
			rw.obj.modified.UTC().Format(time.RFC3339),
			strings.Trim(rw.obj.etagValue(), `"`), "STANDARD", enc,
		})
	}
	cw.Flush()
	dataCSV := buf.Bytes()
	ts := s.now().UTC().Format("2006-01-02T15-04Z")
	prefix := cfg.destPrefix
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	base := prefix + bucket + "/" + id + "/" + ts + "/"
	dataKey := base + "data.csv"
	manifestKey := base + "manifest.json"
	sum := md5.Sum(dataCSV)
	manifest, _ := json.Marshal(map[string]any{
		"sourceBucket":      bucket,
		"destinationBucket": "arn:aws:s3:::" + cfg.destBucket,
		"version":           "2016-11-30",
		"creationTimestamp": strconv.FormatInt(s.now().UTC().UnixMilli(), 10),
		"fileFormat":        "CSV",
		"fileSchema":        inventorySchema,
		"files": []map[string]any{{
			"key": dataKey, "size": len(dataCSV),
			"MD5checksum": hex.EncodeToString(sum[:]),
		}},
	})
	put := func(key string, body []byte, ct string) error {
		_, err := s.putObjectOpts(cfg.destBucket, key, body, ct, "",
			putOpts{skipReplication: true})
		return err
	}
	if err := put(dataKey, dataCSV, "text/csv"); err != nil {
		writeError(w, 500, "InternalError", err.Error(), r.URL.Path)
		return
	}
	if err := put(manifestKey, manifest, "application/json"); err != nil {
		writeError(w, 500, "InternalError", err.Error(), r.URL.Path)
		return
	}
	msum := md5.Sum(manifest)
	put(base+"manifest.checksum", []byte(hex.EncodeToString(msum[:])), "text/plain")
	if s.opts.OnInventoryGenerated != nil {
		s.opts.OnInventoryGenerated(bucket, id, manifestKey)
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(200)
	fmt.Fprintf(w, `%s<InventoryGenerationResult xmlns=%q><Bucket>%s</Bucket><Id>%s</Id>`+
		`<ManifestKey>%s</ManifestKey><DataKey>%s</DataKey><ObjectCount>%d</ObjectCount>`+
		`</InventoryGenerationResult>`,
		xml.Header, xmlns, bucket, id, manifestKey, dataKey, len(rows))
}
