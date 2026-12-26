// Package s3 implements an S3-compatible HTTP subset server: path-style
// and virtual-host-style PUT/GET/HEAD/DELETE object, bucket list
// (ListObjectsV2 pagination), multipart upload, CopyObject, Range GET,
// DeleteObjects, bucket versioning subset, XML errors, optional SigV4
// verification for both Authorization-header and presigned-URL
// (query-string) requests.
//
// Virtual-host style design: only when Options.VirtualHostSuffix is set
// (e.g. "s3.example.com"); a Host of "<bucket>.<suffix>" then routes the
// whole path as the key, and Host == suffix (or anything else) stays
// path-style. There is no heuristic extra-label detection, so plain
// IP/localhost hosts can never be misread as bucket names.
//
// Subsets (features.go): canned ACLs (private/public-read/
// public-read-write/authenticated-read, x-amz-acl + ?acl XML) with
// anonymous-vs-authenticated enforcement when credentials are
// configured, bucket policies (?policy, Allow/Deny, Principal */ARN,
// s3:GetObject/PutObject/DeleteObject/ListBucket, resource patterns
// with *), lifecycle expiration (?lifecycle, days-based, enforced on
// access + sweep), SSE-S3 (x-amz-server-side-encryption: AES256,
// AES-GCM at rest under Options.SSEKey), object tagging (?tagging),
// website hosting (?website index/error documents),
// ListMultipartUploads (?uploads), delete markers + ListObjectVersions
// (?versions) under versioning.
// v0.4.0 subsets (v040.go): object lock (GOVERNANCE/COMPLIANCE
// retention, legal hold, bucket default retention, bypass-governance
// gated by Options.AllowBypassGovernance), SSE-KMS envelope encryption
// (Options KMS key resolver/map, bucket-key derivation), bucket-policy
// Condition evaluation (StringEquals/StringLike/IpAddress/NotIpAddress/
// Bool over aws:SourceIp, aws:PrincipalTag/*, s3:prefix,
// aws:SecureTransport), replication rules (async, same-store or
// Options.ReplicationTarget), inventory configurations with on-demand
// CSV manifest generation (no scheduler; ORC/Parquet rejected).
// Limits: multipart parts and version history are held in memory,
// DeleteObjects ignores Content-MD5/checksums, lifecycle supports
// expiration-by-days only (no transitions/noncurrent rules).
package s3

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol s3 {
  bearer http1 | http2
  security sigv4 { canonicalize: aws_v4, clock_skew: 15m }
  map PUT /{bucket}/{key...} -> object.put
  map GET /{bucket}/{key...} -> object.get
  map GET /{bucket} -> object.list
  errors { no_such_key: xml(404, "NoSuchKey") }
  compliance { unknown_fields: preserve }
}`

const xmlns = "http://s3.amazonaws.com/doc/2006-03-01/"

// Options configures credentials. If AccessKey is set, SigV4 signatures
// (header or presigned query-string) are verified; otherwise requests
// are accepted unauthenticated (dev only).
type Options struct {
	AccessKey string
	SecretKey string
	Region    string // default us-east-1
	MaxBody   int64  // default 64MiB
	// VirtualHostSuffix enables virtual-host style: Host
	// "<bucket>.<VirtualHostSuffix>" routes path as key in <bucket>.
	VirtualHostSuffix string
	// SSEKey is the AES key (16/24/32 bytes) for SSE-S3 objects
	// (x-amz-server-side-encryption: AES256), stored AES-GCM
	// encrypted at rest. Empty generates an ephemeral per-server key
	// (objects do not survive a restart, as with the in-memory store).
	SSEKey []byte
	// KMSKeys maps SSE-KMS key IDs to AES KEKs (16/24/32 bytes).
	KMSKeys map[string][]byte
	// KMSKeyResolver resolves an SSE-KMS key ID to its AES KEK;
	// consulted before KMSKeys. An unknown ID with neither configured
	// gets an ephemeral per-server KEK (dev subset; a real KMS would
	// reject unknown keys).
	KMSKeyResolver func(keyID string) ([]byte, error)
	// DefaultKMSKeyID is used when aws:kms is requested without
	// x-amz-server-side-encryption-aws-kms-key-id (default "aws/s3").
	DefaultKMSKeyID string
	// AllowBypassGovernance permits honoring
	// x-amz-bypass-governance-retention: true (the
	// s3:BypassGovernanceRetention permission, subset).
	AllowBypassGovernance bool
	// PrincipalTags are the authenticated principal's tags, matched
	// by aws:PrincipalTag/<key> policy conditions.
	PrincipalTags map[string]string
	// ReplicationTarget, when set, receives replicated puts/deletes
	// instead of another bucket in this store.
	ReplicationTarget ReplicationStore
	// OnInventoryGenerated, when set, is called after an on-demand
	// inventory generation writes its manifest.
	OnInventoryGenerated func(bucket, id, manifestKey string)
	// Now overrides the clock (retention/lifecycle); nil = time.Now.
	Now func() time.Time
}

// ReplicationStore is an external replication destination.
type ReplicationStore interface {
	Put(bucket, key string, body []byte, contentType string) error
	Delete(bucket, key string) error
}

type object struct {
	data         []byte // ciphertext when sse is set
	contentType  string
	modified     time.Time
	etag         string // override (multipart/SSE); empty = md5 of data
	versionID    string
	acl          string // canned ACL; "" = private
	tags         map[string]string
	sse          bool // SSE-S3: data is AES-GCM ciphertext
	plainSize    int  // plaintext size (== len(data) unless sse)
	deleteMarker bool
	// object lock
	lockMode    string // "", GOVERNANCE, COMPLIANCE
	retainUntil time.Time
	legalHold   bool
	// SSE-KMS envelope: data is AES-GCM under a per-object DEK,
	// wrappedDEK is that DEK AES-GCM-wrapped under the KMS KEK
	// (or the derived bucket key when bucketKey is set).
	sseKMS     bool
	kmsKeyID   string
	bucketKey  bool
	wrappedDEK []byte
	// replication: "", PENDING, COMPLETED, FAILED, REPLICA
	replicationStatus string
	bucket            string // owning bucket (bucket-key derivation)
}

func (o *object) etagValue() string {
	if o.etag != "" {
		return o.etag
	}
	return etag(o.data)
}

type uploadPart struct {
	data     []byte
	etag     string
	modified time.Time
}

type multipartUpload struct {
	bucket      string
	key         string
	parts       map[int]*uploadPart
	initiated   time.Time
	acl         string
	sse         bool
	sseKMS      bool
	kmsKeyID    string
	bucketKey   bool
	lockMode    string
	retainUntil time.Time
	legalHold   bool
}

type server struct {
	h    kernel.Handler
	opts Options
	mu   sync.Mutex
	data map[string]map[string]*object // bucket -> key -> current object
	// versioning: bucket -> enabled; versions: bucket -> key -> history
	// (oldest first, includes current as last element when enabled).
	versioning map[string]bool
	versions   map[string]map[string][]*object
	uploads    map[string]*multipartUpload
	bucketACL  map[string]string
	policies   map[string]*bucketPolicy
	lifecycle  map[string][]lifecycleRule
	website    map[string]websiteConfig
	sseKey     []byte
	seq        uint64
	// v0.4.0 state (v040.go)
	objectLock   map[string]*objectLockConfig
	replication  map[string]*replicationConfig
	inventory    map[string]map[string]*inventoryConfig
	kmsEphemeral map[string][]byte
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.Region == "" {
		opts.Region = "us-east-1"
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = 64 << 20
	}
	if len(opts.SSEKey) != 0 && len(opts.SSEKey) != 16 &&
		len(opts.SSEKey) != 24 && len(opts.SSEKey) != 32 {
		return nil, fmt.Errorf("s3: SSEKey must be 16, 24 or 32 bytes")
	}
	sseKey := opts.SSEKey
	if len(sseKey) == 0 {
		sseKey = make([]byte, 32)
		rand.Read(sseKey)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{
		h: h, opts: opts,
		data:         map[string]map[string]*object{},
		versioning:   map[string]bool{},
		versions:     map[string]map[string][]*object{},
		uploads:      map[string]*multipartUpload{},
		bucketACL:    map[string]string{},
		policies:     map[string]*bucketPolicy{},
		lifecycle:    map[string][]lifecycleRule{},
		website:      map[string]websiteConfig{},
		sseKey:       sseKey,
		objectLock:   map[string]*objectLockConfig{},
		replication:  map[string]*replicationConfig{},
		inventory:    map[string]map[string]*inventoryConfig{},
		kmsEphemeral: map[string][]byte{},
	}
	go http.Serve(ln, http.HandlerFunc(s.handleHTTP))
	return ln, nil
}

type xmlError struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource"`
	RequestID string   `xml:"RequestId"`
}

func writeError(w http.ResponseWriter, status int, code, msg, resource string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	b, _ := xml.Marshal(xmlError{Code: code, Message: msg, Resource: resource, RequestID: "sutra"})
	w.Write([]byte(xml.Header))
	w.Write(b)
}

func writeXML(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	b, _ := xml.Marshal(v)
	w.Write([]byte(xml.Header))
	w.Write(b)
}

func etag(data []byte) string {
	sum := md5.Sum(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (s *server) call(op, target string, args []string, body []byte, meta map[string]string) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "s3", Kind: kernel.KindRequestReply, Operation: op,
		Target: target, Args: args, Body: body, Metadata: meta,
	})
}

func (s *server) newID() string {
	var b [16]byte
	rand.Read(b[:])
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	return fmt.Sprintf("%s-%d", hex.EncodeToString(b[:]), seq)
}

// bucketKey splits a request into bucket and key, honoring virtual-host
// style when configured.
func (s *server) bucketKey(r *http.Request) (bucket, key string) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	if suffix := s.opts.VirtualHostSuffix; suffix != "" {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if strings.HasSuffix(host, "."+suffix) {
			return strings.TrimSuffix(host, "."+suffix), path
		}
	}
	parts := strings.SplitN(path, "/", 2)
	bucket = parts[0]
	if len(parts) == 2 {
		key = parts[1]
	}
	return bucket, key
}

type putOpts struct {
	acl               string
	sse               bool
	tags              map[string]string
	sseKMS            bool
	kmsKeyID          string
	bucketKey         bool
	lockMode          string
	retainUntil       time.Time
	legalHold         bool
	replicationStatus string
	skipReplication   bool
}

func (s *server) putObject(bucket, key string, body []byte, ct, etagOverride string) (string, error) {
	return s.putObjectOpts(bucket, key, body, ct, etagOverride, putOpts{})
}

// putObjectOpts stores an object (handler and/or internal), applying
// versioning and SSE-S3 encryption at rest. The handler always sees
// plaintext. Returns the version ID ("" when versioning is off).
func (s *server) putObjectOpts(bucket, key string, body []byte, ct, etagOverride string, po putOpts) (string, error) {
	if s.h != nil {
		if _, err := s.call("object.put", bucket+"/"+key, []string{bucket, key}, body, map[string]string{"content_type": ct}); err != nil {
			return "", err
		}
	}
	stored := append([]byte(nil), body...)
	etagVal := etagOverride
	var wrappedDEK []byte
	if po.sseKMS {
		enc, wrapped, err := s.encryptKMS(bucket, po.kmsKeyID, po.bucketKey, body)
		if err != nil {
			return "", err
		}
		stored, wrappedDEK = enc, wrapped
		if etagVal == "" {
			etagVal = etag(body)
		}
	} else if po.sse {
		enc, err := s.encryptSSE(body)
		if err != nil {
			return "", err
		}
		stored = enc
		if etagVal == "" {
			etagVal = etag(body) // SSE-S3 ETag is the plaintext MD5
		}
	}
	obj := &object{
		data: stored, contentType: ct,
		modified: s.now().UTC(), etag: etagVal,
		acl: po.acl, tags: po.tags, sse: po.sse, plainSize: len(body),
		lockMode: po.lockMode, retainUntil: po.retainUntil, legalHold: po.legalHold,
		sseKMS: po.sseKMS, kmsKeyID: po.kmsKeyID, bucketKey: po.bucketKey,
		wrappedDEK: wrappedDEK, replicationStatus: po.replicationStatus, bucket: bucket,
	}
	s.mu.Lock()
	if s.data[bucket] == nil {
		s.data[bucket] = map[string]*object{}
	}
	if po.lockMode != "" || po.legalHold {
		if cfg := s.objectLock[bucket]; cfg == nil || !cfg.enabled {
			s.mu.Unlock()
			return "", errLockNotEnabled
		}
	}
	// Bucket default retention applies when the put carries none.
	if obj.lockMode == "" {
		if cfg := s.objectLock[bucket]; cfg != nil && cfg.enabled && cfg.defaultMode != "" {
			obj.lockMode = cfg.defaultMode
			obj.retainUntil = s.now().UTC().AddDate(cfg.defaultYears, 0, cfg.defaultDays)
		}
	}
	// Overwriting a locked current version in place (versioning off)
	// is refused; with versioning on the put is a new version and the
	// locked version stays addressable, as in S3.
	if !s.versioning[bucket] {
		if cur := s.data[bucket][key]; cur != nil && !cur.deleteMarker && s.lockedLocked(cur) {
			s.mu.Unlock()
			return "", errObjectLocked
		}
	}
	if s.versioning[bucket] {
		s.seq++
		obj.versionID = fmt.Sprintf("v%d-%s", s.seq, hex.EncodeToString(md5sum(body)[:6]))
		if s.versions[bucket] == nil {
			s.versions[bucket] = map[string][]*object{}
		}
		s.versions[bucket][key] = append(s.versions[bucket][key], obj)
	}
	// Internal copy is authoritative when no handler; with a handler it
	// backs version/multipart/range reads the handler cannot answer.
	s.data[bucket][key] = obj
	vid := obj.versionID
	s.mu.Unlock()
	if !po.skipReplication {
		s.maybeReplicatePut(bucket, key, obj, body)
	}
	return vid, nil
}

func md5sum(b []byte) []byte { sum := md5.Sum(b); return sum[:] }

// getObject returns the current object or a specific version.
func (s *server) getObject(bucket, key, versionID string) (*object, bool) {
	if versionID != "" {
		s.mu.Lock()
		var found *object
		for _, v := range s.versions[bucket][key] {
			if v.versionID == versionID {
				found = v
			}
		}
		s.mu.Unlock()
		if found == nil || found.deleteMarker {
			return nil, false
		}
		return s.plainCopy(found)
	}
	if cur := s.currentObject(bucket, key); cur != nil && cur.deleteMarker {
		return nil, false
	}
	if s.h != nil {
		rep, err := s.call("object.get", bucket+"/"+key, []string{bucket, key}, nil, nil)
		if err == nil && rep != nil && rep.Status != 404 {
			ct := "application/octet-stream"
			if rep.Metadata != nil && rep.Metadata["content_type"] != "" {
				ct = rep.Metadata["content_type"]
			}
			obj := &object{data: rep.Body, contentType: ct, modified: time.Now().UTC(),
				plainSize: len(rep.Body)}
			s.mu.Lock()
			cur := s.data[bucket][key]
			if cur != nil {
				obj.etag, obj.versionID, obj.modified = cur.etag, cur.versionID, cur.modified
				obj.acl, obj.tags, obj.sse = cur.acl, cur.tags, cur.sse
				obj.lockMode, obj.retainUntil, obj.legalHold = cur.lockMode, cur.retainUntil, cur.legalHold
				obj.sseKMS, obj.kmsKeyID, obj.bucketKey = cur.sseKMS, cur.kmsKeyID, cur.bucketKey
				obj.replicationStatus = cur.replicationStatus
				if obj.contentType == "application/octet-stream" && cur.contentType != "" {
					obj.contentType = cur.contentType
				}
			}
			s.mu.Unlock()
			return obj, true
		}
		// Fall through to internal copy (e.g. multipart-assembled).
	}
	s.mu.Lock()
	obj, ok := s.data[bucket][key]
	s.mu.Unlock()
	if !ok || obj.deleteMarker {
		return nil, false
	}
	return s.plainCopy(obj)
}

// deleteObject deletes the current object. With versioning enabled it
// creates a delete marker (prior versions stay addressable, locked or
// not, as in S3) and returns its version ID; otherwise the object is
// removed outright unless object lock protects it (errObjectLocked).
// bypass is an already-permission-checked governance bypass.
func (s *server) deleteObject(bucket, key string, bypass bool) (string, error) {
	return s.deleteObjectSkip(bucket, key, bypass, false)
}

func (s *server) deleteObjectSkip(bucket, key string, bypass, skipReplication bool) (string, error) {
	s.mu.Lock()
	if s.data[bucket] == nil {
		s.data[bucket] = map[string]*object{}
	}
	if s.versioning[bucket] {
		marker := s.newDeleteMarkerLocked(bucket, key)
		s.data[bucket][key] = marker
		vid := marker.versionID
		s.mu.Unlock()
		if s.h != nil {
			s.call("object.del", bucket+"/"+key, []string{bucket, key}, nil, nil)
		}
		if !skipReplication {
			s.maybeReplicateDelete(bucket, key, true)
		}
		return vid, nil
	}
	if cur := s.data[bucket][key]; cur != nil && !cur.deleteMarker &&
		!s.canDeleteLocked(cur, bypass) {
		s.mu.Unlock()
		return "", errObjectLocked
	}
	delete(s.data[bucket], key)
	s.mu.Unlock()
	if s.h != nil {
		s.call("object.del", bucket+"/"+key, []string{bucket, key}, nil, nil)
	}
	if !skipReplication {
		s.maybeReplicateDelete(bucket, key, false)
	}
	return "", nil
}

// deleteObjectVersion permanently removes one version (or marker),
// refusing locked versions (errObjectLocked). If it was current, the
// newest remaining version becomes current.
func (s *server) deleteObjectVersion(bucket, key, versionID string, bypass bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hist := s.versions[bucket][key]
	for i, v := range hist {
		if v.versionID != versionID {
			continue
		}
		if !v.deleteMarker && !s.canDeleteLocked(v, bypass) {
			return false, errObjectLocked
		}
		hist = append(hist[:i], hist[i+1:]...)
		s.versions[bucket][key] = hist
		if cur := s.data[bucket][key]; cur != nil && cur.versionID == versionID {
			if len(hist) > 0 {
				s.data[bucket][key] = hist[len(hist)-1]
			} else {
				delete(s.data[bucket], key)
			}
		}
		return true, nil
	}
	return false, nil
}

func (s *server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, s.opts.MaxBody+1))
	if err != nil {
		writeError(w, 400, "InvalidRequest", err.Error(), r.URL.Path)
		return
	}
	if int64(len(body)) > s.opts.MaxBody {
		writeError(w, 413, "EntityTooLarge", "object too large", r.URL.Path)
		return
	}
	// Signed (and valid) = authenticated owner; unsigned = anonymous,
	// gated by ACLs/policy in authorize. Bad signature = 403 always.
	authenticated := s.opts.AccessKey == ""
	if s.opts.AccessKey != "" &&
		(r.Header.Get("Authorization") != "" || r.URL.Query().Get("X-Amz-Algorithm") != "") {
		if err := s.verifySigV4(r, body); err != nil {
			code := "SignatureDoesNotMatch"
			if strings.Contains(err.Error(), "expired") {
				code = "RequestExpired"
			}
			writeError(w, 403, code, err.Error(), r.URL.Path)
			return
		}
		authenticated = true
	}
	bucket, key := s.bucketKey(r)
	if bucket == "" {
		writeError(w, 400, "InvalidBucketName", "missing bucket", r.URL.Path)
		return
	}
	if !s.authorize(w, r, bucket, key, authenticated) {
		return
	}
	q := r.URL.Query()
	_, hasUploads := q["uploads"]
	uploadID := q.Get("uploadId")
	_, hasDelete := q["delete"]
	_, hasVersioning := q["versioning"]
	_, hasACL := q["acl"]
	_, hasPolicy := q["policy"]
	_, hasLifecycle := q["lifecycle"]
	_, hasWebsite := q["website"]
	_, hasTagging := q["tagging"]
	_, hasVersions := q["versions"]
	_, hasObjectLock := q["object-lock"]
	_, hasRetention := q["retention"]
	_, hasLegalHold := q["legal-hold"]
	_, hasReplication := q["replication"]
	_, hasInventory := q["inventory"]

	switch {
	// --- bucket/object configuration ---
	case hasACL && (r.Method == http.MethodPut || r.Method == http.MethodGet):
		s.handleACL(w, r, bucket, key, body)
	case key == "" && hasPolicy:
		s.handlePolicy(w, r, bucket, body)
	case key == "" && hasLifecycle:
		s.handleLifecycle(w, r, bucket, body)
	case key == "" && hasWebsite:
		s.handleWebsite(w, r, bucket, body)
	case key != "" && hasTagging:
		s.handleTagging(w, r, bucket, key, body)
	case key == "" && hasObjectLock:
		s.handleObjectLock(w, r, bucket, body)
	case key != "" && hasRetention:
		s.handleRetention(w, r, bucket, key, body)
	case key != "" && hasLegalHold:
		s.handleLegalHold(w, r, bucket, key, body)
	case key == "" && hasReplication:
		s.handleReplication(w, r, bucket, body)
	case key == "" && hasInventory:
		s.handleInventory(w, r, bucket, body)
	case key == "" && hasUploads && r.Method == http.MethodGet:
		s.listMultipartUploads(w, bucket)
	case key == "" && hasVersions && r.Method == http.MethodGet:
		s.listVersions(w, bucket)
	// --- multipart ---
	case r.Method == http.MethodPost && key != "" && hasUploads:
		s.createMultipart(w, r, bucket, key)
	case r.Method == http.MethodPut && key != "" && uploadID != "" && q.Get("partNumber") != "":
		s.uploadPart(w, r, bucket, key, uploadID, body)
	case r.Method == http.MethodPost && key != "" && uploadID != "":
		s.completeMultipart(w, r, bucket, key, uploadID, body)
	case r.Method == http.MethodDelete && key != "" && uploadID != "":
		s.abortMultipart(w, r, bucket, key, uploadID)
	case r.Method == http.MethodGet && key != "" && uploadID != "":
		s.listParts(w, r, bucket, key, uploadID)
	// --- bucket-level ---
	case r.Method == http.MethodPost && key == "" && hasDelete:
		s.deleteObjects(w, r, bucket, body)
	case r.Method == http.MethodPut && key == "" && hasVersioning:
		s.putVersioning(w, r, bucket, body)
	case r.Method == http.MethodGet && key == "" && hasVersioning:
		s.getVersioning(w, bucket)
	// --- object ---
	case r.Method == http.MethodPut && key != "" && r.Header.Get("X-Amz-Copy-Source") != "":
		s.copyObject(w, r, bucket, key)
	case r.Method == http.MethodPut && key != "":
		ct := r.Header.Get("Content-Type")
		acl := r.Header.Get("X-Amz-Acl")
		if !validCannedACL(acl) {
			writeError(w, 400, "InvalidArgument", "unsupported canned ACL "+acl, r.URL.Path)
			return
		}
		spec, ok := s.parseSSE(w, r)
		if !ok {
			return
		}
		lockMode, retainUntil, legalHold, lok := parseLockHeaders(w, r)
		if !lok {
			return
		}
		if err := s.checkBypassHeader(r); err != nil {
			writeError(w, 403, "AccessDenied", err.Error(), r.URL.Path)
			return
		}
		var tags map[string]string
		if th := r.Header.Get("X-Amz-Tagging"); th != "" {
			if vals, err := url.ParseQuery(th); err == nil {
				tags = map[string]string{}
				for k, vs := range vals {
					tags[k] = vs[0]
				}
			}
		}
		vid, err := s.putObjectOpts(bucket, key, body, ct, "",
			putOpts{acl: acl, sse: spec.sseS3, tags: tags,
				sseKMS: spec.kms, kmsKeyID: spec.keyID, bucketKey: spec.bucketKey,
				lockMode: lockMode, retainUntil: retainUntil, legalHold: legalHold})
		if err != nil {
			if err == errObjectLocked {
				writeError(w, 403, "AccessDenied", "object is protected by object lock", r.URL.Path)
			} else if err == errLockNotEnabled {
				writeError(w, 400, "InvalidRequest", "object lock is not enabled for this bucket", r.URL.Path)
			} else {
				writeError(w, 500, "InternalError", err.Error(), r.URL.Path)
			}
			return
		}
		if vid != "" {
			w.Header().Set("x-amz-version-id", vid)
		}
		spec.writeHeaders(w)
		if cur := s.currentSnapshot(bucket, key); cur != nil {
			writeLockHeaders(w, cur)
			if cur.replicationStatus != "" {
				w.Header().Set("x-amz-replication-status", cur.replicationStatus)
			}
		}
		w.Header().Set("ETag", etag(body))
		w.WriteHeader(200)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && key != "":
		s.getObjectHTTP(w, r, bucket, key)
	case r.Method == http.MethodDelete && key != "":
		bypass, bok := s.bypassGovernance(w, r)
		if !bok {
			return
		}
		if vid := q.Get("versionId"); vid != "" {
			if _, err := s.deleteObjectVersion(bucket, key, vid, bypass); err != nil {
				writeError(w, 403, "AccessDenied", "object version is protected by object lock", r.URL.Path)
				return
			}
			w.Header().Set("x-amz-version-id", vid)
			w.WriteHeader(204)
			return
		}
		markerVID, err := s.deleteObject(bucket, key, bypass)
		if err != nil {
			writeError(w, 403, "AccessDenied", "object is protected by object lock", r.URL.Path)
			return
		}
		if markerVID != "" {
			w.Header().Set("x-amz-delete-marker", "true")
			w.Header().Set("x-amz-version-id", markerVID)
		}
		w.WriteHeader(204)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && key == "" && s.websiteIndex(bucket, q) != "":
		s.getObjectHTTP(w, r, bucket, s.websiteIndex(bucket, q))
	case r.Method == http.MethodGet && key == "":
		s.listBucket(w, r, bucket)
	case r.Method == http.MethodPut && key == "":
		acl := r.Header.Get("X-Amz-Acl")
		if !validCannedACL(acl) {
			writeError(w, 400, "InvalidArgument", "unsupported canned ACL "+acl, r.URL.Path)
			return
		}
		s.mu.Lock()
		if s.data[bucket] == nil {
			s.data[bucket] = map[string]*object{}
		}
		if acl != "" {
			s.bucketACL[bucket] = acl
		}
		if strings.EqualFold(r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled"), "true") {
			// Object lock requires versioning; enabling one enables both.
			s.versioning[bucket] = true
			if s.objectLock[bucket] == nil {
				s.objectLock[bucket] = &objectLockConfig{enabled: true}
			} else {
				s.objectLock[bucket].enabled = true
			}
		}
		s.mu.Unlock()
		w.WriteHeader(200)
	case r.Method == http.MethodHead && key == "":
		w.WriteHeader(200)
	default:
		writeError(w, 405, "MethodNotAllowed", r.Method+" not supported in subset", r.URL.Path)
	}
}

// websiteIndex returns the index document key when website hosting
// should serve GET /bucket (i.e. configured and not a list request).
func (s *server) websiteIndex(bucket string, q url.Values) string {
	if isListQuery(q) {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ws, ok := s.website[bucket]; ok {
		return ws.index
	}
	return ""
}

func (s *server) getObjectHTTP(w http.ResponseWriter, r *http.Request, bucket, key string) {
	versionID := r.URL.Query().Get("versionId")
	if versionID == "" {
		// Lifecycle expiration is enforced on access.
		s.checkExpired(bucket, key)
		// Website: directory keys serve the index document below them.
		if strings.HasSuffix(key, "/") {
			s.mu.Lock()
			ws, hasWS := s.website[bucket]
			s.mu.Unlock()
			if hasWS {
				if _, ok := s.getObject(bucket, key+ws.index, ""); ok {
					key = key + ws.index
				}
			}
		}
	}
	obj, ok := s.getObject(bucket, key, versionID)
	if !ok {
		// Delete-marker latest version: 404 with marker headers.
		cur := s.currentObject(bucket, key)
		if versionID == "" && cur != nil && cur.deleteMarker {
			w.Header().Set("x-amz-delete-marker", "true")
			w.Header().Set("x-amz-version-id", cur.versionID)
			writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
			return
		}
		if versionID != "" {
			s.mu.Lock()
			for _, v := range s.versions[bucket][key] {
				if v.versionID == versionID && v.deleteMarker {
					w.Header().Set("x-amz-delete-marker", "true")
					w.Header().Set("x-amz-version-id", versionID)
				}
			}
			s.mu.Unlock()
			writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
			return
		}
		// Website error document for missing keys (404 status, error
		// document body/content type).
		s.mu.Lock()
		ws, hasWS := s.website[bucket]
		s.mu.Unlock()
		if hasWS && ws.errorDoc != "" && key != ws.errorDoc {
			if errObj, eok := s.getObject(bucket, ws.errorDoc, ""); eok {
				s.writeObject(w, r, errObj, 404)
				return
			}
		}
		writeError(w, 404, "NoSuchKey", "The specified key does not exist.", r.URL.Path)
		return
	}
	s.writeObject(w, r, obj, 200)
}

// writeObject writes obj (already plaintext) with the given status,
// honoring Range on 200 GETs.
func (s *server) writeObject(w http.ResponseWriter, r *http.Request, obj *object, status int) {
	data := obj.data
	ct := obj.contentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("ETag", obj.etagValue())
	w.Header().Set("Last-Modified", obj.modified.Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
	if obj.versionID != "" {
		w.Header().Set("x-amz-version-id", obj.versionID)
	}
	if obj.sseKMS {
		w.Header().Set("x-amz-server-side-encryption", "aws:kms")
		w.Header().Set("x-amz-server-side-encryption-aws-kms-key-id", obj.kmsKeyID)
		if obj.bucketKey {
			w.Header().Set("x-amz-server-side-encryption-bucket-key-enabled", "true")
		}
	} else if obj.sse {
		w.Header().Set("x-amz-server-side-encryption", "AES256")
	}
	writeLockHeaders(w, obj)
	if obj.replicationStatus != "" {
		w.Header().Set("x-amz-replication-status", obj.replicationStatus)
	}
	// Range GET: bytes=start-end | start- | -suffix (single range).
	if rng := r.Header.Get("Range"); rng != "" && r.Method == http.MethodGet && status == 200 {
		start, end, ok := parseRange(rng, int64(len(data)))
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
			writeError(w, 416, "InvalidObjectState", "requested range not satisfiable", r.URL.Path)
			return
		}
		chunk := data[start : end+1]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.Header().Set("Content-Length", fmt.Sprint(len(chunk)))
		w.WriteHeader(206)
		w.Write(chunk)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.WriteHeader(status)
	if r.Method == http.MethodGet {
		w.Write(data)
	}
}

func parseRange(h string, size int64) (start, end int64, ok bool) {
	if !strings.HasPrefix(h, "bytes=") || size == 0 {
		return 0, 0, false
	}
	spec := strings.TrimSpace(strings.TrimPrefix(h, "bytes="))
	if strings.Contains(spec, ",") {
		return 0, 0, false // multi-range unsupported
	}
	lo, hi, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false
	}
	if lo == "" {
		// Suffix range: last N bytes.
		n, err := strconv.ParseInt(hi, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false
		}
		if n > size {
			n = size
		}
		return size - n, size - 1, true
	}
	start, err := strconv.ParseInt(lo, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	end = size - 1
	if hi != "" {
		end, err = strconv.ParseInt(hi, 10, 64)
		if err != nil || end < start {
			return 0, 0, false
		}
		if end >= size {
			end = size - 1
		}
	}
	return start, end, true
}

// --- CopyObject ---

type copyResult struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
}

func (s *server) copyObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	src := r.Header.Get("X-Amz-Copy-Source")
	if unesc, err := url.PathUnescape(src); err == nil {
		src = unesc
	}
	src = strings.TrimPrefix(src, "/")
	srcBucket, srcKey, found := strings.Cut(src, "/")
	if !found || srcBucket == "" || srcKey == "" {
		writeError(w, 400, "InvalidArgument", "bad x-amz-copy-source", r.URL.Path)
		return
	}
	// Optional ?versionId= on the copy source.
	if i := strings.Index(srcKey, "?versionId="); i >= 0 {
		srcKey = srcKey[:i]
	}
	obj, ok := s.getObject(srcBucket, srcKey, "")
	if !ok {
		writeError(w, 404, "NoSuchKey", "copy source does not exist", r.URL.Path)
		return
	}
	ct := obj.contentType
	if strings.EqualFold(r.Header.Get("X-Amz-Metadata-Directive"), "REPLACE") {
		if v := r.Header.Get("Content-Type"); v != "" {
			ct = v
		}
	}
	acl := r.Header.Get("X-Amz-Acl")
	if !validCannedACL(acl) {
		writeError(w, 400, "InvalidArgument", "unsupported canned ACL "+acl, r.URL.Path)
		return
	}
	spec, ok := s.parseSSE(w, r)
	if !ok {
		return
	}
	lockMode, retainUntil, legalHold, lok := parseLockHeaders(w, r)
	if !lok {
		return
	}
	vid, err := s.putObjectOpts(bucket, key, obj.data, ct, "",
		putOpts{acl: acl, sse: spec.sseS3, tags: obj.tags,
			sseKMS: spec.kms, kmsKeyID: spec.keyID, bucketKey: spec.bucketKey,
			lockMode: lockMode, retainUntil: retainUntil, legalHold: legalHold})
	if err != nil {
		writeError(w, 500, "InternalError", err.Error(), r.URL.Path)
		return
	}
	if vid != "" {
		w.Header().Set("x-amz-version-id", vid)
	}
	spec.writeHeaders(w)
	writeXML(w, 200, copyResult{
		Xmlns: xmlns, ETag: etag(obj.data),
		LastModified: time.Now().UTC().Format(time.RFC3339),
	})
}

// --- DeleteObjects ---

type deleteRequest struct {
	XMLName xml.Name `xml:"Delete"`
	Quiet   bool     `xml:"Quiet"`
	Objects []struct {
		Key       string `xml:"Key"`
		VersionID string `xml:"VersionId"`
	} `xml:"Object"`
}
type deleteResult struct {
	XMLName xml.Name `xml:"DeleteResult"`
	Xmlns   string   `xml:"xmlns,attr"`
	Deleted []struct {
		Key       string `xml:"Key"`
		VersionID string `xml:"VersionId,omitempty"`
	} `xml:"Deleted"`
	Errors []struct {
		Key       string `xml:"Key"`
		VersionID string `xml:"VersionId,omitempty"`
		Code      string `xml:"Code"`
		Message   string `xml:"Message"`
	} `xml:"Error"`
}

func (s *server) deleteObjects(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	var req deleteRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
		return
	}
	bypass, bok := s.bypassGovernance(w, r)
	if !bok {
		return
	}
	res := deleteResult{Xmlns: xmlns}
	for _, o := range req.Objects {
		var err error
		if o.VersionID != "" {
			_, err = s.deleteObjectVersion(bucket, o.Key, o.VersionID, bypass)
		} else {
			var markerVID string
			markerVID, err = s.deleteObject(bucket, o.Key, bypass)
			if markerVID != "" {
				w.Header().Set("x-amz-delete-marker", "true")
				w.Header().Set("x-amz-version-id", markerVID)
			}
		}
		if err != nil {
			res.Errors = append(res.Errors, struct {
				Key       string `xml:"Key"`
				VersionID string `xml:"VersionId,omitempty"`
				Code      string `xml:"Code"`
				Message   string `xml:"Message"`
			}{o.Key, o.VersionID, "AccessDenied", "object is protected by object lock"})
			continue
		}
		if !req.Quiet {
			res.Deleted = append(res.Deleted, struct {
				Key       string `xml:"Key"`
				VersionID string `xml:"VersionId,omitempty"`
			}{Key: o.Key, VersionID: o.VersionID})
		}
	}
	writeXML(w, 200, res)
}

// --- versioning ---

type versioningConfig struct {
	XMLName xml.Name `xml:"VersioningConfiguration"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Status  string   `xml:"Status,omitempty"`
}

func (s *server) putVersioning(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	var cfg versioningConfig
	if err := xml.Unmarshal(body, &cfg); err != nil {
		writeError(w, 400, "MalformedXML", err.Error(), r.URL.Path)
		return
	}
	s.mu.Lock()
	if s.data[bucket] == nil {
		s.data[bucket] = map[string]*object{}
	}
	s.versioning[bucket] = strings.EqualFold(cfg.Status, "Enabled")
	s.mu.Unlock()
	w.WriteHeader(200)
}

func (s *server) getVersioning(w http.ResponseWriter, bucket string) {
	s.mu.Lock()
	enabled := s.versioning[bucket]
	s.mu.Unlock()
	cfg := versioningConfig{Xmlns: xmlns}
	if enabled {
		cfg.Status = "Enabled"
	}
	writeXML(w, 200, cfg)
}

// --- multipart ---

type initiateResult struct {
	XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	UploadID string   `xml:"UploadId"`
}

func (s *server) createMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	acl := r.Header.Get("X-Amz-Acl")
	if !validCannedACL(acl) {
		writeError(w, 400, "InvalidArgument", "unsupported canned ACL "+acl, r.URL.Path)
		return
	}
	spec, ok := s.parseSSE(w, r)
	if !ok {
		return
	}
	lockMode, retainUntil, legalHold, lok := parseLockHeaders(w, r)
	if !lok {
		return
	}
	id := s.newID()
	s.mu.Lock()
	s.uploads[id] = &multipartUpload{bucket: bucket, key: key,
		parts: map[int]*uploadPart{}, initiated: time.Now().UTC(), acl: acl, sse: spec.sseS3,
		sseKMS: spec.kms, kmsKeyID: spec.keyID, bucketKey: spec.bucketKey,
		lockMode: lockMode, retainUntil: retainUntil, legalHold: legalHold}
	s.mu.Unlock()
	writeXML(w, 200, initiateResult{Xmlns: xmlns, Bucket: bucket, Key: key, UploadID: id})
}

func (s *server) lookupUpload(w http.ResponseWriter, r *http.Request, bucket, key, id string) *multipartUpload {
	s.mu.Lock()
	up := s.uploads[id]
	s.mu.Unlock()
	if up == nil || up.bucket != bucket || up.key != key {
		writeError(w, 404, "NoSuchUpload", "The specified multipart upload does not exist.", r.URL.Path)
		return nil
	}
	return up
}

func (s *server) uploadPart(w http.ResponseWriter, r *http.Request, bucket, key, id string, body []byte) {
	n, err := strconv.Atoi(r.URL.Query().Get("partNumber"))
	if err != nil || n < 1 || n > 10000 {
		writeError(w, 400, "InvalidArgument", "partNumber must be 1..10000", r.URL.Path)
		return
	}
	up := s.lookupUpload(w, r, bucket, key, id)
	if up == nil {
		return
	}
	part := &uploadPart{data: append([]byte(nil), body...), etag: etag(body), modified: time.Now().UTC()}
	s.mu.Lock()
	up.parts[n] = part
	s.mu.Unlock()
	w.Header().Set("ETag", part.etag)
	w.WriteHeader(200)
}

type completeRequest struct {
	XMLName xml.Name `xml:"CompleteMultipartUpload"`
	Parts   []struct {
		PartNumber int    `xml:"PartNumber"`
		ETag       string `xml:"ETag"`
	} `xml:"Part"`
}
type completeResult struct {
	XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

func (s *server) completeMultipart(w http.ResponseWriter, r *http.Request, bucket, key, id string, body []byte) {
	up := s.lookupUpload(w, r, bucket, key, id)
	if up == nil {
		return
	}
	var req completeRequest
	if err := xml.Unmarshal(body, &req); err != nil || len(req.Parts) == 0 {
		writeError(w, 400, "MalformedXML", "bad CompleteMultipartUpload body", r.URL.Path)
		return
	}
	// Assemble in ascending part-number order, verifying existence/ETag.
	sort.Slice(req.Parts, func(i, j int) bool { return req.Parts[i].PartNumber < req.Parts[j].PartNumber })
	s.mu.Lock()
	var assembled []byte
	var digests []byte
	for _, p := range req.Parts {
		part, ok := up.parts[p.PartNumber]
		if !ok {
			s.mu.Unlock()
			writeError(w, 400, "InvalidPart", fmt.Sprintf("part %d not uploaded", p.PartNumber), r.URL.Path)
			return
		}
		if p.ETag != "" && strings.Trim(p.ETag, `"`) != strings.Trim(part.etag, `"`) {
			s.mu.Unlock()
			writeError(w, 400, "InvalidPart", fmt.Sprintf("part %d ETag mismatch", p.PartNumber), r.URL.Path)
			return
		}
		assembled = append(assembled, part.data...)
		digests = append(digests, md5sum(part.data)...)
	}
	delete(s.uploads, id)
	s.mu.Unlock()
	// S3 multipart ETag: md5 of concatenated part md5s, suffixed -<parts>.
	finalETag := fmt.Sprintf(`"%s-%d"`, hex.EncodeToString(md5sum(digests)), len(req.Parts))
	vid, err := s.putObjectOpts(bucket, key, assembled, "application/octet-stream", finalETag,
		putOpts{acl: up.acl, sse: up.sse, sseKMS: up.sseKMS, kmsKeyID: up.kmsKeyID,
			bucketKey: up.bucketKey, lockMode: up.lockMode,
			retainUntil: up.retainUntil, legalHold: up.legalHold})
	if err != nil {
		writeError(w, 500, "InternalError", err.Error(), r.URL.Path)
		return
	}
	if vid != "" {
		w.Header().Set("x-amz-version-id", vid)
	}
	writeXML(w, 200, completeResult{
		Xmlns: xmlns, Location: "/" + bucket + "/" + key,
		Bucket: bucket, Key: key, ETag: finalETag,
	})
}

func (s *server) abortMultipart(w http.ResponseWriter, r *http.Request, bucket, key, id string) {
	if s.lookupUpload(w, r, bucket, key, id) == nil {
		return
	}
	s.mu.Lock()
	delete(s.uploads, id)
	s.mu.Unlock()
	w.WriteHeader(204)
}

type listPartsResult struct {
	XMLName  xml.Name `xml:"ListPartsResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	UploadID string   `xml:"UploadId"`
	Parts    []struct {
		PartNumber   int    `xml:"PartNumber"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int    `xml:"Size"`
	} `xml:"Part"`
}

func (s *server) listParts(w http.ResponseWriter, r *http.Request, bucket, key, id string) {
	up := s.lookupUpload(w, r, bucket, key, id)
	if up == nil {
		return
	}
	res := listPartsResult{Xmlns: xmlns, Bucket: bucket, Key: key, UploadID: id}
	s.mu.Lock()
	nums := make([]int, 0, len(up.parts))
	for n := range up.parts {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		part := up.parts[n]
		res.Parts = append(res.Parts, struct {
			PartNumber   int    `xml:"PartNumber"`
			LastModified string `xml:"LastModified"`
			ETag         string `xml:"ETag"`
			Size         int    `xml:"Size"`
		}{n, part.modified.Format(time.RFC3339), part.etag, len(part.data)})
	}
	s.mu.Unlock()
	writeXML(w, 200, res)
}

// --- list bucket (ListObjectsV2 pagination) ---

type listResult struct {
	XMLName               xml.Name      `xml:"ListBucketResult"`
	Xmlns                 string        `xml:"xmlns,attr"`
	Name                  string        `xml:"Name"`
	Prefix                string        `xml:"Prefix"`
	KeyCount              int           `xml:"KeyCount"`
	MaxKeys               int           `xml:"MaxKeys"`
	IsTruncated           bool          `xml:"IsTruncated"`
	ContinuationToken     string        `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string        `xml:"NextContinuationToken,omitempty"`
	StartAfter            string        `xml:"StartAfter,omitempty"`
	Contents              []listContent `xml:"Contents"`
}
type listContent struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int    `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

func (s *server) listBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	s.sweepExpired(bucket) // lifecycle expiration on access
	q := r.URL.Query()
	prefix := q.Get("prefix")
	maxKeys := 1000
	if v := q.Get("max-keys"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			maxKeys = n
		}
	}
	startAfter := q.Get("start-after")
	contToken := q.Get("continuation-token")
	after := startAfter
	if contToken != "" {
		if decoded, err := base64.RawURLEncoding.DecodeString(contToken); err == nil {
			after = string(decoded)
		}
	}
	res := listResult{
		Xmlns: xmlns, Name: bucket, Prefix: prefix, MaxKeys: maxKeys,
		ContinuationToken: contToken, StartAfter: startAfter,
	}
	var all []listContent
	if s.h != nil {
		rep, err := s.call("object.list", bucket, []string{bucket, prefix}, nil, nil)
		if err == nil && rep != nil {
			for _, k := range rep.Args {
				if strings.HasPrefix(k, prefix) {
					all = append(all, listContent{Key: k, LastModified: time.Now().UTC().Format(time.RFC3339), StorageClass: "STANDARD"})
				}
			}
		}
		// Merge internally-known objects the handler may not list
		// (multipart-assembled), de-duplicated by key.
		// Drop handler-listed keys whose current version is a
		// delete marker.
		s.mu.Lock()
		filtered := all[:0]
		for _, c := range all {
			if cur := s.data[bucket][c.Key]; cur != nil && cur.deleteMarker {
				continue
			}
			filtered = append(filtered, c)
		}
		all = filtered
		s.mu.Unlock()
		seen := map[string]bool{}
		for _, c := range all {
			seen[c.Key] = true
		}
		s.mu.Lock()
		for k, obj := range s.data[bucket] {
			if obj.deleteMarker {
				continue
			}
			if strings.HasPrefix(k, prefix) && !seen[k] {
				all = append(all, listContent{
					Key: k, LastModified: obj.modified.Format(time.RFC3339),
					ETag: obj.etagValue(), Size: obj.plainSize, StorageClass: "STANDARD",
				})
			}
		}
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		for k, obj := range s.data[bucket] {
			if obj.deleteMarker {
				continue
			}
			if strings.HasPrefix(k, prefix) {
				all = append(all, listContent{
					Key: k, LastModified: obj.modified.Format(time.RFC3339),
					ETag: obj.etagValue(), Size: obj.plainSize, StorageClass: "STANDARD",
				})
			}
		}
		s.mu.Unlock()
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Key < all[j].Key })
	for _, c := range all {
		if after != "" && c.Key <= after {
			continue
		}
		if len(res.Contents) >= maxKeys {
			res.IsTruncated = true
			break
		}
		res.Contents = append(res.Contents, c)
	}
	if res.IsTruncated && len(res.Contents) > 0 {
		res.NextContinuationToken = base64.RawURLEncoding.EncodeToString(
			[]byte(res.Contents[len(res.Contents)-1].Key))
	}
	res.KeyCount = len(res.Contents)
	writeXML(w, 200, res)
}

// --- SigV4 verification (header and presigned query-string) ---

func (s *server) verifySigV4(r *http.Request, body []byte) error {
	if r.URL.Query().Get("X-Amz-Algorithm") != "" {
		return s.verifyPresigned(r)
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return fmt.Errorf("missing SigV4 Authorization header")
	}
	params := map[string]string{}
	for _, p := range strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ",") {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) == 2 {
			params[kv[0]] = kv[1]
		}
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		amzDate = r.Header.Get("Date")
	}
	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}
	return s.checkSignature(r, params["Credential"], params["SignedHeaders"],
		params["Signature"], amzDate, payloadHash, r.URL.Query())
}

// verifyPresigned verifies a query-string SigV4 signature and its expiry.
func (s *server) verifyPresigned(r *http.Request) error {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" {
		return fmt.Errorf("unsupported X-Amz-Algorithm")
	}
	amzDate := q.Get("X-Amz-Date")
	expires, err := strconv.Atoi(q.Get("X-Amz-Expires"))
	if err != nil || expires < 0 || expires > 7*24*3600 {
		return fmt.Errorf("invalid X-Amz-Expires")
	}
	signedAt, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return fmt.Errorf("invalid X-Amz-Date")
	}
	if time.Now().UTC().After(signedAt.Add(time.Duration(expires) * time.Second)) {
		return fmt.Errorf("presigned URL expired")
	}
	// Canonical query excludes the signature itself.
	canonQ := url.Values{}
	for k, vals := range q {
		if k == "X-Amz-Signature" {
			continue
		}
		canonQ[k] = vals
	}
	return s.checkSignature(r, q.Get("X-Amz-Credential"), q.Get("X-Amz-SignedHeaders"),
		q.Get("X-Amz-Signature"), amzDate, "UNSIGNED-PAYLOAD", canonQ)
}

func (s *server) checkSignature(r *http.Request, credential, signedHeaders, signature, amzDate, payloadHash string, query url.Values) error {
	cred := strings.Split(credential, "/")
	if len(cred) != 5 || cred[0] != s.opts.AccessKey || cred[3] != "s3" || cred[4] != "aws4_request" {
		return fmt.Errorf("invalid credential scope")
	}
	date, region := cred[1], cred[2]
	var canonHeaders strings.Builder
	for _, h := range strings.Split(signedHeaders, ";") {
		v := ""
		if h == "host" {
			v = r.Host
		} else {
			v = strings.Join(r.Header.Values(http.CanonicalHeaderKey(h)), ",")
		}
		fmt.Fprintf(&canonHeaders, "%s:%s\n", h, strings.TrimSpace(v))
	}
	canonURI := r.URL.EscapedPath()
	if canonURI == "" {
		canonURI = "/"
	}
	canonical := strings.Join([]string{
		r.Method, canonURI, canonicalQuery(query),
		canonHeaders.String(), signedHeaders, payloadHash,
	}, "\n")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", date, region)
	canonHash := sha256.Sum256([]byte(canonical))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, scope, hex.EncodeToString(canonHash[:]),
	}, "\n")
	kDate := hmacSHA256([]byte("AWS4"+s.opts.SecretKey), date)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	expected := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))
	if !hmac.Equal([]byte(expected), []byte(signature)) {
		return fmt.Errorf("signature mismatch")
	}
	return nil
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, uriEncode(k)+"="+uriEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// uriEncode is AWS SigV4 URI encoding (unreserved A-Za-z0-9-._~ kept).
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}
