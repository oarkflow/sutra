package s3

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestS3ObjectLock(t *testing.T) {
	c := newS3(t, Options{AllowBypassGovernance: true})
	future := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	// Lock headers on a non-lock bucket are refused.
	if code, _, _ := c.do("PUT", "/plain/k", "v", map[string]string{
		"X-Amz-Object-Lock-Mode": "GOVERNANCE", "X-Amz-Object-Lock-Retain-Until-Date": future,
	}); code != 400 {
		t.Fatalf("lock put on plain bucket %d", code)
	}
	// Enable lock + default GOVERNANCE 30d retention via ?object-lock.
	lockCfg := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>` +
		`<Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	if code, body, _ := c.do("PUT", "/vault?object-lock", lockCfg, nil); code != 200 {
		t.Fatalf("put object-lock %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/vault?object-lock", "", nil); code != 200 ||
		!strings.Contains(body, "<Mode>GOVERNANCE</Mode>") || !strings.Contains(body, "<Days>30</Days>") {
		t.Fatalf("get object-lock %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/plain?object-lock", "", nil); code != 404 ||
		!strings.Contains(body, "ObjectLockConfigurationNotFoundError") {
		t.Fatalf("get object-lock missing %d %s", code, body)
	}
	// Default retention applies; versioning was enabled with lock.
	code, _, hdr := c.do("PUT", "/vault/doc.txt", "locked", nil)
	vid := hdr.Get("x-amz-version-id")
	if code != 200 || vid == "" || hdr.Get("x-amz-object-lock-mode") != "GOVERNANCE" {
		t.Fatalf("put default-retention %d vid=%q hdr=%v", code, vid, hdr)
	}
	if code, body, _ := c.do("GET", "/vault/doc.txt?retention", "", nil); code != 200 ||
		!strings.Contains(body, "<Mode>GOVERNANCE</Mode>") {
		t.Fatalf("get retention %d %s", code, body)
	}
	// Permanent version delete refused without bypass...
	if code, _, _ := c.do("DELETE", "/vault/doc.txt?versionId="+vid, "", nil); code != 403 {
		t.Fatalf("delete locked version %d", code)
	}
	// ...but a plain delete creates a marker; the version survives.
	if code, _, hdr := c.do("DELETE", "/vault/doc.txt", "", nil); code != 204 ||
		hdr.Get("x-amz-delete-marker") != "true" {
		t.Fatalf("delete marker %d hdr=%v", code, hdr)
	}
	if code, _, _ := c.do("GET", "/vault/doc.txt", "", nil); code != 404 {
		t.Fatalf("get after marker %d", code)
	}
	if code, body, _ := c.do("GET", "/vault/doc.txt?versionId="+vid, "", nil); code != 200 || body != "locked" {
		t.Fatalf("get locked version %d %q", code, body)
	}
	// Governance bypass (permitted) deletes the version.
	if code, _, _ := c.do("DELETE", "/vault/doc.txt?versionId="+vid, "",
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 204 {
		t.Fatalf("bypass delete %d", code)
	}

	// COMPLIANCE: bypass does not help; shortening refused.
	_, _, hdr = c.do("PUT", "/vault/comp.txt", "c", map[string]string{
		"X-Amz-Object-Lock-Mode": "COMPLIANCE", "X-Amz-Object-Lock-Retain-Until-Date": future})
	cvid := hdr.Get("x-amz-version-id")
	if code, _, _ := c.do("DELETE", "/vault/comp.txt?versionId="+cvid, "",
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 403 {
		t.Fatalf("compliance bypass delete %d", code)
	}
	shorter := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	ret := fmt.Sprintf(`<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, shorter)
	if code, _, _ := c.do("PUT", "/vault/comp.txt?retention", ret,
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 403 {
		t.Fatalf("shorten compliance %d", code)
	}
	// Extending is allowed.
	longer := time.Now().UTC().Add(96 * time.Hour).Format(time.RFC3339)
	ret = fmt.Sprintf(`<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, longer)
	if code, _, _ := c.do("PUT", "/vault/comp.txt?retention", ret, nil); code != 200 {
		t.Fatalf("extend compliance %d", code)
	}
	// DeleteObjects reports locked versions as per-object errors.
	delBody := `<Delete><Object><Key>comp.txt</Key><VersionId>` + cvid + `</VersionId></Object></Delete>`
	if code, body, _ := c.do("POST", "/vault?delete", delBody,
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 200 ||
		!strings.Contains(body, "<Error>") || !strings.Contains(body, "AccessDenied") {
		t.Fatalf("delete-objects locked %d %s", code, body)
	}

	// Legal hold blocks even governance bypass until turned off.
	_, _, hdr = c.do("PUT", "/vault/hold.txt", "h", nil)
	hvid := hdr.Get("x-amz-version-id")
	if code, _, _ := c.do("PUT", "/vault/hold.txt?legal-hold", `<LegalHold><Status>ON</Status></LegalHold>`, nil); code != 200 {
		t.Fatalf("legal hold on %d", code)
	}
	if code, body, hdr := c.do("GET", "/vault/hold.txt?legal-hold", "", nil); code != 200 ||
		!strings.Contains(body, "<Status>ON</Status>") {
		t.Fatalf("get legal hold %d %s %v", code, body, hdr)
	}
	if code, _, hdr := c.do("HEAD", "/vault/hold.txt", "", nil); code != 200 ||
		hdr.Get("x-amz-object-lock-legal-hold") != "ON" {
		t.Fatalf("head legal hold %d %v", code, hdr)
	}
	if code, _, _ := c.do("DELETE", "/vault/hold.txt?versionId="+hvid, "",
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 403 {
		t.Fatalf("delete legal-held %d", code)
	}
	c.do("PUT", "/vault/hold.txt?legal-hold", `<LegalHold><Status>OFF</Status></LegalHold>`, nil)
	if code, _, _ := c.do("DELETE", "/vault/hold.txt?versionId="+hvid, "",
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 204 {
		t.Fatalf("delete after hold off %d", code)
	}

	// Expired retention no longer protects.
	_, _, hdr = c.do("PUT", "/vault/old.txt", "o", map[string]string{
		"X-Amz-Object-Lock-Mode":              "COMPLIANCE",
		"X-Amz-Object-Lock-Retain-Until-Date": "2020-01-01T00:00:00Z"})
	if code, _, _ := c.do("DELETE", "/vault/old.txt?versionId="+hdr.Get("x-amz-version-id"), "", nil); code != 204 {
		t.Fatalf("delete expired-retention %d", code)
	}
}

func TestS3ObjectLockBypassNotPermitted(t *testing.T) {
	c := newS3(t, Options{}) // AllowBypassGovernance false
	c.do("PUT", "/vault", "", map[string]string{"X-Amz-Bucket-Object-Lock-Enabled": "true"})
	future := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	_, _, hdr := c.do("PUT", "/vault/k", "v", map[string]string{
		"X-Amz-Object-Lock-Mode": "GOVERNANCE", "X-Amz-Object-Lock-Retain-Until-Date": future})
	vid := hdr.Get("x-amz-version-id")
	if vid == "" {
		t.Fatal("object-lock bucket must enable versioning")
	}
	if code, _, _ := c.do("DELETE", "/vault/k?versionId="+vid, "",
		map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}); code != 403 {
		t.Fatalf("unpermitted bypass %d", code)
	}
}

func TestS3SSEKMS(t *testing.T) {
	key := bytes.Repeat([]byte{0x7a}, 32)
	var mu sync.Mutex
	var resolved []string
	c := newS3(t, Options{KMSKeyResolver: func(id string) ([]byte, error) {
		mu.Lock()
		resolved = append(resolved, id)
		mu.Unlock()
		if id == "bad" {
			return nil, fmt.Errorf("unknown key")
		}
		return key, nil
	}})
	code, _, hdr := c.do("PUT", "/b/kms.txt", "kms secret payload", map[string]string{
		"X-Amz-Server-Side-Encryption":                    "aws:kms",
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id":     "key-1",
		"X-Amz-Server-Side-Encryption-Bucket-Key-Enabled": "true"})
	if code != 200 || hdr.Get("x-amz-server-side-encryption") != "aws:kms" ||
		hdr.Get("x-amz-server-side-encryption-aws-kms-key-id") != "key-1" ||
		hdr.Get("x-amz-server-side-encryption-bucket-key-enabled") != "true" {
		t.Fatalf("kms put %d hdr=%v", code, hdr)
	}
	if code, body, hdr := c.do("GET", "/b/kms.txt", "", nil); code != 200 ||
		body != "kms secret payload" || hdr.Get("x-amz-server-side-encryption") != "aws:kms" ||
		hdr.Get("x-amz-server-side-encryption-aws-kms-key-id") != "key-1" {
		t.Fatalf("kms get %d %q hdr=%v", code, body, hdr)
	}
	// Range over decrypted plaintext.
	if code, body, _ := c.do("GET", "/b/kms.txt", "", map[string]string{"Range": "bytes=4-9"}); code != 206 || body != "secret" {
		t.Fatalf("kms range %d %q", code, body)
	}
	// Default key id when none is named.
	if code, _, hdr := c.do("PUT", "/b/kms2.txt", "x", map[string]string{
		"X-Amz-Server-Side-Encryption": "aws:kms"}); code != 200 ||
		hdr.Get("x-amz-server-side-encryption-aws-kms-key-id") != "aws/s3" {
		t.Fatalf("kms default key %d hdr=%v", code, hdr)
	}
	// Resolver failure surfaces as an error, not a plaintext store.
	if code, _, _ := c.do("PUT", "/b/bad.txt", "x", map[string]string{
		"X-Amz-Server-Side-Encryption":                "aws:kms",
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": "bad"}); code != 500 {
		t.Fatalf("kms bad key %d", code)
	}
	mu.Lock()
	seen := strings.Join(resolved, ",")
	mu.Unlock()
	if !strings.Contains(seen, "key-1") {
		t.Fatalf("resolver not consulted: %s", seen)
	}
	// At rest: envelope ciphertext, wrapped DEK present, round trip.
	s := &server{data: map[string]map[string]*object{}, versioning: map[string]bool{},
		versions: map[string]map[string][]*object{},
		opts:     Options{KMSKeys: map[string][]byte{"k": key}}}
	if _, err := s.putObjectOpts("b", "k", []byte("plaintext!"), "", "",
		putOpts{sseKMS: true, kmsKeyID: "k", bucketKey: true}); err != nil {
		t.Fatal(err)
	}
	stored := s.data["b"]["k"]
	if bytes.Contains(stored.data, []byte("plaintext")) || len(stored.wrappedDEK) == 0 {
		t.Fatalf("kms stored not envelope-encrypted: %q", stored.data)
	}
	if obj, ok := s.getObject("b", "k", ""); !ok || string(obj.data) != "plaintext!" {
		t.Fatalf("kms decrypt round trip %v %q", ok, obj.data)
	}
}

func TestS3PolicyConditions(t *testing.T) {
	c := newS3(t, Options{AccessKey: testAccess, SecretKey: testSecret,
		PrincipalTags: map[string]string{"dept": "eng"}})
	signedDo(t, c, "PUT", "/b/public/a.txt", "pub", nil)
	putPolicy := func(p string) int {
		code, _, _ := signedDo(t, c, "PUT", "/b?policy", p, nil)
		return code
	}
	// SourceIp: deny only from 10/8 -> loopback request allowed;
	// deny from 127/8 -> denied even for the owner.
	p := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},` +
		`{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*",` +
		`"Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}`
	if putPolicy(p) != 204 {
		t.Fatal("put sourceip policy")
	}
	if code, body, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 200 || body != "pub" {
		t.Fatalf("anon get outside denied cidr %d %q", code, body)
	}
	p = strings.Replace(p, "10.0.0.0/8", "127.0.0.0/8", 1)
	putPolicy(p)
	if code, _, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 403 {
		t.Fatalf("anon get inside denied cidr %d", code)
	}
	if code, _, _ := signedDo(t, c, "GET", "/b/public/a.txt", "", nil); code != 403 {
		t.Fatalf("owner get inside denied cidr %d", code)
	}
	// s3:prefix StringLike gates ListBucket.
	p = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",` +
		`"Action":"s3:ListBucket","Resource":"arn:aws:s3:::b",` +
		`"Condition":{"StringLike":{"s3:prefix":["public/*",""]}}}]}`
	putPolicy(p)
	if code, _, _ := c.do("GET", "/b?list-type=2&prefix=public/", "", nil); code != 200 {
		t.Fatalf("anon list allowed prefix %d", code)
	}
	if code, _, _ := c.do("GET", "/b?list-type=2&prefix=private/", "", nil); code != 403 {
		t.Fatalf("anon list denied prefix %d", code)
	}
	// SecureTransport Bool: this server is plain HTTP.
	p = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",` +
		`"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*",` +
		`"Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`
	putPolicy(p)
	if code, _, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 403 {
		t.Fatalf("anon get securetransport=true over http %d", code)
	}
	putPolicy(strings.Replace(p, `"true"`, `"false"`, 1))
	if code, _, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 200 {
		t.Fatalf("anon get securetransport=false over http %d", code)
	}
	// PrincipalTag: deny applies to the tagged owner, not anonymous.
	p = `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},` +
		`{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*",` +
		`"Condition":{"StringEquals":{"aws:PrincipalTag/dept":"eng"}}}]}`
	putPolicy(p)
	if code, _, _ := signedDo(t, c, "GET", "/b/public/a.txt", "", nil); code != 403 {
		t.Fatalf("tagged owner denied %d", code)
	}
	if code, _, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 200 {
		t.Fatalf("anonymous (no tags) allowed %d", code)
	}
	// Unsupported operator/key rejected, not ignored.
	bad := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",` +
		`"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*",` +
		`"Condition":{"DateGreaterThan":{"aws:CurrentTime":"2026-01-01T00:00:00Z"}}}]}`
	if putPolicy(bad) != 400 {
		t.Fatal("unsupported condition operator must be rejected")
	}
}

type fakeReplicationTarget struct {
	mu      sync.Mutex
	puts    map[string]string
	deletes []string
}

func (f *fakeReplicationTarget) Put(bucket, key string, body []byte, ct string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts[bucket+"/"+key] = string(body)
	return nil
}
func (f *fakeReplicationTarget) Delete(bucket, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, bucket+"/"+key)
	return nil
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestS3ReplicationSameStore(t *testing.T) {
	c := newS3(t, Options{})
	rule := `<ReplicationConfiguration><Role>arn:aws:iam::123456789012:role/r</Role>` +
		`<Rule><ID>r1</ID><Status>Enabled</Status><Filter><Prefix>keep/</Prefix></Filter>` +
		`<Destination><Bucket>arn:aws:s3:::dest</Bucket></Destination>` +
		`<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication></Rule>` +
		`</ReplicationConfiguration>`
	if code, body, _ := c.do("PUT", "/src?replication", rule, nil); code != 200 {
		t.Fatalf("put replication %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/src?replication", "", nil); code != 200 ||
		!strings.Contains(body, "arn:aws:s3:::dest") || !strings.Contains(body, "<Prefix>keep/</Prefix>") {
		t.Fatalf("get replication %d %s", code, body)
	}
	c.do("PUT", "/src/keep/a.txt", "replicated", nil)
	c.do("PUT", "/src/skip/b.txt", "not replicated", nil)
	waitFor(t, "replica", func() bool {
		code, body, hdr := c.do("GET", "/dest/keep/a.txt", "", nil)
		return code == 200 && body == "replicated" &&
			hdr.Get("x-amz-replication-status") == "REPLICA"
	})
	waitFor(t, "source COMPLETED", func() bool {
		_, _, hdr := c.do("HEAD", "/src/keep/a.txt", "", nil)
		return hdr.Get("x-amz-replication-status") == "COMPLETED"
	})
	if code, _, _ := c.do("GET", "/dest/skip/b.txt", "", nil); code != 404 {
		t.Fatalf("prefix-excluded object replicated %d", code)
	}
	// Delete marker replicates (rule enables it).
	c.do("DELETE", "/src/keep/a.txt", "", nil)
	waitFor(t, "delete marker replica", func() bool {
		code, _, _ := c.do("GET", "/dest/keep/a.txt", "", nil)
		return code == 404
	})
	if code, _, _ := c.do("DELETE", "/src?replication", "", nil); code != 204 {
		t.Fatalf("delete replication %d", code)
	}
	if code, _, _ := c.do("GET", "/src?replication", "", nil); code != 404 {
		t.Fatalf("get deleted replication %d", code)
	}
}

func TestS3ReplicationTargetStore(t *testing.T) {
	target := &fakeReplicationTarget{puts: map[string]string{}}
	c := newS3(t, Options{ReplicationTarget: target})
	rule := `<ReplicationConfiguration><Rule><Status>Enabled</Status>` +
		`<Destination><Bucket>arn:aws:s3:::remote</Bucket></Destination></Rule></ReplicationConfiguration>`
	if code, body, _ := c.do("PUT", "/src?replication", rule, nil); code != 200 {
		t.Fatalf("put replication %d %s", code, body)
	}
	c.do("PUT", "/src/k.txt", "v1", nil)
	waitFor(t, "target put", func() bool {
		target.mu.Lock()
		defer target.mu.Unlock()
		return target.puts["remote/k.txt"] == "v1"
	})
}

func TestS3Inventory(t *testing.T) {
	var hookManifest string
	c := newS3(t, Options{OnInventoryGenerated: func(bucket, id, manifestKey string) {
		hookManifest = manifestKey
	}})
	c.do("PUT", "/b?versioning", `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`, nil)
	c.do("PUT", "/b/a.txt", "one", nil)
	c.do("PUT", "/b/a.txt", "one-v2", nil)
	c.do("PUT", "/b/dir/b.txt", "two", nil)
	cfg := `<InventoryConfiguration><Id>inv1</Id><IsEnabled>true</IsEnabled>` +
		`<Destination><S3BucketDestination><Bucket>arn:aws:s3:::reports</Bucket>` +
		`<Prefix>inv/</Prefix><Format>CSV</Format></S3BucketDestination></Destination>` +
		`<Schedule><Frequency>Daily</Frequency></Schedule>` +
		`<IncludedObjectVersions>All</IncludedObjectVersions></InventoryConfiguration>`
	if code, body, _ := c.do("PUT", "/b?inventory&id=inv1", cfg, nil); code != 204 {
		t.Fatalf("put inventory %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/b?inventory&id=inv1", "", nil); code != 200 ||
		!strings.Contains(body, "<Id>inv1</Id>") || !strings.Contains(body, "<Format>CSV</Format>") {
		t.Fatalf("get inventory %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/b?inventory", "", nil); code != 200 ||
		!strings.Contains(body, "ListInventoryConfigurationsResult") || !strings.Contains(body, "inv1") {
		t.Fatalf("list inventory %d %s", code, body)
	}
	// ORC is rejected honestly.
	orc := strings.Replace(cfg, "<Format>CSV</Format>", "<Format>ORC</Format>", 1)
	if code, _, _ := c.do("PUT", "/b?inventory&id=inv2", orc, nil); code != 400 {
		t.Fatalf("orc inventory %d", code)
	}
	code, body, _ := c.do("POST", "/b?inventory&id=inv1&generate", "", nil)
	if code != 200 || !strings.Contains(body, "<ObjectCount>3</ObjectCount>") {
		t.Fatalf("generate inventory %d %s", code, body)
	}
	if hookManifest == "" || !strings.HasPrefix(hookManifest, "inv/b/inv1/") {
		t.Fatalf("inventory hook manifest %q", hookManifest)
	}
	code, manifest, _ := c.do("GET", "/reports/"+hookManifest, "", nil)
	if code != 200 || !strings.Contains(manifest, `"fileFormat":"CSV"`) ||
		!strings.Contains(manifest, "data.csv") {
		t.Fatalf("manifest %d %s", code, manifest)
	}
	dataKey := strings.TrimSuffix(hookManifest, "manifest.json") + "data.csv"
	code, csvBody, _ := c.do("GET", "/reports/"+dataKey, "", nil)
	if code != 200 {
		t.Fatalf("inventory csv %d", code)
	}
	lines := strings.Split(strings.TrimSpace(csvBody), "\n")
	if len(lines) != 3 {
		t.Fatalf("inventory rows %d: %s", len(lines), csvBody)
	}
	// Both versions of a.txt, one IsLatest=true; key URL-encoded.
	if !strings.Contains(csvBody, "a.txt") || !strings.Contains(csvBody, "dir%2Fb.txt") ||
		!strings.Contains(csvBody, ",true,false,") {
		t.Fatalf("inventory csv content: %s", csvBody)
	}
	if code, _, _ := c.do("DELETE", "/b?inventory&id=inv1", "", nil); code != 204 {
		t.Fatalf("delete inventory %d", code)
	}
	if code, _, _ := c.do("POST", "/b?inventory&id=inv1&generate", "", nil); code != 404 {
		t.Fatalf("generate deleted inventory %d", code)
	}
}
