package s3

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	testAccess = "AKIDEXAMPLE"
	testSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// signedDo issues a SigV4-signed request (canonical query included, so
// ?acl/?policy/... endpoints can be signed). Extra headers are sent
// unsigned, which the server's verifier accepts.
func signedDo(t *testing.T, c *s3Client, method, path, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	host := strings.TrimPrefix(c.base, "http://")
	uri, query, _ := strings.Cut(path, "?")
	// Canonical query: sorted k=v, URI-encoded.
	var pairs []string
	if query != "" {
		for _, kv := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(kv, "=")
			pairs = append(pairs, uriEncode(k)+"="+uriEncode(v))
		}
		sort.Strings(pairs)
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	ph := sha256.Sum256([]byte(body))
	payloadHash := hex.EncodeToString(ph[:])
	canon := strings.Join([]string{
		method, uri, strings.Join(pairs, "&"),
		"host:" + host + "\nx-amz-content-sha256:" + payloadHash + "\nx-amz-date:" + amzDate + "\n",
		"host;x-amz-content-sha256;x-amz-date", payloadHash,
	}, "\n")
	scope := date + "/us-east-1/s3/aws4_request"
	ch := sha256.Sum256([]byte(canon))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	hm := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	k := hm(hm(hm(hm([]byte("AWS4"+testSecret), date), "us-east-1"), "s3"), "aws4_request")
	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, "+
		"SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s",
		testAccess, scope, hex.EncodeToString(hm(k, sts)))

	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Authorization", auth)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	for kk, v := range headers {
		req.Header.Set(kk, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func credsClient(t *testing.T) *s3Client {
	return newS3(t, Options{AccessKey: testAccess, SecretKey: testSecret})
}

func TestS3ACLAnonymousEnforcement(t *testing.T) {
	c := credsClient(t)
	// Bucket public-read (list), one private object, one public object.
	if code, body, _ := signedDo(t, c, "PUT", "/b", "", map[string]string{"X-Amz-Acl": "public-read"}); code != 200 {
		t.Fatalf("put bucket acl %d %s", code, body)
	}
	signedDo(t, c, "PUT", "/b/private.txt", "secret", nil)
	signedDo(t, c, "PUT", "/b/public.txt", "hello", map[string]string{"X-Amz-Acl": "public-read"})

	if code, body, _ := c.do("GET", "/b/public.txt", "", nil); code != 200 || body != "hello" {
		t.Fatalf("anon get public %d %q", code, body)
	}
	if code, body, _ := c.do("GET", "/b/private.txt", "", nil); code != 403 ||
		!strings.Contains(body, "AccessDenied") {
		t.Fatalf("anon get private %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/b", "", nil); code != 200 ||
		!strings.Contains(body, "ListBucketResult") {
		t.Fatalf("anon list public-read bucket %d %s", code, body)
	}
	if code, _, _ := c.do("PUT", "/b/evil.txt", "x", nil); code != 403 {
		t.Fatalf("anon put %d", code)
	}
	if code, _, _ := c.do("DELETE", "/b/public.txt", "", nil); code != 403 {
		t.Fatalf("anon delete %d", code)
	}
	// Signed owner still reads the private object.
	if code, body, _ := signedDo(t, c, "GET", "/b/private.txt", "", nil); code != 200 || body != "secret" {
		t.Fatalf("owner get private %d %q", code, body)
	}
	// GET ?acl shows the AllUsers READ grant; bucket ACL likewise.
	if code, body, _ := signedDo(t, c, "GET", "/b/public.txt?acl", "", nil); code != 200 ||
		!strings.Contains(body, "AllUsers") || !strings.Contains(body, "<Permission>READ</Permission>") {
		t.Fatalf("get object acl %d %s", code, body)
	}
	if code, body, _ := signedDo(t, c, "GET", "/b?acl", "", nil); code != 200 ||
		!strings.Contains(body, "AllUsers") {
		t.Fatalf("get bucket acl %d %s", code, body)
	}
	// Anonymous cannot read ACLs (config endpoint).
	if code, _, _ := c.do("GET", "/b/public.txt?acl", "", nil); code != 403 {
		t.Fatalf("anon get acl %d", code)
	}
	// PUT ?acl XML grants public-read on the private object.
	aclXML := `<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ` +
		`xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>` +
		`<Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`
	if code, body, _ := signedDo(t, c, "PUT", "/b/private.txt?acl", aclXML, nil); code != 200 {
		t.Fatalf("put object acl xml %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/b/private.txt", "", nil); code != 200 || body != "secret" {
		t.Fatalf("anon get after acl grant %d %q", code, body)
	}
	// Bad canned ACL rejected.
	if code, _, _ := signedDo(t, c, "PUT", "/b/x", "y",
		map[string]string{"X-Amz-Acl": "world-writable"}); code != 400 {
		t.Fatalf("bad acl %d", code)
	}
}

func TestS3BucketPolicy(t *testing.T) {
	c := credsClient(t)
	signedDo(t, c, "PUT", "/b/secret.txt", "secret", nil)
	signedDo(t, c, "PUT", "/b/public/a.txt", "pub", nil)

	if code, body, _ := signedDo(t, c, "GET", "/b?policy", "", nil); code != 404 ||
		!strings.Contains(body, "NoSuchBucketPolicy") {
		t.Fatalf("get missing policy %d %s", code, body)
	}
	policy := `{"Version":"2012-10-17","Statement":[{` +
		`"Effect":"Allow","Principal":"*","Action":"s3:GetObject",` +
		`"Resource":"arn:aws:s3:::b/public/*"}]}`
	if code, body, _ := signedDo(t, c, "PUT", "/b?policy", policy, nil); code != 204 {
		t.Fatalf("put policy %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 200 || body != "pub" {
		t.Fatalf("anon get policy-allowed %d %q", code, body)
	}
	if code, _, _ := c.do("GET", "/b/secret.txt", "", nil); code != 403 {
		t.Fatalf("anon get policy-denied-by-absence %d", code)
	}
	if code, body, _ := signedDo(t, c, "GET", "/b?policy", "", nil); code != 200 ||
		!strings.Contains(body, "s3:GetObject") {
		t.Fatalf("get policy %d %s", code, body)
	}
	// Explicit Deny overrides even the authenticated owner.
	deny := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/public/*"},` +
		`{"Effect":"Deny","Principal":"*","Action":["s3:GetObject","s3:DeleteObject"],` +
		`"Resource":"arn:aws:s3:::b/secret.txt"}]}`
	signedDo(t, c, "PUT", "/b?policy", deny, nil)
	if code, body, _ := signedDo(t, c, "GET", "/b/secret.txt", "", nil); code != 403 ||
		!strings.Contains(body, "AccessDenied") {
		t.Fatalf("owner get explicit-deny %d %s", code, body)
	}
	if code, _, _ := signedDo(t, c, "DELETE", "/b/secret.txt", "", nil); code != 403 {
		t.Fatalf("owner delete explicit-deny %d", code)
	}
	// Malformed policy rejected; delete restores owner access.
	if code, _, _ := signedDo(t, c, "PUT", "/b?policy", "{nope", nil); code != 400 {
		t.Fatalf("malformed policy %d", code)
	}
	if code, _, _ := signedDo(t, c, "DELETE", "/b?policy", "", nil); code != 204 {
		t.Fatalf("delete policy %d", code)
	}
	if code, body, _ := signedDo(t, c, "GET", "/b/secret.txt", "", nil); code != 200 || body != "secret" {
		t.Fatalf("owner get after policy delete %d %q", code, body)
	}
	if code, _, _ := c.do("GET", "/b/public/a.txt", "", nil); code != 403 {
		t.Fatalf("anon get after policy delete %d", code)
	}
}

func TestS3LifecycleExpiration(t *testing.T) {
	c := newS3(t, Options{})
	c.do("PUT", "/b/keep.txt", "keep", nil)
	lc := `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<Rule><ID>expire-tmp</ID><Status>Enabled</Status>` +
		`<Filter><Prefix>tmp/</Prefix></Filter>` +
		`<Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>`
	if code, body, _ := c.do("PUT", "/b?lifecycle", lc, nil); code != 200 {
		t.Fatalf("put lifecycle %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/b?lifecycle", "", nil); code != 200 ||
		!strings.Contains(body, "expire-tmp") || !strings.Contains(body, "<Days>0</Days>") {
		t.Fatalf("get lifecycle %d %s", code, body)
	}
	// Days=0: tmp/ objects expire on access; others unaffected.
	c.do("PUT", "/b/tmp/x.txt", "gone", nil)
	if code, _, _ := c.do("GET", "/b/tmp/x.txt", "", nil); code != 404 {
		t.Fatalf("expired get %d", code)
	}
	if code, body, _ := c.do("GET", "/b/keep.txt", "", nil); code != 200 || body != "keep" {
		t.Fatalf("kept get %d %q", code, body)
	}
	// Sweep on list: tmp/y never appears.
	c.do("PUT", "/b/tmp/y.txt", "gone2", nil)
	if code, body, _ := c.do("GET", "/b", "", nil); code != 200 ||
		strings.Contains(body, "tmp/y.txt") || !strings.Contains(body, "keep.txt") {
		t.Fatalf("list after sweep %d %s", code, body)
	}
	if code, _, _ := c.do("DELETE", "/b?lifecycle", "", nil); code != 204 {
		t.Fatalf("delete lifecycle %d", code)
	}
	if code, body, _ := c.do("GET", "/b?lifecycle", "", nil); code != 404 ||
		!strings.Contains(body, "NoSuchLifecycleConfiguration") {
		t.Fatalf("get deleted lifecycle %d %s", code, body)
	}
	c.do("PUT", "/b/tmp/z.txt", "stays", nil)
	if code, body, _ := c.do("GET", "/b/tmp/z.txt", "", nil); code != 200 || body != "stays" {
		t.Fatalf("get after lifecycle delete %d %q", code, body)
	}
}

func TestS3SSES3(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	c := newS3(t, Options{SSEKey: key})
	code, _, hdr := c.do("PUT", "/b/enc.txt", "top secret payload",
		map[string]string{"X-Amz-Server-Side-Encryption": "AES256"})
	if code != 200 || hdr.Get("x-amz-server-side-encryption") != "AES256" {
		t.Fatalf("sse put %d hdr %v", code, hdr)
	}
	code, body, hdr := c.do("GET", "/b/enc.txt", "", nil)
	if code != 200 || body != "top secret payload" ||
		hdr.Get("x-amz-server-side-encryption") != "AES256" {
		t.Fatalf("sse get %d %q hdr %v", code, body, hdr)
	}
	// Range over decrypted plaintext.
	if code, body, _ := c.do("GET", "/b/enc.txt", "",
		map[string]string{"Range": "bytes=4-9"}); code != 206 || body != "secret" {
		t.Fatalf("sse range %d %q", code, body)
	}
	// List reports plaintext size.
	if code, body, _ := c.do("GET", "/b", "", nil); code != 200 ||
		!strings.Contains(body, "<Size>18</Size>") {
		t.Fatalf("sse list size %d %s", code, body)
	}
	// aws:kms is supported since v0.4.0 (see v040_test.go); DSSE is not.
	if code, _, _ := c.do("PUT", "/b/kms.txt", "x",
		map[string]string{"X-Amz-Server-Side-Encryption": "aws:kms"}); code != 200 {
		t.Fatalf("sse kms %d", code)
	}
	if code, _, _ := c.do("PUT", "/b/dsse.txt", "x",
		map[string]string{"X-Amz-Server-Side-Encryption": "aws:kms:dsse"}); code != 400 {
		t.Fatalf("sse dsse unsupported %d", code)
	}
	// At rest the stored bytes are ciphertext (unit-level check).
	s := &server{
		data: map[string]map[string]*object{}, versioning: map[string]bool{},
		versions: map[string]map[string][]*object{}, sseKey: key,
	}
	if _, err := s.putObjectOpts("b", "k", []byte("plaintext!"), "", "",
		putOpts{sse: true}); err != nil {
		t.Fatal(err)
	}
	stored := s.data["b"]["k"]
	if bytes.Contains(stored.data, []byte("plaintext")) || !stored.sse {
		t.Fatalf("stored object not encrypted: %q", stored.data)
	}
	obj, ok := s.getObject("b", "k", "")
	if !ok || string(obj.data) != "plaintext!" {
		t.Fatalf("decrypt round trip %v %q", ok, obj.data)
	}
	// Bad key length is a startup error.
	if _, err := ServeWithOptions("127.0.0.1:0", nil, Options{SSEKey: []byte("short")}); err == nil {
		t.Fatal("short SSEKey should error")
	}
}

func TestS3ListMultipartUploadsAndTagging(t *testing.T) {
	c := newS3(t, Options{})
	_, body1, _ := c.do("POST", "/b/one.bin?uploads", "", nil)
	_, body2, _ := c.do("POST", "/b/two.bin?uploads", "", nil)
	id1 := regexpUploadID(t, body1)
	id2 := regexpUploadID(t, body2)
	code, body, _ := c.do("GET", "/b?uploads", "", nil)
	if code != 200 || !strings.Contains(body, "ListMultipartUploadsResult") ||
		!strings.Contains(body, "<Key>one.bin</Key>") ||
		!strings.Contains(body, "<Key>two.bin</Key>") ||
		!strings.Contains(body, id1) || !strings.Contains(body, id2) {
		t.Fatalf("list uploads %d %s", code, body)
	}
	c.do("DELETE", "/b/one.bin?uploadId="+id1, "", nil)
	if code, body, _ := c.do("GET", "/b?uploads", "", nil); code != 200 ||
		strings.Contains(body, "one.bin") || !strings.Contains(body, "two.bin") {
		t.Fatalf("list uploads after abort %d %s", code, body)
	}
	c.do("DELETE", "/b/two.bin?uploadId="+id2, "", nil)

	// Tagging: header on PUT, then ?tagging CRUD.
	c.do("PUT", "/b/tagged.txt", "data", map[string]string{"X-Amz-Tagging": "env=prod&team=core"})
	if code, body, _ := c.do("GET", "/b/tagged.txt?tagging", "", nil); code != 200 ||
		!strings.Contains(body, "<Key>env</Key>") || !strings.Contains(body, "<Value>prod</Value>") ||
		!strings.Contains(body, "<Key>team</Key>") {
		t.Fatalf("get tagging %d %s", code, body)
	}
	tagXML := `<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet>` +
		`<Tag><Key>owner</Key><Value>sujit</Value></Tag></TagSet></Tagging>`
	if code, _, _ := c.do("PUT", "/b/tagged.txt?tagging", tagXML, nil); code != 200 {
		t.Fatalf("put tagging %d", code)
	}
	if code, body, _ := c.do("GET", "/b/tagged.txt?tagging", "", nil); code != 200 ||
		!strings.Contains(body, "sujit") || strings.Contains(body, "env") {
		t.Fatalf("get tagging after put %d %s", code, body)
	}
	if code, _, _ := c.do("DELETE", "/b/tagged.txt?tagging", "", nil); code != 204 {
		t.Fatalf("delete tagging %d", code)
	}
	if code, body, _ := c.do("GET", "/b/tagged.txt?tagging", "", nil); code != 200 ||
		strings.Contains(body, "<Tag>") {
		t.Fatalf("get tagging after delete %d %s", code, body)
	}
	if code, _, _ := c.do("GET", "/b/nope?tagging", "", nil); code != 404 {
		t.Fatalf("tagging missing key %d", code)
	}
}

func regexpUploadID(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, "<UploadId>")
	j := strings.Index(body, "</UploadId>")
	if i < 0 || j < 0 {
		t.Fatalf("no UploadId in %s", body)
	}
	return body[i+len("<UploadId>") : j]
}

func TestS3DeleteMarkersAndVersions(t *testing.T) {
	c := newS3(t, Options{})
	vc := `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<Status>Enabled</Status></VersioningConfiguration>`
	if code, _, _ := c.do("PUT", "/b?versioning", vc, nil); code != 200 {
		t.Fatalf("enable versioning %d", code)
	}
	_, _, h1 := c.do("PUT", "/b/doc.txt", "v1", nil)
	_, _, h2 := c.do("PUT", "/b/doc.txt", "v2", nil)
	v1, v2 := h1.Get("x-amz-version-id"), h2.Get("x-amz-version-id")
	if v1 == "" || v2 == "" || v1 == v2 {
		t.Fatalf("version ids %q %q", v1, v2)
	}
	// DELETE creates a marker.
	code, _, hdr := c.do("DELETE", "/b/doc.txt", "", nil)
	marker := hdr.Get("x-amz-version-id")
	if code != 204 || hdr.Get("x-amz-delete-marker") != "true" || marker == "" {
		t.Fatalf("delete marker %d hdr %v", code, hdr)
	}
	// Latest GET: 404 with marker headers.
	code, body, hdr := c.do("GET", "/b/doc.txt", "", nil)
	if code != 404 || hdr.Get("x-amz-delete-marker") != "true" ||
		hdr.Get("x-amz-version-id") != marker || !strings.Contains(body, "NoSuchKey") {
		t.Fatalf("get marker latest %d %s hdr %v", code, body, hdr)
	}
	// Prior versions still addressable; marker version itself 404s.
	if code, body, _ := c.do("GET", "/b/doc.txt?versionId="+v2, "", nil); code != 200 || body != "v2" {
		t.Fatalf("get v2 %d %q", code, body)
	}
	if code, body, _ := c.do("GET", "/b/doc.txt?versionId="+v1, "", nil); code != 200 || body != "v1" {
		t.Fatalf("get v1 %d %q", code, body)
	}
	if code, _, hdr := c.do("GET", "/b/doc.txt?versionId="+marker, "", nil); code != 404 ||
		hdr.Get("x-amz-delete-marker") != "true" {
		t.Fatalf("get marker version %d hdr %v", code, hdr)
	}
	// List excludes the marked key; ?versions shows all three.
	if code, body, _ := c.do("GET", "/b", "", nil); code != 200 ||
		strings.Contains(body, "doc.txt") {
		t.Fatalf("list with marker %d %s", code, body)
	}
	code, body, _ = c.do("GET", "/b?versions", "", nil)
	if code != 200 || !strings.Contains(body, "ListVersionsResult") ||
		strings.Count(body, "<Version>") != 2 ||
		strings.Count(body, "<DeleteMarker>") != 1 ||
		!strings.Contains(body, marker) || !strings.Contains(body, "<IsLatest>true</IsLatest>") {
		t.Fatalf("list versions %d %s", code, body)
	}
	// New PUT supersedes the marker.
	_, _, h3 := c.do("PUT", "/b/doc.txt", "v3", nil)
	v3 := h3.Get("x-amz-version-id")
	if code, body, _ := c.do("GET", "/b/doc.txt", "", nil); code != 200 || body != "v3" {
		t.Fatalf("get v3 %d %q", code, body)
	}
	// Permanently deleting v3 makes the marker current again.
	if code, _, _ := c.do("DELETE", "/b/doc.txt?versionId="+v3, "", nil); code != 204 {
		t.Fatalf("delete v3 %d", code)
	}
	if code, _, hdr := c.do("GET", "/b/doc.txt", "", nil); code != 404 ||
		hdr.Get("x-amz-delete-marker") != "true" {
		t.Fatalf("get after v3 permanent delete %d hdr %v", code, hdr)
	}
}

func TestS3WebsiteHosting(t *testing.T) {
	c := newS3(t, Options{})
	c.do("PUT", "/site/index.html", "<h1>home</h1>", map[string]string{"Content-Type": "text/html"})
	c.do("PUT", "/site/error.html", "<h1>lost</h1>", map[string]string{"Content-Type": "text/html"})
	c.do("PUT", "/site/docs/index.html", "<h1>docs</h1>", nil)
	if code, body, _ := c.do("GET", "/site?website", "", nil); code != 404 ||
		!strings.Contains(body, "NoSuchWebsiteConfiguration") {
		t.Fatalf("get missing website %d %s", code, body)
	}
	ws := `<WebsiteConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<IndexDocument><Suffix>index.html</Suffix></IndexDocument>` +
		`<ErrorDocument><Key>error.html</Key></ErrorDocument></WebsiteConfiguration>`
	if code, body, _ := c.do("PUT", "/site?website", ws, nil); code != 200 {
		t.Fatalf("put website %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/site?website", "", nil); code != 200 ||
		!strings.Contains(body, "<Suffix>index.html</Suffix>") ||
		!strings.Contains(body, "<Key>error.html</Key>") {
		t.Fatalf("get website %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/site/", "", nil); code != 200 || body != "<h1>home</h1>" {
		t.Fatalf("website root %d %q", code, body)
	}
	if code, body, _ := c.do("GET", "/site/docs/", "", nil); code != 200 || body != "<h1>docs</h1>" {
		t.Fatalf("website subdir index %d %q", code, body)
	}
	if code, body, _ := c.do("GET", "/site/nope", "", nil); code != 404 || body != "<h1>lost</h1>" {
		t.Fatalf("website error doc %d %q", code, body)
	}
	// Explicit list request still lists.
	if code, body, _ := c.do("GET", "/site?list-type=2", "", nil); code != 200 ||
		!strings.Contains(body, "ListBucketResult") {
		t.Fatalf("website list-type %d %s", code, body)
	}
	if code, _, _ := c.do("DELETE", "/site?website", "", nil); code != 204 {
		t.Fatalf("delete website %d", code)
	}
	if code, body, _ := c.do("GET", "/site/", "", nil); code != 200 ||
		!strings.Contains(body, "ListBucketResult") {
		t.Fatalf("root after website delete %d %s", code, body)
	}
}
