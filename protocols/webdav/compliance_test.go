package webdav

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

type davClient struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func newDAV(t *testing.T) *davClient {
	t.Helper()
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &davClient{t: t, base: "http://" + ln.Addr().String(),
		hc: &http.Client{Timeout: 10 * time.Second}}
}

func (d *davClient) do(method, path, body string, headers map[string]string) (int, string, http.Header) {
	d.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, d.base+path, rd)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

const lockBody = `<?xml version="1.0"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>
<D:locktype><D:write/></D:locktype>
<D:owner><D:href>mailto:sujit@example.com</D:href></D:owner></D:lockinfo>`

func TestWebDAVLockUnlock(t *testing.T) {
	d := newDAV(t)
	if code, _, hdr := d.do("OPTIONS", "/", "", nil); code != 200 || !strings.Contains(hdr.Get("DAV"), "2") {
		t.Fatalf("options %d DAV=%s", code, hdr.Get("DAV"))
	}
	d.do("PUT", "/doc.txt", "v1", nil)

	code, body, hdr := d.do("LOCK", "/doc.txt", lockBody, map[string]string{"Timeout": "Second-600", "Depth": "0"})
	if code != 200 || !strings.Contains(body, "lockdiscovery") || !strings.Contains(body, "activelock") ||
		!strings.Contains(body, "exclusive") || !strings.Contains(body, "Second-") {
		t.Fatalf("lock %d %s", code, body)
	}
	m := regexp.MustCompile(`opaquelocktoken:[0-9a-f-]+`).FindString(body)
	if m == "" {
		t.Fatalf("no token in %s", body)
	}
	token := m
	if hdr.Get("Lock-Token") != "<"+token+">" {
		t.Fatalf("Lock-Token header %q", hdr.Get("Lock-Token"))
	}

	// Conflicting PUT/DELETE/second LOCK without token -> 423.
	if code, _, _ := d.do("PUT", "/doc.txt", "v2", nil); code != 423 {
		t.Fatalf("put locked %d", code)
	}
	if code, _, _ := d.do("DELETE", "/doc.txt", "", nil); code != 423 {
		t.Fatalf("delete locked %d", code)
	}
	if code, _, _ := d.do("LOCK", "/doc.txt", lockBody, nil); code != 423 {
		t.Fatalf("second lock %d", code)
	}
	// PUT with If token succeeds.
	if code, _, _ := d.do("PUT", "/doc.txt", "v2", map[string]string{"If": "(<" + token + ">)"}); code != 204 {
		t.Fatalf("put with token %d", code)
	}
	// PROPFIND shows lockdiscovery.
	if code, body, _ := d.do("PROPFIND", "/doc.txt", "", map[string]string{"Depth": "0"}); code != 207 ||
		!strings.Contains(body, "lockdiscovery") || !strings.Contains(body, token) {
		t.Fatalf("propfind lock %d %s", code, body)
	}
	// Refresh via empty-body LOCK + If.
	if code, body, _ := d.do("LOCK", "/doc.txt", "", map[string]string{
		"If": "(<" + token + ">)", "Timeout": "Second-900"}); code != 200 || !strings.Contains(body, token) {
		t.Fatalf("refresh %d %s", code, body)
	}
	// UNLOCK with wrong token fails, right token succeeds.
	if code, _, _ := d.do("UNLOCK", "/doc.txt", "", map[string]string{
		"Lock-Token": "<opaquelocktoken:00000000-0000-0000-0000-000000000000>"}); code != 409 {
		t.Fatalf("unlock wrong %d", code)
	}
	if code, _, _ := d.do("UNLOCK", "/doc.txt", "", map[string]string{"Lock-Token": "<" + token + ">"}); code != 204 {
		t.Fatalf("unlock %d", code)
	}
	if code, _, _ := d.do("PUT", "/doc.txt", "v3", nil); code != 204 {
		t.Fatalf("put after unlock %d", code)
	}
	// Depth-infinity lock on a collection covers children.
	d.do("MKCOL", "/dir", "", nil)
	d.do("PUT", "/dir/a.txt", "a", nil)
	code, body, _ = d.do("LOCK", "/dir", lockBody, nil) // default depth infinity
	if code != 200 {
		t.Fatalf("lock dir %d %s", code, body)
	}
	if code, _, _ := d.do("PUT", "/dir/a.txt", "b", nil); code != 423 {
		t.Fatalf("put under infinity lock %d", code)
	}
	if code, _, _ := d.do("DELETE", "/dir", "", nil); code != 423 {
		t.Fatalf("delete locked dir %d", code)
	}
}

func TestWebDAVPropPatch(t *testing.T) {
	d := newDAV(t)
	d.do("PUT", "/a.txt", "hello", nil)
	patch := `<?xml version="1.0"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:example">
<D:set><D:prop><Z:author>Sujit</Z:author><Z:rating>5</Z:rating></D:prop></D:set>
</D:propertyupdate>`
	code, body, _ := d.do("PROPPATCH", "/a.txt", patch, nil)
	if code != 207 || !strings.Contains(body, "multistatus") || !strings.Contains(body, "author") ||
		!strings.Contains(body, "200 OK") {
		t.Fatalf("proppatch %d %s", code, body)
	}
	code, body, _ = d.do("PROPFIND", "/a.txt", "", map[string]string{"Depth": "0"})
	if code != 207 || !strings.Contains(body, "Sujit") || !strings.Contains(body, "rating") {
		t.Fatalf("propfind custom %d %s", code, body)
	}
	// Remove one property.
	patch = `<?xml version="1.0"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:example">
<D:remove><D:prop><Z:rating/></D:prop></D:remove>
</D:propertyupdate>`
	if code, _, _ := d.do("PROPPATCH", "/a.txt", patch, nil); code != 207 {
		t.Fatalf("proppatch remove %d", code)
	}
	_, body, _ = d.do("PROPFIND", "/a.txt", "", map[string]string{"Depth": "0"})
	if strings.Contains(body, "rating") || !strings.Contains(body, "Sujit") {
		t.Fatalf("after remove %s", body)
	}
	if code, _, _ := d.do("PROPPATCH", "/nope.txt", patch, nil); code != 404 {
		t.Fatalf("proppatch missing %d", code)
	}
}

func TestWebDAVCopyMove(t *testing.T) {
	d := newDAV(t)
	d.do("MKCOL", "/src", "", nil)
	d.do("PUT", "/src/a.txt", "aaa", nil)
	d.do("MKCOL", "/src/sub", "", nil)
	d.do("PUT", "/src/sub/b.txt", "bbb", nil)

	// COPY depth infinity (absolute Destination URL).
	code, _, _ := d.do("COPY", "/src", "", map[string]string{"Destination": d.base + "/dst"})
	if code != 201 {
		t.Fatalf("copy %d", code)
	}
	if code, body, _ := d.do("GET", "/dst/sub/b.txt", "", nil); code != 200 || body != "bbb" {
		t.Fatalf("copied file %d %q", code, body)
	}
	// COPY onto existing with Overwrite: F -> 412; default T -> 204.
	if code, _, _ := d.do("COPY", "/src/a.txt", "", map[string]string{
		"Destination": d.base + "/dst/a.txt", "Overwrite": "F"}); code != 412 {
		t.Fatalf("copy overwrite F %d", code)
	}
	if code, _, _ := d.do("COPY", "/src/a.txt", "", map[string]string{
		"Destination": d.base + "/dst/a.txt"}); code != 204 {
		t.Fatalf("copy overwrite T %d", code)
	}
	// COPY Depth: 0 of a collection copies only the empty collection.
	if code, _, _ := d.do("COPY", "/src", "", map[string]string{
		"Destination": d.base + "/shallow", "Depth": "0"}); code != 201 {
		t.Fatalf("copy depth0 %d", code)
	}
	if code, _, _ := d.do("GET", "/shallow/a.txt", "", nil); code != 404 {
		t.Fatalf("shallow child should not exist %d", code)
	}
	// MOVE renames; source gone.
	if code, _, _ := d.do("MOVE", "/dst/a.txt", "", map[string]string{
		"Destination": d.base + "/moved.txt"}); code != 201 {
		t.Fatalf("move %d", code)
	}
	if code, _, _ := d.do("GET", "/dst/a.txt", "", nil); code != 404 {
		t.Fatalf("move source %d", code)
	}
	if code, body, _ := d.do("GET", "/moved.txt", "", nil); code != 200 || body != "aaa" {
		t.Fatalf("moved %d %q", code, body)
	}
	// MOVE a collection; missing Destination; missing parent.
	if code, _, _ := d.do("MOVE", "/src", "", map[string]string{"Destination": d.base + "/src2"}); code != 201 {
		t.Fatalf("move dir %d", code)
	}
	if code, body, _ := d.do("GET", "/src2/sub/b.txt", "", nil); code != 200 || body != "bbb" {
		t.Fatalf("moved dir file %d %q", code, body)
	}
	if code, _, _ := d.do("COPY", "/moved.txt", "", nil); code != 400 {
		t.Fatalf("copy no destination %d", code)
	}
	if code, _, _ := d.do("COPY", "/moved.txt", "", map[string]string{
		"Destination": d.base + "/no/such/parent/x.txt"}); code != 409 {
		t.Fatalf("copy missing parent %d", code)
	}
	if code, _, _ := d.do("COPY", "/nope", "", map[string]string{
		"Destination": d.base + "/x"}); code != 404 {
		t.Fatalf("copy missing source %d", code)
	}
}
