package webdav

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestWebDAVDeltaV(t *testing.T) {
	d := newDAV(t)
	d.do("PUT", "/doc.txt", "v1-content", nil)
	// CHECKOUT before VERSION-CONTROL is refused.
	if code, body, _ := d.do("CHECKOUT", "/doc.txt", "", nil); code != 403 ||
		!strings.Contains(body, "must-be-version-controlled") {
		t.Fatalf("checkout unversioned %d %s", code, body)
	}
	if code, _, hdr := d.do("VERSION-CONTROL", "/doc.txt", "", nil); code != 200 ||
		hdr.Get("Location") != "/__version_history__/doc.txt" {
		t.Fatalf("version-control %d hdr=%v", code, hdr)
	}
	// Checked-in resource is immutable.
	if code, body, _ := d.do("PUT", "/doc.txt", "sneaky", nil); code != 403 ||
		!strings.Contains(body, "must-be-checked-out") {
		t.Fatalf("put checked-in %d %s", code, body)
	}
	if code, _, _ := d.do("DELETE", "/doc.txt", "", nil); code != 403 {
		t.Fatalf("delete checked-in %d", code)
	}
	// PROPFIND advertises checked-in + version-history.
	if code, body, _ := d.do("PROPFIND", "/doc.txt", "", map[string]string{"Depth": "0"}); code != 207 ||
		!strings.Contains(body, "<D:checked-in>") ||
		!strings.Contains(body, "/__version_history__/doc.txt/1") ||
		!strings.Contains(body, "<D:version-history>") {
		t.Fatalf("propfind versioned %d %s", code, body)
	}
	// OPTIONS advertises DeltaV.
	if _, _, hdr := d.do("OPTIONS", "/doc.txt", "", nil); !strings.Contains(hdr.Get("DAV"), "version-control") ||
		!strings.Contains(hdr.Get("Allow"), "CHECKIN") {
		t.Fatalf("options DAV=%q Allow=%q", hdr.Get("DAV"), hdr.Get("Allow"))
	}
	// Checkout -> edit -> checkin creates version 2.
	if code, _, _ := d.do("CHECKOUT", "/doc.txt", "", nil); code != 200 {
		t.Fatalf("checkout %d", code)
	}
	if code, _, _ := d.do("CHECKOUT", "/doc.txt", "", nil); code != 403 {
		t.Fatalf("double checkout %d", code)
	}
	if code, _, _ := d.do("PUT", "/doc.txt", "v2-content", nil); code != 204 {
		t.Fatalf("put checked-out %d", code)
	}
	code, _, hdr := d.do("CHECKIN", "/doc.txt", "", nil)
	if code != 201 || hdr.Get("Location") != "/__version_history__/doc.txt/2" {
		t.Fatalf("checkin %d hdr=%v", code, hdr)
	}
	if code, _, _ := d.do("CHECKIN", "/doc.txt", "", nil); code != 403 {
		t.Fatalf("checkin not checked out %d", code)
	}
	// Version resources serve historical content.
	if code, body, _ := d.do("GET", "/__version_history__/doc.txt/1", "", nil); code != 200 || body != "v1-content" {
		t.Fatalf("get v1 %d %q", code, body)
	}
	if code, body, _ := d.do("GET", "/__version_history__/doc.txt/2", "", nil); code != 200 || body != "v2-content" {
		t.Fatalf("get v2 %d %q", code, body)
	}
	if code, _, _ := d.do("GET", "/__version_history__/doc.txt/3", "", nil); code != 404 {
		t.Fatalf("get v3 %d", code)
	}
	if code, _, _ := d.do("PUT", "/__version_history__/doc.txt/1", "x", nil); code != 405 {
		t.Fatalf("put version history %d", code)
	}
	// History PROPFIND lists versions.
	if code, body, _ := d.do("PROPFIND", "/__version_history__/doc.txt", "",
		map[string]string{"Depth": "1"}); code != 207 ||
		!strings.Contains(body, "<D:version-history/>") ||
		!strings.Contains(body, "<D:version-name>1</D:version-name>") ||
		!strings.Contains(body, "<D:version-name>2</D:version-name>") {
		t.Fatalf("propfind history %d %s", code, body)
	}
	// REPORT version-tree with predecessor-set.
	report := `<?xml version="1.0"?><D:version-tree xmlns:D="DAV:"><D:prop>` +
		`<D:version-name/><D:predecessor-set/></D:prop></D:version-tree>`
	if code, body, _ := d.do("REPORT", "/doc.txt", report, nil); code != 207 ||
		!strings.Contains(body, "<D:version-set>") ||
		!strings.Contains(body, "<D:predecessor-set><D:href>/__version_history__/doc.txt/1</D:href>") {
		t.Fatalf("report version-tree %d %s", code, body)
	}
	if code, _, _ := d.do("REPORT", "/doc.txt", `<D:expand-property xmlns:D="DAV:"/>`, nil); code != 403 {
		t.Fatalf("report unsupported %d", code)
	}
	// UNCHECKOUT discards working changes.
	d.do("CHECKOUT", "/doc.txt", "", nil)
	d.do("PUT", "/doc.txt", "discarded", nil)
	if code, _, _ := d.do("UNCHECKOUT", "/doc.txt", "", nil); code != 200 {
		t.Fatalf("uncheckout %d", code)
	}
	if code, body, _ := d.do("GET", "/doc.txt", "", nil); code != 200 || body != "v2-content" {
		t.Fatalf("get after uncheckout %d %q", code, body)
	}
	// Nested path history resolution.
	d.do("MKCOL", "/sub", "", nil)
	d.do("PUT", "/sub/nested.txt", "n1", nil)
	d.do("VERSION-CONTROL", "/sub/nested.txt", "", nil)
	if code, body, _ := d.do("GET", "/__version_history__/sub/nested.txt/1", "", nil); code != 200 || body != "n1" {
		t.Fatalf("nested version %d %q", code, body)
	}
}

func TestWebDAVDeltaVAutoVersion(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{AutoVersion: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	d := &davClient{t: t, base: "http://" + ln.Addr().String(),
		hc: &http.Client{Timeout: 10 * time.Second}}
	d.do("PUT", "/auto.txt", "a1", nil)
	d.do("VERSION-CONTROL", "/auto.txt", "", nil)
	// PUT to checked-in resource auto check-out/in as version 2.
	if code, _, _ := d.do("PUT", "/auto.txt", "a2", nil); code != 204 {
		t.Fatalf("auto-version put %d", code)
	}
	if code, body, _ := d.do("GET", "/__version_history__/auto.txt/1", "", nil); code != 200 || body != "a1" {
		t.Fatalf("auto v1 %d %q", code, body)
	}
	if code, body, _ := d.do("GET", "/__version_history__/auto.txt/2", "", nil); code != 200 || body != "a2" {
		t.Fatalf("auto v2 %d %q", code, body)
	}
	if code, body, _ := d.do("GET", "/auto.txt", "", nil); code != 200 || body != "a2" {
		t.Fatalf("auto current %d %q", code, body)
	}
}
