package webdav

import (
	"regexp"
	"strings"
	"testing"
)

const sharedLockBody = `<?xml version="1.0"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope>
<D:locktype><D:write/></D:locktype>
<D:owner><D:href>mailto:shared@example.com</D:href></D:owner></D:lockinfo>`

func lockToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`opaquelocktoken:[0-9a-f-]+`).FindString(body)
	if m == "" {
		t.Fatalf("no lock token in %s", body)
	}
	return m
}

func TestWebDAVSharedLocks(t *testing.T) {
	d := newDAV(t)
	d.do("PUT", "/shared.txt", "v1", nil)

	// Two shared holders coexist.
	code, body, _ := d.do("LOCK", "/shared.txt", sharedLockBody, map[string]string{"Depth": "0"})
	if code != 200 || !strings.Contains(body, "<D:shared/>") {
		t.Fatalf("shared lock 1: %d %s", code, body)
	}
	tok1 := lockToken(t, body)
	code, body, _ = d.do("LOCK", "/shared.txt", sharedLockBody, map[string]string{"Depth": "0"})
	if code != 200 {
		t.Fatalf("shared lock 2: %d %s", code, body)
	}
	tok2 := lockToken(t, body)
	if tok1 == tok2 {
		t.Fatal("shared holders must get distinct tokens")
	}

	// Exclusive conflicts with shared holders.
	if code, _, _ := d.do("LOCK", "/shared.txt", lockBody, map[string]string{"Depth": "0"}); code != 423 {
		t.Fatalf("exclusive over shared: %d", code)
	}
	// PUT without any token -> 423; with either shared token -> ok.
	if code, _, _ := d.do("PUT", "/shared.txt", "v2", nil); code != 423 {
		t.Fatalf("put shared-locked no token: %d", code)
	}
	if code, _, _ := d.do("PUT", "/shared.txt", "v2",
		map[string]string{"If": "(<" + tok2 + ">)"}); code != 204 {
		t.Fatalf("put with shared token: %d", code)
	}

	// PROPFIND: lockdiscovery lists both activelocks; supportedlock
	// advertises exclusive and shared.
	code, body, _ = d.do("PROPFIND", "/shared.txt", "", map[string]string{"Depth": "0"})
	if code != 207 || strings.Count(body, "<D:activelock>") != 2 ||
		!strings.Contains(body, tok1) || !strings.Contains(body, tok2) ||
		!strings.Contains(body, "<D:supportedlock>") ||
		!strings.Contains(body, "<D:exclusive/>") || !strings.Contains(body, "<D:shared/>") {
		t.Fatalf("propfind shared locks: %d %s", code, body)
	}

	// Unlock one holder; the other still gates writes.
	if code, _, _ := d.do("UNLOCK", "/shared.txt", "",
		map[string]string{"Lock-Token": "<" + tok1 + ">"}); code != 204 {
		t.Fatalf("unlock shared 1: %d", code)
	}
	if code, _, _ := d.do("PUT", "/shared.txt", "v3", nil); code != 423 {
		t.Fatalf("put after one unlock: %d", code)
	}
	if code, _, _ := d.do("UNLOCK", "/shared.txt", "",
		map[string]string{"Lock-Token": "<" + tok2 + ">"}); code != 204 {
		t.Fatalf("unlock shared 2: %d", code)
	}
	if code, _, _ := d.do("PUT", "/shared.txt", "v3", nil); code != 204 {
		t.Fatalf("put after all unlock: %d", code)
	}

	// Shared conflicts with an existing exclusive lock.
	code, body, _ = d.do("LOCK", "/shared.txt", lockBody, map[string]string{"Depth": "0"})
	if code != 200 {
		t.Fatalf("exclusive lock: %d %s", code, body)
	}
	tokX := lockToken(t, body)
	if code, _, _ := d.do("LOCK", "/shared.txt", sharedLockBody, map[string]string{"Depth": "0"}); code != 423 {
		t.Fatalf("shared over exclusive: %d", code)
	}
	d.do("UNLOCK", "/shared.txt", "", map[string]string{"Lock-Token": "<" + tokX + ">"})
}

func TestWebDAVIfHeaderGrammar(t *testing.T) {
	d := newDAV(t)
	d.do("PUT", "/doc.txt", "hello", nil)
	_, _, hdr := d.do("GET", "/doc.txt", "", nil)
	etag := hdr.Get("ETag")
	if etag == "" {
		t.Fatal("GET must return ETag")
	}
	code, body, _ := d.do("LOCK", "/doc.txt", lockBody, map[string]string{"Depth": "0"})
	if code != 200 {
		t.Fatalf("lock %d", code)
	}
	token := lockToken(t, body)

	put := func(ifHeader string) int {
		code, _, _ := d.do("PUT", "/doc.txt", "x", map[string]string{"If": ifHeader})
		return code
	}
	// Untagged token list.
	if c := put("(<" + token + ">)"); c != 204 {
		t.Fatalf("untagged token If: %d", c)
	}
	// Tagged list naming the resource (full URL form).
	if c := put("<" + d.base + "/doc.txt> (<" + token + ">)"); c != 204 {
		t.Fatalf("tagged token If: %d", c)
	}
	// OR of lists: first fails, second succeeds.
	if c := put("(<opaquelocktoken:bogus>) (<" + token + ">)"); c != 204 {
		t.Fatalf("OR lists If: %d", c)
	}
	// AND within a list: token + matching etag (etag of current "x").
	_, _, hdr = d.do("GET", "/doc.txt", "", nil)
	etag = hdr.Get("ETag")
	if c := put("(<" + token + "> [" + etag + "])"); c != 204 {
		t.Fatalf("token+etag AND If: %d", c)
	}
	// AND with wrong etag fails the whole If -> 412.
	if c := put("(<" + token + "> [\"deadbeef\"])"); c != 412 {
		t.Fatalf("token+wrong etag If: %d", c)
	}
	// Not <bogus> is true; combined with the real token succeeds.
	if c := put("(Not <opaquelocktoken:bogus> <" + token + ">)"); c != 204 {
		t.Fatalf("Not bogus If: %d", c)
	}
	// Not <real token> is false -> 412.
	if c := put("(Not <" + token + ">)"); c != 412 {
		t.Fatalf("Not real token If: %d", c)
	}
	// Wrong token alone -> If false -> 412.
	if c := put("(<opaquelocktoken:bogus>)"); c != 412 {
		t.Fatalf("wrong token If: %d", c)
	}
	// Etag-only condition on an unlocked resource.
	d.do("PUT", "/free.txt", "data", nil)
	_, _, hdr = d.do("GET", "/free.txt", "", nil)
	freeEtag := hdr.Get("ETag")
	if code, _, _ := d.do("PUT", "/free.txt", "data2",
		map[string]string{"If": "([" + freeEtag + "])"}); code != 204 {
		t.Fatalf("etag If put: %d", code)
	}
	if code, _, _ := d.do("PUT", "/free.txt", "data3",
		map[string]string{"If": "([\"stale\"]) "}); code != 412 {
		t.Fatalf("stale etag If put: %d", code)
	}
	// GET with If etag condition.
	if code, _, _ := d.do("GET", "/free.txt", "",
		map[string]string{"If": "([\"stale\"])"}); code != 412 {
		t.Fatalf("get stale etag If: %d", code)
	}
	// Tagged list for a different resource does not gate this request,
	// but the lock still requires a token: no token submitted -> 423.
	if c := put("<" + d.base + "/other.txt> (<" + token + ">)"); c != 423 {
		t.Fatalf("tagged-other If on locked put: %d", c)
	}
	d.do("UNLOCK", "/doc.txt", "", map[string]string{"Lock-Token": "<" + token + ">"})
}
