package webdav

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestWebDAV(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String()
	do := func(method, path, body string) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := do("MKCOL", "/docs", ""); code != 201 {
		t.Fatalf("mkcol %d", code)
	}
	if code, _ := do("PUT", "/docs/a.txt", "hello"); code != 201 {
		t.Fatalf("put %d", code)
	}
	if code, body := do("GET", "/docs/a.txt", ""); code != 200 || body != "hello" {
		t.Fatalf("get %d %q", code, body)
	}
	code, body := do("PROPFIND", "/docs", "")
	if code != 207 || !strings.Contains(body, "a.txt") || !strings.Contains(body, "multistatus") {
		t.Fatalf("propfind %d %s", code, body)
	}
	if code, _ := do("DELETE", "/docs/a.txt", ""); code != 204 {
		t.Fatalf("delete %d", code)
	}
	if code, _ := do("GET", "/docs/a.txt", ""); code != 404 {
		t.Fatalf("get deleted %d", code)
	}
}
