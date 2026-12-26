package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

type s3Client struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func newS3(t *testing.T, opts Options) *s3Client {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &s3Client{t: t, base: "http://" + ln.Addr().String(),
		hc: &http.Client{Timeout: 10 * time.Second}}
}

func (c *s3Client) do(method, path, body string, headers map[string]string) (int, string, http.Header) {
	c.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestS3MultipartFlow(t *testing.T) {
	c := newS3(t, Options{})
	code, body, _ := c.do("POST", "/b/big.bin?uploads", "", nil)
	if code != 200 || !strings.Contains(body, "InitiateMultipartUploadResult") {
		t.Fatalf("create multipart %d %s", code, body)
	}
	uploadID := regexp.MustCompile(`<UploadId>([^<]+)</UploadId>`).FindStringSubmatch(body)[1]

	etags := map[int]string{}
	parts := map[int]string{2: "world", 1: "hello ", 3: "!"}
	for n, data := range parts {
		code, _, hdr := c.do("PUT", fmt.Sprintf("/b/big.bin?partNumber=%d&uploadId=%s", n, uploadID), data, nil)
		if code != 200 || hdr.Get("ETag") == "" {
			t.Fatalf("upload part %d: %d", n, code)
		}
		etags[n] = hdr.Get("ETag")
	}
	// ListParts.
	code, body, _ = c.do("GET", "/b/big.bin?uploadId="+uploadID, "", nil)
	if code != 200 || !strings.Contains(body, "ListPartsResult") ||
		strings.Count(body, "<Part>") != 3 || !strings.Contains(body, "<Size>6</Size>") {
		t.Fatalf("list parts %d %s", code, body)
	}
	// Complete with parts listed in order.
	complete := fmt.Sprintf(`<CompleteMultipartUpload>
<Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part>
<Part><PartNumber>2</PartNumber><ETag>%s</ETag></Part>
<Part><PartNumber>3</PartNumber><ETag>%s</ETag></Part>
</CompleteMultipartUpload>`, etags[1], etags[2], etags[3])
	code, body, _ = c.do("POST", "/b/big.bin?uploadId="+uploadID, complete, nil)
	if code != 200 || !strings.Contains(body, "CompleteMultipartUploadResult") ||
		!regexp.MustCompile(`<ETag>(?:&#34;|")[0-9a-f]{32}-3(?:&#34;|")</ETag>`).MatchString(body) {
		t.Fatalf("complete %d %s", code, body)
	}
	code, body, hdr := c.do("GET", "/b/big.bin", "", nil)
	if code != 200 || body != "hello world!" || !strings.HasSuffix(strings.Trim(hdr.Get("ETag"), `"`), "-3") {
		t.Fatalf("get assembled %d %q etag %s", code, body, hdr.Get("ETag"))
	}
	// Upload is gone after completion.
	if code, body, _ := c.do("GET", "/b/big.bin?uploadId="+uploadID, "", nil); code != 404 ||
		!strings.Contains(body, "NoSuchUpload") {
		t.Fatalf("list parts after complete %d %s", code, body)
	}
	// Abort flow.
	_, body, _ = c.do("POST", "/b/other?uploads", "", nil)
	uploadID = regexp.MustCompile(`<UploadId>([^<]+)</UploadId>`).FindStringSubmatch(body)[1]
	c.do("PUT", "/b/other?partNumber=1&uploadId="+uploadID, "x", nil)
	if code, _, _ := c.do("DELETE", "/b/other?uploadId="+uploadID, "", nil); code != 204 {
		t.Fatalf("abort %d", code)
	}
	if code, _, _ := c.do("PUT", "/b/other?partNumber=2&uploadId="+uploadID, "y", nil); code != 404 {
		t.Fatalf("part after abort %d", code)
	}
	if code, _, _ := c.do("GET", "/b/other", "", nil); code != 404 {
		t.Fatalf("aborted object exists %d", code)
	}
}

func presign(t *testing.T, method, host, path, access, secret string, signedAt time.Time, expires int) string {
	t.Helper()
	amzDate := signedAt.UTC().Format("20060102T150405Z")
	date := signedAt.UTC().Format("20060102")
	cred := fmt.Sprintf("%s/%s/us-east-1/s3/aws4_request", access, date)
	q := url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {cred},
		"X-Amz-Date":          {amzDate},
		"X-Amz-Expires":       {fmt.Sprint(expires)},
		"X-Amz-SignedHeaders": {"host"},
	}
	// Canonical query: sorted, AWS URI-encoded.
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		pairs = append(pairs, uriEncode(k)+"="+uriEncode(q.Get(k)))
	}
	canon := strings.Join([]string{
		method, path, strings.Join(pairs, "&"),
		"host:" + host + "\n", "host", "UNSIGNED-PAYLOAD",
	}, "\n")
	scope := date + "/us-east-1/s3/aws4_request"
	ch := sha256.Sum256([]byte(canon))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	hm := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	k := hm([]byte("AWS4"+secret), date)
	k = hm(k, "us-east-1")
	k = hm(k, "s3")
	k = hm(k, "aws4_request")
	q.Set("X-Amz-Signature", hex.EncodeToString(hm(k, sts)))
	return path + "?" + q.Encode()
}

func TestS3PresignedURL(t *testing.T) {
	const access, secret = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	c := newS3(t, Options{AccessKey: access, SecretKey: secret})
	host := strings.TrimPrefix(c.base, "http://")

	// Presigned PUT then presigned GET.
	putURL := presign(t, "PUT", host, "/b/k.txt", access, secret, time.Now(), 3600)
	if code, body, _ := c.do("PUT", putURL, "presigned-data", nil); code != 200 {
		t.Fatalf("presigned put %d %s", code, body)
	}
	getURL := presign(t, "GET", host, "/b/k.txt", access, secret, time.Now(), 3600)
	if code, body, _ := c.do("GET", getURL, "", nil); code != 200 || body != "presigned-data" {
		t.Fatalf("presigned get %d %q", code, body)
	}
	// Expired: signed 2h ago with 60s expiry.
	expURL := presign(t, "GET", host, "/b/k.txt", access, secret, time.Now().Add(-2*time.Hour), 60)
	if code, body, _ := c.do("GET", expURL, "", nil); code != 403 || !strings.Contains(body, "RequestExpired") {
		t.Fatalf("expired presigned %d %s", code, body)
	}
	// Tampered signature.
	badURL := presign(t, "GET", host, "/b/k.txt", access, "wrongsecret", time.Now(), 3600)
	if code, _, _ := c.do("GET", badURL, "", nil); code != 403 {
		t.Fatalf("bad signature %d", code)
	}
	// Unsigned still rejected.
	if code, _, _ := c.do("GET", "/b/k.txt", "", nil); code != 403 {
		t.Fatalf("unsigned %d", code)
	}
}

func TestS3CopyRangeDeleteMultiPagination(t *testing.T) {
	c := newS3(t, Options{})
	c.do("PUT", "/b/src.txt", "0123456789", map[string]string{"Content-Type": "text/plain"})

	// CopyObject.
	code, body, _ := c.do("PUT", "/b/dst.txt", "", map[string]string{"X-Amz-Copy-Source": "/b/src.txt"})
	if code != 200 || !strings.Contains(body, "CopyObjectResult") || !strings.Contains(body, "<ETag>") {
		t.Fatalf("copy %d %s", code, body)
	}
	if code, body, hdr := c.do("GET", "/b/dst.txt", "", nil); code != 200 || body != "0123456789" ||
		hdr.Get("Content-Type") != "text/plain" {
		t.Fatalf("copied %d %q ct=%s", code, body, hdr.Get("Content-Type"))
	}
	if code, _, _ := c.do("PUT", "/b/x", "", map[string]string{"X-Amz-Copy-Source": "/b/nope"}); code != 404 {
		t.Fatalf("copy missing %d", code)
	}

	// Range GETs.
	for rng, want := range map[string][2]string{
		"bytes=2-5":  {"2345", "bytes 2-5/10"},
		"bytes=7-":   {"789", "bytes 7-9/10"},
		"bytes=-3":   {"789", "bytes 7-9/10"},
		"bytes=0-99": {"0123456789", "bytes 0-9/10"},
	} {
		code, body, hdr := c.do("GET", "/b/src.txt", "", map[string]string{"Range": rng})
		if code != 206 || body != want[0] || hdr.Get("Content-Range") != want[1] {
			t.Fatalf("range %s: %d %q %s", rng, code, body, hdr.Get("Content-Range"))
		}
	}
	if code, _, hdr := c.do("GET", "/b/src.txt", "", map[string]string{"Range": "bytes=50-60"}); code != 416 ||
		hdr.Get("Content-Range") != "bytes */10" {
		t.Fatalf("range unsatisfiable %d %s", code, hdr.Get("Content-Range"))
	}

	// Pagination: 5 keys, page size 2.
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		c.do("PUT", "/page/"+k, k, nil)
	}
	code, body, _ = c.do("GET", "/page?list-type=2&max-keys=2", "", nil)
	if code != 200 || !strings.Contains(body, "<IsTruncated>true</IsTruncated>") ||
		!strings.Contains(body, "<Key>a</Key>") || !strings.Contains(body, "<Key>b</Key>") ||
		strings.Contains(body, "<Key>c</Key>") {
		t.Fatalf("page1 %d %s", code, body)
	}
	token := regexp.MustCompile(`<NextContinuationToken>([^<]+)</NextContinuationToken>`).FindStringSubmatch(body)[1]
	code, body, _ = c.do("GET", "/page?list-type=2&max-keys=2&continuation-token="+url.QueryEscape(token), "", nil)
	if !strings.Contains(body, "<Key>c</Key>") || !strings.Contains(body, "<Key>d</Key>") ||
		!strings.Contains(body, "<IsTruncated>true</IsTruncated>") {
		t.Fatalf("page2 %s", body)
	}
	token = regexp.MustCompile(`<NextContinuationToken>([^<]+)</NextContinuationToken>`).FindStringSubmatch(body)[1]
	code, body, _ = c.do("GET", "/page?list-type=2&max-keys=2&continuation-token="+url.QueryEscape(token), "", nil)
	if !strings.Contains(body, "<Key>e</Key>") || !strings.Contains(body, "<IsTruncated>false</IsTruncated>") {
		t.Fatalf("page3 %s", body)
	}
	// start-after.
	code, body, _ = c.do("GET", "/page?list-type=2&start-after=c", "", nil)
	if strings.Contains(body, "<Key>c</Key>") || !strings.Contains(body, "<Key>d</Key>") ||
		!strings.Contains(body, "<StartAfter>c</StartAfter>") {
		t.Fatalf("start-after %s", body)
	}

	// DeleteObjects multi.
	del := `<Delete><Object><Key>a</Key></Object><Object><Key>b</Key></Object><Object><Key>zzz</Key></Object></Delete>`
	code, body, _ = c.do("POST", "/page?delete", del, nil)
	if code != 200 || !strings.Contains(body, "DeleteResult") || strings.Count(body, "<Deleted>") != 3 {
		t.Fatalf("delete multi %d %s", code, body)
	}
	if code, _, _ := c.do("GET", "/page/a", "", nil); code != 404 {
		t.Fatalf("deleted a %d", code)
	}
	if code, _, _ := c.do("GET", "/page/c", "", nil); code != 200 {
		t.Fatalf("c should remain %d", code)
	}
}

func TestS3VirtualHostAndVersioning(t *testing.T) {
	c := newS3(t, Options{VirtualHostSuffix: "s3.test"})
	vh := map[string]string{"Host": "mybucket.s3.test"}
	if code, body, _ := c.do("PUT", "/dir/key.txt", "vh-data", vh); code != 200 {
		t.Fatalf("vh put %d %s", code, body)
	}
	if code, body, _ := c.do("GET", "/dir/key.txt", "", vh); code != 200 || body != "vh-data" {
		t.Fatalf("vh get %d %q", code, body)
	}
	if code, body, _ := c.do("GET", "/", "", vh); code != 200 ||
		!strings.Contains(body, "<Name>mybucket</Name>") || !strings.Contains(body, "<Key>dir/key.txt</Key>") {
		t.Fatalf("vh list %d %s", code, body)
	}
	// Same object reachable path-style.
	if code, body, _ := c.do("GET", "/mybucket/dir/key.txt", "", nil); code != 200 || body != "vh-data" {
		t.Fatalf("path-style same object %d %q", code, body)
	}

	// Versioning subset.
	code, _, _ := c.do("PUT", "/vb?versioning", `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`, nil)
	if code != 200 {
		t.Fatalf("put versioning %d", code)
	}
	if code, body, _ := c.do("GET", "/vb?versioning", "", nil); code != 200 ||
		!strings.Contains(body, "<Status>Enabled</Status>") {
		t.Fatalf("get versioning %d %s", code, body)
	}
	_, _, hdr1 := c.do("PUT", "/vb/k", "first", nil)
	vid1 := hdr1.Get("x-amz-version-id")
	_, _, hdr2 := c.do("PUT", "/vb/k", "second", nil)
	vid2 := hdr2.Get("x-amz-version-id")
	if vid1 == "" || vid2 == "" || vid1 == vid2 {
		t.Fatalf("version ids %q %q", vid1, vid2)
	}
	if code, body, _ := c.do("GET", "/vb/k", "", nil); code != 200 || body != "second" {
		t.Fatalf("current version %d %q", code, body)
	}
	if code, body, _ := c.do("GET", "/vb/k?versionId="+url.QueryEscape(vid1), "", nil); code != 200 || body != "first" {
		t.Fatalf("old version %d %q", code, body)
	}
	if code, _, _ := c.do("GET", "/vb/k?versionId=nope", "", nil); code != 404 {
		t.Fatalf("bad version %d", code)
	}
}
