package s3

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func raw(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, req)
	b, _ := io.ReadAll(bufio.NewReader(c))
	return string(b)
}

func TestObjectCRUDRaw(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	resp := raw(t, addr, "PUT /bucket/dir/key.txt HTTP/1.1\r\nHost: "+addr+"\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhello")
	if !strings.Contains(resp, "200") || !strings.Contains(strings.ToLower(resp), "etag") {
		t.Fatalf("put: %s", resp)
	}
	resp = raw(t, addr, "GET /bucket/dir/key.txt HTTP/1.1\r\nHost: "+addr+"\r\nConnection: close\r\n\r\n")
	if !strings.HasSuffix(resp, "hello") {
		t.Fatalf("get: %s", resp)
	}
	resp = raw(t, addr, "GET /bucket HTTP/1.1\r\nHost: "+addr+"\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "<Key>dir/key.txt</Key>") || !strings.Contains(resp, "ListBucketResult") {
		t.Fatalf("list: %s", resp)
	}
	resp = raw(t, addr, "GET /bucket/nope HTTP/1.1\r\nHost: "+addr+"\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "404") || !strings.Contains(resp, "<Code>NoSuchKey</Code>") {
		t.Fatalf("missing: %s", resp)
	}
	resp = raw(t, addr, "DELETE /bucket/dir/key.txt HTTP/1.1\r\nHost: "+addr+"\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "204") {
		t.Fatalf("delete: %s", resp)
	}
}

func sign(method, host, path, date, amzDate, access, secret string, body []byte) string {
	payloadHashB := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadHashB[:])
	canon := strings.Join([]string{
		method, path, "",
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
	k := hm([]byte("AWS4"+secret), date)
	k = hm(k, "us-east-1")
	k = hm(k, "s3")
	k = hm(k, "aws4_request")
	sig := hex.EncodeToString(hm(k, sts))
	return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s", access, scope, sig)
}

func TestSigV4(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{AccessKey: "AKIDEXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	body := []byte("data")
	amzDate := "20261225T000000Z"
	date := "20261225"
	auth := sign("PUT", addr, "/b/k", date, amzDate, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", body)
	ph := sha256.Sum256(body)
	req, _ := http.NewRequest("PUT", "http://"+addr+"/b/k", strings.NewReader("data"))
	req.Header.Set("Authorization", auth)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(ph[:]))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("signed put status %d", resp.StatusCode)
	}
	// Unsigned must be rejected.
	resp2, err := http.Get("http://" + addr + "/b/k")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 403 || !strings.Contains(string(b), "SignatureDoesNotMatch") {
		t.Fatalf("unsigned: %d %s", resp2.StatusCode, b)
	}
}
