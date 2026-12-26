package http1

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

// maxRanges bounds a multi-range request; more ranges than this and
// the Range header is ignored (full 200 body), bounding response
// amplification from overlapping ranges.
const maxRanges = 64

// ApplyRanges is ApplyRange plus multi-range support (RFC 9110
// §14.2). A single satisfiable range returns the slice, the caller's
// contentType unchanged, and its Content-Range. Two or more ranges
// return a multipart/byteranges body: contentType is
// "multipart/byteranges; boundary=..." and contentRange is empty
// (each part carries its own Content-Type and Content-Range).
// Unsatisfiable ranges in a multi-range set are dropped; when none
// is satisfiable the result is 416 with Content-Range "bytes */SIZE"
// and an empty body. applied is false — send the full body with 200 —
// for absent, malformed, non-bytes, or over-long range sets. A
// contentType of "" is treated as the server default
// "text/plain; charset=utf-8" for the multipart parts.
func ApplyRanges(body []byte, rangeHeader, contentType string) (out []byte, outContentType, contentRange string, status int, applied bool) {
	spec := strings.TrimSpace(rangeHeader)
	unit, rest, ok := strings.Cut(spec, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(unit), "bytes") {
		return nil, "", "", 0, false
	}
	parts := strings.Split(rest, ",")
	if len(parts) > maxRanges {
		return nil, "", "", 0, false
	}
	if len(parts) == 1 {
		sliced, cr, st, ap := ApplyRange(body, rangeHeader)
		if !ap {
			return nil, "", "", 0, false
		}
		return sliced, contentType, cr, st, true
	}
	type part struct {
		data []byte
		cr   string
	}
	var sat []part
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, "", "", 0, false // malformed set: ignore Range
		}
		sliced, cr, st, ap := ApplyRange(body, "bytes="+p)
		if !ap {
			return nil, "", "", 0, false
		}
		if st == 416 {
			continue // unsatisfiable member: dropped per RFC 9110 §14.2
		}
		sat = append(sat, part{sliced, cr})
	}
	if len(sat) == 0 {
		return nil, contentType, fmt.Sprintf("bytes */%d", len(body)), 416, true
	}
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}
	boundary := multipartBoundary(body)
	var buf bytes.Buffer
	for _, p := range sat {
		fmt.Fprintf(&buf, "--%s\r\nContent-Type: %s\r\nContent-Range: %s\r\n\r\n",
			boundary, contentType, p.cr)
		buf.Write(p.data)
		buf.WriteString("\r\n")
	}
	fmt.Fprintf(&buf, "--%s--\r\n", boundary)
	return buf.Bytes(), "multipart/byteranges; boundary=" + boundary, "", 206, true
}

// multipartBoundary returns a random boundary that does not occur in
// body, so part payloads cannot forge a delimiter.
func multipartBoundary(body []byte) string {
	for {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			// crypto/rand failure is effectively impossible; fall
			// back to a fixed boundary still checked against body
			// by the loop only if it collides, so vary by length.
			for i := 0; ; i++ {
				b := fmt.Sprintf("sutra-boundary-%d-%d", len(body), i)
				if !bytes.Contains(body, []byte(b)) {
					return b
				}
			}
		}
		b := "sutra-" + hex.EncodeToString(raw[:])
		if !bytes.Contains(body, []byte(b)) {
			return b
		}
	}
}
