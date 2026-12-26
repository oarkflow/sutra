package grpc

import (
	"bytes"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func TestFrameRoundTrip(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	buf.Write(EncodeFrame([]byte("hello"), false))
	buf.Write(EncodeFrame(nil, true))
	msg, comp, err := DecodeFrame(buf)
	if err != nil || comp || string(msg) != "hello" {
		t.Fatalf("%q %v %v", msg, comp, err)
	}
	msg, comp, err = DecodeFrame(buf)
	if err != nil || !comp || len(msg) != 0 {
		t.Fatalf("%q %v %v", msg, comp, err)
	}
}

func TestFrameMalformed(t *testing.T) {
	if _, _, err := DecodeFrame(bytes.NewReader([]byte{2, 0, 0, 0, 0})); err == nil {
		t.Fatal("expected error for bad flag")
	}
	if _, _, err := DecodeFrame(bytes.NewReader([]byte{0, 0xFF, 0xFF, 0xFF, 0xFF})); err == nil {
		t.Fatal("expected error for oversized")
	}
	if _, _, err := DecodeFrame(bytes.NewReader([]byte{0, 0, 0})); err == nil {
		t.Fatal("expected error for truncated")
	}
}

func TestStatusTrailer(t *testing.T) {
	md := EncodeStatusTrailer(NotFound, "no such %thing\n")
	code, msg, err := ParseStatusTrailer(md)
	if err != nil || code != NotFound || msg != "no such %thing\n" {
		t.Fatalf("%d %q %v", code, msg, err)
	}
	if MapCanonicalError(kernel.ErrNotFound) != NotFound {
		t.Fatal("mapping")
	}
	if StatusName(OK) != "OK" || StatusName(99) != "UNKNOWN" {
		t.Fatal("names")
	}
}
