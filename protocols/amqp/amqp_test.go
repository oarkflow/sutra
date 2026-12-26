package amqp

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestFrameCodec(t *testing.T) {
	b := EncodeMethodFrame(0, ClassConnection, MethodOpen, []byte{1, '/'})
	if b[len(b)-1] != FrameEnd {
		t.Fatal("missing frame-end octet")
	}
	f, err := DecodeFrame(b)
	if err != nil {
		t.Fatal(err)
	}
	classID, methodID, args, err := ParseMethod(f)
	if err != nil || classID != 10 || methodID != 40 || string(args) != "\x01/" {
		t.Fatalf("method = %d/%d args %q err %v", classID, methodID, args, err)
	}
	bad := append([]byte(nil), b...)
	bad[len(bad)-1] = 0x00
	if _, err := DecodeFrame(bad); err == nil {
		t.Fatal("bad frame-end accepted")
	}
	if _, err := DecodeFrame(b[:5]); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestServeHandshake(t *testing.T) {
	opened := make(chan string, 1)
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation == "session.open" {
			opened <- in.Target
		}
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write(ProtocolHeader); err != nil {
		t.Fatal(err)
	}
	// connection.start
	f, err := ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	classID, methodID, args, err := ParseMethod(f)
	if err != nil || classID != 10 || methodID != MethodStart {
		t.Fatalf("expected connection.start, got %d/%d %v", classID, methodID, err)
	}
	if args[0] != 0 || args[1] != 9 {
		t.Fatalf("start version = %d.%d", args[0], args[1])
	}
	// start-ok: empty table, PLAIN, response, en_US (server ignores body).
	startOK := binary.BigEndian.AppendUint32(nil, 0)
	startOK = appendLongStr(startOK, "PLAIN")
	startOK = appendLongStr(startOK, "\x00guest\x00guest")
	startOK = appendLongStr(startOK, "en_US")
	if _, err := c.Write(EncodeMethodFrame(0, ClassConnection, MethodStartOK, startOK)); err != nil {
		t.Fatal(err)
	}
	// connection.tune
	f, err = ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	_, methodID, args, err = ParseMethod(f)
	if err != nil || methodID != MethodTune {
		t.Fatalf("expected tune, got method %d %v", methodID, err)
	}
	if chMax := binary.BigEndian.Uint16(args[0:2]); chMax != 2047 {
		t.Fatalf("channel-max = %d", chMax)
	}
	if frameMax := binary.BigEndian.Uint32(args[2:6]); frameMax != 131072 {
		t.Fatalf("frame-max = %d", frameMax)
	}
	// tune-ok + open("/")
	if _, err := c.Write(EncodeMethodFrame(0, ClassConnection, MethodTuneOK,
		EncodeConnectionTune(2047, 131072, 60))); err != nil {
		t.Fatal(err)
	}
	openArgs := appendShortStr(nil, "/")
	openArgs = appendShortStr(openArgs, "")
	openArgs = append(openArgs, 0) // insist bit packed in octet
	if _, err := c.Write(EncodeMethodFrame(0, ClassConnection, MethodOpen, openArgs)); err != nil {
		t.Fatal(err)
	}
	f, err = ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	_, methodID, _, err = ParseMethod(f)
	if err != nil || methodID != MethodOpenOK {
		t.Fatalf("expected open-ok, got method %d %v", methodID, err)
	}
	select {
	case vhost := <-opened:
		if vhost != "/" {
			t.Fatalf("vhost = %q", vhost)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not see session.open")
	}
	// close -> close-ok
	closeArgs := binary.BigEndian.AppendUint16(nil, 200)
	closeArgs = appendShortStr(closeArgs, "bye")
	closeArgs = binary.BigEndian.AppendUint16(closeArgs, 0)
	closeArgs = binary.BigEndian.AppendUint16(closeArgs, 0)
	if _, err := c.Write(EncodeMethodFrame(0, ClassConnection, MethodClose, closeArgs)); err != nil {
		t.Fatal(err)
	}
	f, err = ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	_, methodID, _, _ = ParseMethod(f)
	if methodID != MethodCloseOK {
		t.Fatalf("expected close-ok, got %d", methodID)
	}
}

func TestBadProtocolHeader(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("AMQP\x00\x00\x08\x00")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(ProtocolHeader) {
		t.Fatalf("expected protocol header reply, got %q", buf)
	}
}
