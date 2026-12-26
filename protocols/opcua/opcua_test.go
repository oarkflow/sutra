package opcua

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestHelloAckWire(t *testing.T) {
	hello := Hello{ProtocolVersion: 0, ReceiveBufferSize: 65536, SendBufferSize: 65536,
		MaxMessageSize: 0, MaxChunkCount: 0, EndpointURL: "opc.tcp://localhost:4840"}
	raw, err := EncodeHello(hello)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw[:3]) != "HEL" || raw[3] != 'F' {
		t.Fatalf("header = %q %q", raw[:3], raw[3])
	}
	if size := binary.LittleEndian.Uint32(raw[4:8]); int(size) != len(raw) {
		t.Fatalf("size field %d != len %d", size, len(raw))
	}
	if got := binary.LittleEndian.Uint32(raw[8+4 : 8+8]); got != 65536 {
		t.Fatalf("receive buffer on wire = %d", got)
	}
	back, err := DecodeHello(raw)
	if err != nil || back != hello {
		t.Fatalf("DecodeHello = %+v, %v", back, err)
	}

	ackRaw, err := EncodeAck(Hello{ReceiveBufferSize: 8192, SendBufferSize: 8192})
	if err != nil {
		t.Fatal(err)
	}
	if string(ackRaw[:3]) != "ACK" || len(ackRaw) != 28 {
		t.Fatalf("ack = %q len %d", ackRaw[:3], len(ackRaw))
	}
	ack, err := DecodeAck(ackRaw)
	if err != nil || ack.ReceiveBufferSize != 8192 {
		t.Fatalf("DecodeAck = %+v, %v", ack, err)
	}
	if _, err := DecodeHello(ackRaw); err == nil {
		t.Fatal("ACK accepted as HEL")
	}
}

func TestChunkCodecAndMalformed(t *testing.T) {
	raw, err := EncodeChunk(Chunk{Type: MsgMessage, Final: FinalChunk, Body: []byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{'M', 'S', 'G', 'C', 11, 0, 0, 0, 1, 2, 3}; !bytes.Equal(raw, want) {
		t.Fatalf("chunk = % x, want % x", raw, want)
	}
	c, err := DecodeChunk(raw)
	if err != nil || c.Type != "MSG" || c.Final != 'C' || !bytes.Equal(c.Body, []byte{1, 2, 3}) {
		t.Fatalf("DecodeChunk = %+v, %v", c, err)
	}
	for _, bad := range [][]byte{
		{},                                     // empty
		[]byte("HEL"),                          // truncated header
		[]byte("HELF\xff\xff\xff\xff"),         // absurd size
		append(append([]byte(nil), raw...), 0), // trailing byte
		[]byte("HELX\x08\x00\x00\x00"),         // bad final flag
		[]byte("heLF\x08\x00\x00\x00"),         // lowercase type
	} {
		if _, err := DecodeChunk(bad); err == nil {
			t.Fatalf("malformed chunk % x accepted", bad)
		}
	}
	if _, err := EncodeChunk(Chunk{Type: "TOOLONG", Final: 'F'}); err == nil {
		t.Fatal("bad type encoded")
	}
}
