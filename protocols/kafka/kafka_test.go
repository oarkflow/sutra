package kafka

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestHeaderCodec(t *testing.T) {
	h := RequestHeader{APIKey: APIProduce, APIVersion: 3, CorrelationID: 42, ClientID: "sutra-test"}
	frame := EncodeRequest(h, []byte("body"))
	if int(binary.BigEndian.Uint32(frame[:4])) != len(frame)-4 {
		t.Fatal("bad length prefix")
	}
	got, body, err := DecodeHeader(frame[4:])
	if err != nil {
		t.Fatal(err)
	}
	if got != h || string(body) != "body" {
		t.Fatalf("header mismatch %+v body %q", got, body)
	}
	// Null client id.
	got, _, err = DecodeHeader(RequestHeader{APIKey: 18, ClientIDNull: true}.EncodeHeader())
	if err != nil || !got.ClientIDNull {
		t.Fatalf("null client id: %+v %v", got, err)
	}
	if _, _, err := DecodeHeader([]byte{0, 1, 2}); err == nil {
		t.Fatal("short header accepted")
	}
}

func TestRecordBatchCodec(t *testing.T) {
	recs := []Record{
		{Key: []byte("k1"), Value: []byte("v1"), Headers: map[string][]byte{"h": []byte("x")}},
		{Key: nil, Value: []byte("v2-longer-value")},
		{Key: []byte("k3"), Value: nil},
	}
	b := EncodeRecordBatch(recs)
	if b[16] != 2 {
		t.Fatalf("magic = %d, want 2", b[16])
	}
	rb, err := DecodeRecordBatch(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(rb.Records) != 3 {
		t.Fatalf("records = %d", len(rb.Records))
	}
	if string(rb.Records[0].Key) != "k1" || string(rb.Records[0].Value) != "v1" ||
		string(rb.Records[0].Headers["h"]) != "x" {
		t.Fatalf("record 0 mismatch: %+v", rb.Records[0])
	}
	if rb.Records[1].Key != nil || string(rb.Records[1].Value) != "v2-longer-value" {
		t.Fatalf("record 1 mismatch: %+v", rb.Records[1])
	}
	if rb.Records[2].Value != nil {
		t.Fatalf("record 2 value should be null: %+v", rb.Records[2])
	}
	// Tampering must fail the CRC check, not decode garbage.
	bad := append([]byte(nil), b...)
	bad[len(bad)-1] ^= 0xff
	if _, err := DecodeRecordBatch(bad); err == nil {
		t.Fatal("crc mismatch accepted")
	}
	if _, err := DecodeRecordBatch(b[:30]); err == nil {
		t.Fatal("truncated batch accepted")
	}
}

func TestServeApiVersions(t *testing.T) {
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

	req := EncodeRequest(RequestHeader{APIKey: APIApiVersions, APIVersion: 2,
		CorrelationID: 7, ClientID: "probe"}, nil)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	if corr := int32(binary.BigEndian.Uint32(frame[0:4])); corr != 7 {
		t.Fatalf("correlation = %d", corr)
	}
	body := frame[4:]
	if errCode := int16(binary.BigEndian.Uint16(body[0:2])); errCode != 0 {
		t.Fatalf("error code = %d", errCode)
	}
	count := int(binary.BigEndian.Uint32(body[2:6]))
	if count != len(advertisedAPIs) {
		t.Fatalf("api count = %d", count)
	}
	// Find ApiVersions entry and check its range.
	found := false
	off := 6
	for i := 0; i < count; i++ {
		key := int16(binary.BigEndian.Uint16(body[off:]))
		max := int16(binary.BigEndian.Uint16(body[off+4:]))
		if key == APIApiVersions && max == 3 {
			found = true
		}
		off += 6
	}
	if !found {
		t.Fatal("ApiVersions entry missing/wrong")
	}
	if throttle := binary.BigEndian.Uint32(body[off:]); throttle != 0 {
		t.Fatalf("throttle = %d", throttle)
	}
}
