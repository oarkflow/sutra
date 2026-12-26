package bgp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestCodecRoundTrip(t *testing.T) {
	open := &Message{Type: TypeOpen, Open: &Open{Version: 4, ASN: 64512, HoldTime: 180,
		RouterID: [4]byte{10, 0, 0, 1}, OptParams: []byte{2, 6, 1, 4, 0, 0, 0xfb, 0xf0}}}
	b, err := EncodeMessage(open)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if b[i] != 0xff {
			t.Fatalf("marker byte %d = %x", i, b[i])
		}
	}
	got, err := DecodeMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Open.ASN != 64512 || got.Open.HoldTime != 180 || got.Open.RouterID != open.Open.RouterID ||
		string(got.Open.OptParams) != string(open.Open.OptParams) {
		t.Fatalf("open mismatch: %+v", got.Open)
	}

	upd := &Message{Type: TypeUpdate, Update: &Update{
		Withdrawn: []byte{24, 192, 168, 1}, PathAttrs: []byte{0x40, 1, 1, 0}, NLRI: []byte{24, 10, 0, 0}}}
	b, err = EncodeMessage(upd)
	if err != nil {
		t.Fatal(err)
	}
	got, err = DecodeMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Update.Withdrawn) != string(upd.Update.Withdrawn) ||
		string(got.Update.NLRI) != string(upd.Update.NLRI) {
		t.Fatalf("update mismatch: %+v", got.Update)
	}

	ka, err := EncodeMessage(&Message{Type: TypeKeepalive})
	if err != nil || len(ka) != 19 {
		t.Fatalf("keepalive len=%d err=%v", len(ka), err)
	}
}

func TestMalformed(t *testing.T) {
	good, _ := EncodeMessage(&Message{Type: TypeKeepalive})
	bad := append([]byte(nil), good...)
	bad[0] = 0x00
	if _, err := DecodeMessage(bad); err == nil {
		t.Fatal("bad marker accepted")
	}
	if _, err := DecodeMessage(good[:10]); err == nil {
		t.Fatal("truncated accepted")
	}
	if _, err := DecodeMessage(append(good, 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	badLen := append([]byte(nil), good...)
	badLen[16], badLen[17] = 0x10, 0x01 // 4097 > max
	if _, err := DecodeMessage(badLen); err == nil {
		t.Fatal("oversize length accepted")
	}
}

func TestServeHandshake(t *testing.T) {
	updates := make(chan *kernel.Interaction, 1)
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation == "routing.update" {
			updates <- in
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

	if err := WriteMessage(c, &Message{Type: TypeOpen, Open: &Open{
		Version: 4, ASN: 65001, HoldTime: 90, RouterID: [4]byte{192, 168, 0, 2}}}); err != nil {
		t.Fatal(err)
	}
	m, err := ReadMessage(c)
	if err != nil || m.Type != TypeOpen || m.Open.ASN != 65000 {
		t.Fatalf("expected server OPEN asn 65000, got %+v err=%v", m, err)
	}
	m, err = ReadMessage(c)
	if err != nil || m.Type != TypeKeepalive {
		t.Fatalf("expected KEEPALIVE, got %+v err=%v", m, err)
	}
	if err := WriteMessage(c, &Message{Type: TypeKeepalive}); err != nil {
		t.Fatal(err)
	}
	m, err = ReadMessage(c)
	if err != nil || m.Type != TypeKeepalive {
		t.Fatalf("expected echoed KEEPALIVE, got %+v err=%v", m, err)
	}
	if err := WriteMessage(c, &Message{Type: TypeUpdate, Update: &Update{
		PathAttrs: []byte{0x40, 1, 1, 0}, NLRI: []byte{24, 10, 1, 0}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case in := <-updates:
		if in.Target != "192.168.0.2" || in.Metadata["nlri_len"] != "4" {
			t.Fatalf("bad update interaction: %+v", in)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not receive UPDATE")
	}
}
