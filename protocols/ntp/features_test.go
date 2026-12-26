package ntp

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestModesAndKiss(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	tx := TimeToNTP(now)
	// Client -> server, symmetric active -> symmetric passive.
	for mode, want := range map[uint8]uint8{ModeClient: ModeServer, ModeSymmetricActive: ModeSymmetricPassive} {
		reply := HandlePacket(&Packet{Version: 4, Mode: mode, Poll: 6, TransmitTime: tx}, now, nil)
		if reply == nil || reply.Mode != want || reply.OriginateTime != tx || reply.Stratum != 2 {
			t.Errorf("mode %d reply %+v", mode, reply)
		}
	}
	// Broadcast/server/passive/reserved are not answered.
	for _, mode := range []uint8{ModeBroadcast, ModeServer, ModeSymmetricPassive, ModeReserved, 6, 7} {
		if reply := HandlePacket(&Packet{Version: 4, Mode: mode}, now, nil); reply != nil {
			t.Errorf("mode %d should be dropped, got %+v", mode, reply)
		}
	}
	// Kiss-o'-Death: stratum 0, code in reference ID.
	kiss := KissReply(&Packet{Version: 4, Mode: ModeClient, Poll: 6, TransmitTime: tx}, KissRate, now)
	if kiss.Stratum != 0 || kiss.Mode != ModeServer || kiss.OriginateTime != tx {
		t.Errorf("kiss %+v", kiss)
	}
	if code, ok := IsKiss(kiss); !ok || code != "RATE" {
		t.Errorf("IsKiss %q %v", code, ok)
	}
	if _, ok := IsKiss(ServerReply(&Packet{Version: 4, Mode: 3}, now)); ok {
		t.Error("normal reply is not a kiss")
	}
	// Symmetric kiss keeps symmetric-passive mode.
	kiss = KissReply(&Packet{Version: 4, Mode: ModeSymmetricActive}, KissDeny, now)
	if kiss.Mode != ModeSymmetricPassive {
		t.Errorf("symmetric kiss mode %d", kiss.Mode)
	}
}

func TestExtensionCodec(t *testing.T) {
	uid := bytes.Repeat([]byte{0xAB}, 32) // NTS Unique Identifier body
	cookie := []byte("cookie-value-1234") // 17 bytes -> padded to 20 value bytes
	enc, err := EncodeWithExtensions(
		&Packet{Version: 4, Mode: ModeClient, Poll: 6, TransmitTime: 42},
		[]Extension{{Type: ExtNTSUniqueID, Value: uid}, {Type: ExtNTSCookie, Value: cookie}})
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 48+(4+32)+(4+20) {
		t.Errorf("encoded len %d", len(enc))
	}
	ep, err := DecodeWithExtensions(enc)
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != ModeClient || len(ep.Extensions) != 2 {
		t.Fatalf("decoded %+v", ep)
	}
	if got := ep.FindExtension(ExtNTSUniqueID); got == nil || !bytes.Equal(got.Value, uid) {
		t.Errorf("unique id %+v", got)
	}
	if got := ep.FindExtension(ExtNTSCookie); got == nil ||
		!bytes.HasPrefix(got.Value, cookie) {
		t.Errorf("cookie %+v", got)
	}
	if ep.HasNTSAuthenticator() {
		t.Error("no authenticator present")
	}
	// Plain 48-byte packet decodes with no extensions; legacy Decode
	// still rejects extension packets (API preserved).
	plain, _ := Encode(&Packet{Version: 4, Mode: 3})
	if ep, err := DecodeWithExtensions(plain); err != nil || len(ep.Extensions) != 0 {
		t.Errorf("plain %+v %v", ep, err)
	}
	if _, err := Decode(enc); err == nil {
		t.Error("legacy Decode should reject >48 bytes")
	}
	for _, b := range [][]byte{
		append(append([]byte{}, plain...), 0x01, 0x04),                         // truncated header
		append(append([]byte{}, plain...), 0x01, 0x04, 0x00, 0x06, 1, 2),       // length not mult of 4
		append(append([]byte{}, plain...), 0x01, 0x04, 0x00, 0x40, 1, 2, 3, 4), // length exceeds
	} {
		if _, err := DecodeWithExtensions(b); err == nil {
			t.Errorf("DecodeWithExtensions(%d bytes) should error", len(b))
		}
	}
}

func TestOffsetDelay(t *testing.T) {
	t1 := time.Unix(1000, 0)
	// Server clock 100ms ahead, 10ms each way, 5ms processing.
	t2 := t1.Add(110 * time.Millisecond)
	t3 := t2.Add(5 * time.Millisecond)
	t4 := t1.Add(25 * time.Millisecond)
	offset, delay := OffsetDelay(t1, t2, t3, t4)
	if offset != 100*time.Millisecond || delay != 20*time.Millisecond {
		t.Errorf("offset %v delay %v", offset, delay)
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox; datagram
// processing is driven directly, ServeUDPWithOptions bind is checked.
func TestProcessDatagramModesKissNTS(t *testing.T) {
	conn, err := ServeUDPWithOptions("127.0.0.1:0", nil, &Options{KissCode: KissRate})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	// Symmetric active answered with symmetric passive.
	enc, _ := Encode(&Packet{Version: 4, Mode: ModeSymmetricActive, Poll: 6, TransmitTime: 7})
	resp, err := Decode(processDatagram(enc, "127.0.0.1:123", nil))
	if err != nil || resp.Mode != ModeSymmetricPassive || resp.OriginateTime != 7 {
		t.Errorf("symmetric resp %+v %v", resp, err)
	}
	// Broadcast dropped.
	enc, _ = Encode(&Packet{Version: 4, Mode: ModeBroadcast})
	if processDatagram(enc, "x", nil) != nil {
		t.Error("broadcast should be dropped")
	}
	// Handler error + KissCode -> Kiss-o'-Death RATE.
	deny := kernel.HandlerFunc(func(context.Context, *kernel.Interaction) (*kernel.Reply, error) {
		return nil, errors.New("rate limited")
	})
	enc, _ = Encode(&Packet{Version: 4, Mode: ModeClient, TransmitTime: 9})
	resp, err = Decode(processDatagramOpts(enc, "x", deny, &Options{KissCode: KissRate}))
	if err != nil {
		t.Fatal(err)
	}
	if code, ok := IsKiss(resp); !ok || code != KissRate {
		t.Errorf("expected RATE kiss, got %+v", resp)
	}
	// Without KissCode the handler error still drops (legacy behavior).
	if processDatagram(enc, "x", deny) != nil {
		t.Error("handler error should drop without KissCode")
	}
	// NTS authenticator present -> dropped, never answered unauthenticated.
	nts, _ := EncodeWithExtensions(&Packet{Version: 4, Mode: ModeClient},
		[]Extension{{Type: ExtNTSAuthenticator, Value: make([]byte, 32)}})
	if processDatagram(nts, "x", nil) != nil {
		t.Error("NTS-authenticated request should be dropped by codec-only server")
	}
	// Non-authenticator extensions (unique ID) are answered plainly.
	nts, _ = EncodeWithExtensions(&Packet{Version: 4, Mode: ModeClient, TransmitTime: 3},
		[]Extension{{Type: ExtNTSUniqueID, Value: make([]byte, 32)}})
	if resp, err = Decode(processDatagram(nts, "x", nil)); err != nil || resp.Mode != ModeServer {
		t.Errorf("unique-id request resp %+v %v", resp, err)
	}
}
