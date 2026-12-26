package dhcp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestCodecAndOffer(t *testing.T) {
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	disc := NewDiscover(mac, 0x3903F326)
	enc, err := Encode(disc)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) < 300 {
		t.Errorf("encoded len %d < 300", len(enc))
	}
	if cookie := binary.BigEndian.Uint32(enc[236:]); cookie != MagicCookie {
		t.Errorf("cookie %#x", cookie)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Op != 1 || dec.XID != 0x3903F326 || dec.MessageType() != Discover ||
		dec.Chaddr.String() != mac.String() || dec.Flags != 0x8000 {
		t.Errorf("discover round-trip %+v", dec)
	}
	offer := MakeOffer(dec, net.IPv4(192, 168, 1, 100), net.IPv4(192, 168, 1, 1))
	enc, _ = Encode(offer)
	decOffer, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if decOffer.Op != 2 || decOffer.MessageType() != Offer ||
		!decOffer.Yiaddr.Equal(net.IPv4(192, 168, 1, 100)) || decOffer.XID != dec.XID ||
		!bytes.Equal(decOffer.Options[OptSubnetMask], []byte{255, 255, 255, 0}) {
		t.Errorf("offer %+v", decOffer)
	}
}

func TestMalformed(t *testing.T) {
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	good, _ := Encode(NewDiscover(mac, 1))
	badCookie := append([]byte(nil), good...)
	badCookie[236] = 0
	truncOpt := append([]byte(nil), good[:242]...) // option code+len, no value
	for _, b := range [][]byte{{}, make([]byte, 100), badCookie, truncOpt} {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode len %d should error", len(b))
		}
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox (EPERM on
// unconnected sendto). Wire bytes are driven through processDatagram here;
// ServeUDP loopback needs verification on unrestricted hardware.
func TestServeUDP(t *testing.T) {
	conn, err := ServeUDP("127.0.0.1:0", nil, &Options{
		OfferIP: net.IPv4(10, 0, 0, 50), ServerIP: net.IPv4(10, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	enc, _ := Encode(NewDiscover(mac, 0xdeadbeef))
	offer, err := Decode(processDatagram(enc, nil, net.IPv4(10, 0, 0, 50), net.IPv4(10, 0, 0, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if offer.MessageType() != Offer || offer.XID != 0xdeadbeef ||
		!offer.Yiaddr.Equal(net.IPv4(10, 0, 0, 50)) || offer.Chaddr.String() != mac.String() {
		t.Errorf("offer %+v", offer)
	}
}
