package bittorrent

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestBencode(t *testing.T) {
	v := map[string]any{
		"cow":  "moo",
		"spam": []any{"a", int64(1)},
		"bin":  string([]byte{0, 1, 2}),
	}
	b, err := EncodeBencode(v)
	if err != nil {
		t.Fatal(err)
	}
	// Keys sorted: bin, cow, spam.
	want := "d3:bin3:\x00\x01\x023:cow3:moo4:spaml1:ai1eee"
	if string(b) != want {
		t.Fatalf("bencode = %q, want %q", b, want)
	}
	back, err := DecodeBencode(b)
	if err != nil {
		t.Fatal(err)
	}
	d := back.(map[string]any)
	if d["cow"] != "moo" || d["spam"].([]any)[1] != int64(1) {
		t.Fatalf("decoded = %v", d)
	}
	for _, bad := range []string{"i-0e", "i03e", "ie", "3:ab", "l1:a", "d1:a", "i1eX", "x", "d1:ai1e1:ai2ee"} {
		if _, err := DecodeBencode([]byte(bad)); err == nil {
			t.Errorf("DecodeBencode(%q) succeeded", bad)
		}
	}
	if b, _ := EncodeBencode(int64(-42)); string(b) != "i-42e" {
		t.Fatalf("int bencode = %s", b)
	}
}

func TestTrackerAnnounce(t *testing.T) {
	var ih, pid [20]byte
	for i := range ih {
		ih[i] = byte(i)
		ih[19] = 0x20 // space must be %20, never +
		pid[i] = byte('A' + i)
	}
	req := &AnnounceRequest{
		InfoHash: ih, PeerID: pid, Port: 6881,
		Uploaded: 100, Downloaded: 200, Left: 300,
		Event: EventStarted, Compact: true, NumWant: 50,
	}
	u, err := req.BuildAnnounceURL("http://tracker.example/announce")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u, "http://tracker.example/announce?info_hash=%00%01%02") ||
		!strings.Contains(u, "%20") || strings.Contains(u, "info_hash="+"+") {
		t.Fatalf("announce URL = %s", u)
	}
	if !strings.Contains(u, "port=6881&uploaded=100&downloaded=200&left=300&compact=1") ||
		!strings.Contains(u, "event=started") || !strings.Contains(u, "numwant=50") {
		t.Fatalf("announce URL = %s", u)
	}
	// Server-side parse round-trips the binary hash.
	q := u[strings.Index(u, "?")+1:]
	back, err := ParseAnnounceQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	if back.InfoHash != ih || back.PeerID != pid || back.Port != 6881 || back.Left != 300 ||
		back.Event != EventStarted || !back.Compact || back.NumWant != 50 {
		t.Fatalf("parsed announce = %+v", back)
	}
	if _, err := ParseAnnounceQuery("info_hash=short&peer_id=" + strings.Repeat("x", 20)); err == nil {
		t.Error("short info_hash accepted")
	}

	// Compact response.
	resp := &AnnounceResponse{
		Interval: 1800, Complete: 5, Incomplete: 2, Compact: true,
		Peers: []TrackerPeer{
			{IP: net.IPv4(1, 2, 3, 4), Port: 6881},
			{IP: net.IPv4(5, 6, 7, 8), Port: 9},
		},
		Peers6: []TrackerPeer{{IP: net.ParseIP("2001:db8::1"), Port: 6881}},
	}
	raw, err := EncodeAnnounceResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	// Compact peer bytes appear verbatim: 1.2.3.4:6881 = 01 02 03 04 1a e1.
	if !bytes.Contains(raw, []byte{1, 2, 3, 4, 0x1a, 0xe1, 5, 6, 7, 8, 0, 9}) {
		t.Fatalf("compact peers missing in %q", raw)
	}
	dec, err := DecodeAnnounceResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Interval != 1800 || dec.Complete != 5 || len(dec.Peers) != 2 ||
		dec.Peers[0].String() != "1.2.3.4:6881" || len(dec.Peers6) != 1 ||
		dec.Peers6[0].Port != 6881 {
		t.Fatalf("decoded response = %+v", dec)
	}
	// Dictionary form + failure.
	resp.Compact = false
	resp.Peers[0].ID = strings.Repeat("p", 20)
	raw, _ = EncodeAnnounceResponse(resp)
	dec, err = DecodeAnnounceResponse(raw)
	if err != nil || len(dec.Peers) != 2 || dec.Peers[0].ID != strings.Repeat("p", 20) {
		t.Fatalf("dict response = %+v, %v", dec, err)
	}
	raw, _ = EncodeAnnounceResponse(&AnnounceResponse{FailureReason: "torrent not registered"})
	if string(raw) != "d14:failure reason22:torrent not registerede" {
		t.Fatalf("failure response = %s", raw)
	}
	dec, _ = DecodeAnnounceResponse(raw)
	if dec.FailureReason != "torrent not registered" {
		t.Fatalf("failure decoded = %+v", dec)
	}
}

func TestDHTKRPC(t *testing.T) {
	var id, target [20]byte
	for i := range id {
		id[i] = 'a'
		target[i] = 'b'
	}
	// Canonical BEP 5 ping example shape, keys sorted.
	raw, err := EncodeKRPC(PingQuery("aa", id))
	if err != nil {
		t.Fatal(err)
	}
	want := "d1:ad2:id20:" + strings.Repeat("a", 20) + "e1:q4:ping1:t2:aa1:y1:qe"
	if string(raw) != want {
		t.Fatalf("ping = %s\nwant %s", raw, want)
	}
	msg, err := DecodeKRPC(raw)
	if err != nil || msg.Type != KRPCQuery || msg.Query != DHTPing || msg.TransactionID != "aa" {
		t.Fatalf("decoded ping = %+v, %v", msg, err)
	}
	if got, err := msg.QueryID(); err != nil || got != id {
		t.Fatalf("query id = %x, %v", got, err)
	}
	for _, q := range []*KRPCMessage{
		FindNodeQuery("fn", id, target),
		GetPeersQuery("gp", id, target),
	} {
		raw, err := EncodeKRPC(q)
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeKRPC(raw)
		if err != nil || back.Query != q.Query {
			t.Fatalf("%s round trip = %+v, %v", q.Query, back, err)
		}
	}
	// find_node response with compact nodes (26-byte records).
	nodes := []DHTNode{
		{ID: target, IP: net.IPv4(10, 0, 0, 1), Port: 6881},
		{ID: id, IP: net.IPv4(10, 0, 0, 2), Port: 6882},
	}
	rsp, err := FindNodeResponse("fn", id, nodes)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = EncodeKRPC(rsp)
	back, err := DecodeKRPC(raw)
	if err != nil {
		t.Fatal(err)
	}
	gotNodes, err := back.ResponseNodes()
	if err != nil || len(gotNodes) != 2 || gotNodes[0].ID != target ||
		gotNodes[0].IP.String() != "10.0.0.1" || gotNodes[1].Port != 6882 {
		t.Fatalf("nodes = %+v, %v", gotNodes, err)
	}
	// get_peers response with values + token.
	rsp, err = GetPeersResponse("gp", id, "tok123",
		[]TrackerPeer{{IP: net.IPv4(1, 2, 3, 4), Port: 6881}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = EncodeKRPC(rsp)
	back, _ = DecodeKRPC(raw)
	vals, err := back.ResponseValues()
	if err != nil || len(vals) != 1 || vals[0].String() != "1.2.3.4:6881" ||
		back.ResponseToken() != "tok123" {
		t.Fatalf("values = %+v token %q, %v", vals, back.ResponseToken(), err)
	}
	// Error message.
	raw, _ = EncodeKRPC(KRPCErrorMessage("aa", KRPCErrorGeneric, "A Generic Error Ocurred"))
	if string(raw) != "d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee" {
		t.Fatalf("error msg = %s", raw)
	}
	back, err = DecodeKRPC(raw)
	if err != nil || back.ErrorCode != 201 {
		t.Fatalf("decoded error = %+v, %v", back, err)
	}
	if _, err := DecodeKRPC([]byte("d1:t2:aa1:y1:qe")); err == nil {
		t.Error("query without q/a accepted")
	}
	if _, err := DecodeCompactNodes(make([]byte, 25)); err == nil {
		t.Error("25-byte compact nodes accepted")
	}
}

func TestMetadataExtension(t *testing.T) {
	var reserved [8]byte
	if HasExtensionBit(reserved) {
		t.Fatal("extension bit set on zero reserved")
	}
	SetExtensionBit(&reserved)
	if !HasExtensionBit(reserved) || reserved[5] != 0x10 {
		t.Fatalf("reserved = %x", reserved)
	}
	// Extended handshake: ext id 0, dict with m.ut_metadata=3.
	frame, err := EncodeExtendedHandshake(3, 31235)
	if err != nil {
		t.Fatal(err)
	}
	if frame[4] != MsgExtended || frame[5] != 0 {
		t.Fatalf("handshake frame header = % x", frame[:6])
	}
	extID, payload, err := DecodeExtendedMessage(frame)
	if err != nil || extID != 0 {
		t.Fatalf("decode extended = %d, %v", extID, err)
	}
	hs, err := DecodeExtendedHandshake(payload)
	if err != nil || hs.MetadataSize != 31235 {
		t.Fatalf("handshake = %+v, %v", hs, err)
	}
	if id, ok := hs.MetadataExtID(); !ok || id != 3 {
		t.Fatalf("ut_metadata id = %d, %v", id, ok)
	}
	// Also decodable via the generic peer-message codec.
	m, err := DecodeMessage(frame)
	if err != nil || m.ID != MsgExtended {
		t.Fatalf("generic decode = %+v, %v", m, err)
	}
	// Request / data / reject.
	for _, mm := range []*MetadataMessage{
		{Type: MetadataRequest, Piece: 2, TotalSize: -1},
		{Type: MetadataReject, Piece: 2, TotalSize: -1},
		{Type: MetadataData, Piece: 1, TotalSize: 31235, Data: []byte("info-dict-bytes")},
	} {
		frame, err := EncodeMetadataMessage(3, mm)
		if err != nil {
			t.Fatal(err)
		}
		extID, payload, err := DecodeExtendedMessage(frame)
		if err != nil || extID != 3 {
			t.Fatalf("metadata frame ext id = %d, %v", extID, err)
		}
		back, err := DecodeMetadataMessage(payload)
		if err != nil || back.Type != mm.Type || back.Piece != mm.Piece ||
			!bytes.Equal(back.Data, mm.Data) {
			t.Fatalf("metadata round trip = %+v, %v", back, err)
		}
		if mm.Type == MetadataData && back.TotalSize != 31235 {
			t.Fatalf("total_size = %d", back.TotalSize)
		}
	}
	// Data dict is followed by raw bytes, not bencoded.
	frame, _ = EncodeMetadataMessage(3, &MetadataMessage{Type: MetadataData, Piece: 0, TotalSize: 4, Data: []byte("abcd")})
	if !bytes.HasSuffix(frame, []byte("abcd")) || !bytes.Contains(frame, []byte("10:total_sizei4e")) {
		t.Fatalf("metadata data frame = %q", frame)
	}
	if MetadataPieceCount(31235) != 2 || MetadataPieceCount(0) != 0 {
		t.Fatal("piece count wrong")
	}
	if _, err := EncodeMetadataMessage(3, &MetadataMessage{Type: MetadataData, Piece: 0, TotalSize: -1}); err == nil {
		t.Error("data without total_size encoded")
	}
}

func TestUTPHeader(t *testing.T) {
	p := &UTPPacket{
		Type: UTPSyn, ConnectionID: 0x1234,
		TimestampUS: 0x01020304, TimestampDiff: 500,
		WindowSize: 262144, SeqNr: 1, AckNr: 0,
	}
	raw, err := EncodeUTPPacket(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x41, 0x00, 0x12, 0x34, // SYN<<4|1, no ext, conn id
		0x01, 0x02, 0x03, 0x04, // timestamp
		0x00, 0x00, 0x01, 0xF4, // diff 500
		0x00, 0x04, 0x00, 0x00, // window 262144
		0x00, 0x01, 0x00, 0x00, // seq, ack
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("uTP header = % x\nwant % x", raw, want)
	}
	back, err := DecodeUTPPacket(raw)
	if err != nil || back.Type != UTPSyn || back.ConnectionID != 0x1234 || back.SeqNr != 1 {
		t.Fatalf("decoded = %+v, %v", back, err)
	}
	// Data packet with an extension chain (selective ACK, type 1).
	p = &UTPPacket{
		Type: UTPData, ConnectionID: 9, SeqNr: 7, AckNr: 3,
		Extensions: []UTPExtension{
			{Type: 1, Data: []byte{0xFF, 0x00}},
			{Type: 2, Data: []byte{0x01}},
		},
		Payload: []byte("piece"),
	}
	raw, err = EncodeUTPPacket(p)
	if err != nil {
		t.Fatal(err)
	}
	if raw[1] != 1 || !bytes.Equal(raw[20:26], []byte{2, 2, 0xFF, 0x00, 0, 1}) {
		t.Fatalf("extension chain = % x", raw[1:26])
	}
	back, err = DecodeUTPPacket(raw)
	if err != nil || len(back.Extensions) != 2 || back.Extensions[1].Type != 2 ||
		string(back.Payload) != "piece" || back.AckNr != 3 {
		t.Fatalf("decoded ext packet = %+v, %v", back, err)
	}
	for _, bad := range [][]byte{
		make([]byte, 19),
		append([]byte{0x42}, make([]byte, 19)...), // version 2
		append([]byte{0x51}, make([]byte, 19)...), // type 5
	} {
		if _, err := DecodeUTPPacket(bad); err == nil {
			t.Errorf("DecodeUTPPacket(% x) succeeded", bad[:1])
		}
	}
	// Truncated extension.
	trunc := append([]byte{0x01, 0x01}, make([]byte, 18)...)
	trunc = append(trunc, 0, 5, 1, 2) // ext len 5, only 2 bytes
	if _, err := DecodeUTPPacket(trunc); err == nil {
		t.Error("truncated uTP extension accepted")
	}
}
