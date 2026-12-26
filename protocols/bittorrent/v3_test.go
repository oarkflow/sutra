package bittorrent

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPEXRoundTrip(t *testing.T) {
	msg := &PEXMessage{
		Added: []TrackerPeer{
			{IP: net.IPv4(1, 2, 3, 4), Port: 6881},
			{IP: net.IPv4(5, 6, 7, 8), Port: 51413},
		},
		AddedFlags: []byte{PEXFlagSeed | PEXFlagUTP, 0},
		Dropped:    []TrackerPeer{{IP: net.IPv4(9, 9, 9, 9), Port: 1234}},
	}
	frame, err := EncodePEXMessage(2, msg)
	if err != nil {
		t.Fatal(err)
	}
	extID, payload, err := DecodeExtendedMessage(frame)
	if err != nil || extID != 2 {
		t.Fatalf("extID = %d %v", extID, err)
	}
	back, err := DecodePEXMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Added) != 2 || back.Added[0].Port != 6881 ||
		back.AddedFlags[0] != PEXFlagSeed|PEXFlagUTP ||
		len(back.Dropped) != 1 || back.Dropped[0].IP.String() != "9.9.9.9" {
		t.Fatalf("pex = %+v", back)
	}
	if _, err := EncodePEXMessage(2, &PEXMessage{
		Added: msg.Added, AddedFlags: []byte{1}}); err == nil {
		t.Fatal("mismatched added.f accepted")
	}
	// Handshake advertising both extensions.
	hs, err := EncodeExtendedHandshakeWith(map[string]int64{
		"ut_metadata": 1, "ut_pex": 2}, 12345)
	if err != nil {
		t.Fatal(err)
	}
	_, payload, _ = DecodeExtendedMessage(hs)
	decoded, err := DecodeExtendedHandshake(payload)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := decoded.PeerExchangeExtID(); !ok || id != 2 {
		t.Fatalf("ut_pex id = %d %v", id, ok)
	}
	if id, ok := decoded.MetadataExtID(); !ok || id != 1 {
		t.Fatalf("ut_metadata id = %d %v", id, ok)
	}
}

func TestDHTAnnounceFlowAndTokenValidation(t *testing.T) {
	var serverID, clientID [20]byte
	copy(serverID[:], "server-node-id-12345")
	copy(clientID[:], "client-node-id-12345")
	var infoHash [20]byte
	copy(infoHash[:], "0123456789abcdefghij")
	srv := NewDHTServer(serverID, []byte("test-secret"))
	src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 6881}

	exchange := func(q *KRPCMessage) *KRPCMessage {
		wire, err := EncodeKRPC(q)
		if err != nil {
			t.Fatal(err)
		}
		respWire, err := srv.HandleDatagram(wire, src)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := DecodeKRPC(respWire)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	// get_peers before announce: token, no values.
	resp := exchange(GetPeersQuery("a", clientID, infoHash))
	token := resp.ResponseToken()
	if token == "" {
		t.Fatal("no token issued")
	}
	if vals, _ := resp.ResponseValues(); len(vals) != 0 {
		t.Fatalf("values before announce = %v", vals)
	}
	// Announce with a bad token -> KRPC protocol error.
	resp = exchange(AnnouncePeerQuery("b", clientID, infoHash, 6881, "badtoken", false))
	if resp.Type != KRPCError || resp.ErrorCode != KRPCErrorProtocol {
		t.Fatalf("bad token resp = %+v", resp)
	}
	// Token from another IP is invalid here.
	otherToken := srv.Tokens.Issue(net.IPv4(10, 0, 0, 99), time.Now())
	resp = exchange(AnnouncePeerQuery("b2", clientID, infoHash, 6881, otherToken, false))
	if resp.Type != KRPCError {
		t.Fatalf("foreign-IP token resp = %+v", resp)
	}
	// Announce with the real token, then get_peers returns the peer.
	resp = exchange(AnnouncePeerQuery("c", clientID, infoHash, 9999, token, false))
	if resp.Type != KRPCResponse {
		t.Fatalf("announce resp = %+v", resp)
	}
	resp = exchange(GetPeersQuery("d", clientID, infoHash))
	vals, err := resp.ResponseValues()
	if err != nil || len(vals) != 1 || vals[0].Port != 9999 ||
		vals[0].IP.String() != "10.0.0.5" {
		t.Fatalf("values after announce = %v %v", vals, err)
	}
	// implied_port uses the source port.
	resp = exchange(AnnouncePeerQuery("e", clientID, infoHash, 1111, token, true))
	if resp.Type != KRPCResponse {
		t.Fatalf("implied announce = %+v", resp)
	}
	peers := srv.Peers(infoHash)
	found := false
	for _, p := range peers {
		if p.Port == 6881 {
			found = true
		}
	}
	if !found {
		t.Fatalf("implied_port peer missing: %v", peers)
	}
	// Token expiry: issued 11 minutes ago (two windows) is invalid.
	old := srv.Tokens.Issue(src.IP, time.Now().Add(-11*time.Minute))
	if srv.Tokens.Validate(old, src.IP, time.Now()) {
		t.Fatal("expired token validated")
	}
	// Unknown method -> method error.
	resp = exchange(&KRPCMessage{TransactionID: "z", Type: KRPCQuery,
		Query: "sample_infohashes", Args: map[string]any{"id": idArg(clientID)}})
	if resp.Type != KRPCError || resp.ErrorCode != KRPCErrorMethod {
		t.Fatalf("unknown method resp = %+v", resp)
	}
}

func TestDHTOverUDP(t *testing.T) {
	var serverID, clientID, infoHash [20]byte
	copy(serverID[:], "udp-server-id-123456")
	copy(clientID[:], "udp-client-id-123456")
	copy(infoHash[:], "udp-info-hash-123456")
	srv := NewDHTServer(serverID, []byte("udp-secret"))
	conn, err := ServeDHT("127.0.0.1:0", srv)
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	defer conn.Close()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	defer client.Close()
	peers, err := DHTGetPeersAndAnnounce(client, conn.LocalAddr(),
		clientID, infoHash, 6881, 2*time.Second)
	if err != nil {
		// Some sandboxes block UDP sendto entirely; the datagram
		// flow itself is covered by TestDHTAnnounceFlowAndTokenValidation.
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("UDP blocked in this environment: %v", err)
		}
		t.Fatalf("get_peers+announce over UDP: %v", err)
	}
	if len(peers) != 0 {
		t.Fatalf("peers = %v", peers)
	}
	if got := srv.Peers(infoHash); len(got) != 1 || got[0].Port != 6881 {
		t.Fatalf("server peers = %v", got)
	}
}

func TestMagnetParse(t *testing.T) {
	hashHex := "0123456789ABCDEF0123456789ABCDEF01234567"
	uri := "magnet:?xt=urn:btih:" + hashHex +
		"&dn=Test+Torrent&tr=udp%3A%2F%2Ftracker.example%3A6969&xl=123456&x.pe=1.2.3.4%3A6881"
	m, err := ParseMagnetURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(m.InfoHash[:]) != strings.ToLower(hashHex) ||
		m.DisplayName != "Test Torrent" || m.ExactLength != 123456 ||
		len(m.Trackers) != 1 || m.Trackers[0] != "udp://tracker.example:6969" ||
		len(m.Peers) != 1 {
		t.Fatalf("magnet = %+v", m)
	}
	// Round trip.
	m2, err := ParseMagnetURI(m.String())
	if err != nil || m2.InfoHash != m.InfoHash || m2.DisplayName != m.DisplayName {
		t.Fatalf("magnet round trip = %+v %v", m2, err)
	}
	// Base32 form of the same hash.
	b32 := "AERUKZ4JVPG66AJDIVTYTK6N54ASGRLH" // base32 of 0123456789abcdef...? verified below
	decoded, err := ParseMagnetURI("magnet:?xt=urn:btih:" + b32)
	if err != nil || decoded.InfoHash != m.InfoHash {
		t.Fatalf("base32 magnet = %+v %v", decoded, err)
	}
	for _, bad := range []string{
		"magnet:?dn=no-hash",
		"magnet:?xt=urn:btih:XYZ",
		"https://example.com/?xt=urn:btih:" + hashHex,
	} {
		if _, err := ParseMagnetURI(bad); err == nil {
			t.Fatalf("bad magnet %q accepted", bad)
		}
	}
}

func TestMetadataAssemblerAndFetch(t *testing.T) {
	info := bytes.Repeat([]byte("d4:name8:test.txt6:lengthi12345ee"), 2000) // >16KiB
	infoHash := sha1.Sum(info)
	asm := NewMetadataAssembler(infoHash, int64(len(info)))
	if asm.PieceCount() != 5 || asm.Complete() {
		t.Fatalf("pieces = %d complete %v", asm.PieceCount(), asm.Complete())
	}
	// Add out of order.
	for _, piece := range []int64{2, 0, 4, 3, 1} {
		start := piece * MetadataPieceSize
		end := start + MetadataPieceSize
		if end > int64(len(info)) {
			end = int64(len(info))
		}
		if err := asm.Add(piece, info[start:end], int64(len(info))); err != nil {
			t.Fatal(err)
		}
	}
	got, err := asm.Assemble()
	if err != nil || !bytes.Equal(got, info) {
		t.Fatalf("assemble = %d bytes %v", len(got), err)
	}
	// Corrupt piece -> hash mismatch.
	bad := NewMetadataAssembler(infoHash, int64(len(info)))
	for piece := int64(0); piece < bad.PieceCount(); piece++ {
		start := piece * MetadataPieceSize
		end := start + MetadataPieceSize
		if end > int64(len(info)) {
			end = int64(len(info))
		}
		data := append([]byte(nil), info[start:end]...)
		if piece == 1 {
			data[0] ^= 0xFF
		}
		_ = bad.Add(piece, data, int64(len(info)))
	}
	if _, err := bad.Assemble(); err == nil {
		t.Fatal("corrupt metadata assembled")
	}
	// Wrong piece size rejected.
	if err := asm.Add(0, []byte("short"), int64(len(info))); err == nil {
		t.Fatal("short piece accepted")
	}

	// Fetch over a pipe: fake peer answers requests with data pieces
	// (addressed to our local ext id 7), interleaving a keep-alive.
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		for {
			msg, err := ReadMessage(server)
			if err != nil {
				return
			}
			if msg.ID != MsgExtended {
				continue
			}
			mm, err := DecodeMetadataMessage(msg.Payload[1:])
			if err != nil || mm.Type != MetadataRequest {
				return
			}
			start := mm.Piece * MetadataPieceSize
			end := start + MetadataPieceSize
			if end > int64(len(info)) {
				end = int64(len(info))
			}
			_, _ = server.Write([]byte{0, 0, 0, 0}) // keep-alive
			frame, _ := EncodeMetadataMessage(7, &MetadataMessage{
				Type: MetadataData, Piece: mm.Piece,
				TotalSize: int64(len(info)), Data: info[start:end]})
			if _, err := server.Write(frame); err != nil {
				return
			}
		}
	}()
	fetched, err := FetchMetadata(client, MetadataFetchOptions{
		PeerExtID: 3, LocalExtID: 7, TotalSize: int64(len(info)), InfoHash: infoHash})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fetched, info) {
		t.Fatal("fetched metadata differs")
	}
	client.Close()
	_ = io.EOF
}
