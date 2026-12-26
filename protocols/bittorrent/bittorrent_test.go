package bittorrent

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func testHandshake() *Handshake {
	h := &Handshake{Pstr: DefaultPstr}
	for i := range h.InfoHash {
		h.InfoHash[i] = byte(i)
		h.PeerID[i] = byte(0xa0 + i)
	}
	h.Reserved[5] = 0x10 // extension protocol bit, carried verbatim
	return h
}

func TestHandshakeRoundTripAndWire(t *testing.T) {
	h := testHandshake()
	b, err := EncodeHandshake(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 68 || b[0] != 19 || string(b[1:20]) != DefaultPstr {
		t.Fatalf("wire shape wrong: len=%d first=%v", len(b), b[:20])
	}
	got, err := DecodeHandshake(b)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *h {
		t.Fatalf("round trip mismatch: %+v vs %+v", got, h)
	}
}

func TestHandshakeMalformed(t *testing.T) {
	for _, b := range [][]byte{
		nil,
		{0},
		{19, 'B', 'i'}, // truncated
		append(mustEncode(t, testHandshake()), 0), // trailing
	} {
		if _, err := DecodeHandshake(b); err == nil {
			t.Errorf("DecodeHandshake(%d bytes) succeeded, want error", len(b))
		}
	}
}

func mustEncode(t *testing.T, h *Handshake) []byte {
	t.Helper()
	b, err := EncodeHandshake(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMessageRoundTrips(t *testing.T) {
	msgs := []*Message{
		{KeepAlive: true},
		{ID: MsgChoke}, {ID: MsgUnchoke}, {ID: MsgInterested}, {ID: MsgNotInterested},
		{ID: MsgHave, Index: 42},
		{ID: MsgBitfield, Bitfield: []byte{0xff, 0x80}},
		{ID: MsgRequest, Index: 3, Begin: 16384, Length: 16384},
		{ID: MsgCancel, Index: 3, Begin: 0, Length: 16384},
		{ID: MsgPiece, Index: 3, Begin: 0, Piece: []byte("block-data")},
		{ID: MsgPort, Port: 6881},
	}
	for _, m := range msgs {
		frame, err := EncodeMessage(m)
		if err != nil {
			t.Fatalf("encode %+v: %v", m, err)
		}
		got, err := DecodeMessage(frame)
		if err != nil {
			t.Fatalf("decode %+v: %v", m, err)
		}
		if got.KeepAlive != m.KeepAlive || got.ID != m.ID || got.Index != m.Index ||
			got.Begin != m.Begin || got.Port != m.Port ||
			!bytes.Equal(got.Bitfield, m.Bitfield) || !bytes.Equal(got.Piece, m.Piece) {
			t.Errorf("round trip %+v -> %+v", m, got)
		}
		if m.ID == MsgRequest && got.Length != m.Length {
			t.Errorf("request length %d != %d", got.Length, m.Length)
		}
	}
	// Exact wire: have(42) = 00000005 04 0000002a
	frame, _ := EncodeMessage(&Message{ID: MsgHave, Index: 42})
	want := []byte{0, 0, 0, 5, 4, 0, 0, 0, 42}
	if !bytes.Equal(frame, want) {
		t.Errorf("have wire %x, want %x", frame, want)
	}
}

func TestMessageMalformed(t *testing.T) {
	for _, frame := range [][]byte{
		{0, 0, 0},                   // short prefix
		{0, 0, 0, 5, 4, 0, 0},       // length mismatch
		{0, 0, 0, 2, 0, 0},          // choke with payload
		{0, 0, 0, 3, 4, 0, 0},       // have short payload
		{0, 0, 0, 1, 99},            // unknown id
		{0xff, 0xff, 0xff, 0xff},    // huge length
		{0, 0, 0, 5, 7, 0, 0, 0, 1}, // piece missing begin
	} {
		if _, err := DecodeMessage(frame); err == nil {
			t.Errorf("DecodeMessage(%x) succeeded, want error", frame)
		}
	}
	if _, err := EncodeMessage(&Message{ID: 99}); err == nil {
		t.Error("encode unknown id succeeded")
	}
}

func TestStreamOverPipe(t *testing.T) {
	client, server := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	defer client.Close()
	defer server.Close()

	go func() {
		WriteHandshake(server, testHandshake())
		WriteMessage(server, &Message{KeepAlive: true})
		WriteMessage(server, &Message{ID: MsgBitfield, Bitfield: []byte{0x80}})
	}()
	h, err := ReadHandshake(client)
	if err != nil {
		t.Fatal(err)
	}
	if h.Pstr != DefaultPstr || h.InfoHash[19] != 19 {
		t.Fatalf("handshake %+v", h)
	}
	m, err := ReadMessage(client)
	if err != nil || !m.KeepAlive {
		t.Fatalf("keepalive: %+v %v", m, err)
	}
	m, err = ReadMessage(client)
	if err != nil || m.ID != MsgBitfield || !bytes.Equal(m.Bitfield, []byte{0x80}) {
		t.Fatalf("bitfield: %+v %v", m, err)
	}
}
