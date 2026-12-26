package webrtc

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// fake TURN server over MemPacketConn-like UDP loopback pair.
func TestTURNClient(t *testing.T) {
	// In-memory pair: sandbox blocks UDP loopback sendto.
	clientConn, serverConn, err := NewMemPacketConnPair("10.0.0.1:5000", "203.0.113.1:3478")
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	defer clientConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := serverConn.ReadFrom(buf)
			if err != nil {
				return
			}
			raw := append([]byte(nil), buf[:n]...)
			if len(raw) >= 4 && raw[0]&0xc0 == 0x40 { // ChannelData echo
				_, _ = serverConn.WriteTo(raw, addr)
				continue
			}
			m, err := ParseMessage(raw)
			if err != nil {
				continue
			}
			method := m.Type & 0x3eef // rough
			_ = method
			// Determine by type: allocate=0x003, refresh=0x004, perm=0x008, bind=0x009
			// turnType encoding inverse for these small methods:
			meth := (m.Type & 0x000f) | ((m.Type >> 1) & 0x0070) | ((m.Type >> 2) & 0x0f80)
			if m.Type&0x0010 != 0 { // indication (Send)
				resp := &Message{Type: turnType(turnData, 1), TransactionID: m.TransactionID}
				if v, ok := m.Get(attrXORPeerAddress); ok {
					resp.Add(attrXORPeerAddress, v)
				}
				if v, ok := m.Get(attrData); ok {
					resp.Add(attrData, v)
				}
				_, _ = serverConn.WriteTo(resp.Encode(), addr)
				continue
			}
			if _, ok := m.Get(AttrUsername); !ok {
				resp := &Message{Type: turnType(meth, 3), TransactionID: m.TransactionID}
				resp.Add(AttrErrorCode, []byte{0, 0, 4, 1})
				resp.AddString(attrRealm, "sutra")
				resp.AddString(attrNonce, "nonce123")
				_, _ = serverConn.WriteTo(resp.Encode(), addr)
				continue
			}
			resp := &Message{Type: turnType(meth, 2), TransactionID: m.TransactionID}
			switch meth {
			case turnAllocate:
				resp.Add(attrXORRelayed, EncodeXORMappedAddress(m.TransactionID, net.ParseIP("203.0.113.5"), 50000))
				resp.Add(AttrXORMappedAddress, EncodeXORMappedAddress(m.TransactionID, net.ParseIP("192.0.2.1"), 40000))
				var lt [4]byte
				binary.BigEndian.PutUint32(lt[:], 600)
				resp.Add(attrLifetime, lt[:])
			case turnRefresh:
				var lt [4]byte
				binary.BigEndian.PutUint32(lt[:], 600)
				resp.Add(attrLifetime, lt[:])
			}
			_, _ = serverConn.WriteTo(resp.Encode(), addr)
		}
	}()
	client := NewTURNClient(clientConn, TURNConfig{
		Server: serverConn.LocalAddr(), Username: "user", Password: "pass"})
	if err := client.Allocate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.RelayedAddress.String() != "203.0.113.5:50000" {
		t.Fatalf("relayed %v", client.RelayedAddress)
	}
	if err := client.Refresh(600 * time.Second); err != nil {
		t.Fatal(err)
	}
	peer := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 9999}
	if err := client.CreatePermission(peer); err != nil {
		t.Fatal(err)
	}
	ch, err := client.ChannelBind(peer)
	if err != nil || ch != 0x4000 {
		t.Fatalf("channel %x err %v", ch, err)
	}
	if err := client.SendTo([]byte("hello-turn"), peer); err != nil {
		t.Fatal(err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, from, err := client.Recv()
	if err != nil || string(data) != "hello-turn" || from.String() != peer.String() {
		t.Fatalf("recv %q %v %v", data, from, err)
	}
	cand := client.RelayCandidate("1")
	if cand == nil || cand.Type != "relay" || cand.Address != "203.0.113.5" {
		t.Fatalf("relay candidate %+v", cand)
	}
}

func TestCandidatesTCPAndMDNS(t *testing.T) {
	tcp := TCPCandidate(net.ParseIP("192.168.1.5"), 9, "passive", "1")
	if !strings.Contains(tcp.String(), "tcp") || tcp.TCPType != "passive" {
		t.Fatalf("tcp candidate %s", tcp)
	}
	parsed, err := ParseCandidate(tcp.String())
	if err != nil || parsed.TCPType != "passive" {
		t.Fatalf("parse tcp: %v %+v", err, parsed)
	}
	mdns, name, err := MDNSCandidate(tcp)
	if err != nil || !IsMDNSCandidate(mdns) || !strings.HasSuffix(name, ".local") {
		t.Fatalf("mdns %v %v", mdns, err)
	}
	resolved, err := ResolveMDNSCandidate(context.Background(), mdns,
		func(ctx context.Context, n string) (net.IP, error) { return net.ParseIP("10.0.0.9"), nil })
	if err != nil || resolved.Address != "10.0.0.9" {
		t.Fatalf("resolved %+v %v", resolved, err)
	}
}

func TestSimulcastSDP(t *testing.T) {
	m := &Media{Type: "video", RTPMap: map[string]string{}, Fmtp: map[string]string{}}
	AddSimulcast(m, []SimulcastLayer{
		{RID: "hi", Direction: "send", Formats: []string{"96"}},
		{RID: "lo", Direction: "send", Formats: []string{"96"}, Params: map[string]string{"max-br": "200000"}},
	})
	layers := ParseSimulcast(m)
	if len(layers) != 2 || layers[1].Params["max-br"] != "200000" {
		t.Fatalf("layers %+v extra %v", layers, m.Extra)
	}
}

func TestICEAgentRestart(t *testing.T) {
	a, b, _ := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	defer a.Close()
	defer b.Close()
	agent, err := NewICEAgent(a, ICEAgentConfig{Controlling: true})
	if err != nil {
		t.Fatal(err)
	}
	old := agent.LocalCredentials()
	creds, err := agent.RestartICE()
	if err != nil {
		t.Fatal(err)
	}
	if creds.Ufrag == old.Ufrag || agent.LocalCredentials() != creds {
		t.Fatal("restart did not rotate credentials")
	}
	if agent.State() != ICEStateNew {
		t.Fatalf("state %s", agent.State())
	}
}

func TestSCTPForwardTSNAndStats(t *testing.T) {
	u := &unackedChunk{data: &DataChunk{TSN: 10, StreamID: 1, StreamSeq: 3}}
	chunk := forwardTSNChunk([]*unackedChunk{u})
	if chunk.Type != ChunkForwardTSN || binary.BigEndian.Uint32(chunk.Value) != 10 {
		t.Fatalf("forward tsn %+v", chunk)
	}
}
