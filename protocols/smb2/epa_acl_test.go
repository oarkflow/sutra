package smb2

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// ntlmAuthenticateMIC builds a type-3 token with Version+MIC room
// (payload at offset 88).
func ntlmAuthenticateMIC(user, domain string, ntResponse []byte) []byte {
	b := make([]byte, 88)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], NTLMAuthenticate)
	put := func(at int, data []byte) {
		binary.LittleEndian.PutUint16(b[at:], uint16(len(data)))
		binary.LittleEndian.PutUint16(b[at+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(b[at+4:], uint32(len(b)))
		b = append(b, data...)
	}
	put(12, nil)
	put(20, ntResponse)
	put(28, EncodeUTF16LE(domain))
	put(36, EncodeUTF16LE(user))
	put(44, EncodeUTF16LE("WS1"))
	binary.LittleEndian.PutUint32(b[60:64],
		NTLMFlagUnicode|NTLMFlagNTLM|NTLMFlagTargetInfo|NTLMFlagVersion)
	b[64], b[66], b[71] = 10, 0, 15 // version
	return b
}

// loginEPA performs verified login with channel bindings + MIC.
// bindingsHash is what the client puts in the AV pair; withMIC
// controls whether a valid MIC is applied.
func loginEPA(t *testing.T, cl *smbClient, user, password string, bindingsHash []byte, withMIC bool) uint32 {
	t.Helper()
	neg := ntlmNegotiate()
	rh, body := cl.call(CmdSessionSetup, sessionSetupBody(neg))
	if rh.Status != StatusMoreProcessingRequired {
		t.Fatalf("setup step1 0x%08x", rh.Status)
	}
	cl.sessionID = rh.SessionID
	challengeRaw := securityBuffer(t, body)
	challenge, err := ParseNTLMSSP(challengeRaw)
	if err != nil {
		t.Fatal(err)
	}
	// Target info: challenge pairs minus EOL, plus channel
	// bindings + flags(MIC present), re-encoded with EOL.
	pairs, err := ParseAVPairs(challenge.TargetInfo)
	if err != nil {
		t.Fatal(err)
	}
	var info []AVPair
	for _, p := range pairs {
		if p.ID != AVMsvAvEOL {
			info = append(info, p)
		}
	}
	if bindingsHash != nil {
		info = append(info, AVPair{ID: AVMsvAvChannelBindings, Value: bindingsHash})
	}
	flagsVal := make([]byte, 4)
	binary.LittleEndian.PutUint32(flagsVal, 0x2) // MIC present
	info = append(info, AVPair{ID: AVMsvAvFlags, Value: flagsVal})
	hash := NTHash(password)
	resp := BuildNTLMv2Response(hash, user, "WORKGROUP",
		challenge.ServerChallenge, [8]byte{9, 8, 7, 6, 5, 4, 3, 2},
		time.Now(), EncodeAVPairs(info))
	auth := ntlmAuthenticateMIC(user, "WORKGROUP", resp)
	if withMIC {
		base, err := VerifyNTLMv2(hash, user, "WORKGROUP",
			challenge.ServerChallenge, resp)
		if err != nil {
			t.Fatal(err)
		}
		exported := ExportedSessionKey(base, nil)
		mic := ComputeNTLMMIC(exported, neg, challengeRaw, auth)
		if !ApplyNTLMMIC(auth, mic) {
			t.Fatal("ApplyNTLMMIC failed")
		}
		if !VerifyNTLMMIC(exported, neg, challengeRaw, auth) {
			t.Fatal("VerifyNTLMMIC self-check failed")
		}
	}
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(auth))
	return rh.Status
}

func TestEPAAndMICEnforced(t *testing.T) {
	bindingsHash := TLSChannelBindingsHash([]byte("fake-cert-der"))
	opts := Options{
		Files:               map[string][]byte{"a.txt": []byte("data")},
		Passwords:           map[string]string{"alice": "correct horse"},
		RequireEPA:          true,
		ChannelBindingsHash: bindingsHash,
		RequireMIC:          true,
	}
	// Correct bindings + MIC: accepted.
	cl := dialSMB(t, opts)
	if st := loginEPA(t, cl, "alice", "correct horse", bindingsHash, true); st != StatusSuccess {
		t.Fatalf("EPA+MIC login status 0x%08x", st)
	}
	// Wrong bindings (relayed channel): rejected.
	cl = dialSMB(t, opts)
	if st := loginEPA(t, cl, "alice", "correct horse",
		bytes.Repeat([]byte{7}, 16), true); st != StatusLogonFailure {
		t.Fatalf("wrong-bindings login status 0x%08x", st)
	}
	// Missing bindings: rejected.
	cl = dialSMB(t, opts)
	if st := loginEPA(t, cl, "alice", "correct horse", nil, true); st != StatusLogonFailure {
		t.Fatalf("no-bindings login status 0x%08x", st)
	}
	// Correct bindings but no MIC: rejected.
	cl = dialSMB(t, opts)
	if st := loginEPA(t, cl, "alice", "correct horse", bindingsHash, false); st != StatusLogonFailure {
		t.Fatalf("no-MIC login status 0x%08x", st)
	}
}

func TestShareACL(t *testing.T) {
	opts := Options{
		Files: map[string][]byte{"a.txt": []byte("data")},
		ShareACL: []ShareACE{
			{Principal: "readers", Group: true, Access: ShareAccessRead},
			{Principal: "alice", Access: ShareAccessWrite},
			{Principal: "mallory", Access: ShareAccessFull, Deny: true},
			{Principal: "Everyone", Group: true, Access: ShareAccessRead},
		},
		UserGroups: map[string][]string{"readers": {"bob"}},
	}
	// bob: read via group. Tree connect ok, open read ok, write denied.
	cl := dialSMB(t, opts)
	cl.login("bob", "share")
	readOnlyCreate := createBody("a.txt", CreateOpen, 0)
	binary.LittleEndian.PutUint32(readOnlyCreate[24:28], DesiredReadData)
	rh, body := cl.call(CmdCreate, readOnlyCreate)
	if rh.Status != StatusSuccess {
		t.Fatalf("bob create open 0x%08x", rh.Status)
	}
	fid := binary.LittleEndian.Uint64(body[72:80])
	if rh, _ := cl.call(CmdRead, readBody(fid, 0, 4)); rh.Status != StatusSuccess {
		t.Fatalf("bob read 0x%08x", rh.Status)
	}
	if rh, _ := cl.call(CmdWrite, writeBody(fid, 0, []byte("evil"))); rh.Status != StatusAccessDenied {
		t.Fatalf("bob write 0x%08x want access denied", rh.Status)
	}
	if rh, _ := cl.call(CmdCreate, createBody("new.txt", CreateCreate, 0)); rh.Status != StatusAccessDenied {
		t.Fatalf("bob create-new 0x%08x want access denied", rh.Status)
	}
	// alice: read (Everyone) + write (direct). Write ok.
	cl = dialSMB(t, opts)
	cl.login("alice", "share")
	rh, body = cl.call(CmdCreate, createBody("a.txt", CreateOpen, 0))
	if rh.Status != StatusSuccess {
		t.Fatalf("alice create 0x%08x", rh.Status)
	}
	fid = binary.LittleEndian.Uint64(body[72:80])
	if rh, _ := cl.call(CmdWrite, writeBody(fid, 0, []byte("good"))); rh.Status != StatusSuccess {
		t.Fatalf("alice write 0x%08x", rh.Status)
	}
	// mallory: Everyone read but explicit deny full -> tree denied.
	cl = dialSMB(t, opts)
	// login() tree-connects and would fatal; do session setup only.
	rh2, _ := cl.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	cl.sessionID = rh2.SessionID
	rh2, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticate("mallory", "WORKGROUP")))
	if rh2.Status != StatusSuccess {
		t.Fatalf("mallory setup 0x%08x", rh2.Status)
	}
	rh2, _ = cl.call(CmdTreeConnect, treeConnectBody(`\\server\share`))
	if rh2.Status != StatusAccessDenied {
		t.Fatalf("mallory tree connect 0x%08x want access denied", rh2.Status)
	}
}

func createBodyContexts(name string, disposition uint32, ctxs []createContext) []byte {
	b := createBody(name, disposition, 0)
	enc := encodeCreateContexts(ctxs)
	binary.LittleEndian.PutUint32(b[48:52], uint32(HeaderLen+len(b)))
	binary.LittleEndian.PutUint32(b[52:56], uint32(len(enc)))
	return append(b, enc...)
}

// parseResponseContexts extracts create contexts from a CREATE
// response body: name -> data.
func parseResponseContexts(t *testing.T, body []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	if len(body) < 88 {
		return out
	}
	off := int(binary.LittleEndian.Uint32(body[80:84])) - HeaderLen
	length := int(binary.LittleEndian.Uint32(body[84:88]))
	if length == 0 || off < 0 || off+length > len(body) {
		return out
	}
	b := body[off : off+length]
	for len(b) >= 16 {
		next := int(binary.LittleEndian.Uint32(b[0:4]))
		nameOff := int(binary.LittleEndian.Uint16(b[4:6]))
		nameLen := int(binary.LittleEndian.Uint16(b[6:8]))
		dataOff := int(binary.LittleEndian.Uint16(b[10:12]))
		dataLen := int(binary.LittleEndian.Uint16(b[12:14]))
		if nameOff+nameLen <= len(b) && dataOff+dataLen <= len(b) {
			out[string(b[nameOff:nameOff+nameLen])] =
				append([]byte(nil), b[dataOff:dataOff+dataLen]...)
		}
		if next == 0 || next >= len(b) {
			break
		}
		b = b[next:]
	}
	return out
}

func TestLeaseV2EpochAndParentKey(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Files: map[string][]byte{"b.txt": []byte("data")}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	holder := dialSMBConn(t, ln.Addr().String())
	holder.login("alice", "share")
	leaseKey := [16]byte{1, 2, 3, 4}
	parentKey := [16]byte{9, 9, 9}
	grant := LeaseGrant{Key: leaseKey, State: LeaseRead | LeaseHandle | LeaseWrite,
		Version: 2, Epoch: 3, ParentKey: parentKey, Flags: LeaseFlagParentKeySet}
	body := createBodyContexts("b.txt", CreateOpen,
		[]createContext{{"RqLs", leaseContextData(grant)}})
	body[3] = OplockLease
	rh, respBody := holder.call(CmdCreate, body)
	if rh.Status != StatusSuccess || respBody[2] != OplockLease {
		t.Fatalf("lease v2 grant 0x%08x level %d", rh.Status, respBody[2])
	}
	ctxs := parseResponseContexts(t, respBody)
	data, ok := ctxs["RqLs"]
	if !ok || len(data) != 52 {
		t.Fatalf("RqLs response data len %d ok %v", len(data), ok)
	}
	if epoch := binary.LittleEndian.Uint16(data[48:50]); epoch != 3 {
		t.Fatalf("lease epoch %d want 3", epoch)
	}
	if !bytes.Equal(data[32:48], parentKey[:]) {
		t.Fatalf("parent key %x", data[32:48])
	}
	// Contended open breaks W; break notification epoch = 4.
	other := dialSMBConn(t, ln.Addr().String())
	other.login("bob", "share")
	otherKey := [16]byte{5, 6, 7, 8}
	rh, _ = other.call(CmdCreate, createBodyLease("b.txt", CreateOpen, otherKey,
		LeaseRead|LeaseWrite))
	if rh.Status != StatusSuccess {
		t.Fatalf("contended create 0x%08x", rh.Status)
	}
	// Read the unsolicited break notification on holder's conn.
	_ = holder.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	msg, err := ReadMessage(holder.c)
	if err != nil {
		t.Fatal(err)
	}
	_, bbody, err := DecodeHeader(msg)
	if err != nil {
		t.Fatal(err)
	}
	key, epoch, state, ok := parseLeaseBreakAckEpoch(bbody)
	if !ok || key != leaseKey || epoch != 4 {
		t.Fatalf("break key ok=%v epoch=%d state=%d", ok, epoch, state)
	}
}

func TestDurableHandleReconnect(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Files: map[string][]byte{"d.txt": []byte("durable-data")}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	guid := [16]byte{0xaa, 0xbb, 0xcc}
	dh2c := make([]byte, 32)
	binary.LittleEndian.PutUint32(dh2c[0:4], 60000) // timeout ms
	copy(dh2c[16:32], guid[:])

	cl := dialSMBConn(t, ln.Addr().String())
	cl.login("alice", "share")
	rh, body := cl.call(CmdCreate, createBodyContexts("d.txt", CreateOpen,
		[]createContext{{"DH2C", dh2c}}))
	if rh.Status != StatusSuccess {
		t.Fatalf("durable create 0x%08x", rh.Status)
	}
	fid := binary.LittleEndian.Uint64(body[72:80])
	ctxs := parseResponseContexts(t, body)
	if _, ok := ctxs["DH2Q"]; !ok {
		t.Fatalf("no DH2Q in response contexts %v", ctxs)
	}
	// Reclaim while still connected: denied.
	clOther := dialSMBConn(t, ln.Addr().String())
	clOther.login("alice", "share")
	rh, _ = clOther.call(CmdCreate, createBodyContexts("d.txt", CreateOpen,
		[]createContext{{"DH2C", dh2c}}))
	if rh.Status != StatusAccessDenied {
		t.Fatalf("reclaim while connected 0x%08x want denied", rh.Status)
	}
	// Drop the connection; reclaim by GUID on a new connection.
	cl.c.Close()
	time.Sleep(100 * time.Millisecond) // let server notice the drop
	cl2 := dialSMBConn(t, ln.Addr().String())
	cl2.login("alice", "share")
	rh, body = cl2.call(CmdCreate, createBodyContexts("d.txt", CreateOpen,
		[]createContext{{"DH2C", dh2c}}))
	if rh.Status != StatusSuccess {
		t.Fatalf("durable reclaim 0x%08x", rh.Status)
	}
	if got := binary.LittleEndian.Uint64(body[72:80]); got != fid {
		t.Fatalf("reclaimed fid %d want %d", got, fid)
	}
	// Read through the reclaimed handle.
	rh, body = cl2.call(CmdRead, readBody(fid, 0, 7))
	if rh.Status != StatusSuccess || !bytes.Contains(body, []byte("durable")) {
		t.Fatalf("read reclaimed 0x%08x body %q", rh.Status, body)
	}
	// DHNC reclaim by FileId after another drop.
	cl2.c.Close()
	time.Sleep(100 * time.Millisecond)
	dhnc := make([]byte, 16)
	binary.LittleEndian.PutUint64(dhnc[0:8], fid)
	binary.LittleEndian.PutUint64(dhnc[8:16], fid)
	cl3 := dialSMBConn(t, ln.Addr().String())
	cl3.login("alice", "share")
	rh, body = cl3.call(CmdCreate, createBodyContexts("d.txt", CreateOpen,
		[]createContext{{"DHNC", dhnc}}))
	if rh.Status != StatusSuccess {
		t.Fatalf("DHNC reclaim 0x%08x", rh.Status)
	}
	// Close releases it; further DHNC fails.
	if rh, _ := cl3.call(CmdClose, closeBody(fid)); rh.Status != StatusSuccess {
		t.Fatalf("close 0x%08x", rh.Status)
	}
	cl3.c.Close()
	time.Sleep(100 * time.Millisecond)
	cl4 := dialSMBConn(t, ln.Addr().String())
	cl4.login("alice", "share")
	rh, _ = cl4.call(CmdCreate, createBodyContexts("d.txt", CreateOpen,
		[]createContext{{"DHNC", dhnc}}))
	if rh.Status != StatusObjectNameNotFound {
		t.Fatalf("DHNC after close 0x%08x want not found", rh.Status)
	}
	var _ net.Conn
}
