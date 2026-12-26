package smb2

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// --- request builders (client side of the wire) -----------------------------

func ntlmNegotiate() []byte {
	b := make([]byte, 32)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], NTLMNegotiate)
	binary.LittleEndian.PutUint32(b[12:16], NTLMFlagUnicode|NTLMFlagNTLM|NTLMFlagTargetInfo)
	return b
}

func ntlmAuthenticate(user, domain string) []byte {
	// Fixed part 64 bytes: fields for LM, NT, domain, user, workstation,
	// session key, then flags.
	b := make([]byte, 64)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], NTLMAuthenticate)
	put := func(at int, data []byte) {
		binary.LittleEndian.PutUint16(b[at:], uint16(len(data)))
		binary.LittleEndian.PutUint16(b[at+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(b[at+4:], uint32(len(b)))
		b = append(b, data...)
	}
	put(12, make([]byte, 24)) // LM response (bogus; ignored)
	put(20, make([]byte, 16)) // NT response (bogus; only accepted in no-credentials mode)
	put(28, EncodeUTF16LE(domain))
	put(36, EncodeUTF16LE(user))
	put(44, EncodeUTF16LE("WS1"))
	// session key field at 52 left empty
	binary.LittleEndian.PutUint32(b[60:64], NTLMFlagUnicode|NTLMFlagNTLM)
	return b
}

func sessionSetupBody(token []byte) []byte {
	b := make([]byte, 24, 24+len(token))
	binary.LittleEndian.PutUint16(b[0:2], 25)
	b[3] = 1 // security mode: signing enabled
	binary.LittleEndian.PutUint16(b[12:14], HeaderLen+24)
	binary.LittleEndian.PutUint16(b[14:16], uint16(len(token)))
	return append(b, token...)
}

func treeConnectBody(unc string) []byte {
	p := EncodeUTF16LE(unc)
	b := make([]byte, 8, 8+len(p))
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[4:6], HeaderLen+8)
	binary.LittleEndian.PutUint16(b[6:8], uint16(len(p)))
	return append(b, p...)
}

func createBody(name string, disposition, options uint32) []byte {
	n := EncodeUTF16LE(name)
	b := make([]byte, 56, 56+len(n))
	binary.LittleEndian.PutUint16(b[0:2], 57)
	binary.LittleEndian.PutUint32(b[24:28], 0x001F01FF) // desired access
	binary.LittleEndian.PutUint32(b[36:40], disposition)
	binary.LittleEndian.PutUint32(b[40:44], options)
	binary.LittleEndian.PutUint16(b[44:46], HeaderLen+56)
	binary.LittleEndian.PutUint16(b[46:48], uint16(len(n)))
	return append(b, n...)
}

func readBody(fileID uint64, offset uint64, length uint32) []byte {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint16(b[0:2], 49)
	binary.LittleEndian.PutUint32(b[4:8], length)
	binary.LittleEndian.PutUint64(b[8:16], offset)
	binary.LittleEndian.PutUint64(b[16:24], fileID)
	binary.LittleEndian.PutUint64(b[24:32], fileID)
	return b
}

func writeBody(fileID uint64, offset uint64, data []byte) []byte {
	b := make([]byte, 48, 48+len(data))
	binary.LittleEndian.PutUint16(b[0:2], 49)
	binary.LittleEndian.PutUint16(b[2:4], HeaderLen+48)
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(data)))
	binary.LittleEndian.PutUint64(b[8:16], offset)
	binary.LittleEndian.PutUint64(b[16:24], fileID)
	binary.LittleEndian.PutUint64(b[24:32], fileID)
	return append(b, data...)
}

func closeBody(fileID uint64) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:2], 24)
	binary.LittleEndian.PutUint16(b[2:4], 1) // query attrs
	binary.LittleEndian.PutUint64(b[8:16], fileID)
	binary.LittleEndian.PutUint64(b[16:24], fileID)
	return b
}

type smbClient struct {
	t         *testing.T
	c         net.Conn
	msgID     uint64
	sessionID uint64
	treeID    uint32
	sign      bool // set SMB2_FLAGS_SIGNED on post-session requests
}

func (cl *smbClient) call(cmd uint16, body []byte) (Header, []byte) {
	var flags uint32
	if cl.sign && cmd != CmdNegotiate && cmd != CmdSessionSetup {
		flags = FlagSigned
	}
	return cl.callFlags(cmd, body, flags)
}

func (cl *smbClient) callFlags(cmd uint16, body []byte, flags uint32) (Header, []byte) {
	cl.t.Helper()
	hdr := Header{Command: cmd, MessageID: cl.msgID, CreditRequest: 1,
		SessionID: cl.sessionID, TreeID: cl.treeID, Flags: flags}
	cl.msgID++
	if err := WriteMessage(cl.c, append(hdr.EncodeHeader(), body...)); err != nil {
		cl.t.Fatal(err)
	}
	resp, err := ReadMessage(cl.c)
	if err != nil {
		cl.t.Fatal(err)
	}
	rh, rbody, err := DecodeHeader(resp)
	if err != nil {
		cl.t.Fatal(err)
	}
	return rh, rbody
}

func dialSMB(t *testing.T, opts Options) *smbClient {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	cl := &smbClient{t: t, c: c}
	rh, _ := cl.call(CmdNegotiate, negotiateBody(Dialect202, Dialect302))
	if rh.Status != StatusSuccess {
		t.Fatalf("negotiate status 0x%08x", rh.Status)
	}
	return cl
}

// login runs SESSION_SETUP (negotiate -> challenge -> authenticate) and
// TREE_CONNECT, asserting the challenge shape on the way.
func (cl *smbClient) login(user, share string) {
	cl.t.Helper()
	rh, body := cl.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	if rh.Status != StatusMoreProcessingRequired {
		cl.t.Fatalf("setup step1 status 0x%08x", rh.Status)
	}
	if rh.SessionID == 0 {
		cl.t.Fatal("no session id assigned")
	}
	cl.sessionID = rh.SessionID
	// Security buffer in response: offset at body[4:6], length body[6:8].
	off := int(binary.LittleEndian.Uint16(body[4:6])) - HeaderLen
	length := int(binary.LittleEndian.Uint16(body[6:8]))
	challenge, err := ParseNTLMSSP(body[off : off+length])
	if err != nil {
		cl.t.Fatal(err)
	}
	if challenge.Type != NTLMChallenge || challenge.TargetName != "SUTRA" {
		cl.t.Fatalf("challenge %+v", challenge)
	}
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticate(user, "WORKGROUP")))
	if rh.Status != StatusSuccess {
		cl.t.Fatalf("setup step2 status 0x%08x", rh.Status)
	}
	rh, body = cl.call(CmdTreeConnect, treeConnectBody(`\\server\`+share))
	if rh.Status != StatusSuccess {
		cl.t.Fatalf("tree connect status 0x%08x", rh.Status)
	}
	if rh.TreeID == 0 {
		cl.t.Fatal("no tree id assigned")
	}
	cl.treeID = rh.TreeID
	if body[2] != ShareTypeDisk {
		cl.t.Fatalf("share type %d", body[2])
	}
}

func TestNTLMCodec(t *testing.T) {
	m, err := ParseNTLMSSP(ntlmNegotiate())
	if err != nil || m.Type != NTLMNegotiate || m.Flags&NTLMFlagUnicode == 0 {
		t.Fatalf("negotiate %+v err=%v", m, err)
	}
	m, err = ParseNTLMSSP(ntlmAuthenticate("alice", "CORP"))
	if err != nil || m.User != "alice" || m.Domain != "CORP" || m.Workstation != "WS1" ||
		!m.HasNTResponse || !m.HasLMResponse {
		t.Fatalf("authenticate %+v err=%v", m, err)
	}
	ch := BuildNTLMChallenge([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, "FILESRV")
	m, err = ParseNTLMSSP(ch)
	if err != nil || m.Type != NTLMChallenge || m.TargetName != "FILESRV" ||
		m.ServerChallenge != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} {
		t.Fatalf("challenge %+v err=%v", m, err)
	}
	// SPNEGO-wrapped token is found by signature search.
	wrapped := append([]byte{0x60, 0x82, 0x01, 0x00}, ntlmNegotiate()...)
	if FindNTLMSSP(wrapped) != 4 {
		t.Fatal("wrapped token not found")
	}
	if _, err := ParseNTLMSSP([]byte("not ntlm")); err == nil {
		t.Fatal("garbage accepted")
	}
	if s, err := DecodeUTF16LE(EncodeUTF16LE(`dir\file-ü.txt`)); err != nil || s != `dir\file-ü.txt` {
		t.Fatalf("utf16 roundtrip %q err=%v", s, err)
	}
}

func TestServeSessionTreeFileFlow(t *testing.T) {
	cl := dialSMB(t, Options{Files: map[string][]byte{"hello.txt": []byte("hello smb2")}})
	// File op before session setup -> session deleted status.
	rh, _ := cl.call(CmdCreate, createBody("hello.txt", CreateOpen, 0))
	if rh.Status != StatusUserSessionDeleted {
		t.Fatalf("pre-session create status 0x%08x", rh.Status)
	}
	cl.login("alice", "share")

	// Wrong share name.
	cl2 := dialSMB(t, Options{})
	rh, _ = cl2.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	cl2.sessionID = rh.SessionID
	rh, _ = cl2.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticate("bob", "")))
	if rh.Status != StatusSuccess {
		t.Fatalf("cl2 setup 0x%08x", rh.Status)
	}
	rh, _ = cl2.call(CmdTreeConnect, treeConnectBody(`\\server\nope`))
	if rh.Status != StatusBadNetworkName {
		t.Fatalf("bad share status 0x%08x", rh.Status)
	}

	// Open existing, read, EOF, close.
	rh, body := cl.call(CmdCreate, createBody("hello.txt", CreateOpen, 0))
	if rh.Status != StatusSuccess {
		t.Fatalf("create open status 0x%08x", rh.Status)
	}
	if action := binary.LittleEndian.Uint32(body[4:8]); action != ActionOpened {
		t.Fatalf("create action %d", action)
	}
	if size := binary.LittleEndian.Uint64(body[48:56]); size != 10 {
		t.Fatalf("create size %d", size)
	}
	fileID := binary.LittleEndian.Uint64(body[72:80])
	rh, body = cl.call(CmdRead, readBody(fileID, 0, 64))
	if rh.Status != StatusSuccess {
		t.Fatalf("read status 0x%08x", rh.Status)
	}
	dataOff := int(body[2]) - HeaderLen
	dataLen := int(binary.LittleEndian.Uint32(body[4:8]))
	if got := string(body[dataOff : dataOff+dataLen]); got != "hello smb2" {
		t.Fatalf("read data %q", got)
	}
	rh, _ = cl.call(CmdRead, readBody(fileID, 10, 64))
	if rh.Status != StatusEndOfFile {
		t.Fatalf("eof read status 0x%08x", rh.Status)
	}
	rh, body = cl.call(CmdClose, closeBody(fileID))
	if rh.Status != StatusSuccess || binary.LittleEndian.Uint64(body[48:56]) != 10 {
		t.Fatalf("close status 0x%08x body %v", rh.Status, body)
	}
	rh, _ = cl.call(CmdRead, readBody(fileID, 0, 1))
	if rh.Status != StatusInvalidHandle {
		t.Fatalf("read after close status 0x%08x", rh.Status)
	}

	// Create new file in a new directory, write, reopen, verify.
	rh, body = cl.call(CmdCreate, createBody("docs", CreateCreate, CreateOptDirectoryFile))
	if rh.Status != StatusSuccess {
		t.Fatalf("mkdir create status 0x%08x", rh.Status)
	}
	dirID := binary.LittleEndian.Uint64(body[72:80])
	rh, _ = cl.call(CmdRead, readBody(dirID, 0, 1))
	if rh.Status != StatusInvalidParam {
		t.Fatalf("read dir status 0x%08x", rh.Status)
	}
	cl.call(CmdClose, closeBody(dirID))

	rh, body = cl.call(CmdCreate, createBody(`docs\new.bin`, CreateCreate, 0))
	if rh.Status != StatusSuccess {
		t.Fatalf("create new status 0x%08x", rh.Status)
	}
	fileID = binary.LittleEndian.Uint64(body[72:80])
	rh, body = cl.call(CmdWrite, writeBody(fileID, 0, []byte("abcde")))
	if rh.Status != StatusSuccess || binary.LittleEndian.Uint32(body[4:8]) != 5 {
		t.Fatalf("write status 0x%08x", rh.Status)
	}
	cl.call(CmdClose, closeBody(fileID))

	// CREATE on existing collides; OPEN missing is name-not-found;
	// missing parent is path-not-found.
	rh, _ = cl.call(CmdCreate, createBody(`docs\new.bin`, CreateCreate, 0))
	if rh.Status != StatusObjectNameCollision {
		t.Fatalf("collision status 0x%08x", rh.Status)
	}
	rh, _ = cl.call(CmdCreate, createBody("missing.txt", CreateOpen, 0))
	if rh.Status != StatusObjectNameNotFound {
		t.Fatalf("missing status 0x%08x", rh.Status)
	}
	rh, _ = cl.call(CmdCreate, createBody(`no-dir\x.txt`, CreateCreate, 0))
	if rh.Status != StatusObjectPathNotFound {
		t.Fatalf("missing parent status 0x%08x", rh.Status)
	}

	// Delete-on-close removes the file.
	rh, body = cl.call(CmdCreate, createBody(`docs\new.bin`, CreateOpen, CreateOptDeleteOnClose))
	fileID = binary.LittleEndian.Uint64(body[72:80])
	cl.call(CmdClose, closeBody(fileID))
	rh, _ = cl.call(CmdCreate, createBody(`docs\new.bin`, CreateOpen, 0))
	if rh.Status != StatusObjectNameNotFound {
		t.Fatalf("delete-on-close status 0x%08x", rh.Status)
	}

	// Tree disconnect + logoff.
	rh, _ = cl.call(CmdTreeDisconnect, []byte{4, 0, 0, 0})
	if rh.Status != StatusSuccess {
		t.Fatalf("tree disconnect 0x%08x", rh.Status)
	}
	rh, _ = cl.call(CmdCreate, createBody("hello.txt", CreateOpen, 0))
	if rh.Status != StatusInvalidHandle {
		t.Fatalf("create after disconnect 0x%08x", rh.Status)
	}
	rh, _ = cl.call(CmdLogoff, []byte{4, 0, 0, 0})
	if rh.Status != StatusSuccess {
		t.Fatalf("logoff 0x%08x", rh.Status)
	}
}

func TestServeAllowedUsersAndReadOnlyAndSigning(t *testing.T) {
	// Claimed-user filter (not authentication): mallory rejected, alice ok.
	cl := dialSMB(t, Options{AllowedUsers: []string{"alice"}})
	rh, _ := cl.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	cl.sessionID = rh.SessionID
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticate("mallory", "")))
	if rh.Status != StatusLogonFailure {
		t.Fatalf("disallowed user status 0x%08x", rh.Status)
	}

	// Read-only share: open+read fine, create/write denied.
	cl = dialSMB(t, Options{ReadOnly: true, Files: map[string][]byte{"a.txt": []byte("x")}})
	cl.login("alice", "share")
	rh, body := cl.call(CmdCreate, createBody("a.txt", CreateOpen, 0))
	if rh.Status != StatusSuccess {
		t.Fatalf("ro open 0x%08x", rh.Status)
	}
	fileID := binary.LittleEndian.Uint64(body[72:80])
	rh, _ = cl.call(CmdWrite, writeBody(fileID, 0, []byte("y")))
	if rh.Status != StatusAccessDenied {
		t.Fatalf("ro write 0x%08x", rh.Status)
	}
	rh, _ = cl.call(CmdCreate, createBody("b.txt", CreateCreate, 0))
	if rh.Status != StatusAccessDenied {
		t.Fatalf("ro create 0x%08x", rh.Status)
	}

	// Signing-flag enforcement: unsigned post-session request denied,
	// signed-flagged request accepted (signature NOT verified).
	cl = dialSMB(t, Options{RequireSigning: true, Files: map[string][]byte{"a.txt": []byte("x")}})
	cl.sign = true
	cl.login("alice", "share")
	cl.sign = false
	rh, _ = cl.call(CmdCreate, createBody("a.txt", CreateOpen, 0))
	if rh.Status != StatusAccessDenied {
		t.Fatalf("unsigned create 0x%08x", rh.Status)
	}
	rh, _ = cl.callFlags(CmdCreate, createBody("a.txt", CreateOpen, 0), FlagSigned)
	if rh.Status != StatusSuccess {
		t.Fatalf("signed-flag create 0x%08x", rh.Status)
	}
	if rh.Signed() {
		t.Fatal("response must never claim to be signed in this subset")
	}
}
