package mongodb

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

// SCRAM-SHA-256 authentication (saslStart/saslContinue), the mechanism
// MongoDB drivers use by default. Options.Users maps username to
// plaintext password; the salted password is derived per conversation
// with PBKDF2-HMAC-SHA256 exactly as a client computes it (for
// SCRAM-SHA-256 MongoDB uses the plain password, unlike SCRAM-SHA-1's
// MD5 pre-hash). Channel binding is not offered (no TLS in this
// subset), so gs2 headers "n,," and "y,," are accepted and "p=" is
// rejected.

type connState struct {
	user  string // authenticated username, "" when not authenticated
	db    string // database the user authenticated against
	scram *scramConversation
}

type scramConversation struct {
	username        string
	db              string
	clientFirstBare string
	serverFirst     string
	salt            []byte
	iterations      int
	combinedNonce   string
	step            int // 1 = awaiting client-final, 2 = awaiting empty final continue
}

// pbkdf2SHA256 is PBKDF2-HMAC-SHA256 from stdlib primitives.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	var dk []byte
	for block := 1; len(dk) < keyLen; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var blk [4]byte
		binary.BigEndian.PutUint32(blk[:], uint32(block))
		mac.Write(blk[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func scramAttr(msg string, attr byte) string {
	for _, part := range strings.Split(msg, ",") {
		if len(part) >= 2 && part[0] == attr && part[1] == '=' {
			return part[2:]
		}
	}
	return ""
}

func authFailedDoc() Doc {
	return Doc{
		{"ok", float64(0)},
		{"errmsg", "Authentication failed."},
		{"code", int32(18)},
		{"codeName", "AuthenticationFailed"},
	}
}

// saslStart begins a SCRAM conversation. cmd is the saslStart command
// (or the speculativeAuthenticate sub-document, which has the same
// shape plus a "db" field instead of "$db").
func saslStart(cmd Doc, db string, opts Options, state *connState) Doc {
	mech, _ := cmd.Get("mechanism").(string)
	if mech != "SCRAM-SHA-256" {
		return Doc{
			{"ok", float64(0)},
			{"errmsg", fmt.Sprintf("unsupported SASL mechanism %q (subset: SCRAM-SHA-256)", mech)},
			{"code", int32(2)},
			{"codeName", "BadValue"},
		}
	}
	payload, _ := cmd.Get("payload").([]byte)
	clientFirst := string(payload)
	gs2End := strings.Index(clientFirst, ",,")
	if gs2End < 0 || strings.HasPrefix(clientFirst, "p=") {
		return authFailedDoc()
	}
	clientFirstBare := clientFirst[gs2End+2:]
	username := scramAttr(clientFirstBare, 'n')
	// SCRAM username escaping: =2C for ',', =3D for '='.
	username = strings.ReplaceAll(strings.ReplaceAll(username, "=2C", ","), "=3D", "=")
	clientNonce := scramAttr(clientFirstBare, 'r')
	if username == "" || clientNonce == "" {
		return authFailedDoc()
	}
	if _, ok := opts.Users[username]; !ok {
		// Do not reveal whether the user exists: run the same
		// conversation shape and fail at proof verification. The
		// password lookup below uses a dummy, so the proof check
		// fails for any client.
	}
	serverNonce := make([]byte, 18)
	salt := make([]byte, 16)
	if _, err := rand.Read(serverNonce); err != nil {
		return authFailedDoc()
	}
	if _, err := rand.Read(salt); err != nil {
		return authFailedDoc()
	}
	const iterations = 4096
	combinedNonce := clientNonce + base64.StdEncoding.EncodeToString(serverNonce)
	serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", combinedNonce,
		base64.StdEncoding.EncodeToString(salt), iterations)
	state.scram = &scramConversation{
		username: username, db: db,
		clientFirstBare: clientFirstBare, serverFirst: serverFirst,
		salt: salt, iterations: iterations,
		combinedNonce: combinedNonce, step: 1,
	}
	return Doc{
		{"conversationId", int32(1)},
		{"done", false},
		{"payload", []byte(serverFirst)},
		{"ok", float64(1)},
	}
}

// saslContinue advances the conversation: client-final proof, then
// the empty final message MongoDB drivers send after verifying the
// server signature.
func saslContinue(cmd Doc, opts Options, state *connState) Doc {
	conv := state.scram
	if conv == nil {
		return authFailedDoc()
	}
	payload, _ := cmd.Get("payload").([]byte)
	if conv.step == 2 {
		// Final empty continue: conversation complete.
		state.scram = nil
		return Doc{
			{"conversationId", int32(1)},
			{"done", true},
			{"payload", []byte{}},
			{"ok", float64(1)},
		}
	}
	clientFinal := string(payload)
	proofB64 := scramAttr(clientFinal, 'p')
	if proofB64 == "" || scramAttr(clientFinal, 'r') != conv.combinedNonce {
		state.scram = nil
		return authFailedDoc()
	}
	// Channel-binding attribute must be the base64 of the gs2 header
	// the client used ("n,," or "y,,"); no binding data (no TLS).
	cb := scramAttr(clientFinal, 'c')
	cbRaw, err := base64.StdEncoding.DecodeString(cb)
	if err != nil || (string(cbRaw) != "n,," && string(cbRaw) != "y,,") {
		state.scram = nil
		return authFailedDoc()
	}
	withoutProof := strings.TrimSuffix(clientFinal, ",p="+proofB64)
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || len(proof) != sha256.Size {
		state.scram = nil
		return authFailedDoc()
	}
	password, userExists := opts.Users[conv.username]
	if !userExists {
		password = "\x00nonexistent-user\x00"
	}
	authMessage := conv.clientFirstBare + "," + conv.serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(password), conv.salt, conv.iterations, sha256.Size)
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	clientSig := hmacSHA256(storedKey[:], authMessage)
	recovered := make([]byte, sha256.Size)
	for i := range recovered {
		recovered[i] = proof[i] ^ clientSig[i]
	}
	recoveredHash := sha256.Sum256(recovered)
	if !userExists || subtle.ConstantTimeCompare(recoveredHash[:], storedKey[:]) != 1 {
		state.scram = nil
		return authFailedDoc()
	}
	serverKey := hmacSHA256(salted, "Server Key")
	serverSig := hmacSHA256(serverKey, authMessage)
	state.user = conv.username
	state.db = conv.db
	conv.step = 2
	return Doc{
		{"conversationId", int32(1)},
		{"done", false},
		{"payload", []byte("v=" + base64.StdEncoding.EncodeToString(serverSig))},
		{"ok", float64(1)},
	}
}
