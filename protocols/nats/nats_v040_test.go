package nats

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNKeyAuthAndPermissions(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	ln, err := ServeWithOptions("127.0.0.1:0", noopHandler(), Options{
		NKeys: map[string]Permissions{
			EncodeNKeyPublicKey(pub): {
				PublishAllow:   []string{"orders.>"},
				SubscribeAllow: []string{"orders.>", "_INBOX.>"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Wrong key rejected, no key rejected.
	if _, err := DialWithOptions(addr, DialOptions{NKeyPrivateKey: otherPriv}); err == nil {
		t.Fatal("unauthorized nkey accepted")
	}
	if _, err := Dial(addr); err == nil {
		t.Fatal("anonymous accepted with NKeys configured")
	}
	cl, err := DialWithOptions(addr, DialOptions{NKeyPrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ch, err := cl.Subscribe("orders.>")
	if err != nil {
		t.Fatal(err)
	}
	// Allowed publish delivered; denied publish dropped (but the
	// connection stays usable, proven by the second allowed one).
	cl.Publish("orders.new", []byte("ok1"))
	cl.Publish("secret.stuff", []byte("denied"))
	cl.Publish("orders.new", []byte("ok2"))
	if m := recv(t, ch); string(m.Payload) != "ok1" {
		t.Fatalf("first %q", m.Payload)
	}
	if m := recv(t, ch); string(m.Payload) != "ok2" {
		t.Fatalf("denied publish leaked or conn broke: %q", m.Payload)
	}
	// Denied subscription gets nothing.
	cl.Subscribe("secret.>")
	cl.Publish("orders.new", []byte("ok3"))
	if m := recv(t, ch); string(m.Payload) != "ok3" {
		t.Fatalf("third %q", m.Payload)
	}
}

func TestNKeyEncodingRoundTrip(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	enc := EncodeNKeyPublicKey(pub)
	if !strings.HasPrefix(enc, "U") || len(enc) != 56 {
		t.Fatalf("user nkey %q", enc)
	}
	dec, err := DecodeNKeyPublicKey(enc)
	if err != nil || !dec.Equal(pub) {
		t.Fatalf("round trip %v", err)
	}
	if acc := EncodeNKeyAccountKey(pub); !strings.HasPrefix(acc, "A") {
		t.Fatalf("account nkey %q", acc)
	}
	// Corrupted CRC rejected.
	bad := []byte(enc)
	if bad[10] == 'A' {
		bad[10] = 'B'
	} else {
		bad[10] = 'A'
	}
	if _, err := DecodeNKeyPublicKey(string(bad)); err == nil {
		t.Fatal("corrupt nkey accepted")
	}
}

func TestAccountJWTAuthAndPermissions(t *testing.T) {
	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	userPub, userPriv, _ := ed25519.GenerateKey(rand.Reader)

	claims := AccountClaims{
		Issuer: EncodeNKeyAccountKey(issuerPub), Name: "ACME",
		Permissions: Permissions{
			PublishAllow:   []string{"acme.>"},
			SubscribeAllow: []string{"acme.>"},
		},
	}
	token, err := MintAccountJWT(issuerPriv, claims)
	if err != nil {
		t.Fatal(err)
	}
	rogue, _ := MintAccountJWT(roguePriv, claims)
	expired := claims
	expired.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	expiredToken, _ := MintAccountJWT(issuerPriv, expired)

	ln, err := ServeWithOptions("127.0.0.1:0", noopHandler(), Options{
		JWTIssuerKeys: []string{EncodeNKeyAccountKey(issuerPub)},
		// Server-side account mapping overrides claim permissions:
		// ACME may only publish acme.public.> here.
		Accounts: map[string]Permissions{
			"ACME": {PublishAllow: []string{"acme.public.>"}, SubscribeAllow: []string{"acme.>"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	if _, err := DialWithOptions(addr, DialOptions{JWT: rogue}); err == nil {
		t.Fatal("rogue-issuer JWT accepted")
	}
	if _, err := DialWithOptions(addr, DialOptions{JWT: expiredToken}); err == nil {
		t.Fatal("expired JWT accepted")
	}
	// JWT + matching nkey challenge signature.
	cl, err := DialWithOptions(addr, DialOptions{JWT: token, NKeyPrivateKey: userPriv})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	_ = userPub
	ch, err := cl.Subscribe("acme.>")
	if err != nil {
		t.Fatal(err)
	}
	cl.Publish("acme.private.x", []byte("denied-by-account-mapping"))
	cl.Publish("acme.public.x", []byte("allowed"))
	if m := recv(t, ch); string(m.Payload) != "allowed" {
		t.Fatalf("account permission mapping not enforced: %q", m.Payload)
	}
	// VerifyAccountJWT unit check.
	got, err := VerifyAccountJWT(token, []ed25519.PublicKey{issuerPub})
	if err != nil || got.Name != "ACME" || len(got.Permissions.PublishAllow) != 1 {
		t.Fatalf("claims %+v %v", got, err)
	}
}

func TestJetStreamPersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	serve := func() net.Listener {
		ln, err := ServeWithOptions("127.0.0.1:0", noopHandler(),
			Options{JetStreamDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	ln := serve()
	cl, err := Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := cl.Subscribe("_INBOX.js")
	cl.PublishRequest("$JS.API.STREAM.CREATE.ORDERS", "_INBOX.js",
		[]byte(`{"name":"ORDERS","subjects":["orders.>"]}`))
	m := recv(t, inbox)
	if !strings.Contains(string(m.Payload), `"storage":"file"`) {
		t.Fatalf("stream info should report file storage: %s", m.Payload)
	}
	cl.PublishRequest("$JS.API.CONSUMER.CREATE.ORDERS.worker", "_INBOX.js",
		[]byte(`{"stream_name":"ORDERS","config":{"name":"worker","ack_policy":"explicit"}}`))
	recv(t, inbox)
	for _, p := range []string{"o1", "o2", "o3"} {
		cl.PublishRequest("orders.new", "_INBOX.js", []byte(p))
		recv(t, inbox) // PubAck
	}
	// Fetch 2, ack only the first; o2 stays pending, o3 undelivered.
	cl.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.ORDERS.worker", "_INBOX.js",
		[]byte(`{"batch":2,"no_wait":true}`))
	m1 := recv(t, inbox)
	recv(t, inbox)
	cl.Publish(m1.Reply, nil)
	// Same-connection ordering: a stream-info round trip proves the
	// ack was processed (and persisted) before we "restart".
	cl.PublishRequest("$JS.API.STREAM.INFO.ORDERS", "_INBOX.js", nil)
	recv(t, inbox)
	cl.Close()
	ln.Close()

	// Restart on the same data dir: stream, messages, consumer and
	// ack state must survive. Next fetch yields o3 only (o1 acked,
	// o2 pending-unacked, nextSeq past both).
	ln = serve()
	defer ln.Close()
	cl, err = Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	inbox, _ = cl.Subscribe("_INBOX.js")
	cl.PublishRequest("$JS.API.STREAM.INFO.ORDERS", "_INBOX.js", nil)
	m = recv(t, inbox)
	if !strings.Contains(string(m.Payload), `"messages":3`) ||
		!strings.Contains(string(m.Payload), `"consumer_count":1`) {
		t.Fatalf("restored stream info %s", m.Payload)
	}
	cl.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.ORDERS.worker", "_INBOX.js",
		[]byte(`{"batch":5,"no_wait":true}`))
	m = recv(t, inbox)
	if string(m.Payload) != "o3" {
		t.Fatalf("after restart fetch got %q, want o3 (ack/nextSeq not persisted?)", m.Payload)
	}
	cl.Publish(m.Reply, nil)
	// Sequence continues at 4 after restart.
	cl.PublishRequest("orders.new", "_INBOX.js", []byte("o4"))
	m = recv(t, inbox)
	var ack struct {
		Seq uint64 `json:"seq"`
	}
	if err := json.Unmarshal(m.Payload, &ack); err != nil || ack.Seq != 4 {
		t.Fatalf("puback after restart %s", m.Payload)
	}
}

func TestJetStreamPushConsumerFlowControl(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", noopHandler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	inbox, _ := cl.Subscribe("_INBOX.js")
	deliver, _ := cl.Subscribe("deliver.push")
	cl.PublishRequest("$JS.API.STREAM.CREATE.S", "_INBOX.js",
		[]byte(`{"name":"S","subjects":["s.>"]}`))
	recv(t, inbox)
	for _, p := range []string{"p1", "p2", "p3"} {
		cl.Publish("s.x", []byte(p))
	}
	// Push consumer, flow control window 1: only p1 arrives.
	cl.PublishRequest("$JS.API.CONSUMER.CREATE.S.pushy", "_INBOX.js",
		[]byte(`{"stream_name":"S","config":{"name":"pushy","ack_policy":"explicit","deliver_subject":"deliver.push","flow_control":true,"max_ack_pending":1}}`))
	recv(t, inbox)
	m := recv(t, deliver)
	if string(m.Payload) != "p1" || !strings.HasPrefix(m.Reply, "$JS.ACK.S.pushy.") {
		t.Fatalf("push delivery %q reply %q", m.Payload, m.Reply)
	}
	select {
	case extra := <-deliver:
		t.Fatalf("flow control window violated, extra %q", extra.Payload)
	case <-time.After(300 * time.Millisecond):
	}
	// Ack resumes delivery of p2; FC credit grants one more (p3)
	// without acking p2.
	cl.Publish(m.Reply, nil)
	m = recv(t, deliver)
	if string(m.Payload) != "p2" {
		t.Fatalf("after ack got %q want p2", m.Payload)
	}
	cl.Publish("$JS.FC.S.pushy", nil)
	m = recv(t, deliver)
	if string(m.Payload) != "p3" {
		t.Fatalf("after FC credit got %q want p3", m.Payload)
	}
	// Live publish pushes immediately once acked down.
	cl.Publish(m.Reply, nil)
	cl.Publish("s.x", []byte("p4"))
	// p2 is still unacked and window is 1+1 credit, p4 fits.
	m = recv(t, deliver)
	if string(m.Payload) != "p4" {
		t.Fatalf("live push got %q want p4", m.Payload)
	}
}

func reserveAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func TestRouteChainAndMeshLoopDetection(t *testing.T) {
	// Chain A-B-C (C only routes via B): subscription propagation is
	// transitive and RMSG forwards along the chain.
	routeA, routeB, routeC := reserveAddr(t), reserveAddr(t), reserveAddr(t)
	lnA, err := ServeWithOptions("127.0.0.1:0", noopHandler(),
		Options{ServerName: "A", RouteListen: routeA})
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := ServeWithOptions("127.0.0.1:0", noopHandler(),
		Options{ServerName: "B", RouteListen: routeB, Routes: []string{routeA}})
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	lnC, err := ServeWithOptions("127.0.0.1:0", noopHandler(),
		Options{ServerName: "C", RouteListen: routeC, Routes: []string{routeB}})
	if err != nil {
		t.Fatal(err)
	}
	defer lnC.Close()

	sub, err := Dial(lnC.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, _ := sub.Subscribe("chained")
	pub, err := Dial(lnA.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		pub.Publish("chained", []byte("via-chain"))
		select {
		case m := <-ch:
			if string(m.Payload) != "via-chain" {
				t.Fatalf("payload %q", m.Payload)
			}
			goto chained
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("message not routed A->B->C")
			}
		}
	}
chained:
	// Gossip may have meshed the three servers by now; either way a
	// further message must arrive exactly once (path + msg-id dedup
	// drops looped/duplicate copies).
	time.Sleep(300 * time.Millisecond)
	pub.Publish("chained", []byte("once"))
	m := recv(t, ch)
	if string(m.Payload) != "once" {
		t.Fatalf("payload %q", m.Payload)
	}
	select {
	case dup := <-ch:
		t.Fatalf("duplicate routed delivery %q (loop not detected)", dup.Payload)
	case <-time.After(500 * time.Millisecond):
	}
}

func TestRouteSelfLoopRejected(t *testing.T) {
	routeAddr := reserveAddr(t)
	ln, err := ServeWithOptions("127.0.0.1:0", noopHandler(),
		Options{ServerName: "solo", RouteListen: routeAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Raw route connection that advertises the server's own route
	// ID back to it: the server must close the route.
	nc, err := net.Dial("tcp", routeAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(nc)
	info, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		RouteID string `json:"route_id"`
	}
	json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(info, "INFO"))), &fields)
	if fields.RouteID == "" {
		t.Fatalf("route INFO lacks route_id: %s", info)
	}
	r.ReadString('\n') // CONNECT
	fmt.Fprintf(nc, "INFO {\"server_id\":\"solo\",\"route_addr\":%q,\"route_id\":%q}\r\nCONNECT {}\r\n",
		routeAddr, fields.RouteID)
	// Server should close: next read errors (EOF), not a timeout.
	_, err = r.ReadString('\n')
	if err == nil {
		t.Fatal("self-loop route not rejected")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("self-loop route left open (read timed out)")
	}
}
