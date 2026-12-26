package opcua

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// makeTestCert creates an RSA certificate; parent==nil self-signs.
func makeTestCert(t *testing.T, cn string, isCA bool, notBefore, notAfter time.Time,
	parent *x509.Certificate, parentKey *rsa.PrivateKey) (der []byte, key *rsa.PrivateKey, cert *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore, NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer, signerKey := parent, parentKey
	if signer == nil {
		signer, signerKey = tmpl, key
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, key, cert
}

func TestTrustListValidation(t *testing.T) {
	now := time.Now()
	rootDER, rootKey, rootCert := makeTestCert(t, "root", true, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)
	leafDER, _, _ := makeTestCert(t, "leaf", false, now.Add(-time.Hour), now.Add(24*time.Hour), rootCert, rootKey)
	expiredDER, _, _ := makeTestCert(t, "expired", false, now.Add(-48*time.Hour), now.Add(-time.Hour), rootCert, rootKey)
	selfDER, _, _ := makeTestCert(t, "self", false, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)
	otherRootDER, otherRootKey, otherRootCert := makeTestCert(t, "other", true, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)
	_ = otherRootDER
	untrustedDER, _, _ := makeTestCert(t, "untrusted", false, now.Add(-time.Hour), now.Add(24*time.Hour), otherRootCert, otherRootKey)

	tl := NewTrustList(TrustListOptions{})
	if err := tl.AddTrustedDER(rootDER); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.ValidateDER(leafDER, nil); err != nil {
		t.Fatalf("leaf chaining to trusted root rejected: %v", err)
	}
	if _, err := tl.ValidateDER(untrustedDER, nil); err == nil {
		t.Fatal("untrusted leaf accepted")
	} else if ce, ok := err.(*CertValidationError); !ok || ce.Status != StatusBadCertificateUntrusted {
		t.Fatalf("untrusted status = %v", err)
	}
	if _, err := tl.ValidateDER(expiredDER, nil); err == nil {
		t.Fatal("expired leaf accepted")
	} else if ce, ok := err.(*CertValidationError); !ok || ce.Status != StatusBadCertificateTimeInvalid {
		t.Fatalf("expired status = %v", err)
	}
	if _, err := tl.ValidateDER(selfDER, nil); err == nil {
		t.Fatal("self-signed untrusted leaf accepted")
	}
	// Exact-trusted self-signed application certificate.
	if err := tl.AddTrustedDER(selfDER); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.ValidateDER(selfDER, nil); err != nil {
		t.Fatalf("exact-trusted self-signed rejected: %v", err)
	}
	// Rejected list wins over trust.
	tl.AddRejectedDER(leafDER)
	if _, err := tl.ValidateDER(leafDER, nil); err == nil {
		t.Fatal("rejected leaf accepted")
	} else if ce, ok := err.(*CertValidationError); !ok || ce.Status != StatusBadCertificateRevoked {
		t.Fatalf("rejected status = %v", err)
	}
	// AllowExpired option.
	tl2 := NewTrustList(TrustListOptions{AllowExpired: true})
	_ = tl2.AddTrustedDER(rootDER)
	if _, err := tl2.ValidateDER(expiredDER, nil); err != nil {
		t.Fatalf("AllowExpired rejected expired leaf: %v", err)
	}
	// Intermediate chain: leaf <- intermediate <- root.
	interDER, interKey, interCert := makeTestCert(t, "inter", true, now.Add(-time.Hour), now.Add(24*time.Hour), rootCert, rootKey)
	deepLeafDER, _, _ := makeTestCert(t, "deep", false, now.Add(-time.Hour), now.Add(24*time.Hour), interCert, interKey)
	tl3 := NewTrustList(TrustListOptions{})
	_ = tl3.AddTrustedDER(rootDER)
	if _, err := tl3.ValidateDER(deepLeafDER, [][]byte{interDER}); err != nil {
		t.Fatalf("intermediate chain rejected: %v", err)
	}
	if _, err := tl3.ValidateDER(deepLeafDER, nil); err == nil {
		t.Fatal("deep leaf without intermediate accepted")
	}
}

func TestBasic256SecureChannelServer(t *testing.T) {
	now := time.Now()
	serverDER, serverKey, _ := makeTestCert(t, "server", false, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)
	clientDER, clientKey, _ := makeTestCert(t, "client", false, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)
	strangerDER, strangerKey, _ := makeTestCert(t, "stranger", false, now.Add(-time.Hour), now.Add(24*time.Hour), nil, nil)

	node := NumericNodeID(2, 1001)
	for _, mode := range []int32{SecurityModeSignAndEncrypt, SecurityModeSign} {
		srv := NewSecureChannelServer(map[NodeID]Variant{node: DoubleVariant(42)})
		tl := NewTrustList(TrustListOptions{})
		if err := tl.AddTrustedDER(clientDER); err != nil {
			t.Fatal(err)
		}
		if err := srv.SetSecurityConfig(&SecureChannelSecurityConfig{
			CertificateDER: serverDER, PrivateKey: serverKey, TrustList: tl,
		}); err != nil {
			t.Fatal(err)
		}

		// Policy None must be rejected now.
		noneOPN, _ := EncodeOpenSecureChannelRequest(OpenSecureChannelRequest{
			SecurityMode: SecurityModeNone}, SequenceHeader{SequenceNumber: 1, RequestID: 1})
		resp, err := srv.HandleChunk(noneOPN)
		if err != nil {
			t.Fatal(err)
		}
		if status, _, err := DecodeErrorMessage(resp); err != nil || status != StatusBadSecurityPolicyRejected {
			t.Fatalf("mode %d: None OPN status=%#x err=%v", mode, status, err)
		}

		// Untrusted client certificate must be rejected.
		clientNonce := bytes.Repeat([]byte{0x11}, 32)
		badOPN, err := EncodeOpenSecureChannelRequestBasic256(OpenSecureChannelRequest{
			Header: RequestHeader{RequestHandle: 1}, SecurityMode: mode,
			ClientNonce: clientNonce, RequestedLifetime: 600000,
		}, SequenceHeader{SequenceNumber: 1, RequestID: 1}, strangerDER, strangerKey, serverDER, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		resp, err = srv.HandleChunk(badOPN)
		if err != nil {
			t.Fatal(err)
		}
		if status, _, err := DecodeErrorMessage(resp); err != nil || status != StatusBadCertificateUntrusted {
			t.Fatalf("mode %d: stranger OPN status=%#x err=%v", mode, status, err)
		}

		// Trusted client: full flow.
		opn, err := EncodeOpenSecureChannelRequestBasic256(OpenSecureChannelRequest{
			Header: RequestHeader{RequestHandle: 1}, SecurityMode: mode,
			ClientNonce: clientNonce, RequestedLifetime: 600000,
		}, SequenceHeader{SequenceNumber: 1, RequestID: 1}, clientDER, clientKey, serverDER, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		resp, err = srv.HandleChunk(opn)
		if err != nil {
			t.Fatal(err)
		}
		osc, _, err := DecodeOpenSecureChannelResponseBasic256(resp, clientKey, serverDER, mode)
		if err != nil {
			t.Fatalf("mode %d: decode OPN response: %v", mode, err)
		}
		if len(osc.ServerNonce) != 32 || osc.TokenID == 0 {
			t.Fatalf("mode %d: bad OPN response %+v", mode, osc)
		}
		clientKeys, serverKeys, err := DeriveChannelKeys(clientNonce, osc.ServerNonce)
		if err != nil {
			t.Fatal(err)
		}
		var seq uint32 = 1
		send := func(body []byte) []byte {
			seq++
			raw, err := ProtectSymmetricChunk(osc.TokenID,
				SequenceHeader{SequenceNumber: seq, RequestID: seq}, body, clientKeys, mode)
			if err != nil {
				t.Fatal(err)
			}
			reply, err := srv.HandleChunk(raw)
			if err != nil {
				t.Fatal(err)
			}
			_, _, replyBody, err := UnprotectSymmetricChunk(reply, serverKeys, mode)
			if err != nil {
				t.Fatalf("mode %d: unprotect reply: %v", mode, err)
			}
			return replyBody
		}
		csBody := send(EncodeCreateSessionRequest(CreateSessionRequest{
			Header: RequestHeader{RequestHandle: 2}, SessionName: "basic256",
			RequestedSessionTimeout: 60000,
		}))
		cs, err := DecodeCreateSessionResponse(csBody)
		if err != nil {
			t.Fatal(err)
		}
		auth := cs.AuthenticationToken
		actBody := send(EncodeActivateSessionRequest(ActivateSessionRequest{
			Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 3},
		}))
		act, err := DecodeActivateSessionResponse(actBody)
		if err != nil || act.Header.ServiceResult != StatusGood {
			t.Fatalf("mode %d: activate %+v err=%v", mode, act, err)
		}
		readBody := send(EncodeReadRequest(ReadRequest{
			Header:      RequestHeader{AuthenticationToken: auth, RequestHandle: 4},
			NodesToRead: []ReadValueID{{NodeID: node, AttributeID: AttributeValue}},
		}))
		read, err := DecodeReadResponse(readBody)
		if err != nil || len(read.Results) != 1 || read.Results[0].Value == nil ||
			read.Results[0].Value.Float != 42 {
			t.Fatalf("mode %d: read %+v err=%v", mode, read, err)
		}
		// Plaintext MSG on a secured channel must not be served.
		plain, _ := EncodeServiceMessage(osc.TokenID, SequenceHeader{SequenceNumber: 99, RequestID: 99},
			EncodeReadRequest(ReadRequest{Header: RequestHeader{AuthenticationToken: auth},
				NodesToRead: []ReadValueID{{NodeID: node, AttributeID: AttributeValue}}}))
		resp, err = srv.HandleChunk(plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := DecodeErrorMessage(resp); err != nil {
			t.Fatalf("mode %d: plaintext MSG not rejected with ERR: %v", mode, err)
		}
	}
}

func setupSubscription(t *testing.T, srv *SecureChannelServer, node NodeID) (send func([]byte) (uint32, []byte), auth NodeID, subID uint32) {
	t.Helper()
	send, auth = openTestSession(t, srv, ActivateSessionRequest{})
	_, body := send(EncodeCreateSubscriptionRequest(CreateSubscriptionRequest{
		Header:                      RequestHeader{AuthenticationToken: auth, RequestHandle: 10},
		RequestedPublishingInterval: 100, PublishingEnabled: true,
	}))
	cs, err := DecodeCreateSubscriptionResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	subID = cs.SubscriptionID
	_, body = send(EncodeCreateMonitoredItemsRequest(CreateMonitoredItemsRequest{
		Header:         RequestHeader{AuthenticationToken: auth, RequestHandle: 11},
		SubscriptionID: subID,
		ItemsToCreate: []MonitoredItemCreateRequest{{
			ItemToMonitor:  ReadValueID{NodeID: node, AttributeID: AttributeValue},
			MonitoringMode: MonitoringReporting, ClientHandle: 77, QueueSize: 1,
		}},
	}))
	cmi, err := DecodeCreateMonitoredItemsResponse(body)
	if err != nil || len(cmi.Results) != 1 || cmi.Results[0].StatusCode != StatusGood {
		t.Fatalf("create monitored items %+v err=%v", cmi, err)
	}
	// Drain the initial value.
	_, body = send(EncodePublishRequest(PublishRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 12}}))
	if _, err := DecodePublishResponse(body); err != nil {
		t.Fatal(err)
	}
	return send, auth, subID
}

func TestPublishLongPoll(t *testing.T) {
	node := NumericNodeID(2, 2001)
	srv := NewSecureChannelServer(map[NodeID]Variant{node: Int32Variant(1)})
	_, auth, _ := setupSubscription(t, srv, node)
	req := PublishRequest{Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 20}}

	// Timeout with no changes: keep-alive.
	start := time.Now()
	resp := srv.Publish(req, 120*time.Millisecond)
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("publish returned too early: %v", elapsed)
	}
	if len(resp.NotificationMessage.MonitoredItems) != 0 {
		t.Fatalf("expected keep-alive, got %+v", resp.NotificationMessage)
	}

	// Wake on value change.
	done := make(chan PublishResponse, 1)
	go func() { done <- srv.Publish(req, 5*time.Second) }()
	time.Sleep(50 * time.Millisecond)
	if n := srv.PendingPublishRequests(); n != 1 {
		t.Fatalf("pending publish requests = %d, want 1", n)
	}
	srv.SetNode(node, Int32Variant(2))
	select {
	case resp := <-done:
		if len(resp.NotificationMessage.MonitoredItems) != 1 ||
			resp.NotificationMessage.MonitoredItems[0].Value.Value.Int != 2 {
			t.Fatalf("long-poll response %+v", resp.NotificationMessage)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long-poll publish did not wake on SetNode")
	}

	// FIFO: two queued publishes, one change: head gets data,
	// second keeps waiting until its timeout (keep-alive).
	first := make(chan PublishResponse, 1)
	second := make(chan PublishResponse, 1)
	go func() { first <- srv.Publish(req, 5*time.Second) }()
	for srv.PendingPublishRequests() != 1 {
		time.Sleep(5 * time.Millisecond)
	}
	go func() { second <- srv.Publish(req, 300*time.Millisecond) }()
	for srv.PendingPublishRequests() != 2 {
		time.Sleep(5 * time.Millisecond)
	}
	srv.SetNode(node, Int32Variant(3))
	select {
	case resp := <-first:
		if len(resp.NotificationMessage.MonitoredItems) != 1 {
			t.Fatalf("first queued publish got keep-alive: %+v", resp.NotificationMessage)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first queued publish stuck")
	}
	select {
	case resp := <-second:
		if len(resp.NotificationMessage.MonitoredItems) != 0 {
			t.Fatalf("second queued publish stole data: %+v", resp.NotificationMessage)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second queued publish stuck")
	}
}

func TestPublishLongPollViaHandleChunk(t *testing.T) {
	node := NumericNodeID(2, 2002)
	srv := NewSecureChannelServer(map[NodeID]Variant{node: Int32Variant(1)})
	srv.SetPublishLongPoll(2 * time.Second)
	send, auth, _ := setupSubscription(t, srv, node)
	done := make(chan PublishResponse, 1)
	go func() {
		_, body := send(EncodePublishRequest(PublishRequest{
			Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 30}}))
		resp, err := DecodePublishResponse(body)
		if err != nil {
			t.Error(err)
		}
		done <- resp
	}()
	time.Sleep(50 * time.Millisecond)
	srv.SetNode(node, Int32Variant(9))
	select {
	case resp := <-done:
		if len(resp.NotificationMessage.MonitoredItems) != 1 ||
			resp.NotificationMessage.MonitoredItems[0].Value.Value.Int != 9 {
			t.Fatalf("handlechunk long-poll %+v", resp.NotificationMessage)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HandleChunk publish did not long-poll")
	}
}

func TestEventFilterEvaluation(t *testing.T) {
	ev := Event{
		EventType: BaseEventType, SourceNode: NumericNodeID(2, 5),
		SourceName: "Pump", Message: "pressure high", Severity: 800,
		Fields: map[string]Variant{"Pressure": DoubleVariant(12.5)},
	}
	// Severity >= 500 AND Message LIKE %high%
	filter := &EventFilter{
		SelectClauses: []SimpleAttributeOperand{
			FieldOperand("Message").Simple, FieldOperand("Severity").Simple,
			FieldOperand("Pressure").Simple,
		},
		WhereClause: []ContentFilterElement{
			{FilterOperator: FilterAnd, Operands: []FilterOperand{ElementOperand(1), ElementOperand(2)}},
			{FilterOperator: FilterGreaterThanOrEqual, Operands: []FilterOperand{FieldOperand("Severity"), LiteralOperand(UInt32Variant(500))}},
			{FilterOperator: FilterLike, Operands: []FilterOperand{FieldOperand("Message"), LiteralOperand(StringVariant("%high%"))}},
		},
	}
	accepted, fields, err := EvaluateEventFilter(filter, ev)
	if err != nil || !accepted || len(fields) != 3 || fields[0].Str != "pressure high" ||
		fields[2].Float != 12.5 {
		t.Fatalf("filter accepted=%v fields=%+v err=%v", accepted, fields, err)
	}
	ev.Severity = 100
	accepted, _, err = EvaluateEventFilter(filter, ev)
	if err != nil || accepted {
		t.Fatalf("low severity accepted=%v err=%v", accepted, err)
	}
	// OfType + InList + Between.
	ev.Severity = 800
	filter2 := &EventFilter{WhereClause: []ContentFilterElement{
		{FilterOperator: FilterOr, Operands: []FilterOperand{ElementOperand(1), ElementOperand(2)}},
		{FilterOperator: FilterOfType, Operands: []FilterOperand{LiteralOperand(Variant{Type: VarNodeID, Node: AuditEventType})}},
		{FilterOperator: FilterBetween, Operands: []FilterOperand{
			FieldOperand("Pressure"), LiteralOperand(DoubleVariant(10)), LiteralOperand(DoubleVariant(15))}},
	}}
	accepted, fields, err = EvaluateEventFilter(filter2, ev)
	if err != nil || !accepted || len(fields) != len(StandardEventFields) {
		t.Fatalf("filter2 accepted=%v fields=%d err=%v", accepted, len(fields), err)
	}
}

func TestEventMonitoredItems(t *testing.T) {
	node := NumericNodeID(2, 3001)
	srv := NewSecureChannelServer(map[NodeID]Variant{node: Int32Variant(1)})
	send, auth := openTestSession(t, srv, ActivateSessionRequest{})
	_, body := send(EncodeCreateSubscriptionRequest(CreateSubscriptionRequest{
		Header:                      RequestHeader{AuthenticationToken: auth, RequestHandle: 10},
		RequestedPublishingInterval: 100, PublishingEnabled: true,
	}))
	cs, err := DecodeCreateSubscriptionResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	filter := &EventFilter{
		SelectClauses: []SimpleAttributeOperand{
			FieldOperand("Message").Simple, FieldOperand("Severity").Simple},
		WhereClause: []ContentFilterElement{
			{FilterOperator: FilterGreaterThanOrEqual, Operands: []FilterOperand{
				FieldOperand("Severity"), LiteralOperand(UInt32Variant(500))}},
		},
	}
	// Codec round-trip of the filter through CreateMonitoredItems.
	req := CreateMonitoredItemsRequest{
		Header:         RequestHeader{AuthenticationToken: auth, RequestHandle: 11},
		SubscriptionID: cs.SubscriptionID,
		ItemsToCreate: []MonitoredItemCreateRequest{{
			ItemToMonitor:  ReadValueID{NodeID: ServerObject, AttributeID: AttributeEventNotifier},
			MonitoringMode: MonitoringReporting, ClientHandle: 55, QueueSize: 10,
			EventFilter: filter,
		}},
	}
	decoded, err := DecodeCreateMonitoredItemsRequest(EncodeCreateMonitoredItemsRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ItemsToCreate[0].EventFilter == nil ||
		len(decoded.ItemsToCreate[0].EventFilter.SelectClauses) != 2 ||
		len(decoded.ItemsToCreate[0].EventFilter.WhereClause) != 1 {
		t.Fatalf("filter codec round-trip %+v", decoded.ItemsToCreate[0].EventFilter)
	}
	_, body = send(EncodeCreateMonitoredItemsRequest(req))
	cmi, err := DecodeCreateMonitoredItemsResponse(body)
	if err != nil || cmi.Results[0].StatusCode != StatusGood {
		t.Fatalf("create event item %+v err=%v", cmi, err)
	}

	if n := srv.RaiseEvent(Event{SourceNode: node, Message: "low", Severity: 100}); n != 0 {
		t.Fatalf("filtered event queued on %d items", n)
	}
	if n := srv.RaiseEvent(Event{SourceNode: node, Message: "alarm", Severity: 900}); n != 1 {
		t.Fatalf("event queued on %d items, want 1", n)
	}
	_, body = send(EncodePublishRequest(PublishRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 12}}))
	resp, err := DecodePublishResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.NotificationMessage.Events) != 1 {
		t.Fatalf("publish events %+v", resp.NotificationMessage)
	}
	ev := resp.NotificationMessage.Events[0]
	if ev.ClientHandle != 55 || len(ev.EventFields) != 2 ||
		ev.EventFields[0].Str != "alarm" || ev.EventFields[1].Uint != 900 {
		t.Fatalf("event notification %+v", ev)
	}
}

func TestHistoryRead(t *testing.T) {
	node := NumericNodeID(2, 4001)
	srv := NewSecureChannelServer(map[NodeID]Variant{node: DoubleVariant(0)})
	historian := srv.EnableHistory(0)
	base := DateTimeTicks(time.Now().UTC().Add(-time.Hour))
	// Record samples directly for deterministic timestamps, plus
	// one via SetNode (recording hook).
	for i := 0; i < 5; i++ {
		historian.Record(node, DoubleVariant(float64(i*10)), base+int64(i)*10_000_000) // 1s apart
	}
	historian.Record(node, DoubleVariant(40), base+5*10_000_000) // duplicate value: deduped
	if historian.Len(node) != 5 {
		t.Fatalf("historian len %d, want 5", historian.Len(node))
	}
	send, auth := openTestSession(t, srv, ActivateSessionRequest{})

	// Raw read with limit + continuation.
	_, body := send(EncodeHistoryReadRequest(HistoryReadRequest{
		Header:      RequestHeader{AuthenticationToken: auth, RequestHandle: 10},
		Details:     HistoryReadDetails{Kind: HistoryDetailsRaw, StartTime: base, EndTime: base + 10*10_000_000, NumValuesPerNode: 2},
		NodesToRead: []HistoryReadValueID{{NodeID: node}},
	}))
	resp, err := DecodeHistoryReadResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != 1 || len(resp.Results[0].Values) != 2 ||
		len(resp.Results[0].ContinuationPoint) == 0 {
		t.Fatalf("raw history %+v", resp.Results)
	}
	_, body = send(EncodeHistoryReadRequest(HistoryReadRequest{
		Header:      RequestHeader{AuthenticationToken: auth, RequestHandle: 11},
		Details:     HistoryReadDetails{Kind: HistoryDetailsRaw, StartTime: base, EndTime: base + 10*10_000_000, NumValuesPerNode: 10},
		NodesToRead: []HistoryReadValueID{{NodeID: node, ContinuationPoint: resp.Results[0].ContinuationPoint}},
	}))
	resp, err = DecodeHistoryReadResponse(body)
	if err != nil || len(resp.Results[0].Values) != 3 ||
		resp.Results[0].Values[0].Value.Float != 20 {
		t.Fatalf("continuation history %+v err=%v", resp.Results, err)
	}

	// Bounds.
	res := historian.ReadRaw(node, base+2*10_000_000, base+3*10_000_000, 0, true, nil)
	if len(res.Values) != 4 { // before(10) + 20 + 30 + after(40)
		t.Fatalf("bounds values %d", len(res.Values))
	}

	// Processed: 2s buckets over 5s: [0,10] avg 5, [20,30] avg 25, [40] avg 40.
	_, body = send(EncodeHistoryReadRequest(HistoryReadRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 12},
		Details: HistoryReadDetails{
			Kind: HistoryDetailsProcessed, StartTime: base, EndTime: base + 5*10_000_000,
			ProcessingInterval: 2000, AggregateType: AggregateAverage,
		},
		NodesToRead: []HistoryReadValueID{{NodeID: node}},
	}))
	resp, err = DecodeHistoryReadResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	vals := resp.Results[0].Values
	if len(vals) != 3 || vals[0].Value.Float != 5 || vals[1].Value.Float != 25 || vals[2].Value.Float != 40 {
		t.Fatalf("processed history %+v", vals)
	}
	// Count + empty bucket Bad_NoData.
	res = historian.ReadProcessed(node, base, base+8*10_000_000, 2000, AggregateCount)
	if len(res.Values) != 4 || res.Values[3].Status != StatusBadNoData {
		t.Fatalf("count processed %+v", res.Values)
	}
	// Unknown node / modified unsupported.
	_, body = send(EncodeHistoryReadRequest(HistoryReadRequest{
		Header:      RequestHeader{AuthenticationToken: auth, RequestHandle: 13},
		Details:     HistoryReadDetails{Kind: HistoryDetailsRaw, IsReadModified: true},
		NodesToRead: []HistoryReadValueID{{NodeID: node}, {NodeID: NumericNodeID(2, 9999)}},
	}))
	resp, err = DecodeHistoryReadResponse(body)
	if err != nil || resp.Results[0].StatusCode != StatusBadHistoryOpUnsupported ||
		resp.Results[1].StatusCode != StatusBadNodeIDUnknown {
		t.Fatalf("history errors %+v err=%v", resp.Results, err)
	}
	// SetNode records.
	before := historian.Len(node)
	srv.SetNode(node, DoubleVariant(123))
	if historian.Len(node) != before+1 {
		t.Fatal("SetNode did not record history")
	}
}
