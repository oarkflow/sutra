package opcua

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

// openTestSession drives HEL/OPN/CreateSession/ActivateSession and
// returns a send function for service bodies.
func openTestSession(t *testing.T, srv *SecureChannelServer, activate ActivateSessionRequest) (send func(body []byte) (uint32, []byte), auth NodeID) {
	t.Helper()
	hello, _ := EncodeHello(Hello{ReceiveBufferSize: 65536, SendBufferSize: 65536})
	if _, err := srv.HandleChunk(hello); err != nil {
		t.Fatal(err)
	}
	opn, _ := EncodeOpenSecureChannelRequest(OpenSecureChannelRequest{
		Header: RequestHeader{RequestHandle: 1}, SecurityMode: SecurityModeNone,
		RequestedLifetime: 600000}, SequenceHeader{SequenceNumber: 1, RequestID: 1})
	opnResp, err := srv.HandleChunk(opn)
	if err != nil {
		t.Fatal(err)
	}
	osc, _, err := DecodeOpenSecureChannelResponse(opnResp)
	if err != nil {
		t.Fatal(err)
	}
	token := osc.TokenID
	var reqID uint32 = 1
	send = func(body []byte) (uint32, []byte) {
		t.Helper()
		reqID++
		raw, err := EncodeServiceMessage(token, SequenceHeader{SequenceNumber: reqID, RequestID: reqID}, body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.HandleChunk(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, _, typeID, respBody, err := DecodeServiceMessage(resp)
		if err != nil {
			t.Fatal(err)
		}
		return typeID, respBody
	}
	_, body := send(EncodeCreateSessionRequest(CreateSessionRequest{
		Header: RequestHeader{RequestHandle: 2}, SessionName: "v3-test",
		RequestedSessionTimeout: 60000,
	}))
	cs, err := DecodeCreateSessionResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	auth = cs.AuthenticationToken
	activate.Header.AuthenticationToken = auth
	activate.Header.RequestHandle = 3
	_, body = send(EncodeActivateSessionRequest(activate))
	act, err := DecodeActivateSessionResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if act.Header.ServiceResult != StatusGood {
		t.Fatalf("activate failed: %#x", act.Header.ServiceResult)
	}
	return send, auth
}

func testAddressSpace() (*AddressSpace, NodeID, NodeID) {
	addr := NewAddressSpace()
	device := NumericNodeID(2, 1000)
	temp := NumericNodeID(2, 1001)
	tempVal := DoubleVariant(21.5)
	addr.AddNode(&AddressNode{
		ID: device, BrowseName: QualifiedName{2, "Device"}, DisplayName: "Device",
		NodeClass: NodeClassObject,
	})
	addr.AddNode(&AddressNode{
		ID: temp, BrowseName: QualifiedName{2, "Temperature"}, DisplayName: "Temperature",
		NodeClass: NodeClassVariable, Value: &tempVal,
	})
	_ = addr.AddReference(ObjectsFolder, device, RefOrganizes)
	_ = addr.AddReference(device, temp, RefHasComponent)
	return addr, device, temp
}

func TestBrowseAndTranslate(t *testing.T) {
	addr, device, temp := testAddressSpace()
	srv := NewSecureChannelServer(nil)
	srv.SetAddressSpace(addr)
	send, auth := openTestSession(t, srv, ActivateSessionRequest{AnonymousPolicyID: "anonymous"})

	_, body := send(EncodeBrowseRequest(BrowseRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 10},
		NodesToBrowse: []BrowseDescription{
			{NodeID: ObjectsFolder, BrowseDirection: BrowseForward, ResultMask: 0x3F},
			{NodeID: device, BrowseDirection: BrowseForward, ReferenceTypeID: RefHasComponent},
			{NodeID: NumericNodeID(2, 9999), BrowseDirection: BrowseForward},
		},
	}))
	resp, err := DecodeBrowseResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("browse results %d", len(resp.Results))
	}
	if len(resp.Results[0].References) != 1 || resp.Results[0].References[0].NodeID.NodeID != device {
		t.Fatalf("objects browse: %+v", resp.Results[0])
	}
	if len(resp.Results[1].References) != 1 ||
		resp.Results[1].References[0].NodeID.NodeID != temp ||
		resp.Results[1].References[0].BrowseName.Name != "Temperature" {
		t.Fatalf("device browse: %+v", resp.Results[1])
	}
	if resp.Results[2].StatusCode != StatusBadNodeIDUnknown {
		t.Fatalf("unknown browse status %#x", resp.Results[2].StatusCode)
	}

	_, body = send(EncodeTranslateBrowsePathsRequest(TranslateBrowsePathsRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 11},
		BrowsePaths: []BrowsePath{
			{StartingNode: ObjectsFolder, Elements: []RelativePathElement{
				{TargetName: QualifiedName{2, "Device"}},
				{TargetName: QualifiedName{2, "Temperature"}},
			}},
			{StartingNode: ObjectsFolder, Elements: []RelativePathElement{
				{TargetName: QualifiedName{2, "Nope"}},
			}},
		},
	}))
	tresp, err := DecodeTranslateBrowsePathsResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if tresp.Results[0].StatusCode != StatusGood ||
		len(tresp.Results[0].Targets) != 1 ||
		tresp.Results[0].Targets[0].TargetID.NodeID != temp {
		t.Fatalf("translate: %+v", tresp.Results[0])
	}
	if tresp.Results[1].StatusCode != StatusBadNoMatch {
		t.Fatalf("translate no-match status %#x", tresp.Results[1].StatusCode)
	}
}

func TestSubscriptionPublishFlow(t *testing.T) {
	addr, _, temp := testAddressSpace()
	srv := NewSecureChannelServer(nil)
	srv.SetAddressSpace(addr)
	send, auth := openTestSession(t, srv, ActivateSessionRequest{AnonymousPolicyID: "anonymous"})
	hdr := func(handle uint32) RequestHeader {
		return RequestHeader{AuthenticationToken: auth, RequestHandle: handle}
	}

	_, body := send(EncodeCreateSubscriptionRequest(CreateSubscriptionRequest{
		Header: hdr(20), RequestedPublishingInterval: 500,
		RequestedLifetimeCount: 100, RequestedMaxKeepAliveCount: 10,
		PublishingEnabled: true,
	}))
	subResp, err := DecodeCreateSubscriptionResponse(body)
	if err != nil || subResp.SubscriptionID == 0 || subResp.RevisedPublishingInterval != 500 {
		t.Fatalf("create subscription: %+v %v", subResp, err)
	}
	subID := subResp.SubscriptionID

	_, body = send(EncodeCreateMonitoredItemsRequest(CreateMonitoredItemsRequest{
		Header: hdr(21), SubscriptionID: subID, TimestampsToReturn: 2,
		ItemsToCreate: []MonitoredItemCreateRequest{
			{ItemToMonitor: ReadValueID{NodeID: temp, AttributeID: AttributeValue},
				MonitoringMode: MonitoringReporting, ClientHandle: 77, SamplingInterval: 250, QueueSize: 1},
			{ItemToMonitor: ReadValueID{NodeID: NumericNodeID(2, 9999), AttributeID: AttributeValue},
				MonitoringMode: MonitoringReporting, ClientHandle: 78},
		},
	}))
	miResp, err := DecodeCreateMonitoredItemsResponse(body)
	if err != nil || len(miResp.Results) != 2 ||
		miResp.Results[0].StatusCode != StatusGood || miResp.Results[0].MonitoredItemID == 0 ||
		miResp.Results[1].StatusCode != StatusBadNodeIDUnknown {
		t.Fatalf("create monitored items: %+v %v", miResp, err)
	}
	itemID := miResp.Results[0].MonitoredItemID

	publish := func(handle uint32) PublishResponse {
		t.Helper()
		_, body := send(EncodePublishRequest(PublishRequest{Header: hdr(handle)}))
		resp, err := DecodePublishResponse(body)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// First publish: initial value reported.
	resp := publish(22)
	if resp.SubscriptionID != subID || len(resp.NotificationMessage.MonitoredItems) != 1 ||
		resp.NotificationMessage.MonitoredItems[0].ClientHandle != 77 ||
		resp.NotificationMessage.MonitoredItems[0].Value.Value.Float != 21.5 ||
		resp.NotificationMessage.SequenceNumber != 1 {
		t.Fatalf("first publish: %+v", resp)
	}
	// Second publish with no change: keep-alive.
	resp = publish(23)
	if len(resp.NotificationMessage.MonitoredItems) != 0 {
		t.Fatalf("keep-alive publish carried items: %+v", resp.NotificationMessage)
	}
	// Change the value: data-change notification.
	if err := addr.SetValue(temp, DoubleVariant(22.25)); err != nil {
		t.Fatal(err)
	}
	resp = publish(24)
	if len(resp.NotificationMessage.MonitoredItems) != 1 ||
		resp.NotificationMessage.MonitoredItems[0].Value.Value.Float != 22.25 ||
		resp.NotificationMessage.SequenceNumber != 2 {
		t.Fatalf("change publish: %+v", resp)
	}
	// Publishing disabled: changes are not reported.
	_, body = send(EncodeSetPublishingModeRequest(SetPublishingModeRequest{
		Header: hdr(25), PublishingEnabled: false, SubscriptionIDs: []uint32{subID, 999},
	}))
	modeResp, err := DecodeSetPublishingModeResponse(body)
	if err != nil || modeResp.Results[0] != StatusGood || modeResp.Results[1] != StatusBadSubscriptionIDInvalid {
		t.Fatalf("set publishing mode: %+v %v", modeResp, err)
	}
	_ = addr.SetValue(temp, DoubleVariant(23.0))
	resp = publish(26)
	if len(resp.NotificationMessage.MonitoredItems) != 0 {
		t.Fatalf("disabled publishing reported: %+v", resp.NotificationMessage)
	}
	// Re-enable: pending change reported.
	_, _ = send(EncodeSetPublishingModeRequest(SetPublishingModeRequest{
		Header: hdr(27), PublishingEnabled: true, SubscriptionIDs: []uint32{subID},
	}))
	resp = publish(28)
	if len(resp.NotificationMessage.MonitoredItems) != 1 ||
		resp.NotificationMessage.MonitoredItems[0].Value.Value.Float != 23.0 {
		t.Fatalf("re-enabled publish: %+v", resp)
	}
	// Delete monitored item, then subscription.
	_, body = send(EncodeDeleteMonitoredItemsRequest(DeleteMonitoredItemsRequest{
		Header: hdr(29), SubscriptionID: subID, MonitoredItemIDs: []uint32{itemID, 999},
	}))
	delResp, err := DecodeDeleteMonitoredItemsResponse(body)
	if err != nil || delResp.Results[0] != StatusGood || delResp.Results[1] != StatusBadMonitoredItemIDInvalid {
		t.Fatalf("delete monitored items: %+v %v", delResp, err)
	}
	_, body = send(EncodeDeleteSubscriptionsRequest(DeleteSubscriptionsRequest{
		Header: hdr(30), SubscriptionIDs: []uint32{subID},
	}))
	delSubResp, err := DecodeDeleteSubscriptionsResponse(body)
	if err != nil || delSubResp.Results[0] != StatusGood {
		t.Fatalf("delete subscriptions: %+v %v", delSubResp, err)
	}
}

func TestUsernameTokenAndChecker(t *testing.T) {
	// Codec round trip.
	raw := EncodeActivateSessionRequest(ActivateSessionRequest{
		Header:           RequestHeader{RequestHandle: 5},
		UserNamePolicyID: "username", UserName: "operator",
		Password: []byte("s3cret"),
	})
	decoded, err := DecodeActivateSessionRequest(raw)
	if err != nil || decoded.UserName != "operator" || string(decoded.Password) != "s3cret" {
		t.Fatalf("username token round trip: %+v %v", decoded, err)
	}

	srv := NewSecureChannelServer(nil)
	srv.SetUserTokenChecker(func(user string, password []byte) bool {
		return user == "operator" && string(password) == "s3cret"
	}, true)
	// Correct credentials activate.
	openTestSession(t, srv, ActivateSessionRequest{
		UserNamePolicyID: "username", UserName: "operator", Password: []byte("s3cret"),
	})

	// Wrong password and anonymous are both rejected: drive manually
	// because openTestSession asserts activation success.
	for _, activate := range []ActivateSessionRequest{
		{UserNamePolicyID: "username", UserName: "operator", Password: []byte("wrong")},
		{AnonymousPolicyID: "anonymous"},
	} {
		srv2 := NewSecureChannelServer(nil)
		srv2.SetUserTokenChecker(func(user string, password []byte) bool {
			return user == "operator" && string(password) == "s3cret"
		}, true)
		hello, _ := EncodeHello(Hello{ReceiveBufferSize: 65536, SendBufferSize: 65536})
		_, _ = srv2.HandleChunk(hello)
		opn, _ := EncodeOpenSecureChannelRequest(OpenSecureChannelRequest{
			SecurityMode: SecurityModeNone, RequestedLifetime: 600000,
		}, SequenceHeader{SequenceNumber: 1, RequestID: 1})
		opnResp, err := srv2.HandleChunk(opn)
		if err != nil {
			t.Fatal(err)
		}
		osc, _, err := DecodeOpenSecureChannelResponse(opnResp)
		if err != nil {
			t.Fatal(err)
		}
		sendBody := func(body []byte) []byte {
			raw, _ := EncodeServiceMessage(osc.TokenID, SequenceHeader{SequenceNumber: 2, RequestID: 2}, body)
			resp, err := srv2.HandleChunk(raw)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, respBody, err := DecodeServiceMessage(resp)
			if err != nil {
				t.Fatal(err)
			}
			return respBody
		}
		cs, err := DecodeCreateSessionResponse(sendBody(EncodeCreateSessionRequest(CreateSessionRequest{})))
		if err != nil {
			t.Fatal(err)
		}
		activate.Header.AuthenticationToken = cs.AuthenticationToken
		act, err := DecodeActivateSessionResponse(sendBody(EncodeActivateSessionRequest(activate)))
		if err != nil {
			t.Fatal(err)
		}
		if act.Header.ServiceResult == StatusGood {
			t.Fatalf("activation should have been rejected: %+v", activate)
		}
	}
}

func TestBasic256Sha256SymmetricChunks(t *testing.T) {
	clientNonce := bytes.Repeat([]byte{0x01}, 32)
	serverNonce := bytes.Repeat([]byte{0x02}, 32)
	clientKeys, err := DeriveBasic256Sha256Keys(clientNonce, serverNonce)
	if err != nil {
		t.Fatal(err)
	}
	serverKeys, err := DeriveBasic256Sha256Keys(serverNonce, clientNonce)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(clientKeys.SigningKey, serverKeys.SigningKey) ||
		len(clientKeys.SigningKey) != 32 || len(clientKeys.EncryptionKey) != 32 || len(clientKeys.IV) != 16 {
		t.Fatalf("derived keys: %+v / %+v", clientKeys, serverKeys)
	}
	// P-SHA256 determinism.
	if !bytes.Equal(PSHA256(clientNonce, serverNonce, 80), PSHA256(clientNonce, serverNonce, 80)) {
		t.Fatal("P-SHA256 not deterministic")
	}
	body := EncodeReadRequest(ReadRequest{Header: RequestHeader{RequestHandle: 9}})
	for _, mode := range []int32{SecurityModeSign, SecurityModeSignAndEncrypt} {
		raw, err := ProtectSymmetricChunk(7, SequenceHeader{SequenceNumber: 3, RequestID: 4}, body, clientKeys, mode)
		if err != nil {
			t.Fatal(err)
		}
		if mode == SecurityModeSignAndEncrypt && bytes.Contains(raw, body[10:20]) {
			t.Fatal("encrypted chunk leaks plaintext")
		}
		tokenID, seq, gotBody, err := UnprotectSymmetricChunk(raw, clientKeys, mode)
		if err != nil || tokenID != 7 || seq.RequestID != 4 || !bytes.Equal(gotBody, body) {
			t.Fatalf("mode %d round trip: token=%d seq=%+v err=%v", mode, tokenID, seq, err)
		}
		// Tamper and wrong-direction keys both fail.
		bad := append([]byte(nil), raw...)
		bad[len(bad)-1] ^= 1
		if _, _, _, err := UnprotectSymmetricChunk(bad, clientKeys, mode); err == nil {
			t.Fatalf("mode %d tampered chunk accepted", mode)
		}
		if _, _, _, err := UnprotectSymmetricChunk(raw, serverKeys, mode); err == nil {
			t.Fatalf("mode %d wrong-direction keys accepted", mode)
		}
	}
}

func TestBasic256Sha256AsymmetricChunkAndPassword(t *testing.T) {
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	body := openSecureChannelBody(OpenSecureChannelRequest{
		Header: RequestHeader{RequestHandle: 1}, SecurityMode: SecurityModeSignAndEncrypt,
		ClientNonce: bytes.Repeat([]byte{0x01}, 32), RequestedLifetime: 600000,
	})
	for _, mode := range []int32{SecurityModeSign, SecurityModeSignAndEncrypt} {
		raw, err := ProtectAsymmetricChunk(
			AsymmetricSecurityHeader{SenderCertificate: []byte("client-cert-der"), ReceiverCertificateThumbprint: bytes.Repeat([]byte{0xAB}, 20)},
			SequenceHeader{SequenceNumber: 1, RequestID: 1}, body,
			clientKey, &serverKey.PublicKey, mode, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte(SecurityPolicyBasic256Sha256)) {
			t.Fatal("OPN chunk missing policy URI")
		}
		header, seq, gotBody, err := UnprotectAsymmetricChunk(raw, serverKey, &clientKey.PublicKey, mode)
		if err != nil || seq.RequestID != 1 || !bytes.Equal(gotBody, body) ||
			string(header.SenderCertificate) != "client-cert-der" {
			t.Fatalf("mode %d OPN round trip: %+v seq=%+v err=%v", mode, header, seq, err)
		}
		bad := append([]byte(nil), raw...)
		bad[len(bad)-5] ^= 1
		if _, _, _, err := UnprotectAsymmetricChunk(bad, serverKey, &clientKey.PublicKey, mode); err == nil {
			t.Fatalf("mode %d tampered OPN accepted", mode)
		}
	}
	// Username password encryption.
	serverNonce := bytes.Repeat([]byte{0x07}, 32)
	enc, err := EncryptUserPassword([]byte("s3cret"), serverNonce, &serverKey.PublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecryptUserPassword(enc, serverNonce, serverKey)
	if err != nil || string(dec) != "s3cret" {
		t.Fatalf("password round trip: %q %v", dec, err)
	}
	if _, err := DecryptUserPassword(enc, bytes.Repeat([]byte{0x08}, 32), serverKey); err == nil {
		t.Fatal("password with wrong server nonce accepted")
	}
}
