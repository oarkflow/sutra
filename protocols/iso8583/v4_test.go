package iso8583

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// Published ANSI X9.24-1 worked-example vectors:
// BDK 0123456789ABCDEFFEDCBA9876543210,
// KSN FFFF9876543210E00001 -> IPEK 6AC292FAA1315B4D858AB3A3D7D5933A,
// transaction key 042666B49184CFA368DE9628D0397BC9,
// PIN key 042666B49184CF5C68DE9628D0397B36,
// PIN 1234 / PAN 4012345678909 clear block 041274EDCBA9876F,
// encrypted 1B9C1845EB993A7A. Counter 2 and 0x10 transaction keys
// and encrypted PIN blocks are likewise published.
func TestDUKPTPublishedVectors(t *testing.T) {
	bdk, _ := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	ksn, err := ParseKSN("FFFF9876543210E00001")
	if err != nil {
		t.Fatal(err)
	}
	ipek, err := DeriveIPEK(bdk, ksn)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ToUpper(hex.EncodeToString(ipek)); got != "6AC292FAA1315B4D858AB3A3D7D5933A" {
		t.Fatalf("IPEK %s", got)
	}
	// IPEK is counter-independent.
	ipek8, _ := DeriveIPEK(bdk, ksn.WithCounter(8))
	if !bytes.Equal(ipek, ipek8) {
		t.Fatal("IPEK depends on counter")
	}
	for _, tc := range []struct {
		counter uint32
		txnKey  string
		pinBlk  string
	}{
		{1, "042666B49184CFA368DE9628D0397BC9", "1B9C1845EB993A7A"},
		{2, "C46551CEF9FD24B0AA9AD834130D3BC7", "10A01C8D02C69107"},
		{0x10, "59598DCBD9BD94C094165CE453585F57", "D5D9638559EF53D6"},
	} {
		k := ksn.WithCounter(tc.counter)
		keys, err := DeriveDUKPTKeys(bdk, k)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ToUpper(hex.EncodeToString(keys.TransactionKey)); got != tc.txnKey {
			t.Fatalf("counter %d txn key %s want %s", tc.counter, got, tc.txnKey)
		}
		enc, err := EncryptPINBlockDUKPT(bdk, k, "1234", "4012345678909")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ToUpper(hex.EncodeToString(enc)); got != tc.pinBlk {
			t.Fatalf("counter %d PIN block %s want %s", tc.counter, got, tc.pinBlk)
		}
		pin, err := DecryptPINBlockDUKPT(bdk, k, enc, "4012345678909")
		if err != nil || pin != "1234" {
			t.Fatalf("decrypt PIN %q %v", pin, err)
		}
	}
	keys, _ := DeriveDUKPTKeys(bdk, ksn)
	if got := strings.ToUpper(hex.EncodeToString(keys.PINKey)); got != "042666B49184CF5C68DE9628D0397B36" {
		t.Fatalf("PIN key %s", got)
	}
	clear, err := ClearPINBlockISO0("1234", "4012345678909")
	if err != nil || strings.ToUpper(hex.EncodeToString(clear)) != "041274EDCBA9876F" {
		t.Fatalf("clear PIN block %x %v", clear, err)
	}
}

func TestDUKPTKSNAndVariantsAndData(t *testing.T) {
	bdk, _ := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	ksn, _ := ParseKSN("FFFF9876543210E00008")
	if ksn.Counter() != 8 || ksn.Next().Counter() != 9 || ksn.Initial().Counter() != 0 {
		t.Fatalf("counter handling %d", ksn.Counter())
	}
	if ksn.String() != "FFFF9876543210E00008" {
		t.Fatal(ksn.String())
	}
	if _, err := ParseKSN("XYZ"); err == nil {
		t.Fatal("bad KSN accepted")
	}
	if _, err := DeriveDUKPTKeys(bdk, ksn.WithCounter(0)); err == nil {
		t.Fatal("zero counter accepted")
	}
	if _, err := DeriveDUKPTKeys(bdk, ksn.WithCounter(0x1FFFFF)); err == nil {
		t.Fatal(">10-bit counter accepted")
	}
	keys, err := DeriveDUKPTKeys(bdk, ksn)
	if err != nil {
		t.Fatal(err)
	}
	// Variant keys all differ from each other and the transaction key.
	seen := map[string]bool{}
	for _, v := range []DUKPTVariant{VariantPIN, VariantMACRequest, VariantMACResponse, VariantDataRequest, VariantDataResponse} {
		k, err := DeriveWorkingKey(keys.TransactionKey, v)
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(k)] || bytes.Equal(k, keys.TransactionKey) {
			t.Fatalf("variant %d collides", v)
		}
		seen[string(k)] = true
	}
	// MAC + data round trips; different counter => different output.
	mac1, err := DUKPTMAC(bdk, ksn, []byte("0200test-data"))
	if err != nil || len(mac1) != 8 {
		t.Fatalf("mac %x %v", mac1, err)
	}
	mac2, _ := DUKPTMAC(bdk, ksn.Next(), []byte("0200test-data"))
	if bytes.Equal(mac1, mac2) {
		t.Fatal("MAC identical across counters")
	}
	ct, err := DUKPTEncryptData(bdk, ksn, []byte("track-data-12345"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DUKPTDecryptData(bdk, ksn, ct)
	if err != nil || string(pt) != "track-data-12345" {
		t.Fatalf("data round trip %q %v", pt, err)
	}
	if _, err := DUKPTDecryptData(bdk, ksn.Next(), ct); err == nil {
		t.Fatal("data decrypted under wrong counter key")
	}
	// Longer PIN round trip.
	enc, err := EncryptPINBlockDUKPT(bdk, ksn, "123456", "4012345678909")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := DecryptPINBlockDUKPT(bdk, ksn, enc, "4012345678909")
	if err != nil || pin != "123456" {
		t.Fatalf("6-digit PIN %q %v", pin, err)
	}
}
