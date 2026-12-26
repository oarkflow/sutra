package wireguard

import (
	"errors"
	"testing"
)

// A fwmark that cannot be applied is an error everywhere: on a
// non-Linux platform, and on Linux when the connection exposes no
// socket fd (in-memory transport). Never a silent no-op.
func TestFwMarkUnsupportedConn(t *testing.T) {
	hub := NewMemoryHub()
	conn, err := hub.Conn("10.255.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := SetFwMark(conn, 51820); !errors.Is(err, ErrFwMarkUnsupported) {
		t.Fatalf("SetFwMark on memory conn err=%v", err)
	}
	if _, err := FwMark(conn); !errors.Is(err, ErrFwMarkUnsupported) {
		t.Fatalf("FwMark on memory conn err=%v", err)
	}
}

// Device.Start with a fwmark it cannot apply fails and does not
// start; the injected connection is left open for the caller.
func TestDeviceStartFwMarkFailure(t *testing.T) {
	hub := NewMemoryHub()
	conn, err := hub.Conn("10.255.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := NewDevice(DeviceConfig{
		Local: mustKeyPair(t), PacketConn: conn, FwMark: 51820,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if err := dev.Start(); !errors.Is(err, ErrFwMarkUnsupported) {
		t.Fatalf("Start with unapplicable fwmark err=%v", err)
	}
	if dev.started {
		t.Fatal("device marked started after fwmark failure")
	}
	// Injected conn still usable (not closed by the failed Start).
	if _, err := conn.WriteTo([]byte{1}, MemoryAddr("10.255.0.1:51820")); err != nil {
		t.Fatalf("injected conn closed by failed Start: %v", err)
	}
}
