//go:build linux

package wireguard

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// Real SO_MARK on a UDP socket. Setting it needs CAP_NET_ADMIN, so
// unprivileged environments (including the build sandbox) skip.
func TestFwMarkLinuxSocket(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer conn.Close()
	pc := conn.(PacketConn)
	if mark, err := FwMark(pc); err != nil || mark != 0 {
		t.Fatalf("initial fwmark %d err %v", mark, err)
	}
	if err := SetFwMark(pc, 51820); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("SO_MARK not permitted here (needs CAP_NET_ADMIN): %v", err)
		}
		t.Fatal(err)
	}
	if mark, err := FwMark(pc); err != nil || mark != 51820 {
		t.Fatalf("fwmark after set %d err %v", mark, err)
	}
	if err := SetFwMark(pc, 0); err != nil {
		t.Fatal(err)
	}
	if mark, _ := FwMark(pc); mark != 0 {
		t.Fatalf("fwmark after clear %d", mark)
	}
}

// DeviceConfig.FwMark is applied to the device's own UDP socket at
// Start (skips without CAP_NET_ADMIN).
func TestDeviceFwMarkAppliedAtStart(t *testing.T) {
	dev, err := NewDevice(DeviceConfig{
		Local: mustKeyPair(t), ListenAddr: "127.0.0.1:0",
		FwMark: 4242, TimerInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if err := dev.Start(); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("SO_MARK not permitted here (needs CAP_NET_ADMIN): %v", err)
		}
		t.Fatal(err)
	}
	mark, err := FwMark(dev.conn)
	if err != nil || mark != 4242 {
		t.Fatalf("device socket fwmark %d err %v", mark, err)
	}
}
