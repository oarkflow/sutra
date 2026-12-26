//go:build linux

package wireguard

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// Linux TUN via /dev/net/tun + TUNSETIFF ioctl, stdlib only.
//
// OpenTUN only creates the interface (IFF_TUN | IFF_NO_PI, so reads
// and writes are bare IP packets). Assigning addresses, MTU and
// routes and bringing the link up are left to the caller (ip link /
// ip addr / ip route, or netlink), as is any privilege dropping.
// Creating an interface normally requires CAP_NET_ADMIN; without it
// OpenTUN returns the ioctl/open error unwrapped enough to diagnose.

const (
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
	tunSetIFF = 0x400454ca // TUNSETIFF
	ifNameLen = 16
)

// LinuxTUN is a TUN backed by a Linux kernel interface.
type LinuxTUN struct {
	file *os.File
	name string
}

// OpenTUN creates (or attaches to) the named TUN interface. An empty
// name lets the kernel pick ("tun0", ...); the chosen name is
// available from Name.
func OpenTUN(name string) (*LinuxTUN, error) {
	if len(name) >= ifNameLen || strings.ContainsAny(name, "/\x00") {
		return nil, fmt.Errorf("wireguard: invalid TUN interface name %q", name)
	}
	file, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("wireguard: open /dev/net/tun: %w", err)
	}
	// struct ifreq: char name[16]; short flags; padding to 40 bytes.
	var ifr [40]byte
	copy(ifr[:ifNameLen], name)
	binary.NativeEndian.PutUint16(ifr[ifNameLen:], iffTUN|iffNoPI)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(),
		uintptr(tunSetIFF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		file.Close()
		return nil, fmt.Errorf("wireguard: TUNSETIFF %q: %w", name, errno)
	}
	actual := ifr[:ifNameLen]
	if i := bytes.IndexByte(actual, 0); i >= 0 {
		actual = actual[:i]
	}
	return &LinuxTUN{file: file, name: string(actual)}, nil
}

// Name returns the kernel interface name.
func (t *LinuxTUN) Name() string { return t.name }

func (t *LinuxTUN) ReadPacket(p []byte) (int, error) { return t.file.Read(p) }
func (t *LinuxTUN) WritePacket(p []byte) error       { _, err := t.file.Write(p); return err }
func (t *LinuxTUN) Close() error                     { return t.file.Close() }
