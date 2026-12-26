// Package sutra is a universal protocol library for Go: 64 protocol
// definitions and 55 protocol packages behind one canonical Interaction
// model (see the kernel package). Application handlers are written once
// and served over any wire.
//
// Honest scope: Tier A/B protocols are real working wire subsets with
// raw-byte tests, not full spec compliance; Tier C protocols
// (QUIC/HTTP3, SSH, WireGuard, WebRTC, DTLS) ship definitions and
// explicit native-core stubs. See docs/limitations.md.
package sutra

// Version is the Sutra release version.
const Version = "0.5.1"
