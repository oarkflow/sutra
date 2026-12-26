package smb2

import "encoding/binary"

// Oplock / lease subset (MS-SMB2 §2.2.13, §2.2.23-2.2.26, §3.3.5.9
// subset):
//
//   - CREATE may request an oplock level (II / exclusive / batch) or a
//     lease (RqLs v1 context with R/H/W state bits).
//   - A conflicting open by a different session breaks the existing
//     holder: an unsolicited OPLOCK_BREAK_NOTIFICATION /
//     LEASE_BREAK_NOTIFICATION (CREATE command, MessageId
//     0xFFFFFFFFFFFFFFFF) is sent on the holder's connection and the
//     holder is downgraded immediately (exclusive/batch -> II, lease
//     drops W). The new opener is then granted II / lease-without-W
//     while the holder remains open, or its full request if uncontended.
//   - Break acknowledgments (CREATE with structure size 24 / 36) are
//     accepted and answered.
//
// Lease v2 contexts (52-byte RqLs: epoch + parent lease key) are
// parsed and answered in kind; the epoch increments on each break.
// Directory leases (R/H on a directory open) are granted when
// requested. Honest limits: the server does not wait for the break
// ack before completing the conflicting CREATE (real servers do,
// with a timeout), there are no lease upgrade requests, and
// share-access (ShareAccess) conflicts are not enforced — only
// oplock/lease state is. Break notifications are best-effort writes
// on the holder's connection; a dead connection simply loses them.

// Oplock levels (MS-SMB2 2.2.13 RequestedOplockLevel / 2.2.14).
const (
	OplockNone      = 0x00
	OplockLevelII   = 0x01
	OplockExclusive = 0x08
	OplockBatch     = 0x09
	OplockLease     = 0xFF // response level when a lease is granted
)

// Lease state bits (SMB2_LEASE_*).
const (
	LeaseNone   = 0x00
	LeaseRead   = 0x01
	LeaseHandle = 0x02
	LeaseWrite  = 0x04
)

// LeaseGrant is a granted lease returned in the CREATE response RqLs
// context.
type LeaseGrant struct {
	Key   [16]byte
	State uint32
	// Version 2 fields (Version==2): Epoch increments on break,
	// ParentKey is the parent directory lease key, Flags echoes
	// SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET when ParentKey is set.
	Version   int
	Epoch     uint16
	ParentKey [16]byte
	Flags     uint32
}

// Lease flags (SMB2_LEASE_FLAG_*).
const LeaseFlagParentKeySet = 0x00000004

// encodeLeaseContext builds one RqLs create-context. v1 data is
// 32 bytes (LeaseKey, LeaseState, LeaseFlags, LeaseDuration); v2
// data is 52 bytes (+ ParentLeaseKey, Epoch, Reserved).
func encodeLeaseContext(g LeaseGrant) []byte {
	return encodeCreateContext("RqLs", leaseContextData(g))
}

func leaseContextData(g LeaseGrant) []byte {
	size := 32
	if g.Version >= 2 {
		size = 52
	}
	data := make([]byte, size)
	copy(data[0:16], g.Key[:])
	binary.LittleEndian.PutUint32(data[16:20], g.State)
	binary.LittleEndian.PutUint32(data[20:24], g.Flags)
	// LeaseDuration [24:32] 0 (server-determined).
	if g.Version >= 2 {
		copy(data[32:48], g.ParentKey[:])
		binary.LittleEndian.PutUint16(data[48:50], g.Epoch)
	}
	return data
}

// createContext is one CREATE response context to encode.
type createContext struct {
	name string
	data []byte
}

// encodeCreateContext builds one context (Next=0; caller chains).
func encodeCreateContext(name string, data []byte) []byte {
	ctx := make([]byte, 16)
	dataOff := 16 + len(name)
	if dataOff%8 != 0 {
		dataOff += 8 - dataOff%8
	}
	binary.LittleEndian.PutUint16(ctx[4:6], 16)
	binary.LittleEndian.PutUint16(ctx[6:8], uint16(len(name)))
	binary.LittleEndian.PutUint16(ctx[10:12], uint16(dataOff))
	binary.LittleEndian.PutUint16(ctx[12:14], uint16(len(data)))
	ctx = append(ctx, name...)
	for len(ctx) < dataOff {
		ctx = append(ctx, 0)
	}
	return append(ctx, data...)
}

// encodeCreateContexts chains contexts with 8-aligned Next offsets.
func encodeCreateContexts(ctxs []createContext) []byte {
	var out []byte
	for i, c := range ctxs {
		enc := encodeCreateContext(c.name, c.data)
		if i < len(ctxs)-1 {
			// Pad this context to 8-byte alignment, set Next.
			padded := len(enc)
			if padded%8 != 0 {
				padded += 8 - padded%8
			}
			binary.LittleEndian.PutUint32(enc[0:4], uint32(padded))
			for len(enc) < padded {
				enc = append(enc, 0)
			}
		}
		out = append(out, enc...)
	}
	return out
}

// EncodeOplockBreakNotification builds the unsolicited break
// notification body (structure size 24) for a downgrade to newLevel.
func EncodeOplockBreakNotification(newLevel byte, fileID uint64) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:2], 24)
	b[2] = newLevel
	binary.LittleEndian.PutUint64(b[8:16], fileID)  // persistent
	binary.LittleEndian.PutUint64(b[16:24], fileID) // volatile
	return b
}

// EncodeLeaseBreakNotification builds the lease break notification
// body (structure size 36) with epoch 1. Prefer
// EncodeLeaseBreakNotificationEpoch when the lease epoch is known.
func EncodeLeaseBreakNotification(key [16]byte, currentState, newState uint32) []byte {
	return EncodeLeaseBreakNotificationEpoch(key, 1, currentState, newState)
}

// EncodeLeaseBreakNotificationEpoch is EncodeLeaseBreakNotification
// with an explicit lease epoch (lease v2: epoch increments per break).
func EncodeLeaseBreakNotificationEpoch(key [16]byte, epoch uint16, currentState, newState uint32) []byte {
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:2], 36)
	// Epoch (2) + Flags (4) at b[2:8]; flags 0 (no ack-required
	// flag in this subset since we do not wait for it; acks are
	// still accepted).
	binary.LittleEndian.PutUint16(b[2:4], epoch)
	copy(b[8:24], key[:])
	binary.LittleEndian.PutUint32(b[24:28], currentState)
	binary.LittleEndian.PutUint32(b[28:32], newState)
	return b
}

// parseOplockBreakAck parses a CREATE-command oplock break ack body
// (structure size 24): requested new level + file id.
func parseOplockBreakAck(body []byte) (level byte, fileID uint64, ok bool) {
	if len(body) < 24 || binary.LittleEndian.Uint16(body[0:2]) != 24 {
		return 0, 0, false
	}
	return body[2], binary.LittleEndian.Uint64(body[16:24]), true
}

// parseLeaseBreakAckEpoch parses a lease break ack body including
// the epoch field.
func parseLeaseBreakAckEpoch(body []byte) (key [16]byte, epoch uint16, state uint32, ok bool) {
	key, state, ok = parseLeaseBreakAck(body)
	if ok {
		epoch = binary.LittleEndian.Uint16(body[2:4])
	}
	return key, epoch, state, ok
}

// parseLeaseBreakAck parses a lease break ack body (structure size 36).
func parseLeaseBreakAck(body []byte) (key [16]byte, state uint32, ok bool) {
	if len(body) < 36 || binary.LittleEndian.Uint16(body[0:2]) != 36 {
		return key, 0, false
	}
	copy(key[:], body[8:24])
	return key, binary.LittleEndian.Uint32(body[24:28]), true
}
