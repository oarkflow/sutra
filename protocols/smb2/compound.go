package smb2

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// Compounding subset (MS-SMB2 §3.2.4.1.4 / §3.3.5.2.7): one transport
// message carrying several SMB2 requests chained by NextCommand
// offsets (8-byte aligned), related (FlagRelatedOps) or unrelated.
//
//   - Unrelated: each request stands alone (own session/tree ids).
//   - Related: a request inherits SessionId/TreeId from the previous
//     response when its own are zero/0xFFFFFFFF (the all-ones tree id
//     clients send), and a FileId of 0xFFFFFFFFFFFFFFFF in
//     READ/WRITE/CLOSE bodies is replaced with the previous CREATE's
//     file id. If a related request fails, subsequent related requests
//     in the chain are failed with STATUS_INVALID_PARAMETER without
//     executing (they depended on state that was never established).
//
// Responses are chained the same way, each 8-byte aligned with
// NextCommand set except on the last. Honest limits: no async
// compounding, no credit accounting per sub-request, and signing (when
// verified) is checked per sub-message over its own bytes including
// compound padding (all but the last) — the shape this package's own
// signer produces when signing a chained message.

// CompoundMessage is one sub-message of a compound chain.
type CompoundMessage struct {
	Header Header
	Body   []byte
	Raw    []byte // header+body (+ compound padding except on the last)
}

// SplitCompound splits a transport message into its compound chain. A
// plain (non-compound) message yields one entry.
func SplitCompound(msg []byte) ([]CompoundMessage, error) {
	var out []CompoundMessage
	for len(msg) > 0 {
		hdr, body, err := DecodeHeader(msg)
		if err != nil {
			return nil, err
		}
		next := int(hdr.NextCommand)
		if next == 0 {
			out = append(out, CompoundMessage{Header: hdr, Body: body, Raw: msg})
			break
		}
		if next < HeaderLen || next%8 != 0 || next > len(msg) {
			return nil, fmt.Errorf("%w: bad compound NextCommand offset %d", kernel.ErrMalformed, next)
		}
		sub := msg[:next]
		_, subBody, _ := DecodeHeader(sub)
		out = append(out, CompoundMessage{Header: hdr, Body: subBody, Raw: sub})
		msg = msg[next:]
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty compound message", kernel.ErrMalformed)
	}
	return out, nil
}

// JoinCompound chains response messages (header+body each) into one
// transport message with NextCommand offsets and 8-byte alignment.
// The NextCommand fields of the inputs are overwritten.
func JoinCompound(msgs [][]byte) []byte {
	var out []byte
	for i, m := range msgs {
		m = append([]byte(nil), m...)
		if len(m) < HeaderLen {
			continue
		}
		if i == len(msgs)-1 {
			binary.LittleEndian.PutUint32(m[20:24], 0)
			out = append(out, m...)
		} else {
			padded := (len(m) + 7) &^ 7
			binary.LittleEndian.PutUint32(m[20:24], uint32(padded))
			out = append(out, m...)
			out = append(out, make([]byte, padded-len(m))...)
		}
	}
	return out
}
