package smb2

import (
	"encoding/binary"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// In-memory share + TREE_CONNECT / CREATE / READ / WRITE / CLOSE subset
// (MS-SMB2 2.2.9-2.2.28). One share per server; files and directories
// live in maps shared across connections for the life of the listener.
// Lease v1/v2, durable handles (DHnC/DH2C + DHNC/DH2C reconnect),
// and per-share ACL enforcement (Options.ShareACL) are in
// oplock.go / acl.go and wired into the server. Honest limits:
// oplock/lease grant + break notification with no break-ack wait,
// other create contexts are skipped, no QUERY_DIRECTORY /
// QUERY_INFO / SET_INFO / LOCK / IOCTL / CHANGE_NOTIFY, no DFS, no
// alternate data streams. Timestamps are synthetic (seed /
// mutation time). This is a wire-shape file subset, not a Samba
// replacement.

// Additional status codes used by the session/share subset.
const (
	StatusMoreProcessingRequired = 0xC0000016
	StatusAccessDenied           = 0xC0000022
	StatusObjectNameNotFound     = 0xC0000034
	StatusObjectNameCollision    = 0xC0000035
	StatusObjectPathNotFound     = 0xC000003A
	StatusBadNetworkName         = 0xC00000CC
	StatusUserSessionDeleted     = 0xC0000203
	StatusInvalidHandle          = 0xC0000008
	StatusEndOfFile              = 0xC0000011
	StatusFileIsADirectory       = 0xC00000BA
	StatusNotADirectory          = 0xC0000103
	StatusDirectoryNotEmpty      = 0xC0000101
	StatusLogonFailure           = 0xC000006D
)

// Create dispositions (MS-SMB2 2.2.13).
const (
	CreateSupersede   = 0
	CreateOpen        = 1
	CreateCreate      = 2
	CreateOpenIf      = 3
	CreateOverwrite   = 4
	CreateOverwriteIf = 5
)

// Create actions returned in the CREATE response.
const (
	ActionSuperseded  = 0
	ActionOpened      = 1
	ActionCreated     = 2
	ActionOverwritten = 3
)

// Create options bits this subset honors.
const (
	CreateOptDirectoryFile    = 0x00000001
	CreateOptNonDirectoryFile = 0x00000040
	CreateOptDeleteOnClose    = 0x00001000
)

// File attributes bits used here.
const (
	FileAttrDirectory = 0x00000010
	FileAttrArchive   = 0x00000020
	FileAttrNormal    = 0x00000080
)

// Share types.
const (
	ShareTypeDisk = 0x01
	ShareTypePipe = 0x02
)

// normalizeSharePath converts an SMB relative path (backslash
// separated, possibly empty for the share root) to a clean slash path
// without a leading slash; "" is the root. ".." components cannot
// escape the share: they are clamped by cleaning against the root.
func normalizeSharePath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	cleaned := path.Clean("/" + p)
	return strings.TrimPrefix(cleaned, "/")
}

type share struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
	mtime map[string]time.Time
}

func newShare(seed map[string][]byte, seedDirs []string) *share {
	s := &share{files: map[string][]byte{}, dirs: map[string]bool{"": true},
		mtime: map[string]time.Time{}}
	now := time.Now()
	for _, d := range seedDirs {
		s.mkdirAllLocked(normalizeSharePath(d), now)
	}
	for name, content := range seed {
		p := normalizeSharePath(name)
		if p == "" {
			continue
		}
		if dir := path.Dir(p); dir != "." {
			s.mkdirAllLocked(dir, now)
		}
		s.files[p] = append([]byte(nil), content...)
		s.mtime[p] = now
	}
	return s
}

// mkdirAllLocked creates p and parents as directories. Caller holds mu
// (or the share is not yet published).
func (s *share) mkdirAllLocked(p string, now time.Time) {
	if p == "" || p == "." {
		return
	}
	parts := strings.Split(p, "/")
	for i := range parts {
		d := strings.Join(parts[:i+1], "/")
		if !s.dirs[d] {
			s.dirs[d] = true
			s.mtime[d] = now
		}
	}
}

func (s *share) parentExistsLocked(p string) bool {
	dir := path.Dir(p)
	return dir == "." || s.dirs[dir]
}

// --- TREE_CONNECT ----------------------------------------------------------

// TreeConnectRequest is the parsed TREE_CONNECT request body.
type TreeConnectRequest struct {
	Path string // e.g. \\server\share (UTF-16LE on the wire)
}

// ParseTreeConnectRequest parses a TREE_CONNECT request body.
func ParseTreeConnectRequest(body []byte) (*TreeConnectRequest, error) {
	if len(body) < 8 {
		return nil, fmt.Errorf("%w: short tree connect request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 9 {
		return nil, fmt.Errorf("%w: bad tree connect structure size %d", kernel.ErrMalformed, ss)
	}
	off := int(binary.LittleEndian.Uint16(body[4:6]))
	length := int(binary.LittleEndian.Uint16(body[6:8]))
	start := off - HeaderLen
	if start < 0 || start+length > len(body) {
		return nil, fmt.Errorf("%w: tree connect path out of range", kernel.ErrMalformed)
	}
	p, err := DecodeUTF16LE(body[start : start+length])
	if err != nil {
		return nil, err
	}
	return &TreeConnectRequest{Path: p}, nil
}

// ShareNameFromPath extracts the share component from a UNC path:
// \\server\share\... -> "share". Returns "" if there is none.
func ShareNameFromPath(unc string) string {
	parts := strings.FieldsFunc(unc, func(r rune) bool { return r == '\\' || r == '/' })
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// EncodeTreeConnectResponse builds a TREE_CONNECT response body for a
// disk share with full maximal access.
func EncodeTreeConnectResponse() []byte {
	return EncodeTreeConnectResponseAccess(0x001F01FF)
}

// EncodeTreeConnectResponseAccess is EncodeTreeConnectResponse with
// an explicit MaximalAccess (from the share ACL, acl.go).
func EncodeTreeConnectResponseAccess(maximalAccess uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:2], 16) // structure size
	b[2] = ShareTypeDisk
	// b[3] reserved; share flags 0 (manual caching), capabilities 0.
	binary.LittleEndian.PutUint32(b[12:16], maximalAccess)
	return b
}

// --- CREATE ----------------------------------------------------------------

// CreateRequest is the parsed CREATE request body (fields this subset
// uses; create contexts are skipped, not interpreted).
type CreateRequest struct {
	DesiredAccess     uint32
	FileAttributes    uint32
	ShareAccess       uint32
	CreateDisposition uint32
	CreateOptions     uint32
	Name              string // relative to share root, backslash separated
	// Oplock/lease request (oplock.go).
	RequestedOplockLevel byte
	HasLease             bool
	LeaseKey             [16]byte
	LeaseState           uint32 // requested lease state bits
	LeaseVersion         int    // 1 or 2 (52-byte RqLs)
	LeaseEpoch           uint16 // v2 request epoch
	LeaseParentKey       [16]byte
	LeaseFlags           uint32
	// Durable handle request/reconnect (acl.go).
	DurableRequest  bool   // DHnC or DH2C present
	DurableVersion  int    // 1 (DHnC) or 2 (DH2C)
	DurableTimeout  uint32 // milliseconds requested
	DurableFlags    uint32
	CreateGUID      [16]byte // DH2C create GUID
	HasCreateGUID   bool
	ReconnectFileID uint64 // DHNC persistent file id, 0 if absent
}

// ParseCreateRequest parses a CREATE request body.
func ParseCreateRequest(body []byte) (*CreateRequest, error) {
	if len(body) < 56 {
		return nil, fmt.Errorf("%w: short create request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 57 {
		return nil, fmt.Errorf("%w: bad create structure size %d", kernel.ErrMalformed, ss)
	}
	r := &CreateRequest{
		RequestedOplockLevel: body[3],
		DesiredAccess:        binary.LittleEndian.Uint32(body[24:28]),
		FileAttributes:       binary.LittleEndian.Uint32(body[28:32]),
		ShareAccess:          binary.LittleEndian.Uint32(body[32:36]),
		CreateDisposition:    binary.LittleEndian.Uint32(body[36:40]),
		CreateOptions:        binary.LittleEndian.Uint32(body[40:44]),
	}
	off := int(binary.LittleEndian.Uint16(body[44:46]))
	length := int(binary.LittleEndian.Uint16(body[46:48]))
	if length > 0 {
		start := off - HeaderLen
		if start < 0 || start+length > len(body) {
			return nil, fmt.Errorf("%w: create name out of range", kernel.ErrMalformed)
		}
		name, err := DecodeUTF16LE(body[start : start+length])
		if err != nil {
			return nil, err
		}
		r.Name = name
	}
	// Create contexts (MS-SMB2 2.2.13.2): only the lease request
	// context "RqLs" (v1) is interpreted; others are skipped.
	ctxOff := int(binary.LittleEndian.Uint32(body[48:52]))
	ctxLen := int(binary.LittleEndian.Uint32(body[52:56]))
	if ctxLen > 0 && ctxOff >= HeaderLen && ctxOff-HeaderLen+ctxLen <= len(body) {
		parseCreateContexts(body[ctxOff-HeaderLen:ctxOff-HeaderLen+ctxLen], r)
	}
	return r, nil
}

// parseCreateContexts walks the create-context chain interpreting
// RqLs (lease v1/v2), DHnC/DH2C (durable request) and DHNC (durable
// reconnect). Malformed contexts stop the walk (the CREATE itself
// still proceeds, matching "unknown context ignored" behavior).
func parseCreateContexts(b []byte, r *CreateRequest) {
	for len(b) >= 16 {
		next := int(binary.LittleEndian.Uint32(b[0:4]))
		nameOff := int(binary.LittleEndian.Uint16(b[4:6]))
		nameLen := int(binary.LittleEndian.Uint16(b[6:8]))
		dataOff := int(binary.LittleEndian.Uint16(b[10:12]))
		dataLen := int(binary.LittleEndian.Uint16(b[12:14]))
		if nameOff+nameLen <= len(b) && dataOff+dataLen <= len(b) {
			name := string(b[nameOff : nameOff+nameLen])
			data := b[dataOff : dataOff+dataLen]
			switch name {
			case "RqLs":
				if dataLen >= 20 {
					copy(r.LeaseKey[:], data[0:16])
					r.LeaseState = binary.LittleEndian.Uint32(data[16:20])
					r.HasLease = true
					r.LeaseVersion = 1
					if dataLen >= 24 {
						r.LeaseFlags = binary.LittleEndian.Uint32(data[20:24])
					}
					if dataLen >= 52 { // lease v2
						r.LeaseVersion = 2
						copy(r.LeaseParentKey[:], data[32:48])
						r.LeaseEpoch = binary.LittleEndian.Uint16(data[48:50])
					}
				}
			case "DHnC": // durable request v1: timeout, flags, reserved
				if dataLen >= 8 {
					r.DurableRequest = true
					r.DurableVersion = 1
					r.DurableTimeout = binary.LittleEndian.Uint32(data[0:4])
					r.DurableFlags = binary.LittleEndian.Uint32(data[4:8])
				}
			case "DH2C": // durable request/reconnect v2 + CreateGuid
				if dataLen >= 32 {
					r.DurableRequest = true
					r.DurableVersion = 2
					r.DurableTimeout = binary.LittleEndian.Uint32(data[0:4])
					r.DurableFlags = binary.LittleEndian.Uint32(data[4:8])
					copy(r.CreateGUID[:], data[16:32])
					r.HasCreateGUID = true
				}
			case "DHNC": // durable reconnect v1: FileId (persistent, volatile)
				if dataLen >= 16 {
					r.ReconnectFileID = binary.LittleEndian.Uint64(data[0:8])
				}
			}
		}
		if next == 0 || next >= len(b) {
			return
		}
		b = b[next:]
	}
}

// EncodeCreateResponse builds a CREATE response body. fileID is the
// (persistent, volatile) pair; this subset uses the same value for both.
func EncodeCreateResponse(action uint32, isDir bool, size int64, mtime time.Time, fileID uint64) []byte {
	return EncodeCreateResponseOplock(action, isDir, size, mtime, fileID, OplockNone, nil)
}

// EncodeCreateResponseOplock is EncodeCreateResponse with a granted
// oplock level and an optional lease grant (RqLs response context).
func EncodeCreateResponseOplock(action uint32, isDir bool, size int64, mtime time.Time, fileID uint64, oplockLevel byte, lease *LeaseGrant) []byte {
	return encodeCreateResponseContexts(action, isDir, size, mtime, fileID, oplockLevel, lease, nil)
}

// encodeCreateResponseContexts additionally appends durable-handle
// response contexts (DHnQ/DH2Q) after the lease context.
func encodeCreateResponseContexts(action uint32, isDir bool, size int64, mtime time.Time, fileID uint64, oplockLevel byte, lease *LeaseGrant, extraContexts []createContext) []byte {
	b := make([]byte, 88)
	binary.LittleEndian.PutUint16(b[0:2], 89) // structure size
	b[2] = oplockLevel
	// b[3] flags 0.
	binary.LittleEndian.PutUint32(b[4:8], action)
	ft := filetime(mtime)
	for _, at := range []int{8, 16, 24, 32} { // creation/access/write/change
		binary.LittleEndian.PutUint64(b[at:], ft)
	}
	alloc := (size + 4095) &^ 4095
	binary.LittleEndian.PutUint64(b[40:48], uint64(alloc))
	binary.LittleEndian.PutUint64(b[48:56], uint64(size))
	attrs := uint32(FileAttrArchive)
	if isDir {
		attrs = FileAttrDirectory
	}
	binary.LittleEndian.PutUint32(b[56:60], attrs)
	// b[60:64] reserved.
	binary.LittleEndian.PutUint64(b[64:72], fileID) // persistent
	binary.LittleEndian.PutUint64(b[72:80], fileID) // volatile
	var ctxs []createContext
	if lease != nil {
		ctxs = append(ctxs, createContext{"RqLs", leaseContextData(*lease)})
	}
	ctxs = append(ctxs, extraContexts...)
	if len(ctxs) > 0 {
		enc := encodeCreateContexts(ctxs)
		binary.LittleEndian.PutUint32(b[80:84], uint32(HeaderLen+88))
		binary.LittleEndian.PutUint32(b[84:88], uint32(len(enc)))
		b = append(b, enc...)
	}
	return b
}

// --- READ / WRITE / CLOSE ----------------------------------------------------

// ReadRequest is the parsed READ request body.
type ReadRequest struct {
	Length uint32
	Offset uint64
	FileID uint64 // volatile half; persistent half must match in this subset
}

// ParseReadRequest parses a READ request body.
func ParseReadRequest(body []byte) (*ReadRequest, error) {
	if len(body) < 48 {
		return nil, fmt.Errorf("%w: short read request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 49 {
		return nil, fmt.Errorf("%w: bad read structure size %d", kernel.ErrMalformed, ss)
	}
	return &ReadRequest{
		Length: binary.LittleEndian.Uint32(body[4:8]),
		Offset: binary.LittleEndian.Uint64(body[8:16]),
		FileID: binary.LittleEndian.Uint64(body[24:32]), // volatile
	}, nil
}

// EncodeReadResponse builds a READ response body; the data offset field
// points just past the 16-byte fixed part, relative to the SMB2 header.
func EncodeReadResponse(data []byte) []byte {
	b := make([]byte, 16, 16+len(data))
	binary.LittleEndian.PutUint16(b[0:2], 17) // structure size
	b[2] = HeaderLen + 16                     // data offset
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(data)))
	// DataRemaining / reserved zero.
	return append(b, data...)
}

// WriteRequest is the parsed WRITE request body plus its data.
type WriteRequest struct {
	Offset uint64
	FileID uint64
	Data   []byte
}

// ParseWriteRequest parses a WRITE request body. The data offset in the
// request is relative to the start of the SMB2 header.
func ParseWriteRequest(body []byte) (*WriteRequest, error) {
	if len(body) < 48 {
		return nil, fmt.Errorf("%w: short write request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 49 {
		return nil, fmt.Errorf("%w: bad write structure size %d", kernel.ErrMalformed, ss)
	}
	dataOff := int(binary.LittleEndian.Uint16(body[2:4]))
	length := int(binary.LittleEndian.Uint32(body[4:8]))
	start := dataOff - HeaderLen
	if start < 0 || start+length > len(body) {
		return nil, fmt.Errorf("%w: write data out of range", kernel.ErrMalformed)
	}
	return &WriteRequest{
		Offset: binary.LittleEndian.Uint64(body[8:16]),
		FileID: binary.LittleEndian.Uint64(body[24:32]),
		Data:   append([]byte(nil), body[start:start+length]...),
	}, nil
}

// EncodeWriteResponse builds a WRITE response body reporting count bytes
// written.
func EncodeWriteResponse(count uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:2], 17) // structure size
	binary.LittleEndian.PutUint32(b[4:8], count)
	return b
}

// CloseRequest is the parsed CLOSE request body.
type CloseRequest struct {
	Flags  uint16 // bit 0: query attributes on close
	FileID uint64
}

// ParseCloseRequest parses a CLOSE request body.
func ParseCloseRequest(body []byte) (*CloseRequest, error) {
	if len(body) < 24 {
		return nil, fmt.Errorf("%w: short close request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 24 {
		return nil, fmt.Errorf("%w: bad close structure size %d", kernel.ErrMalformed, ss)
	}
	return &CloseRequest{
		Flags:  binary.LittleEndian.Uint16(body[2:4]),
		FileID: binary.LittleEndian.Uint64(body[16:24]),
	}, nil
}

// EncodeCloseResponse builds a CLOSE response body (structure size 60)
// with final size/attributes; meaningful mainly when the request asked
// for them, always populated here.
func EncodeCloseResponse(isDir bool, size int64, mtime time.Time) []byte {
	b := make([]byte, 60)
	binary.LittleEndian.PutUint16(b[0:2], 60)
	// flags/reserved zero.
	ft := filetime(mtime)
	for _, at := range []int{8, 16, 24, 32} {
		binary.LittleEndian.PutUint64(b[at:], ft)
	}
	alloc := (size + 4095) &^ 4095
	binary.LittleEndian.PutUint64(b[40:48], uint64(alloc))
	binary.LittleEndian.PutUint64(b[48:56], uint64(size))
	attrs := uint32(FileAttrArchive)
	if isDir {
		attrs = FileAttrDirectory
	}
	binary.LittleEndian.PutUint32(b[56:60], attrs)
	return b
}
