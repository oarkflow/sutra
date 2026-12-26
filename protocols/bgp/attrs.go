package bgp

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Path attribute type codes (RFC 4271 section 5, RFC 1997, RFC 4360,
// RFC 8092). Only the codes this subset interprets are named; unknown
// attributes are preserved raw in Attributes.Unknown.
const (
	AttrOrigin          = 1
	AttrASPath          = 2
	AttrNextHop         = 3
	AttrMED             = 4
	AttrLocalPref       = 5
	AttrAtomicAggregate = 6
	AttrAggregator      = 7
	AttrCommunities     = 8
	AttrOriginatorID    = 9
	AttrClusterList     = 10
	AttrMPReachNLRI     = 14
	AttrMPUnreachNLRI   = 15
	AttrExtCommunities  = 16
	AttrLargeCommunity  = 32
)

// Path attribute flags (RFC 4271 section 4.3).
const (
	FlagOptional   = 0x80
	FlagTransitive = 0x40
	FlagPartial    = 0x20
	FlagExtended   = 0x10 // length is 2 bytes instead of 1
)

// ORIGIN values.
const (
	OriginIGP        = 0
	OriginEGP        = 1
	OriginIncomplete = 2
)

// AS_PATH segment types.
const (
	SegmentASSet      = 1
	SegmentASSequence = 2
	SegmentConfedSeq  = 3
	SegmentConfedSet  = 4
)

// Well-known communities (RFC 1997 / RFC 8326).
const (
	CommunityGracefulShutdown Community = 0xFFFF0000
	CommunityNoExport         Community = 0xFFFFFF01
	CommunityNoAdvertise      Community = 0xFFFFFF02
	CommunityNoExportSubconf  Community = 0xFFFFFF03
	CommunityNoPeer           Community = 0xFFFFFF04
)

// Prefix is an IPv4 prefix as carried in UPDATE NLRI / withdrawn routes.
// IPv6 prefixes travel in MP_REACH_NLRI, which this subset preserves raw
// (Attributes.Unknown) but does not interpret.
type Prefix struct {
	IP  [4]byte
	Len uint8 // 0..32
}

// String returns CIDR notation with host bits masked off.
func (p Prefix) String() string {
	masked := p.Masked()
	return fmt.Sprintf("%s/%d", net.IP(masked.IP[:]).String(), p.Len)
}

// Masked returns the prefix with bits beyond Len zeroed.
func (p Prefix) Masked() Prefix {
	out := Prefix{Len: p.Len}
	for i := 0; i < 4; i++ {
		bits := int(p.Len) - i*8
		switch {
		case bits >= 8:
			out.IP[i] = p.IP[i]
		case bits > 0:
			out.IP[i] = p.IP[i] & byte(0xff<<(8-bits))
		}
	}
	return out
}

// Contains reports whether ip (4-byte form) falls inside the prefix.
func (p Prefix) Contains(ip [4]byte) bool {
	return Prefix{IP: ip, Len: p.Len}.Masked().IP == p.Masked().IP
}

// ParsePrefix parses "10.0.0.0/24" (a bare address means /32).
func ParsePrefix(s string) (Prefix, error) {
	addr, length, hasLen := strings.Cut(s, "/")
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() == nil {
		return Prefix{}, fmt.Errorf("%w: bad ipv4 prefix %q", kernel.ErrMalformed, s)
	}
	p := Prefix{Len: 32}
	copy(p.IP[:], ip.To4())
	if hasLen {
		n, err := strconv.Atoi(length)
		if err != nil || n < 0 || n > 32 {
			return Prefix{}, fmt.Errorf("%w: bad prefix length in %q", kernel.ErrMalformed, s)
		}
		p.Len = uint8(n)
	}
	return p.Masked(), nil
}

func prefixBytes(length uint8) int { return (int(length) + 7) / 8 }

// EncodePrefixes serializes prefixes in UPDATE wire form: one length
// byte (bits) followed by ceil(len/8) address bytes.
func EncodePrefixes(prefixes []Prefix) ([]byte, error) {
	var out []byte
	for _, p := range prefixes {
		if p.Len > 32 {
			return nil, fmt.Errorf("%w: prefix length %d > 32", kernel.ErrMalformed, p.Len)
		}
		masked := p.Masked()
		out = append(out, p.Len)
		out = append(out, masked.IP[:prefixBytes(p.Len)]...)
	}
	return out, nil
}

// DecodePrefixes parses UPDATE wire-form prefixes. Host bits beyond the
// prefix length are masked off rather than rejected (lenient reader;
// RFC 4271 senders must zero them).
func DecodePrefixes(b []byte) ([]Prefix, error) {
	var out []Prefix
	for len(b) > 0 {
		length := b[0]
		if length > 32 {
			return nil, fmt.Errorf("%w: prefix length %d > 32", kernel.ErrMalformed, length)
		}
		n := prefixBytes(length)
		if len(b) < 1+n {
			return nil, fmt.Errorf("%w: truncated prefix /%d", kernel.ErrMalformed, length)
		}
		p := Prefix{Len: length}
		copy(p.IP[:], b[1:1+n])
		out = append(out, p.Masked())
		b = b[1+n:]
	}
	return out, nil
}

// Community is one RFC 1997 community value.
type Community uint32

// String returns "asn:value" form.
func (c Community) String() string {
	return fmt.Sprintf("%d:%d", uint32(c)>>16, uint32(c)&0xffff)
}

// ParseCommunity parses "asn:value" or a well-known name
// (no-export, no-advertise, no-export-subconfed, no-peer,
// graceful-shutdown).
func ParseCommunity(s string) (Community, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "no-export":
		return CommunityNoExport, nil
	case "no-advertise":
		return CommunityNoAdvertise, nil
	case "no-export-subconfed":
		return CommunityNoExportSubconf, nil
	case "no-peer":
		return CommunityNoPeer, nil
	case "graceful-shutdown":
		return CommunityGracefulShutdown, nil
	}
	hi, lo, ok := strings.Cut(s, ":")
	if !ok {
		return 0, fmt.Errorf("%w: bad community %q", kernel.ErrMalformed, s)
	}
	a, err1 := strconv.ParseUint(hi, 10, 16)
	b, err2 := strconv.ParseUint(lo, 10, 16)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("%w: bad community %q", kernel.ErrMalformed, s)
	}
	return Community(a<<16 | b), nil
}

// ASPathSegment is one AS_PATH segment. ASNs are widened to 32 bits;
// whether they were 2- or 4-byte on the wire depends on the AS4
// capability negotiated in OPEN, which the caller must track (see
// ParseAttributes).
type ASPathSegment struct {
	Type uint8 // SegmentASSet / SegmentASSequence / confederation variants
	ASNs []uint32
}

// PathLength counts AS hops for best-path comparison: a sequence counts
// its ASes, a set counts as one (RFC 4271 section 9.1.2.2).
func (s ASPathSegment) PathLength() int {
	if s.Type == SegmentASSet || s.Type == SegmentConfedSet {
		if len(s.ASNs) == 0 {
			return 0
		}
		return 1
	}
	return len(s.ASNs)
}

// PathAttr is one raw path attribute (flags, type code, value).
type PathAttr struct {
	Flags uint8
	Code  uint8
	Value []byte
}

// ParsePathAttrs splits a raw path-attribute section into attributes,
// honoring the extended-length flag. Values are copied.
func ParsePathAttrs(b []byte) ([]PathAttr, error) {
	var out []PathAttr
	for len(b) > 0 {
		if len(b) < 3 {
			return nil, fmt.Errorf("%w: truncated path attribute header", kernel.ErrMalformed)
		}
		flags, code := b[0], b[1]
		var length, hdr int
		if flags&FlagExtended != 0 {
			if len(b) < 4 {
				return nil, fmt.Errorf("%w: truncated extended path attribute", kernel.ErrMalformed)
			}
			length = int(binary.BigEndian.Uint16(b[2:4]))
			hdr = 4
		} else {
			length = int(b[2])
			hdr = 3
		}
		if len(b) < hdr+length {
			return nil, fmt.Errorf("%w: path attribute %d truncated", kernel.ErrMalformed, code)
		}
		out = append(out, PathAttr{Flags: flags, Code: code,
			Value: append([]byte(nil), b[hdr:hdr+length]...)})
		b = b[hdr+length:]
	}
	return out, nil
}

// EncodePathAttrs serializes raw attributes, setting the extended-length
// flag when a value exceeds 255 bytes (and clearing it otherwise).
func EncodePathAttrs(attrs []PathAttr) ([]byte, error) {
	var out []byte
	for _, a := range attrs {
		flags := a.Flags &^ FlagExtended
		if len(a.Value) > 0xffff {
			return nil, fmt.Errorf("%w: path attribute %d too long", kernel.ErrTooLarge, a.Code)
		}
		if len(a.Value) > 255 {
			flags |= FlagExtended
			out = append(out, flags, a.Code)
			out = binary.BigEndian.AppendUint16(out, uint16(len(a.Value)))
		} else {
			out = append(out, flags, a.Code, byte(len(a.Value)))
		}
		out = append(out, a.Value...)
	}
	return out, nil
}

// Attributes is the interpreted subset of an UPDATE's path attributes:
// ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF, ATOMIC_AGGREGATE,
// AGGREGATOR, COMMUNITIES, ORIGINATOR_ID and CLUSTER_LIST. Anything
// else (MP_REACH_NLRI, extended /
// large communities, ...) is preserved verbatim in Unknown so a
// parse/encode round trip does not silently drop it.
type Attributes struct {
	Origin          uint8
	HasOrigin       bool
	ASPath          []ASPathSegment
	NextHop         [4]byte
	HasNextHop      bool
	MED             uint32
	HasMED          bool
	LocalPref       uint32
	HasLocalPref    bool
	AtomicAggregate bool
	AggregatorASN   uint32 // 2-byte unless fourByteAS; see ParseAttributes
	AggregatorIP    [4]byte
	HasAggregator   bool
	Communities     []Community
	// Route-reflection attributes (RFC 4456), optional non-transitive.
	OriginatorID    [4]byte
	HasOriginatorID bool
	ClusterList     [][4]byte // cluster IDs, most recent first
	Unknown         []PathAttr
}

// Clone deep-copies the attributes (slices and unknown values).
func (a *Attributes) Clone() *Attributes {
	if a == nil {
		return nil
	}
	out := *a
	out.ASPath = make([]ASPathSegment, len(a.ASPath))
	for i, seg := range a.ASPath {
		out.ASPath[i] = ASPathSegment{Type: seg.Type,
			ASNs: append([]uint32(nil), seg.ASNs...)}
	}
	out.Communities = append([]Community(nil), a.Communities...)
	out.ClusterList = append([][4]byte(nil), a.ClusterList...)
	out.Unknown = make([]PathAttr, len(a.Unknown))
	for i, u := range a.Unknown {
		out.Unknown[i] = PathAttr{Flags: u.Flags, Code: u.Code,
			Value: append([]byte(nil), u.Value...)}
	}
	return &out
}

// ASPathLength is the total hop count across segments.
func (a *Attributes) ASPathLength() int {
	if a == nil {
		return 0
	}
	n := 0
	for _, s := range a.ASPath {
		n += s.PathLength()
	}
	return n
}

// HasCommunity reports whether c is present.
func (a *Attributes) HasCommunity(c Community) bool {
	if a == nil {
		return false
	}
	for _, have := range a.Communities {
		if have == c {
			return true
		}
	}
	return false
}

// EffectiveLocalPref returns LOCAL_PREF or the conventional default 100.
func (a *Attributes) EffectiveLocalPref() uint32 {
	if a == nil || !a.HasLocalPref {
		return 100
	}
	return a.LocalPref
}

// ParseAttributes interprets a raw path-attribute section. fourByteAS
// must reflect the AS4 capability (RFC 6793) negotiated with the peer:
// AS_PATH/AGGREGATOR ASNs are 4 bytes when true, 2 bytes when false.
// Guessing wrong garbles the path, so there is deliberately no default
// that pretends to detect it. Duplicate occurrences of an interpreted
// attribute are an error (RFC 4271 treats them as malformed).
func ParseAttributes(b []byte, fourByteAS bool) (*Attributes, error) {
	raw, err := ParsePathAttrs(b)
	if err != nil {
		return nil, err
	}
	a := &Attributes{}
	seen := map[uint8]bool{}
	for _, attr := range raw {
		switch attr.Code {
		case AttrOrigin, AttrASPath, AttrNextHop, AttrMED, AttrLocalPref,
			AttrAtomicAggregate, AttrAggregator, AttrCommunities,
			AttrOriginatorID, AttrClusterList:
			if seen[attr.Code] {
				return nil, fmt.Errorf("%w: duplicate path attribute %d", kernel.ErrMalformed, attr.Code)
			}
			seen[attr.Code] = true
		}
		switch attr.Code {
		case AttrOrigin:
			if len(attr.Value) != 1 || attr.Value[0] > OriginIncomplete {
				return nil, fmt.Errorf("%w: bad ORIGIN value %v", kernel.ErrMalformed, attr.Value)
			}
			a.Origin, a.HasOrigin = attr.Value[0], true
		case AttrASPath:
			path, err := parseASPath(attr.Value, fourByteAS)
			if err != nil {
				return nil, err
			}
			a.ASPath = path
		case AttrNextHop:
			if len(attr.Value) != 4 {
				return nil, fmt.Errorf("%w: NEXT_HOP length %d, want 4", kernel.ErrMalformed, len(attr.Value))
			}
			copy(a.NextHop[:], attr.Value)
			a.HasNextHop = true
		case AttrMED:
			if len(attr.Value) != 4 {
				return nil, fmt.Errorf("%w: MED length %d, want 4", kernel.ErrMalformed, len(attr.Value))
			}
			a.MED, a.HasMED = binary.BigEndian.Uint32(attr.Value), true
		case AttrLocalPref:
			if len(attr.Value) != 4 {
				return nil, fmt.Errorf("%w: LOCAL_PREF length %d, want 4", kernel.ErrMalformed, len(attr.Value))
			}
			a.LocalPref, a.HasLocalPref = binary.BigEndian.Uint32(attr.Value), true
		case AttrAtomicAggregate:
			if len(attr.Value) != 0 {
				return nil, fmt.Errorf("%w: ATOMIC_AGGREGATE with value", kernel.ErrMalformed)
			}
			a.AtomicAggregate = true
		case AttrAggregator:
			asnLen := 2
			if fourByteAS {
				asnLen = 4
			}
			if len(attr.Value) != asnLen+4 {
				return nil, fmt.Errorf("%w: AGGREGATOR length %d, want %d", kernel.ErrMalformed, len(attr.Value), asnLen+4)
			}
			if fourByteAS {
				a.AggregatorASN = binary.BigEndian.Uint32(attr.Value)
			} else {
				a.AggregatorASN = uint32(binary.BigEndian.Uint16(attr.Value))
			}
			copy(a.AggregatorIP[:], attr.Value[asnLen:])
			a.HasAggregator = true
		case AttrCommunities:
			if len(attr.Value)%4 != 0 {
				return nil, fmt.Errorf("%w: COMMUNITIES length %d not multiple of 4", kernel.ErrMalformed, len(attr.Value))
			}
			for i := 0; i < len(attr.Value); i += 4 {
				a.Communities = append(a.Communities,
					Community(binary.BigEndian.Uint32(attr.Value[i:])))
			}
		case AttrOriginatorID:
			if len(attr.Value) != 4 {
				return nil, fmt.Errorf("%w: ORIGINATOR_ID length %d, want 4", kernel.ErrMalformed, len(attr.Value))
			}
			copy(a.OriginatorID[:], attr.Value)
			a.HasOriginatorID = true
		case AttrClusterList:
			if len(attr.Value) == 0 || len(attr.Value)%4 != 0 {
				return nil, fmt.Errorf("%w: CLUSTER_LIST length %d not a positive multiple of 4", kernel.ErrMalformed, len(attr.Value))
			}
			for i := 0; i < len(attr.Value); i += 4 {
				var id [4]byte
				copy(id[:], attr.Value[i:])
				a.ClusterList = append(a.ClusterList, id)
			}
		default:
			a.Unknown = append(a.Unknown, attr)
		}
	}
	return a, nil
}

func parseASPath(b []byte, fourByteAS bool) ([]ASPathSegment, error) {
	asnLen := 2
	if fourByteAS {
		asnLen = 4
	}
	var out []ASPathSegment
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, fmt.Errorf("%w: truncated AS_PATH segment", kernel.ErrMalformed)
		}
		typ, count := b[0], int(b[1])
		if typ < SegmentASSet || typ > SegmentConfedSet {
			return nil, fmt.Errorf("%w: bad AS_PATH segment type %d", kernel.ErrMalformed, typ)
		}
		if len(b) < 2+count*asnLen {
			return nil, fmt.Errorf("%w: AS_PATH segment truncated", kernel.ErrMalformed)
		}
		seg := ASPathSegment{Type: typ}
		off := 2
		for i := 0; i < count; i++ {
			if fourByteAS {
				seg.ASNs = append(seg.ASNs, binary.BigEndian.Uint32(b[off:]))
			} else {
				seg.ASNs = append(seg.ASNs, uint32(binary.BigEndian.Uint16(b[off:])))
			}
			off += asnLen
		}
		out = append(out, seg)
		b = b[off:]
	}
	return out, nil
}

// Encode serializes the attributes in code order (ORIGIN, AS_PATH,
// NEXT_HOP, MED, LOCAL_PREF, ATOMIC_AGGREGATE, AGGREGATOR, COMMUNITIES,
// then Unknown as preserved). Well-known attributes get
// transitive flags; COMMUNITIES gets optional+transitive. ASNs that do
// not fit the chosen width are an error rather than truncated — use
// AS_TRANS (23456) + AS4_PATH handling in the caller if that matters.
func (a *Attributes) Encode(fourByteAS bool) ([]byte, error) {
	if a == nil {
		return nil, nil
	}
	var attrs []PathAttr
	if a.HasOrigin {
		if a.Origin > OriginIncomplete {
			return nil, fmt.Errorf("%w: bad ORIGIN %d", kernel.ErrMalformed, a.Origin)
		}
		attrs = append(attrs, PathAttr{FlagTransitive, AttrOrigin, []byte{a.Origin}})
	}
	if a.ASPath != nil {
		v, err := encodeASPath(a.ASPath, fourByteAS)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, PathAttr{FlagTransitive, AttrASPath, v})
	}
	if a.HasNextHop {
		attrs = append(attrs, PathAttr{FlagTransitive, AttrNextHop,
			append([]byte(nil), a.NextHop[:]...)})
	}
	if a.HasMED {
		attrs = append(attrs, PathAttr{FlagOptional, AttrMED,
			binary.BigEndian.AppendUint32(nil, a.MED)})
	}
	if a.HasLocalPref {
		attrs = append(attrs, PathAttr{FlagTransitive, AttrLocalPref,
			binary.BigEndian.AppendUint32(nil, a.LocalPref)})
	}
	if a.AtomicAggregate {
		attrs = append(attrs, PathAttr{FlagTransitive, AttrAtomicAggregate, nil})
	}
	if a.HasAggregator {
		var v []byte
		if fourByteAS {
			v = binary.BigEndian.AppendUint32(v, a.AggregatorASN)
		} else {
			if a.AggregatorASN > 0xffff {
				return nil, fmt.Errorf("%w: aggregator ASN %d needs 4-byte AS", kernel.ErrMalformed, a.AggregatorASN)
			}
			v = binary.BigEndian.AppendUint16(v, uint16(a.AggregatorASN))
		}
		v = append(v, a.AggregatorIP[:]...)
		attrs = append(attrs, PathAttr{FlagOptional | FlagTransitive, AttrAggregator, v})
	}
	if len(a.Communities) > 0 {
		var v []byte
		for _, c := range a.Communities {
			v = binary.BigEndian.AppendUint32(v, uint32(c))
		}
		attrs = append(attrs, PathAttr{FlagOptional | FlagTransitive, AttrCommunities, v})
	}
	if a.HasOriginatorID {
		attrs = append(attrs, PathAttr{FlagOptional, AttrOriginatorID,
			append([]byte(nil), a.OriginatorID[:]...)})
	}
	if len(a.ClusterList) > 0 {
		var v []byte
		for _, id := range a.ClusterList {
			v = append(v, id[:]...)
		}
		attrs = append(attrs, PathAttr{FlagOptional, AttrClusterList, v})
	}
	attrs = append(attrs, a.Unknown...)
	return EncodePathAttrs(attrs)
}

func encodeASPath(path []ASPathSegment, fourByteAS bool) ([]byte, error) {
	var out []byte
	for _, seg := range path {
		if seg.Type < SegmentASSet || seg.Type > SegmentConfedSet {
			return nil, fmt.Errorf("%w: bad AS_PATH segment type %d", kernel.ErrMalformed, seg.Type)
		}
		if len(seg.ASNs) > 255 {
			return nil, fmt.Errorf("%w: AS_PATH segment too long (%d ASes)", kernel.ErrTooLarge, len(seg.ASNs))
		}
		out = append(out, seg.Type, byte(len(seg.ASNs)))
		for _, asn := range seg.ASNs {
			if fourByteAS {
				out = binary.BigEndian.AppendUint32(out, asn)
			} else {
				if asn > 0xffff {
					return nil, fmt.Errorf("%w: ASN %d needs 4-byte AS", kernel.ErrMalformed, asn)
				}
				out = binary.BigEndian.AppendUint16(out, uint16(asn))
			}
		}
	}
	return out, nil
}

// ParsedUpdate is an UPDATE with all three sections interpreted.
type ParsedUpdate struct {
	Withdrawn []Prefix
	Attrs     *Attributes // nil when the UPDATE carries no attributes
	NLRI      []Prefix
}

// ParseUpdate interprets u's raw sections. fourByteAS is as in
// ParseAttributes.
func ParseUpdate(u *Update, fourByteAS bool) (*ParsedUpdate, error) {
	if u == nil {
		return nil, fmt.Errorf("%w: nil update", kernel.ErrMalformed)
	}
	withdrawn, err := DecodePrefixes(u.Withdrawn)
	if err != nil {
		return nil, err
	}
	nlri, err := DecodePrefixes(u.NLRI)
	if err != nil {
		return nil, err
	}
	p := &ParsedUpdate{Withdrawn: withdrawn, NLRI: nlri}
	if len(u.PathAttrs) > 0 {
		attrs, err := ParseAttributes(u.PathAttrs, fourByteAS)
		if err != nil {
			return nil, err
		}
		p.Attrs = attrs
	}
	return p, nil
}

// BuildUpdate assembles a raw UPDATE from interpreted parts. attrs may
// be nil for a withdrawal-only UPDATE.
func BuildUpdate(withdrawn []Prefix, attrs *Attributes, nlri []Prefix, fourByteAS bool) (*Update, error) {
	w, err := EncodePrefixes(withdrawn)
	if err != nil {
		return nil, err
	}
	n, err := EncodePrefixes(nlri)
	if err != nil {
		return nil, err
	}
	var rawAttrs []byte
	if attrs != nil {
		rawAttrs, err = attrs.Encode(fourByteAS)
		if err != nil {
			return nil, err
		}
	}
	return &Update{Withdrawn: w, PathAttrs: rawAttrs, NLRI: n}, nil
}

// --- NOTIFICATION codes (RFC 4271 section 4.5, RFC 4486, RFC 8203) -------

// NOTIFICATION error codes.
const (
	NotifyMessageHeader = 1
	NotifyOpenMessage   = 2
	NotifyUpdateMessage = 3
	NotifyHoldTimer     = 4
	NotifyFSMError      = 5
	NotifyCease         = 6
	NotifyRouteRefresh  = 7
	NotifySendHoldTimer = 8
)

// NOTIFICATION subcodes, grouped by code. Subcode 0 always means
// "unspecified" for the code.
const (
	// Message header error subcodes.
	NotifySubConnectionNotSynchronized = 1
	NotifySubBadMessageLength          = 2
	NotifySubBadMessageType            = 3
	// OPEN message error subcodes.
	NotifySubUnsupportedVersion   = 1
	NotifySubBadPeerAS            = 2
	NotifySubBadBGPIdentifier     = 3
	NotifySubUnsupportedOptParam  = 4
	NotifySubUnacceptableHoldTime = 6
	// UPDATE message error subcodes.
	NotifySubMalformedAttrList    = 1
	NotifySubUnrecognizedAttr     = 2
	NotifySubMissingWellKnownAttr = 3
	NotifySubAttrFlagsError       = 4
	NotifySubAttrLengthError      = 5
	NotifySubInvalidOrigin        = 6
	NotifySubInvalidNextHop       = 8
	NotifySubOptionalAttrError    = 9
	NotifySubInvalidNetworkField  = 10
	NotifySubMalformedASPath      = 11
	// FSM error subcodes (RFC 6608).
	NotifySubFSMUnexpectedOpenSent    = 1
	NotifySubFSMUnexpectedOpenConfirm = 2
	NotifySubFSMUnexpectedEstablished = 3
	// Cease subcodes (RFC 4486).
	NotifySubCeaseMaxPrefixes         = 1
	NotifySubCeaseAdminShutdown       = 2
	NotifySubCeasePeerDeconfigured    = 3
	NotifySubCeaseAdminReset          = 4
	NotifySubCeaseConnectionRejected  = 5
	NotifySubCeaseOtherConfigChange   = 6
	NotifySubCeaseConnectionCollision = 7
	NotifySubCeaseOutOfResources      = 8
	NotifySubCeaseHardReset           = 9
)

var notifyCodeNames = map[uint8]string{
	NotifyMessageHeader: "message header error",
	NotifyOpenMessage:   "open message error",
	NotifyUpdateMessage: "update message error",
	NotifyHoldTimer:     "hold timer expired",
	NotifyFSMError:      "finite state machine error",
	NotifyCease:         "cease",
	NotifyRouteRefresh:  "route refresh message error",
	NotifySendHoldTimer: "send hold timer expired",
}

var notifySubcodeNames = map[[2]uint8]string{
	{NotifyMessageHeader, 1}:  "connection not synchronized",
	{NotifyMessageHeader, 2}:  "bad message length",
	{NotifyMessageHeader, 3}:  "bad message type",
	{NotifyOpenMessage, 1}:    "unsupported version number",
	{NotifyOpenMessage, 2}:    "bad peer AS",
	{NotifyOpenMessage, 3}:    "bad BGP identifier",
	{NotifyOpenMessage, 4}:    "unsupported optional parameter",
	{NotifyOpenMessage, 6}:    "unacceptable hold time",
	{NotifyUpdateMessage, 1}:  "malformed attribute list",
	{NotifyUpdateMessage, 2}:  "unrecognized well-known attribute",
	{NotifyUpdateMessage, 3}:  "missing well-known attribute",
	{NotifyUpdateMessage, 4}:  "attribute flags error",
	{NotifyUpdateMessage, 5}:  "attribute length error",
	{NotifyUpdateMessage, 6}:  "invalid ORIGIN attribute",
	{NotifyUpdateMessage, 8}:  "invalid NEXT_HOP attribute",
	{NotifyUpdateMessage, 9}:  "optional attribute error",
	{NotifyUpdateMessage, 10}: "invalid network field",
	{NotifyUpdateMessage, 11}: "malformed AS_PATH",
	{NotifyFSMError, 1}:       "unexpected message in OpenSent state",
	{NotifyFSMError, 2}:       "unexpected message in OpenConfirm state",
	{NotifyFSMError, 3}:       "unexpected message in Established state",
	{NotifyCease, 1}:          "maximum number of prefixes reached",
	{NotifyCease, 2}:          "administrative shutdown",
	{NotifyCease, 3}:          "peer de-configured",
	{NotifyCease, 4}:          "administrative reset",
	{NotifyCease, 5}:          "connection rejected",
	{NotifyCease, 6}:          "other configuration change",
	{NotifyCease, 7}:          "connection collision resolution",
	{NotifyCease, 8}:          "out of resources",
	{NotifyCease, 9}:          "hard reset",
}

// CodeName returns the RFC name for a NOTIFICATION code, or "" if unknown.
func (n *Notification) CodeName() string {
	if n == nil {
		return ""
	}
	return notifyCodeNames[n.Code]
}

// SubcodeName returns the RFC name for the code/subcode pair, or "".
func (n *Notification) SubcodeName() string {
	if n == nil {
		return ""
	}
	if n.Subcode == 0 {
		return "unspecified"
	}
	return notifySubcodeNames[[2]uint8{n.Code, n.Subcode}]
}

// String renders "code/subcode (names)" for logs.
func (n *Notification) String() string {
	if n == nil {
		return "<nil notification>"
	}
	s := fmt.Sprintf("bgp notification %d/%d", n.Code, n.Subcode)
	if name := n.CodeName(); name != "" {
		s += " " + name
	}
	if name := n.SubcodeName(); name != "" {
		s += ": " + name
	}
	return s
}

// Error lets a received NOTIFICATION be returned as a Go error.
func (n *Notification) Error() string { return n.String() }

// NewNotification builds a NOTIFICATION message ready for EncodeMessage /
// WriteMessage. data is copied.
func NewNotification(code, subcode uint8, data []byte) *Message {
	return &Message{Type: TypeNotification, Notification: &Notification{
		Code: code, Subcode: subcode, Data: append([]byte(nil), data...)}}
}

// SortedCommunities returns a sorted copy, for deterministic display.
func SortedCommunities(in []Community) []Community {
	out := append([]Community(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
