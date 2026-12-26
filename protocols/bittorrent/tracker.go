package bittorrent

// HTTP tracker announce codec (BEP 3 + BEP 23 compact peers).
// This is a codec only: no HTTP client/server, scrape, UDP tracker
// (BEP 15) or announce scheduling.

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Announce events.
const (
	EventStarted   = "started"
	EventStopped   = "stopped"
	EventCompleted = "completed"
)

// AnnounceRequest is one tracker announce. NumWant < 0 omits the
// parameter (tracker default); set it explicitly to request a count.
type AnnounceRequest struct {
	InfoHash   [20]byte
	PeerID     [20]byte
	Port       uint16
	Uploaded   int64
	Downloaded int64
	Left       int64
	Event      string // "", started, stopped, completed
	Compact    bool
	NoPeerID   bool
	IP         string // optional, usually omitted
	NumWant    int    // <0 omit
	Key        string // optional
	TrackerID  string // optional, echoed from a previous response
}

// percentEncode encodes every non-unreserved byte as %XX, as tracker
// info_hash/peer_id require (url.QueryEscape would emit '+' for
// space, which some trackers misread in binary hashes).
func percentEncode(b []byte) string {
	const hex = "0123456789ABCDEF"
	var sb strings.Builder
	for _, c := range b {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hex[c>>4])
			sb.WriteByte(hex[c&0xF])
		}
	}
	return sb.String()
}

// EncodeAnnounceQuery renders the announce query string (no leading '?').
func (r *AnnounceRequest) EncodeAnnounceQuery() (string, error) {
	if r == nil {
		return "", fmt.Errorf("%w: nil announce request", kernel.ErrMalformed)
	}
	switch r.Event {
	case "", EventStarted, EventStopped, EventCompleted:
	default:
		return "", fmt.Errorf("%w: unknown announce event %q", kernel.ErrMalformed, r.Event)
	}
	if r.Uploaded < 0 || r.Downloaded < 0 || r.Left < 0 {
		return "", fmt.Errorf("%w: negative announce counters", kernel.ErrMalformed)
	}
	parts := []string{
		"info_hash=" + percentEncode(r.InfoHash[:]),
		"peer_id=" + percentEncode(r.PeerID[:]),
		"port=" + strconv.Itoa(int(r.Port)),
		"uploaded=" + strconv.FormatInt(r.Uploaded, 10),
		"downloaded=" + strconv.FormatInt(r.Downloaded, 10),
		"left=" + strconv.FormatInt(r.Left, 10),
	}
	if r.Compact {
		parts = append(parts, "compact=1")
	} else {
		parts = append(parts, "compact=0")
	}
	if r.NoPeerID {
		parts = append(parts, "no_peer_id=1")
	}
	if r.Event != "" {
		parts = append(parts, "event="+r.Event)
	}
	if r.IP != "" {
		if net.ParseIP(r.IP) == nil {
			return "", fmt.Errorf("%w: bad announce ip %q", kernel.ErrMalformed, r.IP)
		}
		parts = append(parts, "ip="+percentEncode([]byte(r.IP)))
	}
	if r.NumWant >= 0 {
		parts = append(parts, "numwant="+strconv.Itoa(r.NumWant))
	}
	if r.Key != "" {
		parts = append(parts, "key="+percentEncode([]byte(r.Key)))
	}
	if r.TrackerID != "" {
		parts = append(parts, "trackerid="+percentEncode([]byte(r.TrackerID)))
	}
	return strings.Join(parts, "&"), nil
}

// BuildAnnounceURL joins a tracker base URL with the announce query.
func (r *AnnounceRequest) BuildAnnounceURL(base string) (string, error) {
	q, err := r.EncodeAnnounceQuery()
	if err != nil {
		return "", err
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + q, nil
}

// ParseAnnounceQuery parses an announce query string (server side).
// info_hash and peer_id must decode to exactly 20 bytes.
func ParseAnnounceQuery(query string) (*AnnounceRequest, error) {
	vals, err := url.ParseQuery(query)
	if err != nil {
		return nil, fmt.Errorf("%w: announce query: %v", kernel.ErrMalformed, err)
	}
	r := &AnnounceRequest{NumWant: -1}
	ih := vals.Get("info_hash")
	if len(ih) != 20 {
		return nil, fmt.Errorf("%w: info_hash is %d bytes, want 20", kernel.ErrMalformed, len(ih))
	}
	copy(r.InfoHash[:], ih)
	pid := vals.Get("peer_id")
	if len(pid) != 20 {
		return nil, fmt.Errorf("%w: peer_id is %d bytes, want 20", kernel.ErrMalformed, len(pid))
	}
	copy(r.PeerID[:], pid)
	parseUint := func(key string, dst *int64) error {
		s := vals.Get(key)
		if s == "" {
			return nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("%w: announce %s=%q", kernel.ErrMalformed, key, s)
		}
		*dst = n
		return nil
	}
	var port int64
	if err := parseUint("port", &port); err != nil {
		return nil, err
	}
	if port > 65535 {
		return nil, fmt.Errorf("%w: announce port %d", kernel.ErrMalformed, port)
	}
	r.Port = uint16(port)
	if err := parseUint("uploaded", &r.Uploaded); err != nil {
		return nil, err
	}
	if err := parseUint("downloaded", &r.Downloaded); err != nil {
		return nil, err
	}
	if err := parseUint("left", &r.Left); err != nil {
		return nil, err
	}
	r.Compact = vals.Get("compact") == "1"
	r.NoPeerID = vals.Get("no_peer_id") == "1"
	r.Event = vals.Get("event")
	r.IP = vals.Get("ip")
	r.Key = vals.Get("key")
	r.TrackerID = vals.Get("trackerid")
	if s := vals.Get("numwant"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("%w: announce numwant=%q", kernel.ErrMalformed, s)
		}
		r.NumWant = n
	}
	return r, nil
}

// TrackerPeer is one peer from an announce response. ID is empty in
// compact form.
type TrackerPeer struct {
	ID   string
	IP   net.IP
	Port uint16
}

// String renders "ip:port".
func (p TrackerPeer) String() string {
	return net.JoinHostPort(p.IP.String(), strconv.Itoa(int(p.Port)))
}

// AnnounceResponse is a tracker response. When FailureReason is set
// the other fields are meaningless. Compact selects the encoding
// used by EncodeAnnounceResponse; decoding accepts both forms.
type AnnounceResponse struct {
	FailureReason string
	Warning       string
	Interval      int64
	MinInterval   int64 // 0 = absent
	TrackerID     string
	Complete      int64 // seeders; -1 when absent
	Incomplete    int64 // leechers; -1 when absent
	Peers         []TrackerPeer
	Peers6        []TrackerPeer
	Compact       bool
}

// EncodeCompactPeers packs IPv4 peers as 6 bytes each (BEP 23).
func EncodeCompactPeers(peers []TrackerPeer) ([]byte, error) {
	out := make([]byte, 0, 6*len(peers))
	for _, p := range peers {
		ip4 := p.IP.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("%w: compact peer %v is not IPv4", kernel.ErrMalformed, p.IP)
		}
		out = append(out, ip4...)
		out = binary.BigEndian.AppendUint16(out, p.Port)
	}
	return out, nil
}

// DecodeCompactPeers unpacks 6-byte IPv4 peer records.
func DecodeCompactPeers(b []byte) ([]TrackerPeer, error) {
	if len(b)%6 != 0 {
		return nil, fmt.Errorf("%w: compact peers length %d not multiple of 6", kernel.ErrMalformed, len(b))
	}
	var peers []TrackerPeer
	for len(b) > 0 {
		peers = append(peers, TrackerPeer{
			IP:   net.IPv4(b[0], b[1], b[2], b[3]),
			Port: binary.BigEndian.Uint16(b[4:6]),
		})
		b = b[6:]
	}
	return peers, nil
}

// EncodeCompactPeers6 packs IPv6 peers as 18 bytes each.
func EncodeCompactPeers6(peers []TrackerPeer) ([]byte, error) {
	out := make([]byte, 0, 18*len(peers))
	for _, p := range peers {
		ip16 := p.IP.To16()
		if ip16 == nil || p.IP.To4() != nil {
			return nil, fmt.Errorf("%w: compact6 peer %v is not IPv6", kernel.ErrMalformed, p.IP)
		}
		out = append(out, ip16...)
		out = binary.BigEndian.AppendUint16(out, p.Port)
	}
	return out, nil
}

// DecodeCompactPeers6 unpacks 18-byte IPv6 peer records.
func DecodeCompactPeers6(b []byte) ([]TrackerPeer, error) {
	if len(b)%18 != 0 {
		return nil, fmt.Errorf("%w: compact peers6 length %d not multiple of 18", kernel.ErrMalformed, len(b))
	}
	var peers []TrackerPeer
	for len(b) > 0 {
		ip := make(net.IP, 16)
		copy(ip, b[:16])
		peers = append(peers, TrackerPeer{IP: ip, Port: binary.BigEndian.Uint16(b[16:18])})
		b = b[18:]
	}
	return peers, nil
}

// EncodeAnnounceResponse bencodes the response.
func EncodeAnnounceResponse(r *AnnounceResponse) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil announce response", kernel.ErrMalformed)
	}
	d := map[string]any{}
	if r.FailureReason != "" {
		d["failure reason"] = r.FailureReason
		return EncodeBencode(d)
	}
	if r.Warning != "" {
		d["warning message"] = r.Warning
	}
	d["interval"] = r.Interval
	if r.MinInterval > 0 {
		d["min interval"] = r.MinInterval
	}
	if r.TrackerID != "" {
		d["tracker id"] = r.TrackerID
	}
	if r.Complete >= 0 {
		d["complete"] = r.Complete
	}
	if r.Incomplete >= 0 {
		d["incomplete"] = r.Incomplete
	}
	if r.Compact {
		peers, err := EncodeCompactPeers(r.Peers)
		if err != nil {
			return nil, err
		}
		d["peers"] = peers
		if len(r.Peers6) > 0 {
			peers6, err := EncodeCompactPeers6(r.Peers6)
			if err != nil {
				return nil, err
			}
			d["peers6"] = peers6
		}
	} else {
		var list []any
		for _, p := range r.Peers {
			pd := map[string]any{"ip": p.IP.String(), "port": int64(p.Port)}
			if p.ID != "" {
				pd["peer id"] = p.ID
			}
			list = append(list, pd)
		}
		if list == nil {
			list = []any{}
		}
		d["peers"] = list
	}
	return EncodeBencode(d)
}

// DecodeAnnounceResponse parses a bencoded tracker response in
// either compact or dictionary peer form.
func DecodeAnnounceResponse(b []byte) (*AnnounceResponse, error) {
	v, err := DecodeBencode(b)
	if err != nil {
		return nil, err
	}
	d, ok := bDict(v)
	if !ok {
		return nil, fmt.Errorf("%w: tracker response is not a dict", kernel.ErrMalformed)
	}
	r := &AnnounceResponse{Complete: -1, Incomplete: -1}
	if s, ok := bString(d, "failure reason"); ok {
		r.FailureReason = s
		return r, nil
	}
	r.Warning, _ = bString(d, "warning message")
	r.Interval, _ = bInt(d, "interval")
	r.MinInterval, _ = bInt(d, "min interval")
	r.TrackerID, _ = bString(d, "tracker id")
	if n, ok := bInt(d, "complete"); ok {
		r.Complete = n
	}
	if n, ok := bInt(d, "incomplete"); ok {
		r.Incomplete = n
	}
	switch peers := d["peers"].(type) {
	case string:
		r.Compact = true
		r.Peers, err = DecodeCompactPeers([]byte(peers))
		if err != nil {
			return nil, err
		}
	case []any:
		for _, e := range peers {
			pd, ok := bDict(e)
			if !ok {
				return nil, fmt.Errorf("%w: tracker peer entry is not a dict", kernel.ErrMalformed)
			}
			ipStr, _ := bString(pd, "ip")
			port, _ := bInt(pd, "port")
			ip := net.ParseIP(ipStr)
			if ip == nil || port < 0 || port > 65535 {
				return nil, fmt.Errorf("%w: tracker peer %q:%d", kernel.ErrMalformed, ipStr, port)
			}
			id, _ := bString(pd, "peer id")
			r.Peers = append(r.Peers, TrackerPeer{ID: id, IP: ip, Port: uint16(port)})
		}
	case nil:
	default:
		return nil, fmt.Errorf("%w: tracker peers has unexpected type %T", kernel.ErrMalformed, peers)
	}
	if s, ok := bString(d, "peers6"); ok {
		r.Peers6, err = DecodeCompactPeers6([]byte(s))
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}
