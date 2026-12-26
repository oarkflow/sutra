package rtsp

// SDP generation for DESCRIBE (v0.3.0), ONVIF-style: a session with
// video/audio tracks, each m= line carrying rtpmap/fmtp/control
// attributes and a session-level a=control:* — the shape ONVIF
// cameras return from DESCRIBE (RFC 4566 SDP, RFC 2326 aggregate
// control). Set Options.Stream to serve it from DESCRIBE.
//
// Honest limits: generation only (no SDP parser), no SRTP crypto
// attributes, no bandwidth negotiation beyond b=AS emission.

import (
	"fmt"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// TrackDescription describes one media track for SDP generation.
type TrackDescription struct {
	Media       string // "video" or "audio"
	Port        int    // m= port; 0 = 0 (RTSP SETUP negotiates)
	Protocol    string // default "RTP/AVP"
	PayloadType int    // dynamic 96-127 typical; 0 = default per media (static PT 0/8 not expressible)
	Codec       string // e.g. "H264", "H265", "JPEG", "MPEG4-GENERIC", "PCMU"
	ClockRate   int    // e.g. 90000 video, 48000/8000 audio; 0 = default
	Channels    int    // audio channels; >1 emitted in rtpmap
	// FormatParams is the a=fmtp parameter string (without the
	// payload type), e.g. H264 "packetization-mode=1;sprop-parameter-sets=...".
	FormatParams string
	// ControlURL is the a=control value: absolute URL or relative
	// ("trackID=0"). Empty defaults to trackID=<index>.
	ControlURL  string
	BitrateKbps int // b=AS:<kbps> when > 0
	// Attributes are extra a= lines emitted verbatim after fmtp
	// (without the "a=" prefix), e.g. "x-dimensions:1920,1080".
	Attributes []string
}

// StreamDescription describes a whole SDP session.
type StreamDescription struct {
	SessionName    string // s=, default "Sutra stream"
	OriginUsername string // o= username, default "-"
	SessionID      string // o= session id, default "0"
	SessionVersion string // o= version, default "0"
	Address        string // c= address, default "0.0.0.0"
	// ControlURL is the session a=control value; default "*" when
	// tracks have relative control URLs (aggregate control).
	ControlURL string
	Tracks     []TrackDescription
}

func trackDefaults(t *TrackDescription, index int) error {
	switch t.Media {
	case "video":
		if t.Codec == "" {
			t.Codec = "H264"
		}
		if t.ClockRate == 0 {
			t.ClockRate = 90000
		}
		if t.PayloadType == 0 {
			t.PayloadType = 96 + index
		}
	case "audio":
		if t.Codec == "" {
			t.Codec = "MPEG4-GENERIC"
		}
		if t.ClockRate == 0 {
			t.ClockRate = 48000
		}
		if t.PayloadType == 0 {
			t.PayloadType = 96 + index
		}
	default:
		return fmt.Errorf("%w: rtsp SDP media %q, want video/audio", kernel.ErrMalformed, t.Media)
	}
	if t.Protocol == "" {
		t.Protocol = "RTP/AVP"
	}
	if t.ControlURL == "" {
		t.ControlURL = fmt.Sprintf("trackID=%d", index)
	}
	if strings.ContainsAny(t.Codec, " \t\r\n/") {
		return fmt.Errorf("%w: rtsp SDP codec %q", kernel.ErrMalformed, t.Codec)
	}
	if t.PayloadType < 0 || t.PayloadType > 127 {
		return fmt.Errorf("%w: rtsp SDP payload type %d", kernel.ErrMalformed, t.PayloadType)
	}
	if strings.ContainsAny(t.ControlURL, " \t\r\n") {
		return fmt.Errorf("%w: rtsp SDP control URL %q", kernel.ErrMalformed, t.ControlURL)
	}
	return nil
}

// GenerateSDP renders desc as an SDP body (CRLF line endings) for a
// DESCRIBE response.
func GenerateSDP(desc StreamDescription) (string, error) {
	if len(desc.Tracks) == 0 {
		return "", fmt.Errorf("%w: rtsp SDP without tracks", kernel.ErrMalformed)
	}
	name := desc.SessionName
	if name == "" {
		name = "Sutra stream"
	}
	username := desc.OriginUsername
	if username == "" {
		username = "-"
	}
	sessID := desc.SessionID
	if sessID == "" {
		sessID = "0"
	}
	version := desc.SessionVersion
	if version == "" {
		version = "0"
	}
	addr := desc.Address
	if addr == "" {
		addr = "0.0.0.0"
	}
	control := desc.ControlURL
	if control == "" {
		control = "*"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "v=0\r\n")
	fmt.Fprintf(&sb, "o=%s %s %s IN IP4 %s\r\n", username, sessID, version, addr)
	fmt.Fprintf(&sb, "s=%s\r\n", name)
	fmt.Fprintf(&sb, "c=IN IP4 %s\r\n", addr)
	fmt.Fprintf(&sb, "t=0 0\r\n")
	fmt.Fprintf(&sb, "a=control:%s\r\n", control)
	for i := range desc.Tracks {
		t := desc.Tracks[i]
		if err := trackDefaults(&t, i); err != nil {
			return "", err
		}
		fmt.Fprintf(&sb, "m=%s %d %s %d\r\n", t.Media, t.Port, t.Protocol, t.PayloadType)
		if t.BitrateKbps > 0 {
			fmt.Fprintf(&sb, "b=AS:%d\r\n", t.BitrateKbps)
		}
		rtpmap := fmt.Sprintf("a=rtpmap:%d %s/%d", t.PayloadType, t.Codec, t.ClockRate)
		if t.Channels > 1 {
			rtpmap += fmt.Sprintf("/%d", t.Channels)
		}
		sb.WriteString(rtpmap + "\r\n")
		if t.FormatParams != "" {
			fmt.Fprintf(&sb, "a=fmtp:%d %s\r\n", t.PayloadType, t.FormatParams)
		}
		for _, attr := range t.Attributes {
			fmt.Fprintf(&sb, "a=%s\r\n", strings.TrimPrefix(attr, "a="))
		}
		fmt.Fprintf(&sb, "a=control:%s\r\n", t.ControlURL)
	}
	return sb.String(), nil
}

// ONVIFStreamDescription builds a typical ONVIF camera profile
// description: H.264 video (trackID=0) plus AAC audio (trackID=1)
// under baseControlURL (e.g. "rtsp://cam/onvif/profile1"). Pass
// spropParameterSets (base64 SPS,PPS) or "" to omit; audio=false
// drops the audio track.
func ONVIFStreamDescription(baseControlURL, spropParameterSets string, audio bool) StreamDescription {
	fmtp := "packetization-mode=1"
	if spropParameterSets != "" {
		fmtp += ";sprop-parameter-sets=" + spropParameterSets
	}
	desc := StreamDescription{
		SessionName: "ONVIF stream",
		ControlURL:  baseControlURL,
		Tracks: []TrackDescription{{
			Media: "video", Codec: "H264", ClockRate: 90000,
			PayloadType: 96, FormatParams: fmtp, ControlURL: "trackID=0",
		}},
	}
	if audio {
		desc.Tracks = append(desc.Tracks, TrackDescription{
			Media: "audio", Codec: "MPEG4-GENERIC", ClockRate: 48000,
			Channels: 2, PayloadType: 97, ControlURL: "trackID=1",
			FormatParams: "streamtype=5;profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3",
		})
	}
	return desc
}
