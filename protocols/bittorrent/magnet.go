package bittorrent

import (
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

func parseMagnetURI(uri string) (*MagnetLink, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, fmt.Errorf("%w: magnet URI: %v", kernel.ErrMalformed, err)
	}
	if u.Scheme != "magnet" {
		return nil, fmt.Errorf("%w: URI scheme %q is not magnet", kernel.ErrMalformed, u.Scheme)
	}
	q := u.Query()
	m := &MagnetLink{ExactLength: -1}
	found := false
	for _, xt := range q["xt"] {
		const prefix = "urn:btih:"
		if !strings.HasPrefix(strings.ToLower(xt), prefix) {
			continue
		}
		hash := xt[len(prefix):]
		switch len(hash) {
		case 40:
			b, err := hex.DecodeString(hash)
			if err != nil {
				return nil, fmt.Errorf("%w: magnet btih hex: %v", kernel.ErrMalformed, err)
			}
			copy(m.InfoHash[:], b)
		case 32:
			b, err := base32.StdEncoding.WithPadding(base32.NoPadding).
				DecodeString(strings.ToUpper(hash))
			if err != nil || len(b) != 20 {
				return nil, fmt.Errorf("%w: magnet btih base32: %v", kernel.ErrMalformed, err)
			}
			copy(m.InfoHash[:], b)
		default:
			return nil, fmt.Errorf("%w: magnet btih length %d", kernel.ErrMalformed, len(hash))
		}
		found = true
	}
	if !found {
		return nil, fmt.Errorf("%w: magnet URI without xt=urn:btih:", kernel.ErrMalformed)
	}
	m.DisplayName = q.Get("dn")
	m.Trackers = q["tr"]
	m.Peers = q["x.pe"]
	m.Keywords = q.Get("kt")
	if xl := q.Get("xl"); xl != "" {
		n, err := strconv.ParseInt(xl, 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: magnet xl %q", kernel.ErrMalformed, xl)
		}
		m.ExactLength = n
	}
	return m, nil
}

func buildMagnetURI(m *MagnetLink) string {
	q := url.Values{}
	q.Set("xt", "urn:btih:"+strings.ToUpper(hex.EncodeToString(m.InfoHash[:])))
	if m.DisplayName != "" {
		q.Set("dn", m.DisplayName)
	}
	for _, tr := range m.Trackers {
		q.Add("tr", tr)
	}
	if m.ExactLength >= 0 {
		q.Set("xl", strconv.FormatInt(m.ExactLength, 10))
	}
	for _, pe := range m.Peers {
		q.Add("x.pe", pe)
	}
	if m.Keywords != "" {
		q.Set("kt", m.Keywords)
	}
	// url.Values.Encode sorts keys and escapes ':' in xt; magnet
	// readers accept that, but the conventional form keeps xt first
	// and unescaped.
	xt := "xt=urn:btih:" + strings.ToUpper(hex.EncodeToString(m.InfoHash[:]))
	q.Del("xt")
	if rest := q.Encode(); rest != "" {
		return "magnet:?" + xt + "&" + rest
	}
	return "magnet:?" + xt
}
