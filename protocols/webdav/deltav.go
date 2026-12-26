package webdav

// DeltaV (RFC 3253) subset: VERSION-CONTROL, CHECKOUT, CHECKIN,
// UNCHECKOUT, REPORT version-tree, version-history resources, and
// Options.AutoVersion. Checkout is in-place (the version-controlled
// resource itself becomes writable; no separate working resource).
// Version history lives under /__version_history__/<path> (the
// history resource) and /__version_history__/<path>/<n> (version n,
// GET/HEAD/PROPFIND). Limits: files only (no version-controlled
// collections), no workspaces/activities/labels/baselines/merge,
// no UPDATE, custom properties are not versioned, COPY creates an
// unversioned destination and MOVE drops history, DELETE of a
// checked-out (or auto-version) resource drops its history too.

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

const versionHistoryPrefix = "/__version_history__"

type davVersion struct {
	name string // "1", "2", ...
	data []byte
	mod  time.Time
}

func historyHref(p string) string {
	return versionHistoryPrefix + p
}

func versionHref(p, name string) string {
	return versionHistoryPrefix + p + "/" + name
}

// checkVersionWritable refuses modification of a checked-in
// version-controlled resource (403) unless AutoVersion is on.
func (s *server) checkVersionWritable(w http.ResponseWriter, p string) bool {
	s.mu.Lock()
	e := s.data[p]
	blocked := e != nil && e.versioned && !e.checkedOut && !s.opts.AutoVersion
	s.mu.Unlock()
	if blocked {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(403)
		io.WriteString(w, xml.Header+
			`<D:error xmlns:D="DAV:"><D:must-be-checked-out/></D:error>`)
		return false
	}
	return true
}

func davError(w http.ResponseWriter, status int, cond string) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, xml.Header+`<D:error xmlns:D="DAV:"><D:`+cond+`/></D:error>`)
}

func (s *server) handleVersionControl(w http.ResponseWriter, r *http.Request, p string) {
	if !s.checkWrite(w, r, p, false) {
		return
	}
	s.mu.Lock()
	e, ok := s.data[p]
	if !ok {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	if e.isDir {
		s.mu.Unlock()
		davError(w, 403, "version-controlled-collection-not-supported")
		return
	}
	if !e.versioned {
		e.versioned = true
		e.checkedOut = false
		e.versions = []davVersion{{name: "1",
			data: append([]byte(nil), e.data...), mod: e.mod}}
	}
	s.mu.Unlock()
	w.Header().Set("Location", historyHref(p))
	w.WriteHeader(200)
}

func (s *server) handleCheckout(w http.ResponseWriter, r *http.Request, p string) {
	if !s.checkWrite(w, r, p, false) {
		return
	}
	s.mu.Lock()
	e, ok := s.data[p]
	switch {
	case !ok:
		s.mu.Unlock()
		http.NotFound(w, r)
	case !e.versioned:
		s.mu.Unlock()
		davError(w, 403, "must-be-version-controlled")
	case e.checkedOut:
		s.mu.Unlock()
		davError(w, 403, "already-checked-out")
	default:
		e.checkedOut = true
		s.mu.Unlock()
		w.WriteHeader(200)
	}
}

func (s *server) handleCheckin(w http.ResponseWriter, r *http.Request, p string) {
	if !s.checkWrite(w, r, p, false) {
		return
	}
	s.mu.Lock()
	e, ok := s.data[p]
	switch {
	case !ok:
		s.mu.Unlock()
		http.NotFound(w, r)
	case !e.versioned:
		s.mu.Unlock()
		davError(w, 403, "must-be-version-controlled")
	case !e.checkedOut:
		s.mu.Unlock()
		davError(w, 403, "must-be-checked-out")
	default:
		v := davVersion{name: fmt.Sprint(len(e.versions) + 1),
			data: append([]byte(nil), e.data...), mod: time.Now().UTC()}
		e.versions = append(e.versions, v)
		e.checkedOut = false
		s.mu.Unlock()
		w.Header().Set("Location", versionHref(p, v.name))
		w.WriteHeader(201)
	}
}

func (s *server) handleUncheckout(w http.ResponseWriter, r *http.Request, p string) {
	if !s.checkWrite(w, r, p, false) {
		return
	}
	s.mu.Lock()
	e, ok := s.data[p]
	switch {
	case !ok:
		s.mu.Unlock()
		http.NotFound(w, r)
	case !e.versioned:
		s.mu.Unlock()
		davError(w, 403, "must-be-version-controlled")
	case !e.checkedOut:
		s.mu.Unlock()
		davError(w, 403, "must-be-checked-out")
	default:
		// Discard working changes: restore the latest version.
		if n := len(e.versions); n > 0 {
			e.data = append([]byte(nil), e.versions[n-1].data...)
			e.mod = e.versions[n-1].mod
		}
		e.checkedOut = false
		s.mu.Unlock()
		w.WriteHeader(200)
	}
}

// handleReport serves REPORT version-tree: a 207 listing the
// version-history resource and every version with predecessor-set.
func (s *server) handleReport(w http.ResponseWriter, r *http.Request, p string) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if !strings.Contains(string(body), "version-tree") {
		davError(w, 403, "supported-report")
		return
	}
	s.mu.Lock()
	e, ok := s.data[p]
	var versions []davVersion
	versioned := ok && e.versioned
	if versioned {
		versions = append(versions, e.versions...)
	}
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !versioned {
		davError(w, 403, "must-be-version-controlled")
		return
	}
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<D:multistatus xmlns:D="DAV:">`)
	fmt.Fprintf(&b, "<D:response><D:href>%s</D:href><D:propstat><D:prop>"+
		"<D:resourcetype><D:version-history/></D:resourcetype>"+
		"<D:version-set>", esc(historyHref(p)))
	for _, v := range versions {
		fmt.Fprintf(&b, "<D:href>%s</D:href>", esc(versionHref(p, v.name)))
	}
	b.WriteString("</D:version-set></D:prop>" +
		"<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
	for i, v := range versions {
		b.WriteString("<D:response>")
		fmt.Fprintf(&b, "<D:href>%s</D:href>", esc(versionHref(p, v.name)))
		b.WriteString("<D:propstat><D:prop>")
		b.WriteString("<D:resourcetype><D:version/></D:resourcetype>")
		fmt.Fprintf(&b, "<D:version-name>%s</D:version-name>", esc(v.name))
		fmt.Fprintf(&b, "<D:getcontentlength>%d</D:getcontentlength>", len(v.data))
		fmt.Fprintf(&b, "<D:getlastmodified>%s</D:getlastmodified>", v.mod.Format(http.TimeFormat))
		fmt.Fprintf(&b, "<D:getetag>%s</D:getetag>", esc(entryEtag(&entry{data: v.data})))
		if i > 0 {
			fmt.Fprintf(&b, "<D:predecessor-set><D:href>%s</D:href></D:predecessor-set>",
				esc(versionHref(p, versions[i-1].name)))
		}
		b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
	}
	b.WriteString("</D:multistatus>")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(207)
	io.WriteString(w, b.String())
}

// serveVersionHistory serves GET/HEAD/PROPFIND on history resources:
// /__version_history__/<path> lists versions; .../<path>/<n> is
// version n of <path>. The version number is the last segment; the
// resource path may itself contain slashes.
func (s *server) serveVersionHistory(w http.ResponseWriter, r *http.Request, p string) {
	rest := strings.TrimPrefix(p, versionHistoryPrefix)
	if rest == "" {
		rest = "/"
	}
	// Try rest as a versioned resource (history), else split off a
	// trailing version number.
	s.mu.Lock()
	e := s.data[rest]
	var versions []davVersion
	var single *davVersion
	resPath := rest
	if e != nil && e.versioned {
		versions = append(versions, e.versions...)
	} else if dir, base := path.Split(rest); base != "" {
		cand := strings.TrimSuffix(dir, "/")
		if cand == "" {
			cand = "/"
		}
		if ce := s.data[cand]; ce != nil && ce.versioned {
			if n, err := strconv.Atoi(base); err == nil && n >= 1 && n <= len(ce.versions) {
				v := ce.versions[n-1]
				single = &v
				resPath = cand
				versions = append(versions, ce.versions...)
			}
		}
	}
	s.mu.Unlock()
	if e == nil && single == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if single == nil {
			http.Error(w, "version-history is a collection; use PROPFIND/REPORT", 405)
			return
		}
		w.Header().Set("ETag", entryEtag(&entry{data: single.data}))
		w.Header().Set("Content-Length", fmt.Sprint(len(single.data)))
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			w.Write(single.data)
		}
	case "PROPFIND":
		var b strings.Builder
		b.WriteString(xml.Header)
		b.WriteString(`<D:multistatus xmlns:D="DAV:">`)
		if single != nil {
			writeVersionResponse(&b, resPath, *single)
		} else {
			fmt.Fprintf(&b, "<D:response><D:href>%s/</D:href><D:propstat><D:prop>"+
				"<D:resourcetype><D:collection/><D:version-history/></D:resourcetype>"+
				"</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
				esc(historyHref(resPath)))
			if r.Header.Get("Depth") != "0" {
				for _, v := range versions {
					writeVersionResponse(&b, resPath, v)
				}
			}
		}
		b.WriteString("</D:multistatus>")
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(207)
		io.WriteString(w, b.String())
	default:
		http.Error(w, "version history is read-only", 405)
	}
}

func writeVersionResponse(b *strings.Builder, resPath string, v davVersion) {
	b.WriteString("<D:response>")
	fmt.Fprintf(b, "<D:href>%s</D:href>", esc(versionHref(resPath, v.name)))
	b.WriteString("<D:propstat><D:prop>")
	b.WriteString("<D:resourcetype><D:version/></D:resourcetype>")
	fmt.Fprintf(b, "<D:version-name>%s</D:version-name>", esc(v.name))
	fmt.Fprintf(b, "<D:getcontentlength>%d</D:getcontentlength>", len(v.data))
	fmt.Fprintf(b, "<D:getlastmodified>%s</D:getlastmodified>", v.mod.Format(http.TimeFormat))
	fmt.Fprintf(b, "<D:getetag>%s</D:getetag>", esc(entryEtag(&entry{data: v.data})))
	b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
}

// versionPropsXML renders DeltaV live properties for PROPFIND.
func versionPropsXML(p string, e *entry) string {
	if e == nil || !e.versioned {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<D:version-history><D:href>%s</D:href></D:version-history>",
		esc(historyHref(p)))
	if n := len(e.versions); n > 0 {
		latest := versionHref(p, e.versions[n-1].name)
		if e.checkedOut {
			fmt.Fprintf(&b, "<D:checked-out><D:href>%s</D:href></D:checked-out>", esc(latest))
		} else {
			fmt.Fprintf(&b, "<D:checked-in><D:href>%s</D:href></D:checked-in>", esc(latest))
		}
	}
	b.WriteString("<D:auto-version><D:checkout-checkin/></D:auto-version>")
	return b.String()
}
