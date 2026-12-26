package ftp

// OPTS negotiation subset: UTF8 ON/OFF, MODE Z LEVEL n
// (draft-ietf-ftpext-mode-z: level 0-9, also accepted as
// "MODE Z ENGINE ZLIB LEVEL n"), and MLST fact selection
// (RFC 3659: "OPTS MLST Type;Size;..." replies with the facts that
// will be returned). Setting a MODE Z level does not itself enable
// MODE Z; MODE Z / MODE S still switch the data channel. MODE Z
// composes with PROT P: data is compressed then TLS-wrapped, and
// PBSZ must still be 0 (RFC 4217) — OPTS MODE Z is accepted before
// or after AUTH TLS/PBSZ/PROT.

import (
	"fmt"
	"strconv"
	"strings"
)

func (ss *session) handleOpts(arg string) {
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		ss.reply(501, "Bad OPTS argument")
		return
	}
	switch strings.ToUpper(fields[0]) {
	case "UTF8":
		if len(fields) == 2 && (strings.EqualFold(fields[1], "ON") || strings.EqualFold(fields[1], "OFF")) {
			ss.reply(200, "UTF8 mode set")
		} else {
			ss.reply(501, "Bad UTF8 option")
		}
	case "MODE":
		ss.optsModeZ(fields[1:])
	case "MLST":
		ss.optsMLST(strings.TrimSpace(arg[len(fields[0]):]))
	default:
		ss.reply(504, "Unknown option")
	}
}

// optsModeZ parses: Z | Z LEVEL n | Z ENGINE ZLIB LEVEL n.
func (ss *session) optsModeZ(args []string) {
	if len(args) == 0 || !strings.EqualFold(args[0], "Z") {
		ss.reply(504, "Unknown MODE option")
		return
	}
	args = args[1:]
	if len(args) >= 2 && strings.EqualFold(args[0], "ENGINE") {
		if !strings.EqualFold(args[1], "ZLIB") {
			ss.reply(504, "Unknown MODE Z engine")
			return
		}
		args = args[2:]
	}
	if len(args) == 0 {
		ss.reply(200, fmt.Sprintf("MODE Z ENGINE ZLIB LEVEL %d", ss.modeZLevel))
		return
	}
	if len(args) != 2 || !strings.EqualFold(args[0], "LEVEL") {
		ss.reply(501, "Bad MODE Z option")
		return
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 0 || n > 9 {
		ss.reply(501, "MODE Z LEVEL must be 0-9")
		return
	}
	ss.modeZLevel = n
	ss.reply(200, fmt.Sprintf("MODE Z LEVEL set to %d", n))
}

// optsMLST parses a fact list like "Type;Size;Modify;" (trailing
// semicolon optional). Unknown facts are refused (501) and the
// previous selection is kept. An empty list restores all facts.
func (ss *session) optsMLST(rest string) {
	if rest == "" {
		ss.mlstSel = nil
		ss.reply(200, "MLST OPTS "+strings.Join(mlstFactNames, ";")+";")
		return
	}
	var sel []string
	for _, name := range strings.Split(rest, ";") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		canonical := ""
		for _, known := range mlstFactNames {
			if strings.EqualFold(name, known) {
				canonical = known
			}
		}
		if canonical == "" {
			ss.reply(501, "Unknown MLST fact "+name)
			return
		}
		sel = append(sel, canonical)
	}
	if len(sel) == 0 {
		ss.reply(501, "Bad MLST option")
		return
	}
	// Reply in canonical wire order, as RFC 3659 requires the
	// response to list the facts that will be returned.
	var ordered []string
	seen := map[string]bool{}
	for _, known := range mlstFactNames {
		for _, name := range sel {
			if name == known && !seen[name] {
				seen[name] = true
				ordered = append(ordered, name)
			}
		}
	}
	ss.mlstSel = ordered
	ss.reply(200, "MLST OPTS "+strings.Join(ordered, ";")+";")
}
