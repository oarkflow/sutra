package tftp

import "bytes"

// netascii translation (RFC 1350): on the wire a newline is CRLF and a
// bare carriage return is CR NUL. Stored files use the local convention
// (LF newline, bare CR). Translation runs over the whole assembled file,
// so a CR at a DATA-block boundary needs no special casing.

// toNetascii converts stored bytes to netascii wire form: LF -> CRLF,
// CR not followed by LF -> CR NUL, existing CRLF stays CRLF.
func toNetascii(in []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(in) + 16)
	for i := 0; i < len(in); i++ {
		switch in[i] {
		case '\n':
			out.WriteString("\r\n")
		case '\r':
			if i+1 < len(in) && in[i+1] == '\n' {
				out.WriteString("\r\n")
				i++
			} else {
				out.WriteString("\r\x00")
			}
		default:
			out.WriteByte(in[i])
		}
	}
	return out.Bytes()
}

// fromNetascii converts netascii wire bytes to stored form: CRLF -> LF,
// CR NUL -> CR. A lone CR (not followed by LF or NUL) is kept as CR;
// a lone LF is kept as LF (lenient receiver).
func fromNetascii(in []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(in))
	for i := 0; i < len(in); i++ {
		if in[i] == '\r' && i+1 < len(in) {
			switch in[i+1] {
			case '\n':
				out.WriteByte('\n')
				i++
				continue
			case 0:
				out.WriteByte('\r')
				i++
				continue
			}
		}
		out.WriteByte(in[i])
	}
	return out.Bytes()
}
