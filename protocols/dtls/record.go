package dtls

import (
	"errors"
	"fmt"
	"net"
	"time"
)

// RecordConn is a record-boundary-preserving view of a Conn, for
// SCTP-style consumers that need one application record per call
// instead of Conn's stream semantics. Obtain it with
// Conn.RecordConn; several RecordConn values may wrap the same Conn
// but, like Conn itself, a RecordConn is not safe for concurrent
// ReadRecord calls (or concurrent WriteRecord calls) with each
// other or with Conn.Read/Conn.Write. Do not mix Conn.Read (which
// may buffer part of a record) with ReadRecord on the same
// connection if exact boundaries matter.
type RecordConn struct {
	conn *Conn
}

// RecordConn returns the record-boundary view of c.
func (c *Conn) RecordConn() *RecordConn { return &RecordConn{conn: c} }

// Conn returns the underlying connection.
func (r *RecordConn) Conn() *Conn { return r.conn }

// WriteRecord sends p as exactly one DTLS application-data record.
// p may be empty (an empty record is sent) and at most 16384 bytes
// (the DTLS plaintext record limit); larger payloads are an error,
// not silently fragmented — use Conn.Write for stream semantics.
// Delivery is unreliable, like all DTLS application data.
func (r *RecordConn) WriteRecord(p []byte) error {
	c := r.conn
	if c.isClosed() {
		return net.ErrClosed
	}
	if !c.handshakeDone {
		return errors.New("dtls: WriteRecord before handshake")
	}
	if len(p) > maxRecordPlain {
		return fmt.Errorf("dtls: record payload %d bytes exceeds %d-byte record limit", len(p), maxRecordPlain)
	}
	return c.writeAppRecord(p)
}

// ReadRecord returns the plaintext of exactly one application-data
// record (which may be empty). Control records — heartbeat,
// alerts, ACKs, KeyUpdate / connection-ID updates, renegotiation
// triggers and retransmitted handshake flights — are processed
// transparently while waiting. A peer close_notify yields io.EOF.
// The read deadline is the Conn's (SetReadDeadline).
func (r *RecordConn) ReadRecord() ([]byte, error) {
	return r.conn.readAppRecord()
}

// Close closes the underlying Conn (sending close_notify).
func (r *RecordConn) Close() error { return r.conn.Close() }

// LocalAddr returns the local address of the underlying Conn.
func (r *RecordConn) LocalAddr() net.Addr { return r.conn.LocalAddr() }

// RemoteAddr returns the peer address of the underlying Conn.
func (r *RecordConn) RemoteAddr() net.Addr { return r.conn.RemoteAddr() }

// SetDeadline sets the underlying Conn's deadlines.
func (r *RecordConn) SetDeadline(t time.Time) error { return r.conn.SetDeadline(t) }

// SetReadDeadline sets the underlying Conn's read deadline.
func (r *RecordConn) SetReadDeadline(t time.Time) error { return r.conn.SetReadDeadline(t) }

// SetWriteDeadline sets the underlying Conn's write deadline.
func (r *RecordConn) SetWriteDeadline(t time.Time) error { return r.conn.SetWriteDeadline(t) }
