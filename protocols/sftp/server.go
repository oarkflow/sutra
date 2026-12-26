package sftp

import (
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// Server is a shareable SFTP server state (one in-memory store) that can
// serve many connections — TCP listeners via Serve, or SSH subsystem
// channels via ServeConn (see protocols/ssh).
type Server struct {
	st *store
	h  kernel.Handler
}

// NewServer creates a Server with a seeded store; h may be nil.
func NewServer(h kernel.Handler, opts Options) *Server {
	return &Server{st: newStore(opts), h: h}
}

// ServeConn serves one SFTP session over any byte stream (e.g. an SSH
// subsystem channel). It blocks until the peer disconnects.
func (s *Server) ServeConn(c io.ReadWriteCloser) {
	serveConn(c, s.h, s.st)
}
