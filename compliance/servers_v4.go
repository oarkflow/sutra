package compliance

// v0.4.0 oracle fixtures: servers for the heavier external tools
// (kcat/Kafka, mongosh/MongoDB, grpcurl/gRPC, curl --http3/QUIC) plus
// a WireGuard config renderer for `wg showconf` parsing. Kept separate
// from StartAll so the v0.3.0 fixture set and its port order are
// untouched; compliance/harness-v4 starts both sets.

import (
	"context"
	"fmt"
	"net"

	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/grpc"
	"github.com/oarkflow/sutra/protocols/kafka"
	"github.com/oarkflow/sutra/protocols/mongodb"
	"github.com/oarkflow/sutra/protocols/quic"
)

// GRPCService / GRPCMethod name the echo service registered for
// grpcurl. The .proto lives at compliance/oracle.proto.
const (
	GRPCService = "sutra.Echo"
	GRPCMethod  = "Ping"
)

// grpcEchoHandler replies with a valid protobuf encoding of
// oracle.proto's PingReply{message: "hello sutra"} (field 1, LEN).
func grpcEchoHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		msg := []byte("hello sutra")
		body := append([]byte{0x0a, byte(len(msg))}, msg...)
		return kernel.OKReply(body), nil
	})
}

// StartExtra starts the v0.4.0 oracle servers on loopback: kafka,
// mongodb, grpc (h2c + reflection list-services), http3 (QUIC/UDP,
// self-signed cert for localhost). basePort 0 means ephemeral;
// otherwise sequential from basePort. On any failure all
// already-started servers are closed.
func StartExtra(basePort int) (*Servers, error) {
	s := &Servers{Addrs: map[string]string{}}
	next := basePort
	addr := func() string {
		if basePort == 0 {
			return "127.0.0.1:0"
		}
		a := fmt.Sprintf("127.0.0.1:%d", next)
		next++
		return a
	}
	add := func(name string, ln net.Listener, err error) error {
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		s.Addrs[name] = ln.Addr().String()
		s.closers = append(s.closers, ln)
		return nil
	}
	steps := []func() error{
		func() error { ln, err := kafka.Serve(addr(), nil); return add("kafka", ln, err) },
		func() error { ln, err := mongodb.Serve(addr(), nil); return add("mongodb", ln, err) },
		func() error {
			reg := grpc.NewRegistry()
			if err := reg.RegisterService(GRPCService, GRPCMethod); err != nil {
				return err
			}
			ln, err := grpc.ServeH2WithOptions(addr(), grpcEchoHandler(),
				grpc.H2Options{Registry: reg})
			return add("grpc", ln, err)
		},
		func() error {
			cfg, err := selfSignedTLS()
			if err != nil {
				return fmt.Errorf("http3 cert: %w", err)
			}
			cfg.NextProtos = []string{"h3"}
			pc, err := net.ListenPacket("udp", addr())
			if err != nil {
				return fmt.Errorf("http3: %w", err)
			}
			srv := &quic.Server{
				TLSConfig: cfg,
				Handler: func(method, path string) (int, []byte) {
					return 200, []byte("hello sutra " + path)
				},
			}
			go func() { _ = srv.Serve(pc) }() // ends when pc closes
			s.Addrs["http3"] = pc.LocalAddr().String()
			s.closers = append(s.closers, pc)
			return nil
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

// WireGuardConfig renders a minimal wg-quick style config carrying
// the given base64 keys, for `wg showconf`-style parse checks. The
// peer endpoint is loopback discard; nothing is ever dialled.
func WireGuardConfig(privateKey, peerPublicKey string) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.99.0.1/32
ListenPort = 51899

[Peer]
PublicKey = %s
Endpoint = 127.0.0.1:51898
AllowedIPs = 10.99.0.2/32
PersistentKeepalive = 25
`, privateKey, peerPublicKey)
}
