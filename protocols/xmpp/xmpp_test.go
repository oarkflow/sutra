package xmpp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestMessageMapping(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Target != "bob@sutra" || !strings.Contains(string(in.Body), "hello") {
			t.Errorf("bad interaction %+v body %s", in, in.Body)
		}
		return kernel.TextReply("<body>hi back</body>"), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String(), "sutra")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	cl.Send("<message from='alice@sutra' to='bob@sutra' type='chat' id='1'><body>hello</body></message>")
	got, err := cl.Recv()
	if err != nil || !strings.Contains(got, "hi back") || !strings.Contains(got, "to='alice@sutra'") {
		t.Fatalf("%q %v", got, err)
	}
}

func TestEchoWhenNoHandler(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String(), "sutra")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	cl.Send("<presence from='a@sutra' to='b@sutra'/>")
	got, err := cl.Recv()
	if err != nil || !strings.Contains(got, "presence") {
		t.Fatalf("%q %v", got, err)
	}
}
