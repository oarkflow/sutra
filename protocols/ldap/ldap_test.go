package ldap

import (
	"bufio"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestBindCodec(t *testing.T) {
	enc := EncodeBindRequest(1, "cn=admin,dc=example,dc=com", "secret")
	m, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if m.Op != TagBindRequest || m.MessageID != 1 || m.Version != 3 ||
		m.Name != "cn=admin,dc=example,dc=com" || m.Password != "secret" {
		t.Errorf("bind %+v", m)
	}
	resp, err := Decode(EncodeBindResponse(1, ResultSuccess, ""))
	if err != nil || resp.Op != TagBindResponse || resp.ResultCode != 0 {
		t.Errorf("bind resp %+v %v", resp, err)
	}
}

func TestSearchCodec(t *testing.T) {
	filter := &Filter{Tag: FilterAnd, Children: []*Filter{
		{Tag: FilterEquality, Attribute: "objectClass", Value: "person"},
		{Tag: FilterPresent, Attribute: "mail"},
		{Tag: FilterNot, Children: []*Filter{{Tag: FilterEquality, Attribute: "uid", Value: "guest"}}},
	}}
	enc, err := EncodeSearchRequest(2, "dc=example,dc=com", 2, filter, []string{"cn", "mail"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if m.Op != TagSearchRequest || m.BaseDN != "dc=example,dc=com" || m.Scope != 2 ||
		len(m.Attributes) != 2 || m.Attributes[0] != "cn" {
		t.Errorf("search %+v", m)
	}
	f := m.Filter
	if f == nil || f.Tag != FilterAnd || len(f.Children) != 3 ||
		f.Children[0].Attribute != "objectClass" || f.Children[0].Value != "person" ||
		f.Children[1].Tag != FilterPresent || f.Children[1].Attribute != "mail" ||
		f.Children[2].Children[0].Value != "guest" {
		t.Errorf("filter %+v", f)
	}
	entry, err := Decode(EncodeSearchResultEntry(2, "cn=Alice,dc=example,dc=com",
		map[string][]string{"cn": {"Alice"}, "mail": {"a@example.com", "alice@example.com"}}))
	if err != nil || entry.EntryDN != "cn=Alice,dc=example,dc=com" ||
		len(entry.EntryAttrs["mail"]) != 2 || entry.EntryAttrs["cn"][0] != "Alice" {
		t.Errorf("entry %+v %v", entry, err)
	}
	done, err := Decode(EncodeSearchResultDone(2, 0, ""))
	if err != nil || done.Op != TagSearchResultDone || done.ResultCode != 0 {
		t.Errorf("done %+v %v", done, err)
	}
}

func TestMalformed(t *testing.T) {
	good := EncodeBindRequest(1, "cn=x", "y")
	for _, b := range [][]byte{
		{}, {0x30}, {0x31, 0x00}, {0x30, 0x80, 0x00, 0x00},
		good[:len(good)-2],
		append(append([]byte(nil), good...), 0x00),
		{0x30, 0x05, 0x02, 0x01, 0x01, 0x63, 0x00}, // search with empty content
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode(%x) should error", b)
		}
	}
}

func TestServeBindSearch(t *testing.T) {
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "directory.bind":
			if string(in.Body) != "secret" {
				return nil, errors.New("bad password")
			}
			return kernel.OKReply(nil), nil
		case "directory.search":
			if in.Target != "dc=example,dc=com" {
				t.Errorf("search target %q", in.Target)
			}
			return &kernel.Reply{Args: []string{"cn=Alice,dc=example,dc=com"}, Body: []byte("Alice")}, nil
		}
		return nil, errors.New("unknown")
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	readMsg := func() *Message {
		t.Helper()
		raw, err := readMessage(r)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Bad bind -> 49, good bind -> 0.
	if _, err := c.Write(EncodeBindRequest(1, "cn=admin", "wrong")); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.ResultCode != ResultInvalidCredentials {
		t.Errorf("bad bind code %d", m.ResultCode)
	}
	if _, err := c.Write(EncodeBindRequest(2, "cn=admin", "secret")); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.ResultCode != 0 || m.MessageID != 2 {
		t.Errorf("good bind %+v", m)
	}
	search, _ := EncodeSearchRequest(3, "dc=example,dc=com", 2,
		&Filter{Tag: FilterEquality, Attribute: "cn", Value: "Alice"}, []string{"cn"})
	if _, err := c.Write(search); err != nil {
		t.Fatal(err)
	}
	entry := readMsg()
	if entry.Op != TagSearchResultEntry || entry.EntryAttrs["cn"][0] != "Alice" {
		t.Errorf("entry %+v", entry)
	}
	done := readMsg()
	if done.Op != TagSearchResultDone || done.ResultCode != 0 || done.MessageID != 3 {
		t.Errorf("done %+v", done)
	}
}
