// Package protocol_test checks every message against testdata/ (the same bytes
// the single protocol package wrote) and the listener's two kinds of handler.
package protocol_test

import (
	"bytes"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	. "github.com/virtual-db/vdb-mysql-daemon/protocol"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func TestGoldenFrames(t *testing.T) {
	for _, g := range Goldens() {
		var buf bytes.Buffer
		if err := Encode(&buf, g.Op, g.Msg); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("..", "testdata", g.Name+".bin")
		if *update {
			if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", g.Name, err)
		}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Fatalf("%s: frame differs from its golden file", g.Name)
		}
		op, body, err := ReadFrame(bytes.NewReader(want))
		if err != nil || op != g.Op {
			t.Fatalf("%s: read back op %s err %v", g.Name, op, err)
		}
		m := g.Msg.ProtoReflect().New().Interface()
		if err := Decode(body, m); err != nil || !proto.Equal(m, g.Msg) {
			t.Fatalf("%s: round trip differs", g.Name)
		}
	}
}

func TestRowConnectionHandedOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vdb.sock")
	got := make(chan uint64, 1)
	srv, err := Listen(path, "test", Handlers{Data: func(c net.Conn, id uint64) { got <- id; _, _ = io.Copy(c, c) }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, kind := range []ConnKind{ConnKind_CONN_DATA, ConnKind_CONN_LOGIN} {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := Encode(c, OpHello, &Hello{Version: Version, Kind: kind, ConnId: 9}); err != nil {
			t.Fatal(err)
		}
		op, _, err := ReadFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if kind == ConnKind_CONN_DATA {
			if op != OpHello.Reply() || <-got != 9 {
				t.Fatalf("data connection not handed over: %s", op)
			}
		} else if op != OpError {
			t.Fatalf("login has no handler and must be refused, got %s", op)
		}
	}
}
