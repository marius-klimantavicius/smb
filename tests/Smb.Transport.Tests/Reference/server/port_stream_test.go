package transport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
)

func TestPortStreamCalls(t *testing.T) {
	conn := &portStreamConn{}
	framer := NewFramedConn(conn)
	if err := framer.WriteMessage(nil); err == nil || len(conn.writes) != 0 {
		t.Fatalf("empty server write: %v, writes %x", err, conn.writes)
	}
	if err := framer.WriteMessage([]byte{7, 8, 9}); err != nil ||
		!reflect.DeepEqual(conn.writes, [][]byte{{0, 0, 0, 3}, {7, 8, 9}}) {
		t.Fatalf("server write: %v, writes %x", err, conn.writes)
	}
	conn.writes = nil
	conn.shortWrite = true
	if err := framer.WriteMessage([]byte{7, 8, 9}); err != nil ||
		!reflect.DeepEqual(conn.writes, [][]byte{{0, 0}, {7, 8}}) {
		t.Fatalf("custom short server writes: %v, writes %x", err, conn.writes)
	}

	conn.input = []byte{0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 1, 4}
	if empty, err := framer.ReadMessage(); err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty frame: %x, %v", empty, err)
	}
	first, err := framer.ReadMessage()
	if err != nil || !bytes.Equal(first, []byte{1, 2, 3}) {
		t.Fatalf("first body: %x, %v", first, err)
	}
	if !bytes.Equal(conn.input, []byte{0, 0, 0, 1, 4}) {
		t.Fatalf("unread connection bytes after one full body: %x", conn.input)
	}
	retained := bytes.Clone(first)
	second, err := framer.ReadMessage()
	if err != nil || !bytes.Equal(second, []byte{4}) || &first[0] != &second[0] || first[0] != 4 || retained[0] != 1 {
		t.Fatalf("reused server body: %x, %x, %v", first, second, err)
	}
	if _, err := framer.ReadMessage(); !errors.Is(err, io.EOF) || err.Error() != "transport: read frame header: EOF" {
		t.Fatalf("server EOF: %v", err)
	}

	following := []byte{0, 0, 0, 1, 9}
	conn.input = append([]byte{0, 0, 0, 0}, following...)
	if body, err := framer.ReadMessage(); err != nil || len(body) != 0 {
		t.Fatalf("read empty frame before handoff: %x, %v", body, err)
	}
	raw := make([]byte, len(following))
	if _, err := io.ReadFull(framer.Underlying(), raw); err != nil || !bytes.Equal(raw, following) {
		t.Fatalf("raw stream after handoff: %x, %v", raw, err)
	}
}

type portStreamConn struct {
	net.Conn
	input      []byte
	writes     [][]byte
	shortWrite bool
}

func (conn *portStreamConn) Read(buffer []byte) (int, error) {
	if len(conn.input) == 0 {
		return 0, io.EOF
	}
	n := copy(buffer[:min(len(buffer), 2)], conn.input)
	conn.input = conn.input[n:]
	return n, nil
}

func (conn *portStreamConn) Write(buffer []byte) (int, error) {
	if conn.shortWrite {
		buffer = buffer[:min(len(buffer), 2)]
	}
	conn.writes = append(conn.writes, bytes.Clone(buffer))
	return len(buffer), nil
}
