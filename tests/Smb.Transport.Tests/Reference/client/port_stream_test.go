package smb2

import (
	"bytes"
	"io"
	"net"
	"reflect"
	"testing"
)

func TestPortStreamCalls(t *testing.T) {
	conn := &portStreamConn{}
	framer := direct(conn)
	if n, err := framer.Write(nil); n != 4 || err != nil ||
		!reflect.DeepEqual(conn.writes, [][]byte{{0, 0, 0, 0}, nil}) {
		t.Fatalf("empty client write: %d, %v, writes %x", n, err, conn.writes)
	}
	conn.writes = nil
	if n, err := framer.Write([]byte{7, 8, 9}); n != 7 || err != nil ||
		!reflect.DeepEqual(conn.writes, [][]byte{{0, 0, 0, 3}, {7, 8, 9}}) {
		t.Fatalf("client write: %d, %v, writes %x", n, err, conn.writes)
	}
	conn.writes = nil
	conn.shortWrite = true
	if n, err := framer.Write([]byte{7, 8, 9}); n != 6 || err != nil ||
		!reflect.DeepEqual(conn.writes, [][]byte{{0, 0}, {7, 8}}) {
		t.Fatalf("custom short client writes: %d, %v, writes %x", n, err, conn.writes)
	}

	conn.input = []byte{0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 1, 4}
	for index, expected := range [][]byte{nil, {1, 2, 3}, {4}} {
		size, err := framer.ReadSize()
		if err != nil || size != len(expected) {
			t.Fatalf("body size: %d, %v", size, err)
		}
		body := make([]byte, size)
		if n, err := framer.Read(body); err != nil || n != size || !bytes.Equal(body, expected) {
			t.Fatalf("client body: %d, %x, %v", n, body, err)
		}
		if index == 1 && !bytes.Equal(conn.input, []byte{0, 0, 0, 1, 4}) {
			t.Fatalf("unread connection bytes after one full body: %x", conn.input)
		}
	}
	if n, err := framer.ReadSize(); n != -1 || err != io.EOF {
		t.Fatalf("client EOF: %d, %v", n, err)
	}

	following := []byte{0, 0, 0, 1, 9}
	conn.input = append([]byte{0, 0, 0, 0}, following...)
	if n, err := framer.ReadSize(); err != nil || n != 0 {
		t.Fatalf("read empty header before handoff: %d, %v", n, err)
	}
	if n, err := framer.Read(nil); err != nil || n != 0 {
		t.Fatalf("read empty body before handoff: %d, %v", n, err)
	}
	raw := make([]byte, len(following))
	if _, err := io.ReadFull(conn, raw); err != nil || !bytes.Equal(raw, following) {
		t.Fatalf("raw stream after handoff: %x, %v", raw, err)
	}
}

func TestPortReadEndOfStream(t *testing.T) {
	for _, test := range []struct {
		name        string
		input       []byte
		size, count int
		want        error
	}{
		{"no header", nil, -1, 0, io.EOF},
		{"partial header", []byte{0, 0, 0}, -1, 0, io.ErrUnexpectedEOF},
		{"no body", []byte{0, 0, 0, 3}, 3, -1, io.EOF},
		{"partial body", []byte{0, 0, 0, 3, 1}, 3, -1, io.ErrUnexpectedEOF},
		{"empty frame", []byte{0, 0, 0, 0}, 0, 0, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			framer := direct(&portStreamConn{input: test.input})
			size, err := framer.ReadSize()
			if size != test.size {
				t.Fatalf("header size = %d, want %d", size, test.size)
			}
			if size >= 0 {
				if err != nil {
					t.Fatalf("header: %v", err)
				}
				body := make([]byte, size)
				var count int
				count, err = framer.Read(body)
				if count != test.count {
					t.Fatalf("body count = %d, want %d", count, test.count)
				}
				if test.want == io.ErrUnexpectedEOF && !bytes.Equal(body, []byte{1, 0, 0}) {
					t.Fatalf("partial body = %x", body)
				}
			}
			if err != test.want {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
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
	if len(buffer) > 2 {
		buffer = buffer[:2]
	}
	n := copy(buffer, conn.input)
	conn.input = conn.input[n:]
	return n, nil
}

func (conn *portStreamConn) Write(buffer []byte) (int, error) {
	if conn.shortWrite && len(buffer) > 2 {
		buffer = buffer[:2]
	}
	conn.writes = append(conn.writes, bytes.Clone(buffer))
	return len(buffer), nil
}
