package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type portListenerLog struct {
	slog.Handler
	listening chan string
}

func (h portListenerLog) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == "smb server listening" {
		record.Attrs(func(attr slog.Attr) bool {
			if attr.Key == "addr" {
				h.listening <- attr.Value.String()
			}
			return true
		})
	}
	return h.Handler.Handle(ctx, record)
}

func TestPortListenerLogging(t *testing.T) {
	if port, err := net.LookupPort("tcp", "HTTP"); port != 80 || err != nil {
		t.Fatalf("HTTP = %d, %v", port, err)
	}

	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		t.Run(level.String(), func(t *testing.T) {
			var output bytes.Buffer
			listening := make(chan string, 1)
			handler := slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: level})
			logger := slog.New(portListenerLog{Handler: handler, listening: listening})
			opts := []Option{WithAddr("[127.0.0.1]:"), WithShares(vfs.NewDiskShare("share", vfs.NewPipeBackend()))}
			if level == slog.LevelInfo {
				previous := slog.Default()
				slog.SetDefault(logger)
				defer slog.SetDefault(previous)
			} else {
				opts = append(opts, WithLogger(logger))
			}
			server, err := New(opts...)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- server.ListenAndServe(ctx) }()
			var addr string
			select {
			case addr = <-listening:
			case err := <-done:
				t.Fatalf("listener exited at startup: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			malformed := make([]byte, 4+wire.HeaderSize)
			malformed[3] = wire.HeaderSize
			sendPortLoggingFrame(t, addr, malformed)
			sendPortLoggingFrame(t, addr, []byte{0, 0, 0, 4, 0xfd, 'S', 'M', 'B'})
			sendPortLoggingFrame(t, addr, []byte{0, 0})
			stop()
			if err := <-done; err != nil {
				t.Fatal(err)
			}

			messages := []string{"smb server listening"}
			if level == slog.LevelDebug {
				messages = append(messages, "bad header in compound", "read error", "decrypt error", "read error")
			}
			decoder := json.NewDecoder(&output)
			for index, message := range messages {
				var entry map[string]any
				err := decoder.Decode(&entry)
				if err != nil || entry["msg"] != message {
					t.Fatalf("record %d = %v, %v; want %q", index, entry, err, message)
				}
				if index == 0 && (entry["addr"] != addr || entry["err"] != nil || entry["level"] != "INFO") ||
					index > 0 && (entry["addr"] != nil || entry["err"] == nil || entry["level"] != "DEBUG") {
					t.Fatalf("record %d has unexpected level or attributes: %v", index, entry)
				}
				if index == 4 && entry["err"] != "transport: read frame header: unexpected EOF" {
					t.Fatalf("partial-frame read has unexpected error: %v", entry)
				}
			}
			var extra map[string]any
			if err := decoder.Decode(&extra); err != io.EOF {
				t.Fatalf("unexpected extra record: %v, %v", extra, err)
			}
		})
	}
}

func sendPortLoggingFrame(t *testing.T, addr string, data []byte) {
	t.Helper()
	socket, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if err := socket.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := socket.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := socket.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := socket.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after close-write: %v", err)
	}
}
